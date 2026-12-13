(function () {
  "use strict";

  const state = {
    view: "overview",
    csrfToken: "",
    selectedScanId: null,
    selectedInspectionId: null,
    selectedInspectionDetail: null,
    pcapBypassOnly: false,
    fritzCaptureLoaded: false,
    fritzCapturing: false,
    lanAuditDetail: null,
    lanRiskFilter: "all",
    lanSearch: "",
    trackerFilter: {
      client: "",
      category: "all",
      status: "all",
      window: "24h",
      q: "",
    },
    maxUploadMB: 25,
  };

  function esc(val) {
    if (val === null || val === undefined) return "";
    return String(val)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtTime(iso) {
    if (!iso) return "—";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return esc(iso);
    return d.toLocaleString();
  }

  function pct(ratio) {
    return `${(Number(ratio || 0) * 100).toFixed(1)}%`;
  }

  function showToast(message, kind = "ok") {
    const el = document.getElementById("toast-banner");
    el.className = `toast ${kind}`;
    el.textContent = message;
    el.classList.remove("hidden");
    window.clearTimeout(showToast._timer);
    showToast._timer = window.setTimeout(() => {
      el.classList.add("hidden");
    }, 5000);
  }

  function readCSRFCookie() {
    const parts = document.cookie.split(";");
    for (const part of parts) {
      const [k, ...rest] = part.trim().split("=");
      if (k === "netwatch_csrf") {
        return decodeURIComponent(rest.join("="));
      }
    }
    return "";
  }

  async function ensureCSRF() {
    let tok = readCSRFCookie() || state.csrfToken;
    if (!tok) {
      const res = await fetch("/api/csrf", { credentials: "same-origin" });
      if (res.ok) {
        const data = await res.json();
        tok = data.csrf_token || "";
      }
    }
    state.csrfToken = tok;
    return tok;
  }

  async function apiFetch(url, opts = {}) {
    const method = (opts.method || "GET").toUpperCase();
    const headers = Object.assign({}, opts.headers || {});
    if (method !== "GET" && method !== "HEAD") {
      const tok = await ensureCSRF();
      headers["X-CSRF-Token"] = tok;
    }
    const res = await fetch(url, Object.assign({}, opts, { headers, credentials: "same-origin" }));
    const text = await res.text();
    let payload = {};
    try {
      payload = text ? JSON.parse(text) : {};
    } catch (_) {
      payload = { error: text || `HTTP ${res.status}` };
    }
    if (!res.ok) {
      throw new Error(payload.error || `Request failed (HTTP ${res.status})`);
    }
    return payload;
  }

  function updateAdGuardPill(ag) {
    const pill = document.getElementById("adguard-pill");
    if (!ag || !ag.configured) {
      pill.className = "pill pill-muted";
      pill.textContent = "AdGuard: not configured";
      return;
    }
    if (ag.connected) {
      pill.className = "pill pill-ok";
      pill.textContent = "AdGuard: connected";
    } else {
      pill.className = "pill pill-warn";
      pill.textContent = "AdGuard: unreachable";
    }
  }

  function updateFritzBoxPill(fb) {
    const pill = document.getElementById("fritzbox-pill");
    if (!pill) return;
    if (!fb || !fb.configured) {
      pill.className = "pill pill-muted";
      pill.textContent = "FRITZ!Box: not configured";
      return;
    }
    if (fb.connected) {
      pill.className = "pill pill-ok";
      pill.textContent = fb.model_name ? `FRITZ!Box: ${fb.model_name}` : "FRITZ!Box: connected";
    } else {
      pill.className = "pill pill-warn";
      pill.textContent = "FRITZ!Box: unreachable";
    }
  }

  async function refreshScannerStatus() {
    const pill = document.getElementById("tools-pill");
    const cidrInput = document.getElementById("discover-cidr-input");
    const lanCidrInput = document.getElementById("lan-audit-cidr");
    const discoverBtn = document.getElementById("discover-lan-btn");
    const meta = document.getElementById("discover-status-meta");
    try {
      const st = await apiFetch("/api/scanner/status");
      if (cidrInput && !cidrInput.value && st.default_lan_subnet) {
        cidrInput.value = st.default_lan_subnet;
      }
      if (lanCidrInput && !lanCidrInput.value && st.default_lan_subnet) {
        lanCidrInput.value = st.default_lan_subnet;
      }
      if (st.configured && st.connected) {
        pill.className = "pill pill-ok";
        pill.textContent = st.nmap_available ? "Tools: Nmap + TLS/HTTP" : "Tools: Runner connected";
        if (discoverBtn) discoverBtn.disabled = false;
        if (meta) meta.textContent = `${st.nmap_version || "Nmap runner connected"} · Spot devices missing from AdGuard`;
      } else if (st.configured) {
        pill.className = "pill pill-warn";
        pill.textContent = "Tools: Runner unreachable";
        if (meta) meta.textContent = st.error || "Security runner sidecar unreachable";
      } else {
        pill.className = "pill pill-info";
        pill.textContent = "Tools: Built-in Go";
        if (meta) meta.textContent = "Run via Docker Compose to enable Nmap LAN host discovery";
      }
    } catch (_) {
      pill.className = "pill pill-muted";
      pill.textContent = "Tools: Built-in Go";
    }
  }

  function renderDiscoveredHosts(data) {
    const el = document.getElementById("discover-hosts-table");
    const hosts = (data && data.hosts) || [];
    if (hosts.length === 0) {
      el.innerHTML = `<p class="muted">No active hosts returned for <code>${esc((data && data.cidr) || "")}</code>.</p>`;
      return;
    }
    el.innerHTML = `<table>
      <thead><tr><th>IP Address</th><th>Hostname</th><th>MAC / Vendor</th><th>AdGuard Visibility</th></tr></thead>
      <tbody>
        ${hosts
          .map(
            (h) => `<tr>
              <td class="mono">${esc(h.ip)}</td>
              <td class="mono">${esc(h.hostname || "—")}</td>
              <td class="muted mono">${esc(h.mac || "—")}${h.vendor ? ` (${esc(h.vendor)})` : ""}</td>
              <td>${
                h.seen_in_adguard
                  ? `<span class="pill pill-ok">Seen (${esc(h.adguard_label || "AdGuard")})</span>`
                  : `<span class="pill pill-warn">Unseen in AdGuard</span>`
              }</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
  }

  function switchView(view) {
    state.view = view;
    document.querySelectorAll(".tab").forEach((btn) => {
      const active = btn.dataset.view === view;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".view").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${view}`);
    });
    if (view === "overview") loadOverview();
    if (view === "lan") loadLANAndFritz();
    if (view === "exposure") loadExposure();
    if (view === "trackers") loadTrackers();
    if (view === "pcap") loadPCAPList();
  }

  function renderHighRisksSpotlight(analysis) {
    const el = document.getElementById("overview-high-risks");
    if (!el) return;
    if (!analysis) {
      el.className = "card high-risk-spotlight";
      el.innerHTML = `<p class="muted">Loading high-risk analysis…</p>`;
      return;
    }
    const risks = analysis.high_risks || [];
    const rc = analysis.risk_counts || { critical: 0, high: 0, medium: 0, low: 0 };

    if (risks.length === 0) {
      el.className = "card high-risk-spotlight is-clean";
      el.innerHTML = `
        <div class="card-header" style="margin-bottom:4px">
          <h2>High Risks Spotlight</h2>
          <span class="pill pill-ok">0 Critical / High Risks</span>
        </div>
        <p class="muted" style="margin:0;color:var(--text)">No critical or high-severity risks detected across public exposure, LAN devices, FRITZ!Box forwards, or DNS/PCAP bypass checks.</p>
      `;
      return;
    }

    el.className = "card high-risk-spotlight";
    const catJump = (cat) => {
      if (cat === "lan" || cat === "fritzbox") return "lan";
      if (cat === "dns_privacy") return "trackers";
      if (cat === "pcap") return "pcap";
      return "exposure";
    };

    el.innerHTML = `
      <div class="card-header">
        <div>
          <h2>High Risks Spotlight</h2>
          <span class="muted">Prioritized critical &amp; warning findings across public exposure, LAN devices, FRITZ!Box, and DNS</span>
        </div>
        <div class="actions">
          <span class="pill pill-danger">${esc(rc.critical)} critical</span>
          <span class="pill pill-warn">${esc(rc.high)} high</span>
          <button type="button" class="btn btn-sm" id="spotlight-scan-lan-btn">Audit LAN &amp; FRITZ!Box →</button>
        </div>
      </div>
      <div class="grid two-col">
        ${risks
          .slice(0, 8)
          .map((r) => {
            const pillCls = r.severity === "critical" ? "pill-danger" : "pill-warn";
            const targetView = catJump(r.category);
            return `<div class="insight-item sev-${esc(r.severity)}">
              <div class="insight-head">
                <span>${esc(r.title)}</span>
                <span class="pill ${pillCls}">${esc(r.severity)}</span>
              </div>
              <div class="muted" style="color:var(--text)">${esc(r.detail)}</div>
              <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-top:4px">
                <span class="muted"><strong>Action:</strong> ${esc(r.recommendation)}</span>
                <button type="button" class="btn btn-sm btn-ghost" data-risk-jump="${esc(targetView)}">Inspect →</button>
              </div>
            </div>`;
          })
          .join("")}
      </div>
    `;

    const jumpLanBtn = document.getElementById("spotlight-scan-lan-btn");
    if (jumpLanBtn) {
      jumpLanBtn.addEventListener("click", () => switchView("lan"));
    }
    el.querySelectorAll("button[data-risk-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.riskJump));
    });
  }

  // ---- OVERVIEW ----
  async function loadOverview() {
    try {
      const data = await apiFetch("/api/overview");
      updateAdGuardPill(data.adguard_status);
      updateFritzBoxPill(data.fritzbox_status);
      if (data.config && data.config.pcap_max_upload_mb) {
        state.maxUploadMB = data.config.pcap_max_upload_mb;
      }

      const scanDetail = data.latest_scan;
      const scan = scanDetail ? scanDetail.scan : null;
      const sum = data.tracker_summary || {};
      const analysis = data.analysis || null;

      renderHighRisksSpotlight(analysis);
      renderPostureHero(analysis);
      renderInsightsList("overview-insights", analysis ? analysis.insights : [], 6);

      const openPorts = scan ? scan.open_count : "—";
      const diffBadge = scan
        ? `+${scan.diff_opened_count} opened / -${scan.diff_closed_count} closed`
        : "No scan yet";
      const ipv4Display = scan && scan.public_ipv4 ? scan.public_ipv4 : scan ? scan.ipv4_status : "Not scanned";
      const ipv6Display = scan && scan.public_ipv6 ? scan.public_ipv6 : scan ? scan.ipv6_status : "Not scanned";

      document.getElementById("overview-cards").innerHTML = `
        <div class="stat-card">
          <div class="stat-label">Public IPv4</div>
          <div class="stat-value">${esc(ipv4Display)}</div>
          <div class="stat-sub">${scan ? esc(scan.ipv4_status) : "Run exposure audit"}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Public IPv6</div>
          <div class="stat-value" style="font-size:16px">${esc(ipv6Display)}</div>
          <div class="stat-sub">${scan ? esc(scan.ipv6_status) : "Run exposure audit"}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">Open TCP Ports</div>
          <div class="stat-value">${esc(openPorts)}</div>
          <div class="stat-sub">${esc(diffBadge)}</div>
        </div>
        <div class="stat-card">
          <div class="stat-label">DNS Queries (24h)</div>
          <div class="stat-value">${esc(sum.total_queries || 0)}</div>
          <div class="stat-sub">${esc(sum.blocked_queries || 0)} blocked (${pct(sum.block_ratio)}) · ${esc(sum.doh_bypass_count || 0)} DoH hits</div>
        </div>
      `;

      const ipDetailsEl = document.getElementById("overview-ip-details");
      if (!scan) {
        ipDetailsEl.innerHTML = `<p class="muted">No exposure scan has completed yet. Click "Run Exposure Audit" to detect public IPs and check ports.</p>`;
      } else {
        const perspBadge =
          scan.perspective === "external_runner"
            ? `<span class="pill pill-ok">External Runner (${esc(scan.runner_label)})</span>`
            : `<span class="pill pill-warn">LAN Internal (subject to NAT hairpinning)</span>`;
        ipDetailsEl.innerHTML = `
          <div>${perspBadge} <span class="muted">Finished ${fmtTime(scan.finished_at)}</span></div>
          <div><strong>IPv4:</strong> <span class="mono">${esc(scan.public_ipv4 || "none")}</span> — <span class="muted">${esc(scan.ipv4_note)}</span></div>
          <div><strong>IPv6:</strong> <span class="mono">${esc(scan.public_ipv6 || "none")}</span> — <span class="muted">${esc(scan.ipv6_note)}</span></div>
          ${scan.gateway_host ? `<div><strong>Gateway:</strong> <span class="mono">${esc(scan.gateway_host)}</span></div>` : ""}
        `;
      }

      document.getElementById("overview-scan-meta").textContent = scan ? `Scan #${scan.id}` : "";
      const diffsEl = document.getElementById("overview-diffs");
      const diffs = scanDetail && scanDetail.diffs ? scanDetail.diffs : [];
      if (!scan) {
        diffsEl.innerHTML = `<p class="muted">No scan history yet.</p>`;
      } else if (diffs.length === 0) {
        diffsEl.innerHTML = `<p class="muted">No port state changes compared to the previous scan.</p>`;
      } else {
        diffsEl.innerHTML = `<table><thead><tr><th>Target</th><th>Port</th><th>Change</th></tr></thead><tbody>
          ${diffs
            .map(
              (d) => `<tr>
                <td class="mono">${esc(d.target_label)} (${esc(d.target_host)})</td>
                <td class="mono">${esc(d.port)}/${esc(d.protocol)}</td>
                <td><span class="pill ${d.change_type === "opened" ? "pill-danger" : "pill-ok"}">${esc(d.change_type)}</span> <span class="muted">${esc(d.previous_state)} → ${esc(d.current_state)}</span></td>
              </tr>`
            )
            .join("")}
        </tbody></table>`;
      }

      const devEl = document.getElementById("overview-devices");
      const clients = (sum.clients || []).slice(0, 6);
      if (clients.length === 0) {
        devEl.innerHTML = `<p class="muted">No AdGuard Home DNS data synced yet. Configure <code>ADGUARD_URL</code> in <code>.env</code> or <code>config.yaml</code>.</p>`;
      } else {
        devEl.innerHTML = `<table><thead><tr><th>Device</th><th>Queries</th><th>Blocked</th><th>DoH</th></tr></thead><tbody>
          ${clients
            .map(
              (c) => `<tr class="clickable" data-overview-client="${esc(c.client_ip)}">
                <td><strong>${esc(c.display_name)}</strong><div class="muted mono">${esc(c.client_ip)}</div></td>
                <td class="mono">${esc(c.total_queries)}</td>
                <td class="mono">${esc(c.blocked_count)} (${pct(c.block_ratio)})</td>
                <td>${c.doh_bypass_hits > 0 ? `<span class="pill pill-danger">${esc(c.doh_bypass_hits)}</span>` : `<span class="muted">0</span>`}</td>
              </tr>`
            )
            .join("")}
        </tbody></table>`;
        devEl.querySelectorAll("tr[data-overview-client]").forEach((row) => {
          row.addEventListener("click", () => {
            state.trackerFilter.client = row.dataset.overviewClient;
            const sel = document.getElementById("filter-client");
            if (sel) sel.value = state.trackerFilter.client;
            switchView("trackers");
          });
        });
      }

      const catEl = document.getElementById("overview-categories");
      const cats = (sum.categories || []).filter((c) => c.category !== "unclassified");
      const pcaps = data.recent_inspections || [];
      let catHTML = cats.length
        ? `<div class="domain-chips">${cats
            .map((c) => `<span class="pill pill-info">${esc(c.category)}: ${esc(c.total_count)} (${esc(c.blocked_count)} blocked)</span>`)
            .join("")}</div>`
        : `<p class="muted">No categorized tracker hits in the last 24h.</p>`;

      if (pcaps.length > 0) {
        catHTML += `<div class="muted" style="margin-top:6px">Recent PCAP Inspections:</div>`;
        catHTML += pcaps
          .slice(0, 3)
          .map(
            (p) => `<div><span class="mono">${esc(p.filename)}</span> — ${
              p.bypass_count > 0
                ? `<span class="pill pill-danger">${esc(p.bypass_count)} bypass suspect(s)</span>`
                : `<span class="pill pill-ok">0 bypasses</span>`
            } <span class="muted">${fmtTime(p.uploaded_at)}</span></div>`
          )
          .join("");
      }
      catEl.innerHTML = catHTML;
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // ---- LAN & FRITZ!BOX ----
  async function loadLANAndFritz() {
    try {
      const [lanData, fbData] = await Promise.all([
        apiFetch("/api/lan/audit"),
        apiFetch("/api/fritzbox/status"),
      ]);
      const cidrInput = document.getElementById("lan-audit-cidr");
      if (cidrInput && !cidrInput.value && lanData.default_lan_subnet) {
        cidrInput.value = lanData.default_lan_subnet;
      }
      state.lanAuditDetail = lanData.latest || null;
      renderLANAudit(state.lanAuditDetail);
      updateFritzBoxPill(fbData.status);
      renderFritzBox(fbData.status, fbData.snapshot);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderLANAudit(detail) {
    const cardsEl = document.getElementById("lan-audit-cards");
    const metaEl = document.getElementById("lan-audit-meta");
    if (!detail) {
      cardsEl.innerHTML = `
        <div class="stat-card"><div class="stat-label">LAN Devices</div><div class="stat-value">—</div><div class="stat-sub">Run full LAN audit above</div></div>
        <div class="stat-card"><div class="stat-label">Open LAN Ports</div><div class="stat-value">—</div><div class="stat-sub">Service &amp; TLS probe</div></div>
        <div class="stat-card"><div class="stat-label">High-Risk Devices</div><div class="stat-value">—</div><div class="stat-sub">Critical / high services</div></div>
        <div class="stat-card"><div class="stat-label">Unseen in AdGuard</div><div class="stat-value">—</div><div class="stat-sub">Possible DNS bypass</div></div>
      `;
      document.getElementById("lan-hosts-table").innerHTML = `<p class="muted">No full LAN port audit recorded yet. Enter your subnet (e.g. <code>192.168.178.0/24</code>) and click <strong>Scan All LAN Devices &amp; Ports</strong>.</p>`;
      return;
    }

    const a = detail.audit;
    metaEl.textContent = `Audit #${a.id} · ${a.cidr} · Runner: ${a.runner_label} · Finished ${fmtTime(a.finished_at)}`;
    cardsEl.innerHTML = `
      <div class="stat-card"><div class="stat-label">Active LAN Devices</div><div class="stat-value">${esc(a.host_count)}</div><div class="stat-sub">${esc(a.cidr)}</div></div>
      <div class="stat-card"><div class="stat-label">Open LAN TCP Ports</div><div class="stat-value">${esc(a.open_port_count)}</div><div class="stat-sub">Nmap -sT -sV + TLS/HTTP</div></div>
      <div class="stat-card"><div class="stat-label">Critical / High-Risk Hosts</div><div class="stat-value" style="color:${a.high_risk_count > 0 ? "var(--danger)" : "var(--ok)"}">${esc(a.high_risk_count)}</div><div class="stat-sub">SMB / RDP / Telnet / DBs</div></div>
      <div class="stat-card"><div class="stat-label">Unseen in AdGuard</div><div class="stat-value" style="color:${a.unseen_adguard_count > 0 ? "var(--warn)" : "var(--ok)"}">${esc(a.unseen_adguard_count)}</div><div class="stat-sub">Active hosts with 0 AdGuard queries</div></div>
    `;

    renderLANHostsTable();
  }

  function renderLANHostsTable() {
    const el = document.getElementById("lan-hosts-table");
    const detail = state.lanAuditDetail;
    if (!detail || !detail.hosts) return;

    const q = state.lanSearch.toLowerCase();
    const filtered = detail.hosts.filter((h) => {
      if (state.lanRiskFilter === "high" && h.risk_level !== "critical" && h.risk_level !== "high") return false;
      if (state.lanRiskFilter === "open" && h.open_port_count === 0) return false;
      if (state.lanRiskFilter === "unseen" && h.seen_in_adguard) return false;
      if (q) {
        const portMatch = (h.ports || []).some(
          (p) => String(p.port).includes(q) || (p.service_name || "").toLowerCase().includes(q) || (p.service_version || "").toLowerCase().includes(q)
        );
        const text = `${h.ip} ${h.hostname} ${h.fritz_name} ${h.adguard_label} ${h.mac} ${h.vendor}`.toLowerCase();
        if (!text.includes(q) && !portMatch) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      el.innerHTML = `<p class="muted">No LAN devices match the current filter.</p>`;
      return;
    }

    el.innerHTML = `<table>
      <thead><tr><th>Risk</th><th>Device</th><th>MAC / Vendor</th><th>AdGuard DNS (24h)</th><th>Open Ports &amp; Service Analysis</th></tr></thead>
      <tbody>
        ${filtered
          .map((h) => {
            const riskCls =
              h.risk_level === "critical" || h.risk_level === "high"
                ? "pill-danger"
                : h.risk_level === "medium"
                ? "pill-warn"
                : h.risk_level === "low"
                ? "pill-info"
                : "pill-ok";
            const name = h.fritz_name || h.adguard_label || h.hostname || h.ip;
            const adgBadge = h.seen_in_adguard
              ? `<span class="pill pill-ok">Seen · ${esc(h.query_count_24h)} req</span>${h.doh_hits_24h > 0 ? ` <span class="pill pill-danger">${esc(h.doh_hits_24h)} DoH</span>` : ""}`
              : `<span class="pill pill-warn">Unseen in AdGuard</span>`;

            const portsHTML =
              (h.ports || []).length === 0
                ? `<span class="muted">No open ports detected</span>`
                : `<div class="port-chip-list">${h.ports
                    .map((p) => {
                      const pRiskCls =
                        p.risk_level === "critical" || p.risk_level === "high"
                          ? "pill-danger"
                          : p.risk_level === "medium"
                          ? "pill-warn"
                          : "pill-info";
                      const extra = [p.service_version, p.tls_info, p.banner, p.risk_summary].filter(Boolean).map(esc).join(" · ");
                      return `<div class="port-chip risk-${esc(p.risk_level)}">
                        <span class="mono"><strong>${esc(p.port)}/${esc(p.protocol)}</strong> ${esc(p.service_name || "")}</span>
                        <span class="pill ${pRiskCls}">${esc(p.risk_level)}</span>
                        ${extra ? `<span class="muted">${extra}</span>` : ""}
                      </div>`;
                    })
                    .join("")}</div>`;

            return `<tr>
              <td><span class="pill ${riskCls}">${esc(h.risk_level)}</span></td>
              <td><strong>${esc(name)}</strong><div class="muted mono">${esc(h.ip)}</div></td>
              <td class="muted mono">${esc(h.mac || "—")}${h.vendor ? `<div>${esc(h.vendor)}</div>` : ""}</td>
              <td>${adgBadge}</td>
              <td>${portsHTML}</td>
            </tr>`;
          })
          .join("")}
      </tbody>
    </table>`;
  }

  function renderFritzBox(status, snap) {
    const sumEl = document.getElementById("fritzbox-summary");
    const tblEl = document.getElementById("fritzbox-mappings-table");
    const metaEl = document.getElementById("fritzbox-meta");

    if (!status || !status.configured) {
      sumEl.innerHTML = `<div class="callout card" style="padding:10px">
        <strong>FRITZ!Box TR-064 not configured.</strong> Set <code>FRITZBOX_URL=http://192.168.178.1:49000</code> (or <code>https://192.168.178.1:49443</code> with <code>FRITZBOX_TLS_INSECURE_SKIP_VERIFY=true</code>) plus <code>FRITZBOX_USERNAME</code> / <code>FRITZBOX_PASSWORD</code> in Docker Compose to inspect router port forwards and automatic UPnP pinholes.
      </div>`;
      tblEl.innerHTML = "";
      return;
    }

    if (status.last_error) {
      metaEl.textContent = `Last sync ${fmtTime(status.last_sync_at)} · Note: ${status.last_error}`;
    } else if (snap) {
      metaEl.textContent = `Synced ${fmtTime(snap.synced_at)} · ${snap.model_name || "FRITZ!Box"} (FRITZ!OS ${snap.firmware_version || "?"})`;
    }

    if (!snap) {
      sumEl.innerHTML = `<p class="muted">Waiting for first FRITZ!Box TR-064 snapshot. Click <strong>Sync FRITZ!Box Now</strong>.</p>`;
      tblEl.innerHTML = "";
      return;
    }

    sumEl.innerHTML = `<div class="domain-chips">
      <span class="pill pill-info">Model: ${esc(snap.model_name || "FRITZ!Box")} (${esc(snap.firmware_version || "?")})</span>
      <span class="pill pill-info">WAN IPv4: ${esc(snap.external_ipv4 || "—")}</span>
      <span class="pill ${snap.total_port_rules > 0 ? "pill-warn" : "pill-ok"}">Port Rules: ${esc(snap.total_port_rules)}</span>
      <span class="pill ${snap.upnp_port_rules > 0 ? "pill-danger" : "pill-ok"}">UPnP Auto Pinholes: ${esc(snap.upnp_port_rules)}</span>
      <span class="pill pill-muted">Active Router Hosts: ${esc(snap.active_hosts_count)}</span>
    </div>`;

    const maps = snap.port_mappings || [];
    if (maps.length === 0) {
      tblEl.innerHTML = `<p class="muted">No port forwarding or UPnP rules active on the FRITZ!Box.</p>`;
      return;
    }

    tblEl.innerHTML = `<table>
      <thead><tr><th>External Port</th><th>Internal Target</th><th>Type</th><th>Status</th><th>Description</th></tr></thead>
      <tbody>
        ${maps
          .map(
            (m) => `<tr>
              <td class="mono">${esc(m.external_port)}/${esc(m.protocol)}</td>
              <td class="mono">${esc(m.internal_client)}:${esc(m.internal_port)}</td>
              <td>${m.is_upnp ? `<span class="pill pill-danger">UPnP Auto (lease ${esc(m.lease_duration)}s)</span>` : `<span class="pill pill-info">Manual</span>`}</td>
              <td>${m.enabled ? `<span class="pill pill-warn">Enabled</span>` : `<span class="pill pill-muted">Disabled</span>`}</td>
              <td class="muted">${esc(m.description || "—")}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
  }

  // ---- EXPOSURE ----
  async function loadExposure() {
    try {
      const data = await apiFetch("/api/exposure/scans");
      const portsInput = document.getElementById("scan-ports-input");
      if (!portsInput.value && Array.isArray(data.default_ports)) {
        portsInput.value = data.default_ports.join(",");
      }
      const gwInput = document.getElementById("scan-gateway-input");
      if (!gwInput.value && data.default_gateway_host) {
        gwInput.value = data.default_gateway_host;
      }

      let detail = data.latest;
      if (state.selectedScanId) {
        try {
          detail = await apiFetch(`/api/exposure/scans/${state.selectedScanId}`);
        } catch (_) {
          state.selectedScanId = null;
        }
      }
      renderExposureDetail(detail, data.external_scanner_configured, data.analysis || null);
      renderExposureHistory(data.history || []);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderPostureHero(analysis) {
    const hero = document.getElementById("overview-posture-hero");
    const enginePill = document.getElementById("overview-engine-pill");
    if (!analysis) {
      hero.innerHTML = `<p class="muted">Loading posture analysis…</p>`;
      return;
    }
    if (enginePill && analysis.scanner_engine) {
      enginePill.textContent = analysis.scanner_engine;
    }

    const score = Number(analysis.score || 0);
    const radius = 46;
    const circ = 2 * Math.PI * radius;
    const dashOffset = circ - (Math.max(0, Math.min(100, score)) / 100) * circ;
    const ringColor = score >= 85 ? "#22c55e" : score >= 65 ? "#f59e0b" : "#ef4444";

    const dist = analysis.port_distribution || { open: 0, closed: 0, filtered: 0 };
    const totalPorts = Math.max(1, dist.open + dist.closed + dist.filtered);
    const openPct = Math.round((dist.open / totalPorts) * 100);
    const closedPct = Math.round((dist.closed / totalPorts) * 100);
    const filtPct = Math.max(0, 100 - openPct - closedPct);

    hero.innerHTML = `
      <div class="score-ring" aria-label="Security posture score ${esc(score)} out of 100">
        <svg width="112" height="112" viewBox="0 0 112 112">
          <circle cx="56" cy="56" r="${radius}" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="10"></circle>
          <circle cx="56" cy="56" r="${radius}" fill="none" stroke="${ringColor}" stroke-width="10"
            stroke-linecap="round" stroke-dasharray="${circ.toFixed(1)}" stroke-dashoffset="${dashOffset.toFixed(1)}"></circle>
        </svg>
        <div class="score-ring-text">
          <div class="score-ring-num" style="color:${ringColor}">${esc(score)}</div>
          <div class="score-ring-grade">Grade ${esc(analysis.grade || "—")}</div>
        </div>
      </div>
      <div class="posture-bars">
        <div class="meter-row">
          <div class="meter-head"><span>Network Exposure Score</span><span class="mono">${esc(analysis.exposure_score)}/100</span></div>
          <div class="meter-track"><div class="meter-fill" style="width:${esc(analysis.exposure_score)}%;background:#38bdf8"></div></div>
        </div>
        <div class="meter-row">
          <div class="meter-head"><span>DNS &amp; Tracker Privacy Score</span><span class="mono">${esc(analysis.privacy_score)}/100</span></div>
          <div class="meter-track"><div class="meter-fill" style="width:${esc(analysis.privacy_score)}%;background:#a855f7"></div></div>
        </div>
        <div class="meter-row">
          <div class="meter-head">
            <span>Port States</span>
            <span class="muted mono">${esc(dist.open)} open · ${esc(dist.closed)} closed · ${esc(dist.filtered)} filtered</span>
          </div>
          <div class="meter-track">
            ${dist.open > 0 ? `<div class="dist-open" style="width:${openPct}%"></div>` : ""}
            ${dist.closed > 0 ? `<div class="dist-closed" style="width:${closedPct}%"></div>` : ""}
            ${dist.filtered > 0 ? `<div class="dist-filtered" style="width:${filtPct}%"></div>` : ""}
          </div>
        </div>
      </div>
    `;
  }

  function renderInsightsList(elId, insights, limit) {
    const el = document.getElementById(elId);
    if (!insights || insights.length === 0) {
      el.innerHTML = `<p class="muted">No automated analysis findings yet.</p>`;
      return;
    }
    const items = limit ? insights.slice(0, limit) : insights;
    el.innerHTML = items
      .map((ins) => {
        const pillCls =
          ins.severity === "critical"
            ? "pill-danger"
            : ins.severity === "warning"
            ? "pill-warn"
            : ins.severity === "good"
            ? "pill-ok"
            : "pill-info";
        return `<div class="insight-item sev-${esc(ins.severity)}">
          <div class="insight-head">
            <span>${esc(ins.title)}</span>
            <span class="pill ${pillCls}">${esc(ins.severity)}</span>
          </div>
          <div class="muted" style="color:var(--text)">${esc(ins.detail)}</div>
          <div class="muted"><strong>Action:</strong> ${esc(ins.recommendation)}</div>
        </div>`;
      })
      .join("");
  }

  function renderExposureDetail(detail, extConfigured, analysis) {
    const strip = document.getElementById("exposure-analysis-strip");
    if (strip) {
      const dist = (analysis && analysis.port_distribution) || { open: 0, closed: 0, filtered: 0 };
      const expInsights = ((analysis && analysis.insights) || []).filter((i) => i.category === "exposure" || i.category === "network");
      strip.innerHTML = `
        <div class="card-header">
          <h2>Port State &amp; Exposure Analysis</h2>
          <span class="muted mono">${esc(dist.open)} open · ${esc(dist.closed)} closed (RST) · ${esc(dist.filtered)} filtered (drop)</span>
        </div>
        <div id="exposure-insights-list" class="stack-sm"></div>
      `;
      renderInsightsList("exposure-insights-list", expInsights, 4);
    }
    const banner = document.getElementById("exposure-perspective-banner");
    const scan = detail ? detail.scan : null;
    if (!scan) {
      banner.className = "card callout";
      banner.innerHTML = `<strong>Perspective Boundary:</strong> ${
        extConfigured
          ? "External scanner webhook is configured. Auto mode will label public scans as <code>external_runner</code>."
          : "No external scanner webhook configured. Checks run from inside your LAN (<code>lan_internal</code>) — public IP probes may show open ports due to router NAT hairpinning rather than true internet exposure."
      }`;
      document.getElementById("exposure-selected-meta").textContent = "";
      document.getElementById("exposure-findings-table").innerHTML = `<p class="muted">No scan selected yet.</p>`;
      document.getElementById("exposure-diffs-panel").innerHTML = `<p class="muted">Run two scans to view port diffs.</p>`;
      return;
    }

    const isExternal = scan.perspective === "external_runner";
    banner.className = isExternal ? "card callout" : "card callout warn";
    banner.innerHTML = isExternal
      ? `<strong>Perspective: External Runner (<code>${esc(scan.runner_label)}</code>)</strong> — Public IP checks originated outside your home network.`
      : `<strong>Perspective: LAN Internal (<code>${esc(scan.runner_label)}</code>)</strong> — Executed from inside your LAN. Open ports on your public IP may reflect <strong>NAT hairpinning</strong> on your router rather than external internet reachability. Configure <code>EXTERNAL_SCANNER_URL</code> for true outside-in verification.`;

    document.getElementById("exposure-selected-meta").textContent = `Scan #${scan.id} · ${fmtTime(scan.finished_at)}`;

    const findings = detail.findings || [];
    if (findings.length === 0) {
      document.getElementById("exposure-findings-table").innerHTML = `<p class="muted">No port targets were reachable/scannable in this snapshot (check DS-Lite / IP status above).</p>`;
    } else {
      document.getElementById("exposure-findings-table").innerHTML = `
        <table>
          <thead><tr><th>Target</th><th>Port</th><th>Service &amp; Version</th><th>State</th><th>Risk</th><th>Banner / TLS &amp; Note</th></tr></thead>
          <tbody>
            ${findings
              .map((f) => {
                const pillClass =
                  f.state === "open" ? "pill-danger" : f.state === "closed" ? "pill-warn" : "pill-ok";
                const riskCls =
                  f.risk_level === "critical" || f.risk_level === "high"
                    ? "pill-danger"
                    : f.risk_level === "medium"
                    ? "pill-warn"
                    : f.risk_level === "low"
                    ? "pill-info"
                    : "pill-muted";
                const svc = f.service_name ? `${esc(f.service_name)}${f.service_version ? ` (${esc(f.service_version)})` : ""}` : "—";
                const detailParts = [f.tls_info, f.banner, f.risk_summary, f.note].filter(Boolean).map(esc).join(" · ");
                return `<tr>
                  <td class="mono">${esc(f.target_label)}<div class="muted">${esc(f.target_host)}</div></td>
                  <td class="mono">${esc(f.port)}/${esc(f.protocol)}<div class="muted">${esc(f.latency_ms)} ms</div></td>
                  <td class="mono">${svc}</td>
                  <td><span class="pill ${pillClass}">${esc(f.state)}</span></td>
                  <td><span class="pill ${riskCls}">${esc(f.risk_level || "info")}</span></td>
                  <td class="muted">${detailParts || "—"}</td>
                </tr>`;
              })
              .join("")}
          </tbody>
        </table>`;
    }

    const diffs = detail.diffs || [];
    document.getElementById("exposure-diffs-panel").innerHTML =
      diffs.length === 0
        ? `<p class="muted">No port state transitions in Scan #${esc(scan.id)}.</p>`
        : `<table><thead><tr><th>Target</th><th>Port</th><th>Transition</th></tr></thead><tbody>
            ${diffs
              .map(
                (d) => `<tr>
                  <td class="mono">${esc(d.target_label)}</td>
                  <td class="mono">${esc(d.port)}/${esc(d.protocol)}</td>
                  <td><span class="pill ${d.change_type === "opened" ? "pill-danger" : "pill-ok"}">${esc(d.change_type)}</span> ${esc(d.previous_state)} → ${esc(d.current_state)}</td>
                </tr>`
              )
              .join("")}
          </tbody></table>`;
  }

  function renderExposureHistory(history) {
    const el = document.getElementById("exposure-history-table");
    if (history.length === 0) {
      el.innerHTML = `<p class="muted">No historical scans yet.</p>`;
      return;
    }
    el.innerHTML = `<table>
      <thead><tr><th>ID</th><th>Time</th><th>Perspective</th><th>Open</th><th>Diff</th></tr></thead>
      <tbody>
        ${history
          .map(
            (s) => `<tr class="clickable" data-scan-id="${esc(s.id)}">
              <td class="mono">#${esc(s.id)}</td>
              <td>${fmtTime(s.finished_at)}</td>
              <td><span class="pill ${s.perspective === "external_runner" ? "pill-info" : "pill-warn"}">${esc(s.perspective)}</span></td>
              <td class="mono">${esc(s.open_count)}</td>
              <td class="mono">+${esc(s.diff_opened_count)} / -${esc(s.diff_closed_count)}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>`;

    el.querySelectorAll("tr[data-scan-id]").forEach((row) => {
      row.addEventListener("click", () => {
        state.selectedScanId = Number(row.dataset.scanId);
        loadExposure();
      });
    });
  }

  async function triggerExposureScan(customOpts = {}) {
    const btn = document.getElementById("run-scan-btn");
    const ovBtn = document.getElementById("overview-run-scan-btn");
    btn.disabled = true;
    ovBtn.disabled = true;
    try {
      const detail = await apiFetch("/api/exposure/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(customOpts),
      });
      state.selectedScanId = detail.scan.id;
      showToast(`Exposure scan #${detail.scan.id} complete (${detail.scan.open_count} open port(s)).`, "ok");
      if (state.view === "overview") await loadOverview();
      if (state.view === "exposure") await loadExposure();
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      btn.disabled = false;
      ovBtn.disabled = false;
    }
  }

  // ---- TRACKERS & DEVICES ----
  async function loadTrackers() {
    const f = state.trackerFilter;
    const qsSummary = new URLSearchParams({ window: f.window }).toString();
    const qsEvents = new URLSearchParams({
      client: f.client,
      category: f.category,
      status: f.status,
      window: f.window,
      q: f.q,
      limit: "200",
    }).toString();
    const qsClientWin = new URLSearchParams({ client: f.client, window: f.window }).toString();

    try {
      const [sumData, evtData, tlData, explData] = await Promise.all([
        apiFetch(`/api/trackers/summary?${qsSummary}`),
        apiFetch(`/api/trackers/events?${qsEvents}`),
        apiFetch(`/api/trackers/timeline?${qsClientWin}`),
        apiFetch(`/api/trackers/explain?${qsClientWin}`),
      ]);

      updateAdGuardPill(sumData.adguard_status);
      renderClientOptions((sumData.summary && sumData.summary.clients) || []);
      renderClientLeaderboard((sumData.summary && sumData.summary.clients) || []);
      renderTimeline(tlData.buckets || [], f.client);
      renderExplainer(explData);
      renderTopDomains("tracker-top-queried", (sumData.summary && sumData.summary.top_queried_domains) || [], "No categorized tracker hits in this window.");
      renderTopDomains("tracker-top-blocked", (sumData.summary && sumData.summary.top_blocked_domains) || [], "No blocked queries in this window.");
      renderEventsTable(evtData.events || []);
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderClientOptions(clients) {
    const sel = document.getElementById("filter-client");
    const current = state.trackerFilter.client;
    const opts = [`<option value="">All LAN Devices</option>`].concat(
      clients.map(
        (c) =>
          `<option value="${esc(c.client_ip)}"${c.client_ip === current ? " selected" : ""}>${esc(c.display_name)} (${esc(c.client_ip)})</option>`
      )
    );
    sel.innerHTML = opts.join("");
  }

  function renderClientLeaderboard(clients) {
    const el = document.getElementById("tracker-clients-table");
    if (clients.length === 0) {
      el.innerHTML = `<p class="muted">No device DNS activity found in this window.</p>`;
      return;
    }
    el.innerHTML = `<table>
      <thead><tr><th>Device</th><th>Total</th><th>Blocked</th><th>Ratio</th><th>Top Domains</th></tr></thead>
      <tbody>
        ${clients
          .map(
            (c) => `<tr class="clickable" data-client-ip="${esc(c.client_ip)}">
              <td><strong>${esc(c.display_name)}</strong><div class="muted mono">${esc(c.client_ip)}</div></td>
              <td class="mono">${esc(c.total_queries)}</td>
              <td class="mono">${esc(c.blocked_count)}</td>
              <td class="mono">${pct(c.block_ratio)}</td>
              <td class="muted mono">${(c.top_domains || []).map(esc).join(", ") || "—"}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
    el.querySelectorAll("tr[data-client-ip]").forEach((row) => {
      row.addEventListener("click", () => {
        const ip = row.dataset.clientIp;
        state.trackerFilter.client = state.trackerFilter.client === ip ? "" : ip;
        document.getElementById("filter-client").value = state.trackerFilter.client;
        loadTrackers();
      });
    });
  }

  function renderTimeline(buckets, clientIP) {
    document.getElementById("timeline-subtitle").textContent = clientIP ? `Client ${clientIP}` : "All LAN devices";
    const el = document.getElementById("tracker-timeline");
    if (!buckets || buckets.length === 0) {
      el.innerHTML = `<p class="muted">No timeline buckets in this window.</p>`;
      return;
    }
    const maxTotal = Math.max(1, ...buckets.map((b) => b.total_count));
    el.innerHTML = buckets
      .map((b) => {
        const totalH = Math.max(4, Math.round((b.total_count / maxTotal) * 110));
        const blockedH = Math.round((b.blocked_count / Math.max(1, b.total_count)) * totalH);
        const allowedH = Math.max(0, totalH - blockedH);
        const dt = new Date(b.bucket_start);
        const lbl = Number.isNaN(dt.getTime()) ? "" : `${String(dt.getHours()).padStart(2, "0")}:${String(dt.getMinutes()).padStart(2, "0")}`;
        return `<div class="t-bar-wrap" title="${esc(b.bucket_start)} | Total: ${esc(b.total_count)} | Blocked: ${esc(b.blocked_count)} | DoH: ${esc(b.doh_count)}">
          <div class="t-bar" style="height:${totalH}px">
            <div class="t-seg-blocked" style="height:${blockedH}px"></div>
            <div class="t-seg-allowed" style="height:${allowedH}px"></div>
          </div>
          <span class="t-label">${esc(lbl)}</span>
        </div>`;
      })
      .join("");
  }

  function renderExplainer(expl) {
    document.getElementById("explainer-summary").textContent = expl.summary || "";
    const el = document.getElementById("explainer-sections");
    const sections = expl.sections || [];
    el.innerHTML = sections
      .map((s) => {
        const allowed = (s.allowed_domains || []).map((d) => `<span class="pill pill-warn mono">${esc(d)}</span>`).join("");
        const blocked = (s.blocked_domains || []).map((d) => `<span class="pill pill-ok mono">${esc(d)}</span>`).join("");
        return `<div class="explainer-box">
          <h3>
            <span>${esc(s.title)}</span>
            <span class="pill ${s.observed_count > 0 ? "pill-info" : "pill-muted"}">${esc(s.observed_count)} hits</span>
          </h3>
          <p class="muted" style="font-size:13px;color:var(--text);margin:0">${esc(s.plain_language)}</p>
          ${allowed ? `<div><span class="muted">Allowed domains:</span><div class="domain-chips">${allowed}</div></div>` : ""}
          ${blocked ? `<div><span class="muted">Blocked domains:</span><div class="domain-chips">${blocked}</div></div>` : ""}
          <div class="muted"><strong>Tip:</strong> ${esc(s.mitigation_tip)}</div>
        </div>`;
      })
      .join("");
  }

  function renderTopDomains(elId, domains, emptyMsg) {
    const el = document.getElementById(elId);
    if (!domains || domains.length === 0) {
      el.innerHTML = `<p class="muted">${esc(emptyMsg)}</p>`;
      return;
    }
    el.innerHTML = `<table>
      <thead><tr><th>Domain</th><th>Category</th><th>Total</th><th>Blocked</th></tr></thead>
      <tbody>
        ${domains
          .map(
            (d) => `<tr>
              <td class="mono">${esc(d.domain)}</td>
              <td>${d.is_doh_bypass ? `<span class="pill pill-danger">DoH</span> ` : ""}<span class="pill ${d.category === "unclassified" ? "pill-muted" : "pill-info"}">${esc(d.category)}</span></td>
              <td class="mono">${esc(d.total_count)}</td>
              <td class="mono">${esc(d.blocked_count)}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
  }

  function renderEventsTable(events) {
    document.getElementById("events-count").textContent = `${events.length} event(s) shown`;
    const el = document.getElementById("tracker-events-table");
    if (events.length === 0) {
      el.innerHTML = `<p class="muted">No matching DNS queries.</p>`;
      return;
    }
    el.innerHTML = `<table>
      <thead><tr><th>Time</th><th>Device</th><th>Domain</th><th>Category</th><th>Status</th></tr></thead>
      <tbody>
        ${events
          .map((ev) => {
            const catPill = ev.is_doh_bypass
              ? `<span class="pill pill-danger">DoH Bypass</span> <span class="pill pill-purple">${esc(ev.category)}</span>`
              : `<span class="pill ${ev.category === "unclassified" ? "pill-muted" : "pill-info"}">${esc(ev.category)}</span>`;
            const stPill = ev.blocked
              ? `<span class="pill pill-ok">blocked</span>`
              : `<span class="pill pill-warn">allowed</span>`;
            return `<tr>
              <td class="muted">${fmtTime(ev.queried_at)}</td>
              <td><div>${esc(ev.client_name || ev.client_ip)}</div><div class="muted mono">${esc(ev.client_ip)}</div></td>
              <td class="mono">${esc(ev.domain)} <span class="muted">(${esc(ev.query_type || "A")})</span></td>
              <td>${catPill}</td>
              <td>${stPill} <span class="muted">${esc(ev.reason)}</span></td>
            </tr>`;
          })
          .join("")}
      </tbody>
    </table>`;
  }

  async function loadRules() {
    try {
      const data = await apiFetch("/api/rules");
      const rules = data.rules || [];
      const el = document.getElementById("rules-table");
      el.innerHTML = `<table>
        <thead><tr><th>Pattern</th><th>Match</th><th>Category</th><th>Flags</th><th>Description</th><th>Actions</th></tr></thead>
        <tbody>
          ${rules
            .map(
              (r) => `<tr>
                <td class="mono">${esc(r.pattern)}</td>
                <td>${esc(r.match_type)}</td>
                <td><span class="pill pill-info">${esc(r.category)}</span></td>
                <td>${r.is_doh_bypass ? `<span class="pill pill-danger">DoH</span>` : ""} ${r.builtin ? `<span class="pill pill-muted">built-in</span>` : `<span class="pill pill-purple">custom</span>`}</td>
                <td class="muted">${esc(r.description)}</td>
                <td class="actions">
                  <button class="btn btn-sm" data-toggle-rule="${esc(r.id)}" data-enabled="${r.enabled ? "1" : "0"}">${r.enabled ? "Disable" : "Enable"}</button>
                  ${r.builtin ? "" : `<button class="btn btn-sm btn-danger" data-delete-rule="${esc(r.id)}">Delete</button>`}
                </td>
              </tr>`
            )
            .join("")}
        </tbody>
      </table>`;

      el.querySelectorAll("button[data-toggle-rule]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.dataset.toggleRule;
          const nextEnabled = btn.dataset.enabled !== "1";
          try {
            await apiFetch(`/api/rules/${id}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ enabled: nextEnabled }),
            });
            await loadRules();
            await loadTrackers();
          } catch (err) {
            showToast(err.message, "error");
          }
        });
      });

      el.querySelectorAll("button[data-delete-rule]").forEach((btn) => {
        btn.addEventListener("click", async () => {
          const id = btn.dataset.deleteRule;
          try {
            await apiFetch(`/api/rules/${id}`, { method: "DELETE" });
            showToast("Custom rule deleted.", "ok");
            await loadRules();
            await loadTrackers();
          } catch (err) {
            showToast(err.message, "error");
          }
        });
      });
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // ---- PCAP CHECK ----
  async function loadFritzBoxCaptureInterfaces(forceReload) {
    if (forceReload) {
      const refreshBtn = document.getElementById("pcap-refresh-ifaces-btn");
      if (refreshBtn) refreshBtn.disabled = true;
    }
    try {
      const data = await apiFetch("/api/pcap/fritzbox/interfaces");
      state.fritzCaptureLoaded = true;

      const pill = document.getElementById("pcap-fb-status-pill");
      const btn = document.getElementById("pcap-capture-btn");
      const sel = document.getElementById("pcap-capture-iface");
      const note = document.getElementById("pcap-capture-note");
      const prevVal = sel.value;

      const ifaces = data.interfaces || [];
      const opts = ifaces.map(
        (iface) => `<option value="${esc(iface.id)}">${esc(iface.label || iface.id)}</option>`
      );
      opts.push(`<option value="__custom__">Custom interface ID…</option>`);
      sel.innerHTML = opts.join("");

      if (prevVal && Array.from(sel.options).some((o) => o.value === prevVal)) {
        sel.value = prevVal;
      }
      document.getElementById("pcap-custom-iface-wrap").classList.toggle("hidden", sel.value !== "__custom__");

      if (!data.configured) {
        pill.className = "pill pill-muted";
        pill.textContent = "FRITZ!Box Not Configured";
        if (!state.fritzCapturing) btn.disabled = true;
        note.textContent = "Set FRITZBOX_URL, FRITZBOX_USERNAME, and FRITZBOX_PASSWORD in your environment to enable 1-click capture.";
      } else if (data.warning) {
        pill.className = "pill pill-warn";
        pill.textContent = "Preset Interfaces";
        if (!state.fritzCapturing) btn.disabled = false;
        note.textContent = `Could not query capture.lua dynamically (${data.warning}). You can still run capture with a preset or custom interface ID.`;
      } else {
        pill.className = "pill pill-ok";
        pill.textContent = data.discovered ? "FRITZ!Box Ready (Live List)" : "FRITZ!Box Ready";
        if (!state.fritzCapturing) btn.disabled = false;
        note.textContent = "Uses your configured FRITZ!Box credentials to stream a timed capture in memory, inspect DNS/DoT/SNI bypasses, and load results automatically.";
      }
    } catch (err) {
      showToast(err.message, "error");
    } finally {
      const refreshBtn = document.getElementById("pcap-refresh-ifaces-btn");
      if (refreshBtn) refreshBtn.disabled = false;
    }
  }

  async function loadPCAPList() {
    if (!state.fritzCaptureLoaded) {
      loadFritzBoxCaptureInterfaces(false);
    }
    try {
      const data = await apiFetch("/api/pcap/inspections");
      if (data.max_upload_mb) {
        state.maxUploadMB = data.max_upload_mb;
        document.getElementById("pcap-limit-label").textContent = `Max upload size: ${data.max_upload_mb} MB`;
      }
      const list = data.inspections || [];
      renderPCAPHistory(list);
      if (!state.selectedInspectionId && list.length > 0) {
        state.selectedInspectionId = list[0].id;
      }
      if (state.selectedInspectionId) {
        const detail = await apiFetch(`/api/pcap/inspections/${state.selectedInspectionId}`);
        renderPCAPDetail(detail);
      } else {
        document.getElementById("pcap-findings-table").innerHTML = `<p class="muted">Upload a packet capture to inspect DNS/DoT/SNI bypasses.</p>`;
      }
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  function renderPCAPHistory(list) {
    const el = document.getElementById("pcap-history-table");
    if (list.length === 0) {
      el.innerHTML = `<p class="muted">No captures inspected yet.</p>`;
      return;
    }
    el.innerHTML = `<table>
      <thead><tr><th>File</th><th>Format</th><th>Packets</th><th>Bypasses</th><th>Uploaded</th></tr></thead>
      <tbody>
        ${list
          .map(
            (p) => `<tr class="clickable" data-insp-id="${esc(p.id)}">
              <td class="mono">${esc(p.filename)}</td>
              <td>${esc(p.file_format)}</td>
              <td class="mono">${esc(p.packet_count)}</td>
              <td>${p.bypass_count > 0 ? `<span class="pill pill-danger">${esc(p.bypass_count)}</span>` : `<span class="pill pill-ok">0</span>`}</td>
              <td class="muted">${fmtTime(p.uploaded_at)}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
    el.querySelectorAll("tr[data-insp-id]").forEach((row) => {
      row.addEventListener("click", async () => {
        state.selectedInspectionId = Number(row.dataset.inspId);
        const detail = await apiFetch(`/api/pcap/inspections/${state.selectedInspectionId}`);
        renderPCAPDetail(detail);
      });
    });
  }

  function renderPCAPDetail(detail) {
    state.selectedInspectionDetail = detail;
    const insp = detail.inspection;
    const allFindings = detail.findings || [];
    const findings = state.pcapBypassOnly ? allFindings.filter((f) => f.bypass_suspected) : allFindings;
    document.getElementById("pcap-detail-meta").textContent = `${insp.filename} (${insp.file_format}, ${insp.packet_count} pkts, ${insp.bypass_count} suspected bypasses)`;

    const warnEl = document.getElementById("pcap-warnings");
    warnEl.innerHTML = (insp.warnings || []).length
      ? `<div class="callout warn card" style="margin-bottom:10px;padding:10px">${insp.warnings.map(esc).join("<br/>")}</div>`
      : "";

    const tbl = document.getElementById("pcap-findings-table");
    if (findings.length === 0) {
      tbl.innerHTML = state.pcapBypassOnly && allFindings.length > 0
        ? `<p class="muted">No suspected bypasses in this capture (${esc(allFindings.length)} total finding(s) hidden by filter).</p>`
        : `<p class="muted">No DNS (53), DoT (853), or TLS ClientHello SNI packets found in this capture.</p>`;
      return;
    }
    tbl.innerHTML = `<table>
      <thead><tr><th>Source</th><th>Destination</th><th>Type</th><th>Hostname / SNI</th><th>AdGuard Log</th><th>Verdict</th></tr></thead>
      <tbody>
        ${findings
          .map(
            (f) => `<tr>
              <td class="mono">${esc(f.src_ip)}</td>
              <td class="mono">${esc(f.dst_ip)}:${esc(f.dst_port)} (${esc(f.protocol)})</td>
              <td><span class="pill ${f.finding_type === "tls_sni" ? "pill-info" : "pill-purple"}">${esc(f.finding_type)}</span></td>
              <td class="mono">${esc(f.hostname || "—")} <span class="muted">×${esc(f.packet_count)}</span></td>
              <td>${f.seen_in_adguard ? `<span class="pill pill-ok">Seen</span>` : `<span class="pill pill-muted">Not Seen</span>`}</td>
              <td>
                ${f.bypass_suspected ? `<span class="pill pill-danger">Bypass Suspect</span>` : `<span class="pill pill-ok">Normal</span>`}
                ${f.bypass_reason ? `<div class="muted">${esc(f.bypass_reason)}</div>` : ""}
              </td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>`;
  }

  async function uploadPCAPFile(file) {
    if (!file) return;
    if (file.size > state.maxUploadMB * 1024 * 1024) {
      showToast(`File "${file.name}" exceeds the ${state.maxUploadMB} MB upload limit.`, "error");
      return;
    }
    const fd = new FormData();
    fd.append("file", file);
    try {
      showToast(`Inspecting ${file.name}…`, "ok");
      const detail = await apiFetch("/api/pcap/inspect", {
        method: "POST",
        body: fd,
      });
      state.selectedInspectionId = detail.inspection.id;
      showToast(
        `Inspected ${detail.inspection.filename}: ${detail.inspection.total_findings} finding(s), ${detail.inspection.bypass_count} suspected bypass(es).`,
        detail.inspection.bypass_count > 0 ? "error" : "ok"
      );
      await loadPCAPList();
    } catch (err) {
      showToast(err.message, "error");
    }
  }

  // ---- WIRE EVENTS ----
  function init() {
    ensureCSRF();

    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });
    document.querySelectorAll("[data-jump]").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.jump));
    });

    document.getElementById("overview-run-scan-btn").addEventListener("click", () => triggerExposureScan({}));

    document.querySelectorAll("#port-presets button[data-ports]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("scan-ports-input").value = btn.dataset.ports;
      });
    });

    document.getElementById("exposure-scan-form").addEventListener("submit", (e) => {
      e.preventDefault();
      const rawPorts = document.getElementById("scan-ports-input").value.trim();
      const ports = rawPorts
        ? rawPorts
            .split(",")
            .map((p) => Number(p.trim()))
            .filter((n) => Number.isInteger(n) && n > 0)
        : [];
      const gateway_host = document.getElementById("scan-gateway-input").value.trim();
      const mode = document.getElementById("scan-mode-select").value;
      triggerExposureScan({ ports, gateway_host, mode });
    });

    document.querySelectorAll("#lan-port-presets button[data-lan-ports]").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.getElementById("lan-audit-ports").value = btn.dataset.lanPorts;
      });
    });

    document.getElementById("lan-audit-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("run-lan-audit-btn");
      btn.disabled = true;
      const origText = btn.textContent;
      btn.textContent = "Scanning LAN Devices…";
      try {
        const cidr = document.getElementById("lan-audit-cidr").value.trim();
        const rawPorts = document.getElementById("lan-audit-ports").value.trim();
        const ports = rawPorts
          ? rawPorts
              .split(",")
              .map((p) => Number(p.trim()))
              .filter((n) => Number.isInteger(n) && n > 0)
          : [];
        const detail = await apiFetch("/api/lan/audit", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cidr, ports }),
        });
        state.lanAuditDetail = detail;
        renderLANAudit(detail);
        showToast(
          `LAN audit complete: ${detail.audit.host_count} device(s), ${detail.audit.open_port_count} open port(s), ${detail.audit.high_risk_count} high-risk host(s).`,
          detail.audit.high_risk_count > 0 ? "error" : "ok"
        );
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = origText;
      }
    });

    document.getElementById("lan-risk-filter").addEventListener("change", (e) => {
      state.lanRiskFilter = e.target.value;
      renderLANHostsTable();
    });

    document.getElementById("lan-search-input").addEventListener("input", (e) => {
      state.lanSearch = e.target.value.trim();
      renderLANHostsTable();
    });

    document.getElementById("sync-fritzbox-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/fritzbox/sync", { method: "POST" });
        updateFritzBoxPill(res.status);
        renderFritzBox(res.status, res.snapshot);
        showToast(`FRITZ!Box synced (${res.snapshot.total_port_rules} port rules, ${res.snapshot.active_hosts_count} active hosts).`, "ok");
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("lan-discover-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = document.getElementById("discover-lan-btn");
      btn.disabled = true;
      try {
        const cidr = document.getElementById("discover-cidr-input").value.trim();
        const data = await apiFetch("/api/scanner/discover", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ cidr }),
        });
        renderDiscoveredHosts(data);
        showToast(`Discovered ${data.hosts.length} host(s) on ${data.cidr}.`, "ok");
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("sync-adguard-btn").addEventListener("click", async () => {
      try {
        const res = await apiFetch("/api/trackers/sync", { method: "POST" });
        showToast(`AdGuard Home synced (${res.inserted} new queries stored).`, "ok");
        await loadTrackers();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    document.getElementById("toggle-rules-btn").addEventListener("click", () => {
      const panel = document.getElementById("rules-panel");
      panel.classList.toggle("hidden");
      if (!panel.classList.contains("hidden")) {
        loadRules();
      }
    });

    document.getElementById("create-rule-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await apiFetch("/api/rules", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            pattern: document.getElementById("rule-pattern").value.trim(),
            match_type: document.getElementById("rule-match-type").value,
            category: document.getElementById("rule-category").value,
            description: document.getElementById("rule-description").value.trim(),
          }),
        });
        document.getElementById("rule-pattern").value = "";
        document.getElementById("rule-description").value = "";
        showToast("Tracker rule added and logs recategorized.", "ok");
        await loadRules();
        await loadTrackers();
      } catch (err) {
        showToast(err.message, "error");
      }
    });

    ["filter-client", "filter-category", "filter-status", "filter-window"].forEach((id) => {
      document.getElementById(id).addEventListener("change", () => {
        state.trackerFilter.client = document.getElementById("filter-client").value;
        state.trackerFilter.category = document.getElementById("filter-category").value;
        state.trackerFilter.status = document.getElementById("filter-status").value;
        state.trackerFilter.window = document.getElementById("filter-window").value;
        loadTrackers();
      });
    });

    let searchTimer = null;
    document.getElementById("filter-search").addEventListener("input", (e) => {
      window.clearTimeout(searchTimer);
      searchTimer = window.setTimeout(() => {
        state.trackerFilter.q = e.target.value.trim();
        loadTrackers();
      }, 250);
    });

    document.getElementById("pcap-bypass-only").addEventListener("change", (e) => {
      state.pcapBypassOnly = Boolean(e.target.checked);
      if (state.selectedInspectionDetail) {
        renderPCAPDetail(state.selectedInspectionDetail);
      }
    });

    document.getElementById("pcap-capture-iface").addEventListener("change", (e) => {
      document.getElementById("pcap-custom-iface-wrap").classList.toggle("hidden", e.target.value !== "__custom__");
    });

    document.getElementById("pcap-refresh-ifaces-btn").addEventListener("click", () => {
      loadFritzBoxCaptureInterfaces(true);
    });

    document.getElementById("pcap-capture-form").addEventListener("submit", async (e) => {
      e.preventDefault();
      if (state.fritzCapturing) return;

      const selVal = document.getElementById("pcap-capture-iface").value;
      const customVal = document.getElementById("pcap-capture-custom-iface").value.trim();
      const iface = selVal === "__custom__" ? customVal : selVal;
      if (!iface) {
        showToast("Enter a FRITZ!Box interface ID (for example 1-lan or 2-1).", "error");
        return;
      }
      const durationSeconds = Number(document.getElementById("pcap-capture-duration").value || 15);

      const btn = document.getElementById("pcap-capture-btn");
      const progressEl = document.getElementById("pcap-capture-progress");
      const origText = btn.textContent;
      let remaining = durationSeconds;
      let timer = null;

      const updateProgress = () => {
        progressEl.textContent =
          remaining > 0
            ? `Capturing live traffic from FRITZ!Box (${iface})… ${remaining}s remaining — browse or open apps on your devices now.`
            : `Stopping FRITZ!Box capture (${iface}) and inspecting packets…`;
      };

      state.fritzCapturing = true;
      btn.disabled = true;
      btn.textContent = "Capturing…";
      progressEl.classList.remove("hidden");
      updateProgress();
      timer = window.setInterval(() => {
        remaining = Math.max(0, remaining - 1);
        updateProgress();
      }, 1000);

      try {
        const res = await apiFetch("/api/pcap/capture", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            interface: iface,
            duration_seconds: durationSeconds,
          }),
        });
        state.selectedInspectionId = res.inspection.id;
        renderPCAPDetail(res);
        await loadPCAPList();
        const kb = Math.round(((res.capture && res.capture.bytes_captured) || 0) / 1024);
        const truncNote = res.capture && res.capture.truncated_by_size ? " (capped at max upload size)" : "";
        showToast(
          `Captured ${kb} KB (${res.inspection.packet_count} pkts)${truncNote}: ${res.inspection.total_findings} finding(s), ${res.inspection.bypass_count} suspected bypass(es).`,
          res.inspection.bypass_count > 0 ? "error" : "ok"
        );
      } catch (err) {
        showToast(err.message, "error");
      } finally {
        if (timer) window.clearInterval(timer);
        state.fritzCapturing = false;
        btn.disabled = false;
        btn.textContent = origText;
        progressEl.classList.add("hidden");
      }
    });

    const dropzone = document.getElementById("pcap-dropzone");
    const fileInput = document.getElementById("pcap-file-input");
    document.getElementById("pcap-browse-btn").addEventListener("click", (e) => {
      e.stopPropagation();
      fileInput.click();
    });
    dropzone.addEventListener("click", () => fileInput.click());
    fileInput.addEventListener("change", () => {
      if (fileInput.files && fileInput.files[0]) {
        uploadPCAPFile(fileInput.files[0]);
        fileInput.value = "";
      }
    });
    dropzone.addEventListener("dragover", (e) => {
      e.preventDefault();
      dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
      e.preventDefault();
      dropzone.classList.remove("dragover");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
        uploadPCAPFile(e.dataTransfer.files[0]);
      }
    });

    refreshScannerStatus();
    loadOverview();
  }

  document.addEventListener("DOMContentLoaded", init);
})();
