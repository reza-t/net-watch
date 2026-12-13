# ADR 0001: NetWatch Architecture, Storage, and Scan Boundary

- **Status:** Accepted
- **Date:** 2026-12-13

## Context

NetWatch needs to run locally on a home network as an unprivileged self-hosted web application that:
1. Audits public internet exposure (IPv4/IPv6 + TCP port checks) and tracks changes over time.
2. Aggregates and explains ad/analytics/telemetry tracker activity across LAN devices.
3. Inspects router `.pcap` / `.pcapng` packet captures for DNS/DoT/DoH bypasses without unsafe subprocesses.

## Decisions

### 1. Single Go Binary with Embedded Web Assets (`embed.FS`)
NetWatch is implemented in Go (`cmd/netwatch`) and embeds the vanilla HTML/CSS/JS SPA directly into the binary via `web/embed.go`.
- **Why:** Zero Node.js or runtime asset server dependencies, trivial cross-compilation, and a small static Docker image running as non-root UID `10001`.
- **Trade-off:** Updating frontend assets requires rebuilding the binary.

### 2. Pure-Go SQLite (`modernc.org/sqlite`)
Snapshots, port diffs, client metadata, editable tracker rules, deduplicated DNS events, and PCAP metadata findings are stored in SQLite via `modernc.org/sqlite` with `CGO_ENABLED=0`, WAL mode, foreign keys enabled, and `SetMaxOpenConns(1)`.
- **Why:** No external database container to operate, deterministic migrations (`internal/store/migrations/`), and full pure-Go portability.
- **Trade-off:** Write throughput is serialized through a single writer connection, which is well above home-network polling volumes.

### 3. Polling an Existing AdGuard Home Instance via HTTP API
Rather than embedding a competing DNS server or requiring port `53` binding, NetWatch polls an already-running AdGuard Home instance (`/control/querylog` and `/control/clients`) on a configurable interval and deduplicates queries using a deterministic SHA-256 hash.
- **Why:** Most home labs already rely on AdGuard Home as their primary LAN resolver. Polling avoids DNS outages, requires no root privileges, and lets NetWatch add higher-level device categorization, DoH canary highlighting, and plain-language ad explanations without modifying AdGuard Home's hot path.
- **Trade-off:** Query visibility depends on AdGuard Home's retained query log buffer and polling interval.

### 4. Explicit LAN-Internal vs. External-Runner Port-Check Boundary
Unprivileged TCP connect checks (`net.Dialer`) run from inside the home LAN are labeled `lan_internal`. An optional external webhook (`EXTERNAL_SCANNER_URL`) can perform outside-in checks labeled `external_runner`.
- **Why:** Probing your own public IP from inside the LAN often triggers **NAT hairpinning** (loopback reflection on consumer routers like FRITZ!Box), making filtered/internal ports appear open or timed out differently than from the public internet. Labeling every snapshot with its exact `perspective` prevents false confidence.
- **DS-Lite / CGNAT Handling:** Separate `tcp4` and `tcp6` dialers distinguish CGNAT (`100.64.0.0/10`) or IPv4-unreachable DS-Lite setups from directly routable public IPv4/IPv6 addresses.

### 5. Pure-Go `.pcap` / `.pcapng` Metadata Inspection
Uploaded router packet captures are parsed completely in-memory in pure Go (`internal/pcap/parser.go`) without shelling out to `tcpdump` or `tshark`, and only aggregated metadata (IPs, ports `53`/`853`, DNS QNAMEs, TLS ClientHello SNIs, and AdGuard cross-reference verdicts) is persisted.
- **Why:** Eliminates command-injection and binary-dependency risks while ensuring raw packet payloads are never written to disk or logged.

### 6. Unprivileged Execution & Security Controls
- **No root required:** Standard `net.Dialer` TCP connect checks and HTTP polling work unprivileged (`cap_drop: [ALL]` in `docker-compose.yml`). If future raw-socket SYN or live interface-sniffing checks are ever added, they would require explicit Linux `CAP_NET_RAW` (`cap_add: [NET_RAW]`) rather than running as `root`.
- **CSRF & Input Validation:** All mutating endpoints (`POST`/`PATCH`/`DELETE`) enforce a `SameSite=Strict` double-submit CSRF token (`netwatch_csrf` cookie + `X-CSRF-Token` header), `Sec-Fetch-Site` and `Origin` checks, strict host/port/extension validation, and `http.MaxBytesReader` upload limits.
