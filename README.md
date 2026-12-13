# NetWatch

Self-hosted, unprivileged home network exposure & tracker audit dashboard built in Go + SQLite with an embedded dark-mode web UI.

## Features

1. **Public Exposure Audit**
   - Detects public IPv4 and IPv6 addresses separately (`tcp4` / `tcp6`) and flags RFC 6598 CGNAT / DS-Lite setups.
   - Checks configurable TCP ports against detected public IP(s) and an optional LAN gateway (`fritz.box` or router IP).
   - Explicitly separates **`lan_internal`** checks (subject to router NAT hairpinning) from **`external_runner`** webhook checks.
   - Stores every scan snapshot in SQLite and highlights newly opened or closed ports compared to the previous run.
2. **Tracker & Device Visibility (Existing AdGuard Home)**
   - Polls your existing AdGuard Home instance (`/control/querylog` & `/control/clients`) without replacing your DNS server.
   - Aggregates per-device query counts, block ratios, top tracker domains, and time-bucketed activity timelines.
   - Categorizes domains with an editable rule list (`ads`, `analytics`, `smart-tv-telemetry`, `social-graph`, `dns-bypass-canary`) and flags DoH bootstrap domains (`dns.google`, `cloudflare-dns.com`, `use-application-dns.net`, etc.).
   - Includes a plain-language **"Why am I seeing this ad?"** panel backed by live queried/blocked domains for the selected device and time window.
3. **FRITZ!Box / Router `.pcap` Upload Inspector**
   - Pure-Go parser for `.pcap`, `.pcapng`, and FRITZ!Box `.eth` captures (supports Ethernet, 802.1Q VLAN, PPPoE, IPv4, IPv6).
   - Extracts DNS (port `53`), DNS-over-TLS (port `853`), and TLS ClientHello SNI metadata without shelling out or storing raw packet payloads.
   - Cross-references extracted hostnames against AdGuard Home logs to surface hardcoded DNS, DoT, DoH, and unlogged destinations.

---

## Quick Start (Local Binary)

```bash
cp .env.example .env
# Edit .env with your ADGUARD_URL, ADGUARD_USERNAME, ADGUARD_PASSWORD, and optional GATEWAY_HOST

go run ./cmd/netwatch
```

Open `http://127.0.0.1:8080` in your browser.

> **Note:** NetWatch reads built-in defaults -> optional `./config.yaml` (or `CONFIG_FILE`) -> environment variables (`.env` when loaded by Docker Compose or your shell).

---

## Docker Compose Deployment (NAS Ready)

`docker-compose.yml` starts two unprivileged containers (`read_only: true`, `cap_drop: [ALL]`, non-root UID `10001`):
- **`netwatch`** (`ghcr.io/reza-t/net-watch:latest`) — Go web dashboard, SQLite store, AdGuard Home poller, PCAP inspector, and posture analyzer.
- **`nmap-runner`** (`ghcr.io/reza-t/net-watch-nmap-runner:latest`) — Nmap (`-sT -sV`), TLS certificate audit, HTTP security header audit, and private-LAN host discovery (`POST /discover`) pre-wired to NetWatch over the internal Compose network.

### 1. Create `.env` on Your NAS

```bash
cp .env.example .env
```

Edit `.env` with your NAS and existing AdGuard Home settings:

```env
# Expose NetWatch on your NAS LAN IP (or 0.0.0.0:8080)
BIND_ADDR=0.0.0.0:8080

# Existing AdGuard Home instance
ADGUARD_URL=http://192.168.178.2:3000
ADGUARD_USERNAME=admin
ADGUARD_PASSWORD=your-adguard-password
# Uncomment if AdGuard uses HTTPS with a self-signed LAN certificate:
# ADGUARD_TLS_INSECURE_SKIP_VERIFY=true

# Optional router & LAN subnet for Nmap host discovery
GATEWAY_HOST=fritz.box
LAN_SUBNET=192.168.178.0/24

# Optional FRITZ!Box TR-064 audit (port forwards, UPnP pinholes, LAN hosts)
FRITZBOX_URL=https://192.168.178.1:49443
FRITZBOX_USERNAME=your-fritzbox-user
FRITZBOX_PASSWORD=your-fritzbox-password
FRITZBOX_TLS_INSECURE_SKIP_VERIFY=true

# Shared token between netwatch and nmap-runner (change for production)
EXTERNAL_SCANNER_TOKEN=change-this-random-token
```

### 2. Pull & Start on Your NAS

GitHub Actions (`.github/workflows/docker-publish.yml`) builds multi-arch (`linux/amd64` + `linux/arm64`) images to GitHub Container Registry (`ghcr.io/reza-t/net-watch` and `ghcr.io/reza-t/net-watch-nmap-runner`) on every push to `main`:

```bash
# If your GHCR packages are private, log in first with a GitHub PAT (read:packages):
# echo "<GITHUB_PAT>" | docker login ghcr.io -u reza-t --password-stdin

docker compose pull
docker compose up -d
```

Or build directly from source on the NAS:

```bash
docker compose up -d --build
```

Open `http://<NAS-IP>:8080` in your browser. Look for **`Tools: Nmap + TLS/HTTP`** and **`AdGuard: connected`** in the top-right status pills.

### Connecting to Existing AdGuard Home

- **AdGuard on another LAN device / Raspberry Pi:** `ADGUARD_URL=http://192.168.178.2:3000` (or `:80` if using AdGuard's HTTP port).
- **AdGuard running on the same NAS:** use `ADGUARD_URL=http://host.docker.internal:3000` (already mapped via `extra_hosts` in `docker-compose.yml`) or the NAS's LAN IP.
- **AdGuard behind HTTPS with a self-signed cert:** set `ADGUARD_TLS_INSECURE_SKIP_VERIFY=true`.
- **AdGuard on a custom Docker network:** add that external network to `netwatch` in `docker-compose.yml` and point `ADGUARD_URL` at the container name.

---

## FRITZ!Box `.pcap` / `.eth` Export Workflow

1. Open your FRITZ!Box capture interface in a browser: `http://fritz.box/html/capture.html` (or **Contents → FRITZ!Box Support → Packet Trace**).
2. Under **Internet Connection** (`1. Internetverbindung` / `Routing-Interface`) or your **LAN / Wi-Fi interface**, click **Start** to begin recording.
3. Reproduce traffic on the device you want to inspect (e.g., Smart TV boot, opening an app) for 30–60 seconds, then click **Stop** to download the `.eth` / `.pcap` file.
4. Open NetWatch → **PCAP Check** and drag-and-drop the downloaded file.
5. NetWatch parses DNS/DoT/TLS-SNI metadata in memory and highlights:
   - Plaintext port `53` traffic sent to external resolvers (e.g., `8.8.8.8`) instead of AdGuard Home
   - Encrypted DNS-over-TLS on port `853`
   - TLS ClientHello SNIs targeting known DoH resolvers (`dns.google`, `cloudflare-dns.com`, etc.)
   - TLS SNIs missing from AdGuard Home's query log around the capture window

---

## Optional Docker Nmap API Runner

NetWatch includes a built-in pure-Go banner/HTTP/TLS fingerprinter by default, and also provides an unprivileged Docker Nmap API sidecar (`cmd/nmap-runner`, `Dockerfile.nmap-runner`) for `-sT -sV` service/version probing:

```bash
# Enable the Nmap API sidecar on the internal Docker Compose network:
# Set EXTERNAL_SCANNER_URL=http://nmap-runner:8090/scan and EXTERNAL_SCANNER_TOKEN=<secret> in .env
docker compose --profile nmap up -d --build
```

For true outside-in verification (avoiding router NAT hairpinning), run `Dockerfile.nmap-runner` on an external VPS and point `EXTERNAL_SCANNER_URL` at it with `EXTERNAL_SCANNER_TOKEN`.

NetWatch sends:

```json
POST /scan
Authorization: Bearer <EXTERNAL_SCANNER_TOKEN>
Content-Type: application/json

{
  "targets": [{ "label": "public_ipv4", "host": "203.0.113.10" }],
  "ports": [22, 80, 443],
  "timeout_ms": 2000
}
```

And expects:

```json
{
  "runner_label": "vps-frankfurt-1",
  "findings": [
    {
      "target_label": "public_ipv4",
      "target_host": "203.0.113.10",
      "port": 443,
      "protocol": "tcp",
      "state": "open",
      "latency_ms": 14,
      "note": "TCP connect succeeded from external probe"
    }
  ]
}
```

---

## Privileges & Security

- NetWatch runs **unprivileged** by default (`USER 10001`, `cap_drop: [ALL]`).
- `CAP_NET_RAW` is **not** needed for TCP connect checks, AdGuard polling, or uploaded `.pcap` parsing. Only add `cap_add: [NET_RAW]` if you later extend NetWatch with raw SYN scanning or live interface packet capture.
- State-changing API endpoints (`POST`, `PATCH`, `DELETE`) enforce `SameSite=Strict` double-submit CSRF tokens (`netwatch_csrf` cookie + `X-CSRF-Token` header) plus `Origin` / `Sec-Fetch-Site` validation.
- Credentials (`ADGUARD_PASSWORD`, `EXTERNAL_SCANNER_TOKEN`) and raw packet payloads are never logged.

## Development & Tests

```bash
go vet ./...
go test -v ./...
```
