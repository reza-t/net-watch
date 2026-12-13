CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exposure_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    perspective TEXT NOT NULL,
    runner_label TEXT NOT NULL DEFAULT '',
    public_ipv4 TEXT NOT NULL DEFAULT '',
    ipv4_status TEXT NOT NULL DEFAULT '',
    ipv4_note TEXT NOT NULL DEFAULT '',
    public_ipv6 TEXT NOT NULL DEFAULT '',
    ipv6_status TEXT NOT NULL DEFAULT '',
    ipv6_note TEXT NOT NULL DEFAULT '',
    gateway_host TEXT NOT NULL DEFAULT '',
    open_count INTEGER NOT NULL DEFAULT 0,
    diff_opened_count INTEGER NOT NULL DEFAULT 0,
    diff_closed_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed',
    error_message TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_exposure_scans_started_at ON exposure_scans(started_at DESC);
CREATE INDEX IF NOT EXISTS idx_exposure_scans_perspective ON exposure_scans(perspective, id DESC);

CREATE TABLE IF NOT EXISTS port_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES exposure_scans(id) ON DELETE CASCADE,
    target_label TEXT NOT NULL,
    target_host TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    state TEXT NOT NULL,
    latency_ms INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_port_findings_scan_id ON port_findings(scan_id);

CREATE TABLE IF NOT EXISTS exposure_diffs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER NOT NULL REFERENCES exposure_scans(id) ON DELETE CASCADE,
    previous_scan_id INTEGER NOT NULL REFERENCES exposure_scans(id) ON DELETE CASCADE,
    target_label TEXT NOT NULL,
    target_host TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    change_type TEXT NOT NULL,
    previous_state TEXT NOT NULL,
    current_state TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_exposure_diffs_scan_id ON exposure_diffs(scan_id);

CREATE TABLE IF NOT EXISTS clients (
    client_ip TEXT PRIMARY KEY,
    hostname TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tracker_rules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern TEXT NOT NULL UNIQUE,
    match_type TEXT NOT NULL,
    category TEXT NOT NULL,
    is_doh_bypass INTEGER NOT NULL DEFAULT 0,
    description TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    builtin INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tracker_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_hash TEXT NOT NULL UNIQUE,
    queried_at TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    client_name TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL,
    query_type TEXT NOT NULL DEFAULT '',
    blocked INTEGER NOT NULL DEFAULT 0,
    reason TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'unclassified',
    is_doh_bypass INTEGER NOT NULL DEFAULT 0,
    matched_rule TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_tracker_events_queried_at ON tracker_events(queried_at DESC);
CREATE INDEX IF NOT EXISTS idx_tracker_events_client_time ON tracker_events(client_ip, queried_at DESC);
CREATE INDEX IF NOT EXISTS idx_tracker_events_domain ON tracker_events(domain);
CREATE INDEX IF NOT EXISTS idx_tracker_events_category ON tracker_events(category);
CREATE INDEX IF NOT EXISTS idx_tracker_events_doh ON tracker_events(is_doh_bypass);

CREATE TABLE IF NOT EXISTS pcap_inspections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    filename TEXT NOT NULL,
    file_format TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    uploaded_at TEXT NOT NULL,
    packet_count INTEGER NOT NULL DEFAULT 0,
    capture_start TEXT NOT NULL DEFAULT '',
    capture_end TEXT NOT NULL DEFAULT '',
    bypass_count INTEGER NOT NULL DEFAULT 0,
    total_findings INTEGER NOT NULL DEFAULT 0,
    warnings_json TEXT NOT NULL DEFAULT '[]'
);

CREATE INDEX IF NOT EXISTS idx_pcap_inspections_uploaded ON pcap_inspections(uploaded_at DESC);

CREATE TABLE IF NOT EXISTS pcap_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    inspection_id INTEGER NOT NULL REFERENCES pcap_inspections(id) ON DELETE CASCADE,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    finding_type TEXT NOT NULL,
    packet_count INTEGER NOT NULL DEFAULT 1,
    first_seen TEXT NOT NULL DEFAULT '',
    last_seen TEXT NOT NULL DEFAULT '',
    seen_in_adguard INTEGER NOT NULL DEFAULT 0,
    bypass_suspected INTEGER NOT NULL DEFAULT 0,
    bypass_reason TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_pcap_findings_inspection ON pcap_findings(inspection_id);
