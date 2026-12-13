CREATE TABLE IF NOT EXISTS lan_audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cidr TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT NOT NULL,
    runner_label TEXT NOT NULL DEFAULT '',
    host_count INTEGER NOT NULL DEFAULT 0,
    open_port_count INTEGER NOT NULL DEFAULT 0,
    high_risk_count INTEGER NOT NULL DEFAULT 0,
    unseen_adguard_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'completed',
    error_message TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_lan_audits_id ON lan_audits(id DESC);

CREATE TABLE IF NOT EXISTS lan_hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    audit_id INTEGER NOT NULL REFERENCES lan_audits(id) ON DELETE CASCADE,
    ip TEXT NOT NULL,
    hostname TEXT NOT NULL DEFAULT '',
    mac TEXT NOT NULL DEFAULT '',
    vendor TEXT NOT NULL DEFAULT '',
    fritz_name TEXT NOT NULL DEFAULT '',
    seen_in_adguard INTEGER NOT NULL DEFAULT 0,
    adguard_label TEXT NOT NULL DEFAULT '',
    query_count_24h INTEGER NOT NULL DEFAULT 0,
    doh_hits_24h INTEGER NOT NULL DEFAULT 0,
    risk_level TEXT NOT NULL DEFAULT 'clean',
    open_port_count INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_lan_hosts_audit ON lan_hosts(audit_id);

CREATE TABLE IF NOT EXISTS lan_host_ports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host_id INTEGER NOT NULL REFERENCES lan_hosts(id) ON DELETE CASCADE,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL DEFAULT 'tcp',
    state TEXT NOT NULL,
    service_name TEXT NOT NULL DEFAULT '',
    service_version TEXT NOT NULL DEFAULT '',
    banner TEXT NOT NULL DEFAULT '',
    tls_info TEXT NOT NULL DEFAULT '',
    risk_level TEXT NOT NULL DEFAULT 'info',
    risk_summary TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_lan_host_ports_host ON lan_host_ports(host_id);

CREATE TABLE IF NOT EXISTS fritzbox_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    synced_at TEXT NOT NULL,
    model_name TEXT NOT NULL DEFAULT '',
    firmware_version TEXT NOT NULL DEFAULT '',
    external_ipv4 TEXT NOT NULL DEFAULT '',
    total_port_rules INTEGER NOT NULL DEFAULT 0,
    upnp_port_rules INTEGER NOT NULL DEFAULT 0,
    active_hosts_count INTEGER NOT NULL DEFAULT 0,
    port_mappings_json TEXT NOT NULL DEFAULT '[]',
    hosts_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'ok',
    error_message TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_fritzbox_snapshots_id ON fritzbox_snapshots(id DESC);
