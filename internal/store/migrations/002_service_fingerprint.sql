ALTER TABLE port_findings ADD COLUMN service_name TEXT NOT NULL DEFAULT '';
ALTER TABLE port_findings ADD COLUMN service_version TEXT NOT NULL DEFAULT '';
ALTER TABLE port_findings ADD COLUMN banner TEXT NOT NULL DEFAULT '';
ALTER TABLE port_findings ADD COLUMN tls_info TEXT NOT NULL DEFAULT '';
ALTER TABLE port_findings ADD COLUMN risk_level TEXT NOT NULL DEFAULT 'info';
ALTER TABLE port_findings ADD COLUMN risk_summary TEXT NOT NULL DEFAULT '';
