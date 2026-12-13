package store

import (
	"context"
	"database/sql"
	"fmt"
)

// SaveLANAudit persists a LAN audit snapshot, its hosts, and per-host ports in one transaction.
func (s *Store) SaveLANAudit(ctx context.Context, audit *LANAudit, hosts []LANHost) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin lan_audit tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO lan_audits (
			cidr, started_at, finished_at, runner_label,
			host_count, open_port_count, high_risk_count, unseen_adguard_count,
			status, error_message
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		audit.CIDR,
		formatTimeRFC3339(audit.StartedAt),
		formatTimeRFC3339(audit.FinishedAt),
		audit.RunnerLabel,
		audit.HostCount,
		audit.OpenPortCount,
		audit.HighRiskCount,
		audit.UnseenAdGuardCount,
		audit.Status,
		audit.ErrorMessage,
	)
	if err != nil {
		return 0, fmt.Errorf("insert lan_audits: %w", err)
	}
	auditID, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("get lan_audit id: %w", err)
	}
	audit.ID = auditID

	if len(hosts) > 0 {
		hStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO lan_hosts (
				audit_id, ip, hostname, mac, vendor, fritz_name,
				seen_in_adguard, adguard_label, query_count_24h, doh_hits_24h,
				risk_level, open_port_count
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return 0, fmt.Errorf("prepare lan_hosts insert: %w", err)
		}
		defer hStmt.Close()

		pStmt, err := tx.PrepareContext(ctx, `
			INSERT INTO lan_host_ports (
				host_id, port, protocol, state, service_name, service_version,
				banner, tls_info, risk_level, risk_summary
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return 0, fmt.Errorf("prepare lan_host_ports insert: %w", err)
		}
		defer pStmt.Close()

		for i := range hosts {
			h := &hosts[i]
			h.AuditID = auditID
			hRes, err := hStmt.ExecContext(ctx,
				auditID, h.IP, h.Hostname, h.MAC, h.Vendor, h.FritzName,
				boolToInt(h.SeenInAdGuard), h.AdGuardLabel, h.QueryCount24h, h.DoHHits24h,
				h.RiskLevel, h.OpenPortCount,
			)
			if err != nil {
				return 0, fmt.Errorf("insert lan_host %q: %w", h.IP, err)
			}
			hostID, _ := hRes.LastInsertId()
			h.ID = hostID

			for j := range h.Ports {
				p := &h.Ports[j]
				p.HostID = hostID
				proto := p.Protocol
				if proto == "" {
					proto = "tcp"
				}
				pRes, err := pStmt.ExecContext(ctx,
					hostID, p.Port, proto, p.State, p.ServiceName, p.ServiceVersion,
					p.Banner, p.TLSInfo, p.RiskLevel, p.RiskSummary,
				)
				if err != nil {
					return 0, fmt.Errorf("insert lan_host_port %s:%d: %w", h.IP, p.Port, err)
				}
				p.ID, _ = pRes.LastInsertId()
			}
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit lan_audit tx: %w", err)
	}
	return auditID, nil
}

// GetLatestLANAudit returns the latest completed LAN audit with hosts and open ports.
func (s *Store) GetLatestLANAudit(ctx context.Context) (*LANAuditDetail, error) {
	var a LANAudit
	var startedAt, finishedAt string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, cidr, started_at, finished_at, runner_label,
			host_count, open_port_count, high_risk_count, unseen_adguard_count,
			status, error_message
		FROM lan_audits
		WHERE status = 'completed'
		ORDER BY id DESC LIMIT 1`).Scan(
		&a.ID, &a.CIDR, &startedAt, &finishedAt, &a.RunnerLabel,
		&a.HostCount, &a.OpenPortCount, &a.HighRiskCount, &a.UnseenAdGuardCount,
		&a.Status, &a.ErrorMessage,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query latest lan_audit: %w", err)
	}
	a.StartedAt = parseTimeRFC3339(startedAt)
	a.FinishedAt = parseTimeRFC3339(finishedAt)
	return s.hydrateLANAuditDetail(ctx, a)
}

// GetLANAuditByID returns a specific LAN audit detail.
func (s *Store) GetLANAuditByID(ctx context.Context, id int64) (*LANAuditDetail, error) {
	var a LANAudit
	var startedAt, finishedAt string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, cidr, started_at, finished_at, runner_label,
			host_count, open_port_count, high_risk_count, unseen_adguard_count,
			status, error_message
		FROM lan_audits WHERE id = ?`, id).Scan(
		&a.ID, &a.CIDR, &startedAt, &finishedAt, &a.RunnerLabel,
		&a.HostCount, &a.OpenPortCount, &a.HighRiskCount, &a.UnseenAdGuardCount,
		&a.Status, &a.ErrorMessage,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query lan_audit %d: %w", id, err)
	}
	a.StartedAt = parseTimeRFC3339(startedAt)
	a.FinishedAt = parseTimeRFC3339(finishedAt)
	return s.hydrateLANAuditDetail(ctx, a)
}

// ListLANAudits returns recent LAN audit summaries newest-first.
func (s *Store) ListLANAudits(ctx context.Context, limit int) ([]LANAudit, error) {
	if limit <= 0 || limit > 100 {
		limit = 15
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, cidr, started_at, finished_at, runner_label,
			host_count, open_port_count, high_risk_count, unseen_adguard_count,
			status, error_message
		FROM lan_audits
		ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list lan_audits: %w", err)
	}
	defer rows.Close()

	out := make([]LANAudit, 0)
	for rows.Next() {
		var a LANAudit
		var startedAt, finishedAt string
		if err := rows.Scan(
			&a.ID, &a.CIDR, &startedAt, &finishedAt, &a.RunnerLabel,
			&a.HostCount, &a.OpenPortCount, &a.HighRiskCount, &a.UnseenAdGuardCount,
			&a.Status, &a.ErrorMessage,
		); err != nil {
			return nil, fmt.Errorf("scan lan_audit row: %w", err)
		}
		a.StartedAt = parseTimeRFC3339(startedAt)
		a.FinishedAt = parseTimeRFC3339(finishedAt)
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) hydrateLANAuditDetail(ctx context.Context, audit LANAudit) (*LANAuditDetail, error) {
	hRows, err := s.db.QueryContext(ctx, `
		SELECT id, audit_id, ip, hostname, mac, vendor, fritz_name,
			seen_in_adguard, adguard_label, query_count_24h, doh_hits_24h,
			risk_level, open_port_count
		FROM lan_hosts
		WHERE audit_id = ?
		ORDER BY
			CASE risk_level
				WHEN 'critical' THEN 0
				WHEN 'high' THEN 1
				WHEN 'medium' THEN 2
				WHEN 'low' THEN 3
				ELSE 4
			END ASC,
			open_port_count DESC,
			ip ASC`, audit.ID)
	if err != nil {
		return nil, fmt.Errorf("query lan_hosts for audit %d: %w", audit.ID, err)
	}
	defer hRows.Close()

	hosts := make([]LANHost, 0)
	hostIdxByID := make(map[int64]int)
	for hRows.Next() {
		var h LANHost
		var seen int
		if err := hRows.Scan(
			&h.ID, &h.AuditID, &h.IP, &h.Hostname, &h.MAC, &h.Vendor, &h.FritzName,
			&seen, &h.AdGuardLabel, &h.QueryCount24h, &h.DoHHits24h,
			&h.RiskLevel, &h.OpenPortCount,
		); err != nil {
			return nil, fmt.Errorf("scan lan_host row: %w", err)
		}
		h.SeenInAdGuard = seen != 0
		h.Ports = make([]LANHostPort, 0)
		hostIdxByID[h.ID] = len(hosts)
		hosts = append(hosts, h)
	}
	if err := hRows.Err(); err != nil {
		return nil, err
	}

	if len(hosts) > 0 {
		pRows, err := s.db.QueryContext(ctx, `
			SELECT p.id, p.host_id, p.port, p.protocol, p.state,
				p.service_name, p.service_version, p.banner, p.tls_info,
				p.risk_level, p.risk_summary
			FROM lan_host_ports p
			INNER JOIN lan_hosts h ON h.id = p.host_id
			WHERE h.audit_id = ?
			ORDER BY p.port ASC`, audit.ID)
		if err != nil {
			return nil, fmt.Errorf("query lan_host_ports for audit %d: %w", audit.ID, err)
		}
		defer pRows.Close()
		for pRows.Next() {
			var p LANHostPort
			if err := pRows.Scan(
				&p.ID, &p.HostID, &p.Port, &p.Protocol, &p.State,
				&p.ServiceName, &p.ServiceVersion, &p.Banner, &p.TLSInfo,
				&p.RiskLevel, &p.RiskSummary,
			); err != nil {
				return nil, fmt.Errorf("scan lan_host_port row: %w", err)
			}
			if idx, ok := hostIdxByID[p.HostID]; ok {
				hosts[idx].Ports = append(hosts[idx].Ports, p)
			}
		}
		if err := pRows.Err(); err != nil {
			return nil, err
		}
	}

	return &LANAuditDetail{
		Audit: audit,
		Hosts: hosts,
	}, nil
}
