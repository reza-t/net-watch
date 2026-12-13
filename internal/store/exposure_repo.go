package store

import (
	"context"
	"database/sql"
	"fmt"
)

// SaveExposureScan persists an exposure scan, its findings, and diffs in a single transaction.
func (s *Store) SaveExposureScan(ctx context.Context, scan *ExposureScan, findings []PortFinding, diffs []ExposureDiff) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin exposure scan tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	res, err := tx.ExecContext(ctx, `
		INSERT INTO exposure_scans (
			started_at, finished_at, perspective, runner_label,
			public_ipv4, ipv4_status, ipv4_note,
			public_ipv6, ipv6_status, ipv6_note,
			gateway_host, open_count, diff_opened_count, diff_closed_count,
			status, error_message
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		formatTimeRFC3339(scan.StartedAt),
		formatTimeRFC3339(scan.FinishedAt),
		scan.Perspective,
		scan.RunnerLabel,
		scan.PublicIPv4,
		scan.IPv4Status,
		scan.IPv4Note,
		scan.PublicIPv6,
		scan.IPv6Status,
		scan.IPv6Note,
		scan.GatewayHost,
		scan.OpenCount,
		scan.DiffOpenedCount,
		scan.DiffClosedCount,
		scan.Status,
		scan.ErrorMessage,
	)
	if err != nil {
		return 0, fmt.Errorf("insert exposure_scans: %w", err)
	}
	scanID, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("get scan last insert id: %w", err)
	}
	scan.ID = scanID

	if len(findings) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO port_findings (
				scan_id, target_label, target_host, port, protocol, state, latency_ms, note,
				service_name, service_version, banner, tls_info, risk_level, risk_summary
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return 0, fmt.Errorf("prepare port_findings insert: %w", err)
		}
		defer stmt.Close()
		for i := range findings {
			f := &findings[i]
			f.ScanID = scanID
			if f.RiskLevel == "" {
				f.RiskLevel = "info"
			}
			fRes, err := stmt.ExecContext(ctx,
				scanID, f.TargetLabel, f.TargetHost, f.Port, f.Protocol, f.State, f.LatencyMs, f.Note,
				f.ServiceName, f.ServiceVersion, f.Banner, f.TLSInfo, f.RiskLevel, f.RiskSummary,
			)
			if err != nil {
				return 0, fmt.Errorf("insert port_finding target=%s port=%d: %w", f.TargetLabel, f.Port, err)
			}
			f.ID, _ = fRes.LastInsertId()
		}
	}

	if len(diffs) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO exposure_diffs (
				scan_id, previous_scan_id, target_label, target_host, port, protocol,
				change_type, previous_state, current_state, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return 0, fmt.Errorf("prepare exposure_diffs insert: %w", err)
		}
		defer stmt.Close()
		for i := range diffs {
			d := &diffs[i]
			d.ScanID = scanID
			dRes, err := stmt.ExecContext(ctx,
				scanID, d.PreviousScanID, d.TargetLabel, d.TargetHost, d.Port, d.Protocol,
				d.ChangeType, d.PreviousState, d.CurrentState, formatTimeRFC3339(d.CreatedAt),
			)
			if err != nil {
				return 0, fmt.Errorf("insert exposure_diff target=%s port=%d: %w", d.TargetLabel, d.Port, err)
			}
			d.ID, _ = dRes.LastInsertId()
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit exposure scan tx: %w", err)
	}
	return scanID, nil
}

// GetLatestExposureScan returns the latest exposure scan (optionally filtered by perspective).
func (s *Store) GetLatestExposureScan(ctx context.Context, perspective string) (*ExposureScanDetail, error) {
	query := `
		SELECT id, started_at, finished_at, perspective, runner_label,
			public_ipv4, ipv4_status, ipv4_note,
			public_ipv6, ipv6_status, ipv6_note,
			gateway_host, open_count, diff_opened_count, diff_closed_count,
			status, error_message
		FROM exposure_scans`
	var args []any
	if perspective != "" {
		query += ` WHERE perspective = ? AND status = 'completed'`
		args = append(args, perspective)
	}
	query += ` ORDER BY id DESC LIMIT 1`

	var scan ExposureScan
	var startedAt, finishedAt string
	err := s.db.QueryRowContext(ctx, query, args...).Scan(
		&scan.ID, &startedAt, &finishedAt, &scan.Perspective, &scan.RunnerLabel,
		&scan.PublicIPv4, &scan.IPv4Status, &scan.IPv4Note,
		&scan.PublicIPv6, &scan.IPv6Status, &scan.IPv6Note,
		&scan.GatewayHost, &scan.OpenCount, &scan.DiffOpenedCount, &scan.DiffClosedCount,
		&scan.Status, &scan.ErrorMessage,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query latest exposure scan: %w", err)
	}
	scan.StartedAt = parseTimeRFC3339(startedAt)
	scan.FinishedAt = parseTimeRFC3339(finishedAt)

	return s.hydrateExposureScanDetail(ctx, scan)
}

// GetExposureScanByID returns a single scan snapshot with findings and diffs.
func (s *Store) GetExposureScanByID(ctx context.Context, id int64) (*ExposureScanDetail, error) {
	var scan ExposureScan
	var startedAt, finishedAt string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, started_at, finished_at, perspective, runner_label,
			public_ipv4, ipv4_status, ipv4_note,
			public_ipv6, ipv6_status, ipv6_note,
			gateway_host, open_count, diff_opened_count, diff_closed_count,
			status, error_message
		FROM exposure_scans WHERE id = ?`, id).Scan(
		&scan.ID, &startedAt, &finishedAt, &scan.Perspective, &scan.RunnerLabel,
		&scan.PublicIPv4, &scan.IPv4Status, &scan.IPv4Note,
		&scan.PublicIPv6, &scan.IPv6Status, &scan.IPv6Note,
		&scan.GatewayHost, &scan.OpenCount, &scan.DiffOpenedCount, &scan.DiffClosedCount,
		&scan.Status, &scan.ErrorMessage,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query exposure scan %d: %w", id, err)
	}
	scan.StartedAt = parseTimeRFC3339(startedAt)
	scan.FinishedAt = parseTimeRFC3339(finishedAt)

	return s.hydrateExposureScanDetail(ctx, scan)
}

// ListExposureScans returns recent exposure scan summaries newest-first.
func (s *Store) ListExposureScans(ctx context.Context, limit int) ([]ExposureScan, error) {
	if limit <= 0 || limit > 200 {
		limit = 25
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, started_at, finished_at, perspective, runner_label,
			public_ipv4, ipv4_status, ipv4_note,
			public_ipv6, ipv6_status, ipv6_note,
			gateway_host, open_count, diff_opened_count, diff_closed_count,
			status, error_message
		FROM exposure_scans
		ORDER BY id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list exposure scans: %w", err)
	}
	defer rows.Close()

	out := make([]ExposureScan, 0)
	for rows.Next() {
		var scan ExposureScan
		var startedAt, finishedAt string
		if err := rows.Scan(
			&scan.ID, &startedAt, &finishedAt, &scan.Perspective, &scan.RunnerLabel,
			&scan.PublicIPv4, &scan.IPv4Status, &scan.IPv4Note,
			&scan.PublicIPv6, &scan.IPv6Status, &scan.IPv6Note,
			&scan.GatewayHost, &scan.OpenCount, &scan.DiffOpenedCount, &scan.DiffClosedCount,
			&scan.Status, &scan.ErrorMessage,
		); err != nil {
			return nil, fmt.Errorf("scan exposure row: %w", err)
		}
		scan.StartedAt = parseTimeRFC3339(startedAt)
		scan.FinishedAt = parseTimeRFC3339(finishedAt)
		out = append(out, scan)
	}
	return out, rows.Err()
}

func (s *Store) hydrateExposureScanDetail(ctx context.Context, scan ExposureScan) (*ExposureScanDetail, error) {
	findings := make([]PortFinding, 0)
	fRows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, target_label, target_host, port, protocol, state, latency_ms, note,
			service_name, service_version, banner, tls_info, risk_level, risk_summary
		FROM port_findings
		WHERE scan_id = ?
		ORDER BY target_label ASC, port ASC`, scan.ID)
	if err != nil {
		return nil, fmt.Errorf("query port_findings for scan %d: %w", scan.ID, err)
	}
	defer fRows.Close()
	for fRows.Next() {
		var f PortFinding
		if err := fRows.Scan(
			&f.ID, &f.ScanID, &f.TargetLabel, &f.TargetHost, &f.Port, &f.Protocol, &f.State, &f.LatencyMs, &f.Note,
			&f.ServiceName, &f.ServiceVersion, &f.Banner, &f.TLSInfo, &f.RiskLevel, &f.RiskSummary,
		); err != nil {
			return nil, fmt.Errorf("scan port_finding row: %w", err)
		}
		findings = append(findings, f)
	}
	if err := fRows.Err(); err != nil {
		return nil, err
	}

	diffs := make([]ExposureDiff, 0)
	dRows, err := s.db.QueryContext(ctx, `
		SELECT id, scan_id, previous_scan_id, target_label, target_host, port, protocol,
			change_type, previous_state, current_state, created_at
		FROM exposure_diffs
		WHERE scan_id = ?
		ORDER BY target_label ASC, port ASC`, scan.ID)
	if err != nil {
		return nil, fmt.Errorf("query exposure_diffs for scan %d: %w", scan.ID, err)
	}
	defer dRows.Close()
	for dRows.Next() {
		var d ExposureDiff
		var createdAt string
		if err := dRows.Scan(&d.ID, &d.ScanID, &d.PreviousScanID, &d.TargetLabel, &d.TargetHost, &d.Port, &d.Protocol, &d.ChangeType, &d.PreviousState, &d.CurrentState, &createdAt); err != nil {
			return nil, fmt.Errorf("scan exposure_diff row: %w", err)
		}
		d.CreatedAt = parseTimeRFC3339(createdAt)
		diffs = append(diffs, d)
	}
	if err := dRows.Err(); err != nil {
		return nil, err
	}

	return &ExposureScanDetail{
		Scan:     scan,
		Findings: findings,
		Diffs:    diffs,
	}, nil
}
