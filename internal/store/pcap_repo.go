package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
)

// SavePCAPInspection persists a PCAP inspection summary and its aggregated metadata findings.
func (s *Store) SavePCAPInspection(ctx context.Context, insp *PCAPInspection, findings []PCAPFinding) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin pcap inspection tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	warningsJSON, _ := json.Marshal(insp.Warnings)
	if len(insp.Warnings) == 0 {
		warningsJSON = []byte("[]")
	}

	res, err := tx.ExecContext(ctx, `
		INSERT INTO pcap_inspections (
			filename, file_format, file_size_bytes, uploaded_at, packet_count,
			capture_start, capture_end, bypass_count, total_findings, warnings_json
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		insp.Filename,
		insp.FileFormat,
		insp.FileSizeBytes,
		formatTimeRFC3339(insp.UploadedAt),
		insp.PacketCount,
		formatTimeRFC3339(insp.CaptureStart),
		formatTimeRFC3339(insp.CaptureEnd),
		insp.BypassCount,
		insp.TotalFindings,
		string(warningsJSON),
	)
	if err != nil {
		return 0, fmt.Errorf("insert pcap_inspections: %w", err)
	}
	inspID, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("get pcap_inspection id: %w", err)
	}
	insp.ID = inspID

	if len(findings) > 0 {
		stmt, err := tx.PrepareContext(ctx, `
			INSERT INTO pcap_findings (
				inspection_id, src_ip, dst_ip, dst_port, protocol, hostname,
				finding_type, packet_count, first_seen, last_seen,
				seen_in_adguard, bypass_suspected, bypass_reason
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return 0, fmt.Errorf("prepare pcap_findings insert: %w", err)
		}
		defer stmt.Close()

		for i := range findings {
			f := &findings[i]
			f.InspectionID = inspID
			fRes, err := stmt.ExecContext(ctx,
				inspID, f.SrcIP, f.DstIP, f.DstPort, f.Protocol, f.Hostname,
				f.FindingType, f.PacketCount, formatTimeRFC3339(f.FirstSeen), formatTimeRFC3339(f.LastSeen),
				boolToInt(f.SeenInAdGuard), boolToInt(f.BypassSuspected), f.BypassReason,
			)
			if err != nil {
				return 0, fmt.Errorf("insert pcap_finding host=%s: %w", f.Hostname, err)
			}
			f.ID, _ = fRes.LastInsertId()
		}
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit pcap inspection tx: %w", err)
	}
	return inspID, nil
}

// ListPCAPInspections returns recent PCAP inspections newest-first.
func (s *Store) ListPCAPInspections(ctx context.Context, limit int) ([]PCAPInspection, error) {
	if limit <= 0 || limit > 100 {
		limit = 20
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, filename, file_format, file_size_bytes, uploaded_at, packet_count,
			capture_start, capture_end, bypass_count, total_findings, warnings_json
		FROM pcap_inspections
		ORDER BY id DESC
		LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list pcap_inspections: %w", err)
	}
	defer rows.Close()

	out := make([]PCAPInspection, 0)
	for rows.Next() {
		var insp PCAPInspection
		var uploadedAt, capStart, capEnd, warningsJSON string
		if err := rows.Scan(
			&insp.ID, &insp.Filename, &insp.FileFormat, &insp.FileSizeBytes, &uploadedAt,
			&insp.PacketCount, &capStart, &capEnd, &insp.BypassCount, &insp.TotalFindings, &warningsJSON,
		); err != nil {
			return nil, fmt.Errorf("scan pcap_inspection row: %w", err)
		}
		insp.UploadedAt = parseTimeRFC3339(uploadedAt)
		insp.CaptureStart = parseTimeRFC3339(capStart)
		insp.CaptureEnd = parseTimeRFC3339(capEnd)
		_ = json.Unmarshal([]byte(warningsJSON), &insp.Warnings)
		if insp.Warnings == nil {
			insp.Warnings = []string{}
		}
		out = append(out, insp)
	}
	return out, rows.Err()
}

// GetPCAPInspectionByID returns one inspection and its findings.
func (s *Store) GetPCAPInspectionByID(ctx context.Context, id int64) (*PCAPInspectionDetail, error) {
	var insp PCAPInspection
	var uploadedAt, capStart, capEnd, warningsJSON string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, filename, file_format, file_size_bytes, uploaded_at, packet_count,
			capture_start, capture_end, bypass_count, total_findings, warnings_json
		FROM pcap_inspections WHERE id = ?`, id).Scan(
		&insp.ID, &insp.Filename, &insp.FileFormat, &insp.FileSizeBytes, &uploadedAt,
		&insp.PacketCount, &capStart, &capEnd, &insp.BypassCount, &insp.TotalFindings, &warningsJSON,
	)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("query pcap_inspection %d: %w", id, err)
	}
	insp.UploadedAt = parseTimeRFC3339(uploadedAt)
	insp.CaptureStart = parseTimeRFC3339(capStart)
	insp.CaptureEnd = parseTimeRFC3339(capEnd)
	_ = json.Unmarshal([]byte(warningsJSON), &insp.Warnings)
	if insp.Warnings == nil {
		insp.Warnings = []string{}
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, inspection_id, src_ip, dst_ip, dst_port, protocol, hostname,
			finding_type, packet_count, first_seen, last_seen,
			seen_in_adguard, bypass_suspected, bypass_reason
		FROM pcap_findings
		WHERE inspection_id = ?
		ORDER BY bypass_suspected DESC, packet_count DESC, id ASC`, id)
	if err != nil {
		return nil, fmt.Errorf("query pcap_findings for %d: %w", id, err)
	}
	defer rows.Close()

	findings := make([]PCAPFinding, 0)
	for rows.Next() {
		var f PCAPFinding
		var firstSeen, lastSeen string
		var seenAdGuard, bypass int
		if err := rows.Scan(
			&f.ID, &f.InspectionID, &f.SrcIP, &f.DstIP, &f.DstPort, &f.Protocol, &f.Hostname,
			&f.FindingType, &f.PacketCount, &firstSeen, &lastSeen,
			&seenAdGuard, &bypass, &f.BypassReason,
		); err != nil {
			return nil, fmt.Errorf("scan pcap_finding row: %w", err)
		}
		f.FirstSeen = parseTimeRFC3339(firstSeen)
		f.LastSeen = parseTimeRFC3339(lastSeen)
		f.SeenInAdGuard = seenAdGuard != 0
		f.BypassSuspected = bypass != 0
		findings = append(findings, f)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	return &PCAPInspectionDetail{
		Inspection: insp,
		Findings:   findings,
	}, nil
}
