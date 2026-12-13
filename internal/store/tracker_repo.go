package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// RuleMatchResult represents the output of categorizing a domain.
type RuleMatchResult struct {
	Category    string
	IsDoHBypass bool
	MatchedRule string
}

// SeedDefaultRules inserts built-in tracker rules idempotently.
func (s *Store) SeedDefaultRules(ctx context.Context, rules []TrackerRule) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin seed tracker rules tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT OR IGNORE INTO tracker_rules (
			pattern, match_type, category, is_doh_bypass, description, enabled, builtin, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return fmt.Errorf("prepare seed tracker rules: %w", err)
	}
	defer stmt.Close()

	now := formatTimeRFC3339(time.Now().UTC())
	for _, r := range rules {
		created := now
		if !r.CreatedAt.IsZero() {
			created = formatTimeRFC3339(r.CreatedAt)
		}
		if _, err := stmt.ExecContext(ctx,
			strings.ToLower(strings.TrimSpace(r.Pattern)),
			r.MatchType,
			r.Category,
			boolToInt(r.IsDoHBypass),
			r.Description,
			boolToInt(r.Enabled),
			boolToInt(r.Builtin),
			created,
		); err != nil {
			return fmt.Errorf("seed rule %q: %w", r.Pattern, err)
		}
	}
	return tx.Commit()
}

// ListRules returns all configured tracker rules ordered by builtin, category, pattern.
func (s *Store) ListRules(ctx context.Context) ([]TrackerRule, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, pattern, match_type, category, is_doh_bypass, description, enabled, builtin, created_at
		FROM tracker_rules
		ORDER BY builtin ASC, category ASC, pattern ASC`)
	if err != nil {
		return nil, fmt.Errorf("list tracker_rules: %w", err)
	}
	defer rows.Close()

	out := make([]TrackerRule, 0)
	for rows.Next() {
		var r TrackerRule
		var isDoH, enabled, builtin int
		var createdAt string
		if err := rows.Scan(&r.ID, &r.Pattern, &r.MatchType, &r.Category, &isDoH, &r.Description, &enabled, &builtin, &createdAt); err != nil {
			return nil, fmt.Errorf("scan tracker_rule: %w", err)
		}
		r.IsDoHBypass = isDoH != 0
		r.Enabled = enabled != 0
		r.Builtin = builtin != 0
		r.CreatedAt = parseTimeRFC3339(createdAt)
		out = append(out, r)
	}
	return out, rows.Err()
}

// CreateRule adds a new custom tracker rule.
func (s *Store) CreateRule(ctx context.Context, r TrackerRule) (*TrackerRule, error) {
	now := time.Now().UTC()
	r.Pattern = strings.ToLower(strings.TrimSpace(r.Pattern))
	r.Enabled = true
	r.Builtin = false
	r.CreatedAt = now

	res, err := s.db.ExecContext(ctx, `
		INSERT INTO tracker_rules (pattern, match_type, category, is_doh_bypass, description, enabled, builtin, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		r.Pattern, r.MatchType, r.Category, boolToInt(r.IsDoHBypass), r.Description, 1, 0, formatTimeRFC3339(now),
	)
	if err != nil {
		return nil, fmt.Errorf("insert tracker_rule %q: %w", r.Pattern, err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, fmt.Errorf("get tracker_rule id: %w", err)
	}
	r.ID = id
	return &r, nil
}

// UpdateRuleEnabled toggles a rule's enabled flag.
func (s *Store) UpdateRuleEnabled(ctx context.Context, id int64, enabled bool) (bool, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE tracker_rules SET enabled = ? WHERE id = ?`, boolToInt(enabled), id)
	if err != nil {
		return false, fmt.Errorf("update tracker_rule %d: %w", id, err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// DeleteRule removes a non-builtin rule by ID. Returns (deleted, isBuiltin, error).
func (s *Store) DeleteRule(ctx context.Context, id int64) (bool, bool, error) {
	var builtin int
	err := s.db.QueryRowContext(ctx, `SELECT builtin FROM tracker_rules WHERE id = ?`, id).Scan(&builtin)
	if err == sql.ErrNoRows {
		return false, false, nil
	}
	if err != nil {
		return false, false, fmt.Errorf("lookup tracker_rule %d: %w", id, err)
	}
	if builtin != 0 {
		return false, true, nil
	}
	res, err := s.db.ExecContext(ctx, `DELETE FROM tracker_rules WHERE id = ?`, id)
	if err != nil {
		return false, false, fmt.Errorf("delete tracker_rule %d: %w", id, err)
	}
	n, _ := res.RowsAffected()
	return n > 0, false, nil
}

// UpsertClient inserts or updates client metadata.
func (s *Store) UpsertClient(ctx context.Context, c ClientInfo) error {
	return s.UpsertClientsBatch(ctx, []ClientInfo{c})
}

// UpsertClientsBatch inserts or updates multiple clients in a single transaction.
func (s *Store) UpsertClientsBatch(ctx context.Context, clients []ClientInfo) error {
	if len(clients) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin upsert clients tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO clients (client_ip, hostname, display_name, tags_json, first_seen, last_seen)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(client_ip) DO UPDATE SET
			hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE clients.hostname END,
			display_name = CASE WHEN excluded.display_name != '' THEN excluded.display_name ELSE clients.display_name END,
			tags_json = CASE WHEN excluded.tags_json != '[]' THEN excluded.tags_json ELSE clients.tags_json END,
			last_seen = CASE WHEN excluded.last_seen > clients.last_seen THEN excluded.last_seen ELSE clients.last_seen END`)
	if err != nil {
		return fmt.Errorf("prepare upsert clients: %w", err)
	}
	defer stmt.Close()

	nowStr := formatTimeRFC3339(time.Now().UTC())
	for _, c := range clients {
		tagsRaw, _ := json.Marshal(c.Tags)
		if len(c.Tags) == 0 {
			tagsRaw = []byte("[]")
		}
		firstSeen := formatTimeRFC3339(c.FirstSeen)
		if firstSeen == "" {
			firstSeen = nowStr
		}
		lastSeen := formatTimeRFC3339(c.LastSeen)
		if lastSeen == "" {
			lastSeen = firstSeen
		}
		if _, err := stmt.ExecContext(ctx, c.ClientIP, c.Hostname, c.DisplayName, string(tagsRaw), firstSeen, lastSeen); err != nil {
			return fmt.Errorf("upsert client %q: %w", c.ClientIP, err)
		}
	}
	return tx.Commit()
}

// InsertTrackerEvents inserts tracker events deduplicated by dedup_hash.
func (s *Store) InsertTrackerEvents(ctx context.Context, events []TrackerEvent) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tracker_events tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT OR IGNORE INTO tracker_events (
			dedup_hash, queried_at, client_ip, client_name, domain, query_type,
			blocked, reason, status, category, is_doh_bypass, matched_rule
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		return 0, fmt.Errorf("prepare tracker_events insert: %w", err)
	}
	defer stmt.Close()

	inserted := 0
	for _, ev := range events {
		res, err := stmt.ExecContext(ctx,
			ev.DedupHash,
			formatTimeRFC3339(ev.QueriedAt),
			ev.ClientIP,
			ev.ClientName,
			strings.ToLower(strings.TrimSuffix(ev.Domain, ".")),
			ev.QueryType,
			boolToInt(ev.Blocked),
			ev.Reason,
			ev.Status,
			ev.Category,
			boolToInt(ev.IsDoHBypass),
			ev.MatchedRule,
		)
		if err != nil {
			return 0, fmt.Errorf("insert tracker_event domain=%s: %w", ev.Domain, err)
		}
		n, _ := res.RowsAffected()
		inserted += int(n)
	}

	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit tracker_events tx: %w", err)
	}
	return inserted, nil
}

// RecategorizeAllEvents updates category/is_doh_bypass/matched_rule on existing stored events.
func (s *Store) RecategorizeAllEvents(ctx context.Context, classify func(domain string) RuleMatchResult) error {
	rows, err := s.db.QueryContext(ctx, `SELECT DISTINCT domain FROM tracker_events`)
	if err != nil {
		return fmt.Errorf("select distinct domains for recategorization: %w", err)
	}
	var domains []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err != nil {
			rows.Close()
			return err
		}
		domains = append(domains, d)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	if len(domains) == 0 {
		return nil
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin recategorize tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	stmt, err := tx.PrepareContext(ctx, `
		UPDATE tracker_events
		SET category = ?, is_doh_bypass = ?, matched_rule = ?
		WHERE domain = ?`)
	if err != nil {
		return fmt.Errorf("prepare recategorize update: %w", err)
	}
	defer stmt.Close()

	for _, d := range domains {
		res := classify(d)
		if _, err := stmt.ExecContext(ctx, res.Category, boolToInt(res.IsDoHBypass), res.MatchedRule, d); err != nil {
			return fmt.Errorf("update domain %q category: %w", d, err)
		}
	}
	return tx.Commit()
}

// GetTrackerSummary computes aggregated DNS and tracker stats since the given timestamp.
func (s *Store) GetTrackerSummary(ctx context.Context, since time.Time) (*TrackerSummary, error) {
	sinceStr := formatTimeRFC3339(since)
	summary := &TrackerSummary{
		Clients:           make([]ClientStat, 0),
		Categories:        make([]CategoryStat, 0),
		TopQueriedDomains: make([]DomainStat, 0),
		TopBlockedDomains: make([]DomainStat, 0),
	}

	var total, blocked, doh int64
	var uniqueClients int
	err := s.db.QueryRowContext(ctx, `
		SELECT
			COUNT(*),
			COALESCE(SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END), 0),
			COALESCE(SUM(CASE WHEN is_doh_bypass = 1 THEN 1 ELSE 0 END), 0),
			COUNT(DISTINCT client_ip)
		FROM tracker_events
		WHERE queried_at >= ?`, sinceStr).Scan(&total, &blocked, &doh, &uniqueClients)
	if err != nil {
		return nil, fmt.Errorf("query tracker totals: %w", err)
	}
	summary.TotalQueries = total
	summary.BlockedQueries = blocked
	summary.AllowedQueries = total - blocked
	summary.DoHBypassCount = doh
	summary.UniqueClients = uniqueClients
	if total > 0 {
		summary.BlockRatio = float64(blocked) / float64(total)
	}

	// Per-client aggregates joined with clients table for display names.
	cRows, err := s.db.QueryContext(ctx, `
		SELECT
			e.client_ip,
			COALESCE(NULLIF(MAX(c.display_name), ''), NULLIF(MAX(c.hostname), ''), NULLIF(MAX(e.client_name), ''), e.client_ip) AS display_name,
			COUNT(*) AS total_q,
			COALESCE(SUM(CASE WHEN e.blocked = 1 THEN 1 ELSE 0 END), 0) AS blocked_q,
			COALESCE(SUM(CASE WHEN e.is_doh_bypass = 1 THEN 1 ELSE 0 END), 0) AS doh_q
		FROM tracker_events e
		LEFT JOIN clients c ON c.client_ip = e.client_ip
		WHERE e.queried_at >= ?
		GROUP BY e.client_ip
		ORDER BY total_q DESC
		LIMIT 50`, sinceStr)
	if err != nil {
		return nil, fmt.Errorf("query client stats: %w", err)
	}
	defer cRows.Close()

	for cRows.Next() {
		var cs ClientStat
		if err := cRows.Scan(&cs.ClientIP, &cs.DisplayName, &cs.TotalQueries, &cs.BlockedCount, &cs.DoHBypassHits); err != nil {
			return nil, fmt.Errorf("scan client stat: %w", err)
		}
		cs.AllowedCount = cs.TotalQueries - cs.BlockedCount
		if cs.TotalQueries > 0 {
			cs.BlockRatio = float64(cs.BlockedCount) / float64(cs.TotalQueries)
		}
		cs.TopDomains = make([]string, 0)
		summary.Clients = append(summary.Clients, cs)
	}
	if err := cRows.Err(); err != nil {
		return nil, err
	}

	// Populate top 3 tracker/all domains per client.
	for i := range summary.Clients {
		top, err := s.topDomainsForClient(ctx, summary.Clients[i].ClientIP, sinceStr, 3)
		if err == nil {
			summary.Clients[i].TopDomains = top
		}
	}

	// Category breakdown
	catRows, err := s.db.QueryContext(ctx, `
		SELECT
			category,
			COUNT(*) AS total_q,
			COALESCE(SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END), 0) AS blocked_q
		FROM tracker_events
		WHERE queried_at >= ?
		GROUP BY category
		ORDER BY total_q DESC`, sinceStr)
	if err != nil {
		return nil, fmt.Errorf("query category stats: %w", err)
	}
	defer catRows.Close()
	for catRows.Next() {
		var cs CategoryStat
		if err := catRows.Scan(&cs.Category, &cs.TotalCount, &cs.BlockedCount); err != nil {
			return nil, fmt.Errorf("scan category stat: %w", err)
		}
		cs.AllowedCount = cs.TotalCount - cs.BlockedCount
		summary.Categories = append(summary.Categories, cs)
	}
	if err := catRows.Err(); err != nil {
		return nil, err
	}

	// Top queried tracker domains (excluding unclassified unless nothing else exists; prioritize matched trackers)
	summary.TopQueriedDomains, err = s.queryTopDomains(ctx, sinceStr, false, 15)
	if err != nil {
		return nil, err
	}
	summary.TopBlockedDomains, err = s.queryTopDomains(ctx, sinceStr, true, 15)
	if err != nil {
		return nil, err
	}

	return summary, nil
}

func (s *Store) topDomainsForClient(ctx context.Context, clientIP, sinceStr string, limit int) ([]string, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT domain
		FROM tracker_events
		WHERE client_ip = ? AND queried_at >= ?
		GROUP BY domain
		ORDER BY (CASE WHEN category != 'unclassified' THEN 1 ELSE 0 END) DESC, COUNT(*) DESC
		LIMIT ?`, clientIP, sinceStr, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var d string
		if err := rows.Scan(&d); err == nil {
			out = append(out, d)
		}
	}
	return out, rows.Err()
}

func (s *Store) queryTopDomains(ctx context.Context, sinceStr string, onlyBlocked bool, limit int) ([]DomainStat, error) {
	where := "WHERE queried_at >= ?"
	if onlyBlocked {
		where += " AND blocked = 1"
	} else {
		where += " AND category != 'unclassified'"
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			domain,
			MAX(category),
			MAX(is_doh_bypass),
			COUNT(*) AS total_q,
			COALESCE(SUM(CASE WHEN blocked = 1 THEN 1 ELSE 0 END), 0) AS blocked_q
		FROM tracker_events
		`+where+`
		GROUP BY domain
		ORDER BY total_q DESC
		LIMIT ?`, sinceStr, limit)
	if err != nil {
		return nil, fmt.Errorf("query top domains: %w", err)
	}
	defer rows.Close()

	out := make([]DomainStat, 0)
	for rows.Next() {
		var ds DomainStat
		var isDoH int
		if err := rows.Scan(&ds.Domain, &ds.Category, &isDoH, &ds.TotalCount, &ds.BlockedCount); err != nil {
			return nil, fmt.Errorf("scan domain stat: %w", err)
		}
		ds.IsDoHBypass = isDoH != 0
		ds.AllowedCount = ds.TotalCount - ds.BlockedCount
		out = append(out, ds)
	}
	return out, rows.Err()
}

// QueryTrackerEvents returns filtered DNS events newest-first.
func (s *Store) QueryTrackerEvents(ctx context.Context, filter TrackerEventFilter) ([]TrackerEvent, error) {
	limit := filter.Limit
	if limit <= 0 || limit > 1000 {
		limit = 200
	}

	clauses := []string{"1=1"}
	var args []any

	if !filter.Since.IsZero() {
		clauses = append(clauses, "e.queried_at >= ?")
		args = append(args, formatTimeRFC3339(filter.Since))
	}
	if filter.ClientIP != "" {
		clauses = append(clauses, "e.client_ip = ?")
		args = append(args, filter.ClientIP)
	}
	if filter.Category != "" && filter.Category != "all" {
		clauses = append(clauses, "e.category = ?")
		args = append(args, filter.Category)
	}
	switch filter.Status {
	case "blocked":
		clauses = append(clauses, "e.blocked = 1")
	case "allowed":
		clauses = append(clauses, "e.blocked = 0")
	case "doh_bypass":
		clauses = append(clauses, "e.is_doh_bypass = 1")
	}
	if filter.Search != "" {
		clauses = append(clauses, "(e.domain LIKE ? OR e.client_ip LIKE ? OR e.client_name LIKE ?)")
		q := "%" + strings.ToLower(strings.TrimSpace(filter.Search)) + "%"
		args = append(args, q, q, q)
	}
	args = append(args, limit)

	query := `
		SELECT
			e.id, e.queried_at, e.client_ip,
			COALESCE(NULLIF(c.display_name, ''), NULLIF(c.hostname, ''), NULLIF(e.client_name, ''), e.client_ip),
			e.domain, e.query_type, e.blocked, e.reason, e.status, e.category, e.is_doh_bypass, e.matched_rule
		FROM tracker_events e
		LEFT JOIN clients c ON c.client_ip = e.client_ip
		WHERE ` + strings.Join(clauses, " AND ") + `
		ORDER BY e.queried_at DESC, e.id DESC
		LIMIT ?`

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("query tracker_events: %w", err)
	}
	defer rows.Close()

	out := make([]TrackerEvent, 0)
	for rows.Next() {
		var ev TrackerEvent
		var queriedAt string
		var blocked, isDoH int
		if err := rows.Scan(
			&ev.ID, &queriedAt, &ev.ClientIP, &ev.ClientName,
			&ev.Domain, &ev.QueryType, &blocked, &ev.Reason, &ev.Status,
			&ev.Category, &isDoH, &ev.MatchedRule,
		); err != nil {
			return nil, fmt.Errorf("scan tracker_event row: %w", err)
		}
		ev.QueriedAt = parseTimeRFC3339(queriedAt)
		ev.Blocked = blocked != 0
		ev.IsDoHBypass = isDoH != 0
		out = append(out, ev)
	}
	return out, rows.Err()
}

// GetClientTimeline returns time-bucketed query counts for a client (or all clients if clientIP == "").
func (s *Store) GetClientTimeline(ctx context.Context, clientIP string, since time.Time, bucketMinutes int) ([]TimelineBucket, error) {
	if bucketMinutes <= 0 {
		bucketMinutes = 60
	}
	clauses := []string{"queried_at >= ?"}
	args := []any{formatTimeRFC3339(since)}
	if clientIP != "" {
		clauses = append(clauses, "client_ip = ?")
		args = append(args, clientIP)
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT queried_at, blocked, is_doh_bypass
		FROM tracker_events
		WHERE `+strings.Join(clauses, " AND ")+`
		ORDER BY queried_at ASC`, args...)
	if err != nil {
		return nil, fmt.Errorf("query timeline events: %w", err)
	}
	defer rows.Close()

	step := time.Duration(bucketMinutes) * time.Minute
	bucketsMap := make(map[int64]*TimelineBucket)
	var keys []int64

	for rows.Next() {
		var tsStr string
		var blocked, isDoH int
		if err := rows.Scan(&tsStr, &blocked, &isDoH); err != nil {
			return nil, err
		}
		ts := parseTimeRFC3339(tsStr)
		if ts.IsZero() {
			continue
		}
		bucketUnix := ts.Truncate(step).Unix()
		b, ok := bucketsMap[bucketUnix]
		if !ok {
			b = &TimelineBucket{
				BucketStart: time.Unix(bucketUnix, 0).UTC().Format(time.RFC3339),
			}
			bucketsMap[bucketUnix] = b
			keys = append(keys, bucketUnix)
		}
		b.TotalCount++
		if blocked != 0 {
			b.BlockedCount++
		} else {
			b.AllowedCount++
		}
		if isDoH != 0 {
			b.DoHCount++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]TimelineBucket, 0, len(keys))
	for _, k := range keys {
		out = append(out, *bucketsMap[k])
	}
	return out, nil
}

// HasAnyTrackerEvents reports whether any AdGuard DNS events exist in SQLite.
func (s *Store) HasAnyTrackerEvents(ctx context.Context) (bool, error) {
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT COUNT(1) FROM (SELECT 1 FROM tracker_events LIMIT 1)`).Scan(&count); err != nil {
		return false, fmt.Errorf("check tracker_events presence: %w", err)
	}
	return count > 0, nil
}

// GetKnownClientIPs returns a map of client_ip -> display_name from clients and tracker_events.
func (s *Store) GetKnownClientIPs(ctx context.Context) (map[string]string, error) {
	out := make(map[string]string)
	rows, err := s.db.QueryContext(ctx, `
		SELECT client_ip, COALESCE(NULLIF(display_name, ''), NULLIF(hostname, ''), client_ip)
		FROM clients`)
	if err != nil {
		return nil, fmt.Errorf("query known clients: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ip, name string
		if err := rows.Scan(&ip, &name); err == nil && ip != "" {
			out[ip] = name
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	eRows, err := s.db.QueryContext(ctx, `SELECT DISTINCT client_ip, COALESCE(NULLIF(client_name, ''), client_ip) FROM tracker_events`)
	if err != nil {
		return nil, fmt.Errorf("query known tracker_events clients: %w", err)
	}
	defer eRows.Close()
	for eRows.Next() {
		var ip, name string
		if err := eRows.Scan(&ip, &name); err == nil && ip != "" {
			if _, exists := out[ip]; !exists {
				out[ip] = name
			}
		}
	}
	return out, eRows.Err()
}

// GetClientActivity24h returns display name, 24h query count, and 24h DoH hits keyed by client IP.
func (s *Store) GetClientActivity24h(ctx context.Context, since time.Time) (map[string]ClientActivity, error) {
	out := make(map[string]ClientActivity)

	cRows, err := s.db.QueryContext(ctx, `
		SELECT client_ip, COALESCE(NULLIF(display_name, ''), NULLIF(hostname, ''), client_ip)
		FROM clients`)
	if err != nil {
		return nil, fmt.Errorf("query clients for activity: %w", err)
	}
	defer cRows.Close()
	for cRows.Next() {
		var ip, name string
		if err := cRows.Scan(&ip, &name); err == nil && ip != "" {
			out[ip] = ClientActivity{DisplayName: name}
		}
	}
	if err := cRows.Err(); err != nil {
		return nil, err
	}

	sinceStr := formatTimeRFC3339(since)
	rows, err := s.db.QueryContext(ctx, `
		SELECT
			client_ip,
			COALESCE(NULLIF(MAX(client_name), ''), client_ip),
			COUNT(*),
			COALESCE(SUM(CASE WHEN is_doh_bypass = 1 THEN 1 ELSE 0 END), 0)
		FROM tracker_events
		WHERE queried_at >= ?
		GROUP BY client_ip`, sinceStr)
	if err != nil {
		return nil, fmt.Errorf("query client 24h activity: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var ip, name string
		var total, doh int64
		if err := rows.Scan(&ip, &name, &total, &doh); err != nil {
			return nil, err
		}
		act := out[ip]
		if act.DisplayName == "" {
			act.DisplayName = name
		}
		act.Total24h = total
		act.DoHHits24h = doh
		out[ip] = act
	}
	return out, rows.Err()
}

// LookupDomainsInAdGuard checks which of the given hostnames appeared in AdGuard query logs within [from, to].
func (s *Store) LookupDomainsInAdGuard(ctx context.Context, domains []string, from, to time.Time) (map[string]bool, error) {
	seen := make(map[string]bool, len(domains))
	if len(domains) == 0 {
		return seen, nil
	}

	// Normalize unique domain names
	unique := make([]string, 0, len(domains))
	seenArg := make(map[string]bool, len(domains))
	for _, d := range domains {
		norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if norm == "" || seenArg[norm] {
			continue
		}
		seenArg[norm] = true
		unique = append(unique, norm)
	}
	if len(unique) == 0 {
		return seen, nil
	}

	// Chunk in batches of 200 to stay well within SQLite variable limits.
	const chunkSize = 200
	for start := 0; start < len(unique); start += chunkSize {
		end := start + chunkSize
		if end > len(unique) {
			end = len(unique)
		}
		chunk := unique[start:end]

		placeholders := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+2)
		for i, d := range chunk {
			placeholders[i] = "?"
			args = append(args, d)
		}
		query := `SELECT DISTINCT domain FROM tracker_events WHERE domain IN (` + strings.Join(placeholders, ",") + `)`
		if !from.IsZero() && !to.IsZero() {
			query += ` AND queried_at >= ? AND queried_at <= ?`
			args = append(args, formatTimeRFC3339(from), formatTimeRFC3339(to))
		}

		rows, err := s.db.QueryContext(ctx, query, args...)
		if err != nil {
			return nil, fmt.Errorf("lookup domains in AdGuard logs: %w", err)
		}
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err == nil {
				seen[d] = true
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}

	return seen, nil
}
