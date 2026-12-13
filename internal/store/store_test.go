package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

func TestStoreMigrationsAndRepositories(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "netwatch.db")

	s, err := Open(ctx, dbPath, nil)
	if err != nil {
		t.Fatalf("Open() error: %v", err)
	}
	defer s.Close()

	// Verify idempotent re-open
	if err := s.Close(); err != nil {
		t.Fatalf("Close() error: %v", err)
	}
	s, err = Open(ctx, dbPath, nil)
	if err != nil {
		t.Fatalf("re-Open() error: %v", err)
	}
	defer s.Close()

	// Exposure scan round-trip
	now := time.Now().UTC().Truncate(time.Second)
	scan := &ExposureScan{
		StartedAt:   now,
		FinishedAt:  now.Add(2 * time.Second),
		Perspective: "lan_internal",
		PublicIPv4:  "203.0.113.10",
		IPv4Status:  "ok",
		OpenCount:   1,
		Status:      "completed",
	}
	findings := []PortFinding{
		{TargetLabel: "public_ipv4", TargetHost: "203.0.113.10", Port: 443, Protocol: "tcp", State: "open", LatencyMs: 12},
		{TargetLabel: "public_ipv4", TargetHost: "203.0.113.10", Port: 22, Protocol: "tcp", State: "closed", LatencyMs: 3},
	}
	id, err := s.SaveExposureScan(ctx, scan, findings, nil)
	if err != nil {
		t.Fatalf("SaveExposureScan() error: %v", err)
	}
	latest, err := s.GetLatestExposureScan(ctx, "lan_internal")
	if err != nil || latest == nil {
		t.Fatalf("GetLatestExposureScan() got=%v err=%v", latest, err)
	}
	if latest.Scan.ID != id || len(latest.Findings) != 2 {
		t.Fatalf("unexpected scan detail: %+v", latest)
	}

	// Rules seeding, CRUD, and deduped tracker events
	rules := []TrackerRule{
		{Pattern: "doubleclick.net", MatchType: "suffix", Category: "ads", Enabled: true, Builtin: true},
	}
	if err := s.SeedDefaultRules(ctx, rules); err != nil {
		t.Fatalf("SeedDefaultRules() error: %v", err)
	}
	customRule, err := s.CreateRule(ctx, TrackerRule{
		Pattern:   "custom-telemetry.example",
		MatchType: "suffix",
		Category:  "analytics",
	})
	if err != nil {
		t.Fatalf("CreateRule() error: %v", err)
	}
	if ok, err := s.UpdateRuleEnabled(ctx, customRule.ID, false); err != nil || !ok {
		t.Fatalf("UpdateRuleEnabled() ok=%v err=%v", ok, err)
	}
	deleted, isBuiltin, err := s.DeleteRule(ctx, customRule.ID)
	if err != nil || !deleted || isBuiltin {
		t.Fatalf("DeleteRule() deleted=%v builtin=%v err=%v", deleted, isBuiltin, err)
	}

	events := []TrackerEvent{
		{
			DedupHash:  "hash-1",
			QueriedAt:  now,
			ClientIP:   "192.168.178.50",
			ClientName: "living-room-tv",
			Domain:     "ads.doubleclick.net",
			QueryType:  "A",
			Blocked:    true,
			Reason:     "FilteredBlackList",
			Category:   "ads",
		},
	}
	n, err := s.InsertTrackerEvents(ctx, events)
	if err != nil || n != 1 {
		t.Fatalf("first InsertTrackerEvents() n=%d err=%v", n, err)
	}
	// Duplicate insert must be ignored
	n, err = s.InsertTrackerEvents(ctx, events)
	if err != nil || n != 0 {
		t.Fatalf("second InsertTrackerEvents() expected 0 inserted, got n=%d err=%v", n, err)
	}

	// LookupDomainsInAdGuard
	seen, err := s.LookupDomainsInAdGuard(ctx, []string{"ads.doubleclick.net", "missing.example"}, now.Add(-time.Hour), now.Add(time.Hour))
	if err != nil {
		t.Fatalf("LookupDomainsInAdGuard() error: %v", err)
	}
	if !seen["ads.doubleclick.net"] || seen["missing.example"] {
		t.Fatalf("unexpected LookupDomainsInAdGuard map: %+v", seen)
	}

	// Sub-second timestamp lexicographical comparison regression test:
	// An event at now + 500ms must sort AFTER `now` (zero nanoseconds) and satisfy queried_at >= now.
	subSecond := now.Add(500 * time.Millisecond)
	_, err = s.InsertTrackerEvents(ctx, []TrackerEvent{
		{
			DedupHash: "hash-subsec",
			QueriedAt: subSecond,
			ClientIP:  "192.168.178.51",
			Domain:    "subsecond.example",
			QueryType: "A",
			Category:  "analytics",
		},
	})
	if err != nil {
		t.Fatalf("InsertTrackerEvents(subsec) error: %v", err)
	}
	// Query with since == now (zero nanoseconds) vs event at now+500ms
	queried, err := s.QueryTrackerEvents(ctx, TrackerEventFilter{
		ClientIP: "192.168.178.51",
		Since:    now,
		Limit:    10,
	})
	if err != nil {
		t.Fatalf("QueryTrackerEvents(subsec) error: %v", err)
	}
	if len(queried) != 1 || queried[0].Domain != "subsecond.example" {
		t.Fatalf("expected subsecond event to match since=now, got %+v", queried)
	}

	// Batched client upsert
	if err := s.UpsertClientsBatch(ctx, []ClientInfo{
		{ClientIP: "192.168.178.51", DisplayName: "Phone", FirstSeen: now, LastSeen: subSecond},
	}); err != nil {
		t.Fatalf("UpsertClientsBatch() error: %v", err)
	}

	// LAN Audit round-trip
	audit := &LANAudit{
		CIDR:               "192.168.178.0/24",
		StartedAt:          now,
		FinishedAt:         now.Add(3 * time.Second),
		RunnerLabel:        "docker-nmap",
		HostCount:          1,
		OpenPortCount:      1,
		HighRiskCount:      1,
		UnseenAdGuardCount: 0,
		Status:             "completed",
	}
	lanHosts := []LANHost{
		{
			IP:            "192.168.178.50",
			Hostname:      "nas.local",
			SeenInAdGuard: true,
			RiskLevel:     "critical",
			OpenPortCount: 1,
			Ports: []LANHostPort{
				{Port: 445, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds", RiskLevel: "critical"},
			},
		},
	}
	if _, err := s.SaveLANAudit(ctx, audit, lanHosts); err != nil {
		t.Fatalf("SaveLANAudit() error: %v", err)
	}
	gotLAN, err := s.GetLatestLANAudit(ctx)
	if err != nil || gotLAN == nil || len(gotLAN.Hosts) != 1 || len(gotLAN.Hosts[0].Ports) != 1 {
		t.Fatalf("GetLatestLANAudit() got=%+v err=%v", gotLAN, err)
	}

	// FRITZ!Box snapshot round-trip
	snap := &FritzBoxSnapshot{
		SyncedAt:         now,
		ModelName:        "FRITZ!Box 7590",
		FirmwareVersion:  "07.57",
		ExternalIPv4:     "198.51.100.1",
		TotalPortRules:   1,
		UPnPPortRules:    1,
		ActiveHostsCount: 1,
		PortMappings: []FritzBoxPortMapping{
			{ExternalPort: 443, Protocol: "TCP", InternalPort: 443, InternalClient: "192.168.178.50", Enabled: true, IsUPnP: true},
		},
		Hosts:  []FritzBoxHost{{IP: "192.168.178.50", HostName: "nas", Active: true}},
		Status: "ok",
	}
	if _, err := s.SaveFritzBoxSnapshot(ctx, snap); err != nil {
		t.Fatalf("SaveFritzBoxSnapshot() error: %v", err)
	}
	gotSnap, err := s.GetLatestFritzBoxSnapshot(ctx)
	if err != nil || gotSnap == nil || gotSnap.UPnPPortRules != 1 || len(gotSnap.PortMappings) != 1 {
		t.Fatalf("GetLatestFritzBoxSnapshot() got=%+v err=%v", gotSnap, err)
	}
}
