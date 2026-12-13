package exposure

import (
	"testing"
	"time"

	"github.com/netwatch/netwatch/internal/store"
)

func TestComputeDiffs(t *testing.T) {
	now := time.Now().UTC()

	prev := []store.PortFinding{
		{TargetLabel: "public_ipv4", TargetHost: "198.51.100.1", Port: 22, Protocol: "tcp", State: "closed"},
		{TargetLabel: "public_ipv4", TargetHost: "198.51.100.1", Port: 80, Protocol: "tcp", State: "open"},
		{TargetLabel: "public_ipv4", TargetHost: "198.51.100.1", Port: 443, Protocol: "tcp", State: "open"},
		{TargetLabel: "public_ipv4", TargetHost: "198.51.100.1", Port: 8080, Protocol: "tcp", State: "open"},
	}

	// Simulate dynamic ISP IP change (198.51.100.1 -> 198.51.100.99),
	// port 22 opened, port 80 closed, port 443 unchanged, port 8080 omitted (partial scan), port 8443 newly scanned & open.
	curr := []store.PortFinding{
		{TargetLabel: "public_ipv4", TargetHost: "198.51.100.99", Port: 22, Protocol: "tcp", State: "open"},
		{TargetLabel: "public_ipv4", TargetHost: "198.51.100.99", Port: 80, Protocol: "tcp", State: "filtered"},
		{TargetLabel: "public_ipv4", TargetHost: "198.51.100.99", Port: 443, Protocol: "tcp", State: "open"},
		{TargetLabel: "public_ipv4", TargetHost: "198.51.100.99", Port: 8443, Protocol: "tcp", State: "open"},
	}

	// No previous scan -> no diffs
	if got := ComputeDiffs(prev, curr, 0, now); len(got) != 0 {
		t.Fatalf("expected 0 diffs when previousScanID=0, got %d", len(got))
	}

	diffs := ComputeDiffs(prev, curr, 42, now)
	if len(diffs) != 3 {
		t.Fatalf("expected 3 diffs (22 opened, 80 closed, 8443 opened), got %d: %+v", len(diffs), diffs)
	}

	if diffs[0].Port != 22 || diffs[0].ChangeType != "opened" || diffs[0].PreviousState != "closed" {
		t.Fatalf("unexpected diff[0]: %+v", diffs[0])
	}
	if diffs[1].Port != 80 || diffs[1].ChangeType != "closed" || diffs[1].PreviousState != "open" || diffs[1].CurrentState != "filtered" {
		t.Fatalf("unexpected diff[1]: %+v", diffs[1])
	}
	if diffs[2].Port != 8443 || diffs[2].ChangeType != "opened" || diffs[2].PreviousState != "unscanned" {
		t.Fatalf("unexpected diff[2]: %+v", diffs[2])
	}
}
