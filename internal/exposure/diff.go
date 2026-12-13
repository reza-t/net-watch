package exposure

import (
	"sort"
	"time"

	"github.com/netwatch/netwatch/internal/store"
)

type findingKey struct {
	TargetLabel string
	Port        int
	Protocol    string
}

// ComputeDiffs compares current port findings against a previous scan snapshot.
// Diffs are keyed by (TargetLabel, Port, Protocol) so dynamic ISP IP rotation on
// public_ipv4/public_ipv6 does not emit spurious diffs, and only ports present in
// currentFindings can transition to "closed".
func ComputeDiffs(previousFindings, currentFindings []store.PortFinding, previousScanID int64, now time.Time) []store.ExposureDiff {
	if previousScanID <= 0 || len(previousFindings) == 0 {
		return nil
	}

	prevMap := make(map[findingKey]store.PortFinding, len(previousFindings))
	for _, pf := range previousFindings {
		proto := pf.Protocol
		if proto == "" {
			proto = "tcp"
		}
		prevMap[findingKey{TargetLabel: pf.TargetLabel, Port: pf.Port, Protocol: proto}] = pf
	}

	diffs := make([]store.ExposureDiff, 0)
	for _, cf := range currentFindings {
		proto := cf.Protocol
		if proto == "" {
			proto = "tcp"
		}
		key := findingKey{TargetLabel: cf.TargetLabel, Port: cf.Port, Protocol: proto}
		prev, existed := prevMap[key]

		if cf.State == "open" {
			if !existed || prev.State != "open" {
				prevState := "unscanned"
				if existed {
					prevState = prev.State
				}
				diffs = append(diffs, store.ExposureDiff{
					PreviousScanID: previousScanID,
					TargetLabel:    cf.TargetLabel,
					TargetHost:     cf.TargetHost,
					Port:           cf.Port,
					Protocol:       proto,
					ChangeType:     "opened",
					PreviousState:  prevState,
					CurrentState:   cf.State,
					CreatedAt:      now,
				})
			}
			continue
		}

		if existed && prev.State == "open" {
			diffs = append(diffs, store.ExposureDiff{
				PreviousScanID: previousScanID,
				TargetLabel:    cf.TargetLabel,
				TargetHost:     cf.TargetHost,
				Port:           cf.Port,
				Protocol:       proto,
				ChangeType:     "closed",
				PreviousState:  prev.State,
				CurrentState:   cf.State,
				CreatedAt:      now,
			})
		}
	}

	sort.Slice(diffs, func(i, j int) bool {
		if diffs[i].TargetLabel != diffs[j].TargetLabel {
			return diffs[i].TargetLabel < diffs[j].TargetLabel
		}
		if diffs[i].Port != diffs[j].Port {
			return diffs[i].Port < diffs[j].Port
		}
		return diffs[i].Protocol < diffs[j].Protocol
	})

	return diffs
}
