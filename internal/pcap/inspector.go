package pcap

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/netwatch/netwatch/internal/store"
	"github.com/netwatch/netwatch/internal/tracker"
)

// Inspector analyzes uploaded packet captures against AdGuard query logs and DoH rules.
type Inspector struct {
	store       *store.Store
	categorizer *tracker.Categorizer
	logger      *slog.Logger
}

// NewInspector creates a PCAP Inspector.
func NewInspector(st *store.Store, cat *tracker.Categorizer, logger *slog.Logger) *Inspector {
	if logger == nil {
		logger = slog.Default()
	}
	return &Inspector{
		store:       st,
		categorizer: cat,
		logger:      logger,
	}
}

type flowKey struct {
	SrcIP       string
	DstIP       string
	DstPort     int
	Protocol    string
	Hostname    string
	FindingType string
}

// Inspect parses capture bytes in-memory, cross-references AdGuard DNS history, and persists only metadata.
func (ins *Inspector) Inspect(ctx context.Context, filename string, data []byte, localDNSIPs map[string]bool) (*store.PCAPInspectionDetail, error) {
	start := time.Now()
	parsed, err := ParseCapture(data)
	if err != nil {
		return nil, err
	}

	agg := make(map[flowKey]*store.PCAPFinding)
	domainsToLookup := make([]string, 0)
	seenDomain := make(map[string]bool)

	for _, obs := range parsed.Observations {
		fType := obs.FindingType
		if fType == "tls_sni" && obs.Hostname != "" && ins.categorizer != nil {
			cls := ins.categorizer.Classify(obs.Hostname)
			if cls.IsDoHBypass {
				fType = "doh_sni"
			}
		}

		key := flowKey{
			SrcIP:       obs.SrcIP,
			DstIP:       obs.DstIP,
			DstPort:     obs.DstPort,
			Protocol:    obs.Protocol,
			Hostname:    obs.Hostname,
			FindingType: fType,
		}
		existing, ok := agg[key]
		if !ok {
			agg[key] = &store.PCAPFinding{
				SrcIP:       obs.SrcIP,
				DstIP:       obs.DstIP,
				DstPort:     obs.DstPort,
				Protocol:    obs.Protocol,
				Hostname:    obs.Hostname,
				FindingType: fType,
				PacketCount: 1,
				FirstSeen:   obs.Timestamp,
				LastSeen:    obs.Timestamp,
			}
			if obs.Hostname != "" && !seenDomain[obs.Hostname] {
				seenDomain[obs.Hostname] = true
				domainsToLookup = append(domainsToLookup, obs.Hostname)
			}
		} else {
			existing.PacketCount++
			if !obs.Timestamp.IsZero() {
				if existing.FirstSeen.IsZero() || obs.Timestamp.Before(existing.FirstSeen) {
					existing.FirstSeen = obs.Timestamp
				}
				if existing.LastSeen.IsZero() || obs.Timestamp.After(existing.LastSeen) {
					existing.LastSeen = obs.Timestamp
				}
			}
		}
	}

	hasAdGuardHistory, err := ins.store.HasAnyTrackerEvents(ctx)
	if err != nil {
		return nil, fmt.Errorf("check AdGuard history: %w", err)
	}

	var from, to time.Time
	if !parsed.CaptureStart.IsZero() && !parsed.CaptureEnd.IsZero() {
		from = parsed.CaptureStart.Add(-2 * time.Hour)
		to = parsed.CaptureEnd.Add(1 * time.Hour)
	}
	seenInAdGuard, err := ins.store.LookupDomainsInAdGuard(ctx, domainsToLookup, from, to)
	if err != nil {
		return nil, fmt.Errorf("cross-reference AdGuard domains: %w", err)
	}

	warnings := append([]string(nil), parsed.Warnings...)
	if !hasAdGuardHistory {
		warnings = append(warnings, "No AdGuard Home DNS logs stored yet; TLS SNI entries cannot be cross-referenced against local DNS history.")
	}

	findings := make([]store.PCAPFinding, 0, len(agg))
	bypassCount := 0
	for _, f := range agg {
		if f.Hostname != "" {
			f.SeenInAdGuard = seenInAdGuard[f.Hostname]
		}

		isLocalDNS := localDNSIPs[f.DstIP]
		switch f.FindingType {
		case "hardcoded_dns":
			if !isLocalDNS {
				f.BypassSuspected = true
				f.BypassReason = fmt.Sprintf("Plaintext DNS (port 53) sent directly to external/non-AdGuard resolver %s.", f.DstIP)
			}
		case "dot_853":
			if !isLocalDNS {
				f.BypassSuspected = true
				f.BypassReason = fmt.Sprintf("Encrypted DNS-over-TLS (port 853) sent directly to %s, bypassing AdGuard Home.", f.DstIP)
			}
		case "doh_sni":
			f.BypassSuspected = true
			f.BypassReason = fmt.Sprintf("TLS SNI %q matches a known DNS-over-HTTPS (DoH) bootstrap resolver.", f.Hostname)
		case "tls_sni":
			if hasAdGuardHistory && f.Hostname != "" && !f.SeenInAdGuard {
				f.BypassSuspected = true
				f.BypassReason = fmt.Sprintf("TLS SNI %q did not appear in AdGuard Home DNS logs around this capture window (possible DoH, cached/hardcoded IP, or alternate resolver).", f.Hostname)
			}
		}

		if f.BypassSuspected {
			bypassCount++
		}
		findings = append(findings, *f)
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].BypassSuspected != findings[j].BypassSuspected {
			return findings[i].BypassSuspected
		}
		if findings[i].PacketCount != findings[j].PacketCount {
			return findings[i].PacketCount > findings[j].PacketCount
		}
		if findings[i].Hostname != findings[j].Hostname {
			return findings[i].Hostname < findings[j].Hostname
		}
		return findings[i].DstIP < findings[j].DstIP
	})

	insp := store.PCAPInspection{
		Filename:      filename,
		FileFormat:    parsed.Format,
		FileSizeBytes: int64(len(data)),
		UploadedAt:    time.Now().UTC(),
		PacketCount:   parsed.PacketCount,
		CaptureStart:  parsed.CaptureStart,
		CaptureEnd:    parsed.CaptureEnd,
		BypassCount:   bypassCount,
		TotalFindings: len(findings),
		Warnings:      warnings,
	}

	if _, err := ins.store.SavePCAPInspection(ctx, &insp, findings); err != nil {
		return nil, fmt.Errorf("persist pcap inspection: %w", err)
	}

	ins.logger.Info("pcap capture inspected",
		"component", "pcap",
		"operation", "inspect",
		"inspection_id", insp.ID,
		"filename", filename,
		"format", parsed.Format,
		"packet_count", parsed.PacketCount,
		"total_findings", len(findings),
		"bypass_count", bypassCount,
		"duration_ms", time.Since(start).Milliseconds(),
	)

	return &store.PCAPInspectionDetail{
		Inspection: insp,
		Findings:   findings,
	}, nil
}

// ExtractHostIP extracts a literal IP host from a URL (such as ADGUARD_URL) if present.
func ExtractHostIP(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return ""
	}
	return u.Hostname()
}
