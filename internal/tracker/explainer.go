package tracker

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/netwatch/netwatch/internal/store"
)

// AdExplanationSection explains one ad-tracking mechanism paired with real observed domains.
type AdExplanationSection struct {
	Key            string   `json:"key"`
	Title          string   `json:"title"`
	PlainLanguage  string   `json:"plain_language"`
	MitigationTip  string   `json:"mitigation_tip"`
	ObservedCount  int      `json:"observed_count"`
	AllowedDomains []string `json:"allowed_domains"`
	BlockedDomains []string `json:"blocked_domains"`
}

// AdExplanation answers "Why am I seeing this ad?" using live AdGuard telemetry.
type AdExplanation struct {
	ClientIP   string                 `json:"client_ip"`
	Window     string                 `json:"window"`
	Summary    string                 `json:"summary"`
	TotalHits  int                    `json:"total_hits"`
	AllowedHit int                    `json:"allowed_hits"`
	BlockedHit int                    `json:"blocked_hits"`
	Sections   []AdExplanationSection `json:"sections"`
}

// BuildAdExplanation pairs plain-language tracking explanations with observed tracker domains.
func BuildAdExplanation(ctx context.Context, st *store.Store, clientIP, windowStr string) (*AdExplanation, error) {
	dur, label := ParseWindow(windowStr)
	since := time.Now().UTC().Add(-dur)

	events, err := st.QueryTrackerEvents(ctx, store.TrackerEventFilter{
		ClientIP: clientIP,
		Since:    since,
		Limit:    1000,
	})
	if err != nil {
		return nil, fmt.Errorf("query events for explainer: %w", err)
	}

	type bucket struct {
		allowed map[string]int
		blocked map[string]int
		total   int
	}
	buckets := map[string]*bucket{
		"household_ip":       {allowed: map[string]int{}, blocked: map[string]int{}},
		"cross_device_graph": {allowed: map[string]int{}, blocked: map[string]int{}},
		"micro_interactions": {allowed: map[string]int{}, blocked: map[string]int{}},
		"dns_bypass":         {allowed: map[string]int{}, blocked: map[string]int{}},
	}

	totalHits := 0
	allowedHits := 0
	blockedHits := 0

	for _, ev := range events {
		if ev.Category == CategoryUnclassified && !ev.IsDoHBypass {
			continue
		}
		totalHits++
		if ev.Blocked {
			blockedHits++
		} else {
			allowedHits++
		}

		var key string
		switch {
		case ev.IsDoHBypass || ev.Category == CategoryDNSBypassCanary:
			key = "dns_bypass"
		case ev.Category == CategorySocialGraph || ev.Category == CategorySmartTVTelemetry:
			key = "cross_device_graph"
		case ev.Category == CategoryAnalytics:
			key = "micro_interactions"
		default:
			key = "household_ip"
		}

		b := buckets[key]
		b.total++
		if ev.Blocked {
			b.blocked[ev.Domain]++
		} else {
			b.allowed[ev.Domain]++
		}
	}

	targetLabel := "your household network"
	if clientIP != "" {
		targetLabel = "device " + clientIP
	}

	summary := fmt.Sprintf(
		"In the last %s on %s, NetWatch observed %d tracker/telemetry DNS lookups (%d allowed, %d blocked by AdGuard Home).",
		label, targetLabel, totalHits, allowedHits, blockedHits,
	)
	if totalHits == 0 {
		summary = fmt.Sprintf(
			"No categorized tracker queries were recorded for %s in the last %s. Either AdGuard Home has not synced yet, or DNS traffic is bypassing local DNS.",
			targetLabel, label,
		)
	}

	sections := []AdExplanationSection{
		{
			Key:   "household_ip",
			Title: "Household IP Linking (Shared Public Address)",
			PlainLanguage: "Every device on your home Wi-Fi shares the same public IPv4 address (or IPv6 /56-/64 prefix). " +
				"When an ad network sees your Smart TV or phone request an ad beacon, it links that interest profile to your home IP — " +
				"so an ad for something searched on one device can show up later on another device in the same home.",
			MitigationTip:  "Block ad-network domains in AdGuard Home and disable personalized ads in TV/phone OS settings.",
			ObservedCount:  buckets["household_ip"].total,
			AllowedDomains: topMapKeys(buckets["household_ip"].allowed, 6),
			BlockedDomains: topMapKeys(buckets["household_ip"].blocked, 6),
		},
		{
			Key:   "cross_device_graph",
			Title: "Cross-Device Ad Graphs & Smart TV ACR",
			PlainLanguage: "Social pixels (Meta, TikTok, LinkedIn) and Smart TV Automated Content Recognition (ACR) SDKs continuously phone home " +
				"with viewing metadata, advertising IDs, and deterministic login hashes. Data brokers stitch those signals across your TV, laptop, and phone.",
			MitigationTip:  "Disable ACR / Viewing Information in your TV privacy menu and keep social-graph & smart-tv-telemetry domains blocked.",
			ObservedCount:  buckets["cross_device_graph"].total,
			AllowedDomains: topMapKeys(buckets["cross_device_graph"].allowed, 6),
			BlockedDomains: topMapKeys(buckets["cross_device_graph"].blocked, 6),
		},
		{
			Key:   "micro_interactions",
			Title: "Micro-Interactions & Behavioral Telemetry",
			PlainLanguage: "Analytics and attribution SDKs record subtle micro-interactions — scroll pauses, hover time, video completion, and app-open frequency — " +
				"even when you never click an ad. Those signals refine retargeting scores within seconds.",
			MitigationTip:  "Enable tracking protection in your browser and block third-party analytics/attribution hosts via AdGuard Home blocklists.",
			ObservedCount:  buckets["micro_interactions"].total,
			AllowedDomains: topMapKeys(buckets["micro_interactions"].allowed, 6),
			BlockedDomains: topMapKeys(buckets["micro_interactions"].blocked, 6),
		},
		{
			Key:   "dns_bypass",
			Title: "Encrypted DNS (DoH/DoT) & Canary Bypass",
			PlainLanguage: "Browsers, phones, and apps sometimes query DNS-over-HTTPS (DoH) bootstrap hosts (like dns.google or cloudflare-dns.com) " +
				"or hardcode port 53/853 so they can resolve ad trackers completely outside AdGuard Home's visibility.",
			MitigationTip:  "Block DoH bootstrap & canary domains in AdGuard Home and use the PCAP Check tab to spot hardcoded port 53/853 bypasses.",
			ObservedCount:  buckets["dns_bypass"].total,
			AllowedDomains: topMapKeys(buckets["dns_bypass"].allowed, 6),
			BlockedDomains: topMapKeys(buckets["dns_bypass"].blocked, 6),
		},
	}

	return &AdExplanation{
		ClientIP:   clientIP,
		Window:     label,
		Summary:    summary,
		TotalHits:  totalHits,
		AllowedHit: allowedHits,
		BlockedHit: blockedHits,
		Sections:   sections,
	}, nil
}

// ParseWindow converts UI window strings ("1h", "6h", "24h", "7d") into duration and canonical label.
func ParseWindow(raw string) (time.Duration, string) {
	switch raw {
	case "1h":
		return time.Hour, "1h"
	case "6h":
		return 6 * time.Hour, "6h"
	case "7d":
		return 7 * 24 * time.Hour, "7d"
	default:
		return 24 * time.Hour, "24h"
	}
}

func topMapKeys(m map[string]int, limit int) []string {
	type kv struct {
		k string
		v int
	}
	items := make([]kv, 0, len(m))
	for k, v := range m {
		items = append(items, kv{k: k, v: v})
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].v != items[j].v {
			return items[i].v > items[j].v
		}
		return items[i].k < items[j].k
	})
	if len(items) > limit {
		items = items[:limit]
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		out = append(out, item.k)
	}
	return out
}
