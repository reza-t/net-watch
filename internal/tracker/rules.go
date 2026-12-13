package tracker

import (
	"sort"
	"strings"
	"sync"

	"github.com/netwatch/netwatch/internal/store"
)

const (
	CategoryAds              = "ads"
	CategoryAnalytics        = "analytics"
	CategorySmartTVTelemetry = "smart-tv-telemetry"
	CategorySocialGraph      = "social-graph"
	CategoryDNSBypassCanary  = "dns-bypass-canary"
	CategoryUnclassified     = "unclassified"
)

// DefaultRules returns built-in domain classification and DoH bypass rules.
func DefaultRules() []store.TrackerRule {
	type def struct {
		pattern     string
		matchType   string
		category    string
		isDoHBypass bool
		desc        string
	}
	defs := []def{
		// Ads
		{"doubleclick.net", "suffix", CategoryAds, false, "Google DoubleClick ad serving"},
		{"googlesyndication.com", "suffix", CategoryAds, false, "Google AdSense / AdMob syndication"},
		{"adservice.google.com", "suffix", CategoryAds, false, "Google Ads conversion & ad delivery"},
		{"adnxs.com", "suffix", CategoryAds, false, "Xandr / AppNexus programmatic advertising"},
		{"criteo.com", "suffix", CategoryAds, false, "Criteo retargeting network"},
		{"taboola.com", "suffix", CategoryAds, false, "Taboola native advertising"},
		{"outbrain.com", "suffix", CategoryAds, false, "Outbrain recommendation ads"},
		{"amazon-adsystem.com", "suffix", CategoryAds, false, "Amazon Advertising SDK & ad delivery"},
		{"rubiconproject.com", "suffix", CategoryAds, false, "Magnite / Rubicon programmatic ads"},
		{"pubmatic.com", "suffix", CategoryAds, false, "PubMatic programmatic ad exchange"},
		{"openx.net", "suffix", CategoryAds, false, "OpenX programmatic ad exchange"},
		{"applovin.com", "suffix", CategoryAds, false, "AppLovin mobile app ad network"},
		{"unityads.unity3d.com", "suffix", CategoryAds, false, "Unity Ads mobile SDK"},
		{"vungle.com", "suffix", CategoryAds, false, "Liftoff / Vungle mobile video ads"},
		{"ads.yahoo.com", "suffix", CategoryAds, false, "Yahoo advertising"},

		// Analytics & micro-interaction telemetry
		{"google-analytics.com", "suffix", CategoryAnalytics, false, "Google Analytics behavioral measurement"},
		{"googletagmanager.com", "suffix", CategoryAnalytics, false, "Google Tag Manager telemetry loader"},
		{"segment.io", "suffix", CategoryAnalytics, false, "Segment customer event pipeline"},
		{"segment.com", "suffix", CategoryAnalytics, false, "Segment behavioral event ingestion"},
		{"mixpanel.com", "suffix", CategoryAnalytics, false, "Mixpanel event & funnel tracking"},
		{"amplitude.com", "suffix", CategoryAnalytics, false, "Amplitude user interaction telemetry"},
		{"hotjar.com", "suffix", CategoryAnalytics, false, "Hotjar session replay & heatmap tracking"},
		{"appsflyer.com", "suffix", CategoryAnalytics, false, "AppsFlyer mobile attribution & cross-app linking"},
		{"adjust.com", "suffix", CategoryAnalytics, false, "Adjust mobile attribution SDK"},
		{"branch.io", "suffix", CategoryAnalytics, false, "Branch deep-link & cross-device attribution"},
		{"braze.com", "suffix", CategoryAnalytics, false, "Braze user engagement & push telemetry"},
		{"scorecardresearch.com", "suffix", CategoryAnalytics, false, "Comscore cross-site audience measurement"},
		{"quantserve.com", "suffix", CategoryAnalytics, false, "Quantcast audience measurement"},
		{"chartbeat.com", "suffix", CategoryAnalytics, false, "Chartbeat engagement analytics"},
		{"fullstory.com", "suffix", CategoryAnalytics, false, "FullStory UI interaction capture"},
		{"sentry.io", "suffix", CategoryAnalytics, false, "Sentry client crash & performance telemetry"},

		// Smart TV, streaming & IoT telemetry
		{"samsungcloudsolution.com", "suffix", CategorySmartTVTelemetry, false, "Samsung Smart TV telemetry & ACR"},
		{"samsungcloudsolution.net", "suffix", CategorySmartTVTelemetry, false, "Samsung Smart TV cloud telemetry"},
		{"samsungacr.com", "suffix", CategorySmartTVTelemetry, false, "Samsung Automated Content Recognition"},
		{"lgsmartad.com", "suffix", CategorySmartTVTelemetry, false, "LG webOS Smart TV advertising & ACR"},
		{"lgtvsdp.com", "suffix", CategorySmartTVTelemetry, false, "LG Smart TV service data platform"},
		{"ngfts.lge.com", "suffix", CategorySmartTVTelemetry, false, "LG Smart TV telemetry endpoint"},
		{"logs.roku.com", "suffix", CategorySmartTVTelemetry, false, "Roku viewing & device telemetry logs"},
		{"display.ravm.tv", "suffix", CategorySmartTVTelemetry, false, "Roku / Smart TV ad measurement"},
		{"acr.vizio.com", "suffix", CategorySmartTVTelemetry, false, "Vizio Inscape viewing telemetry"},
		{"device-metrics-us.amazon.com", "suffix", CategorySmartTVTelemetry, false, "Amazon Fire TV / Echo device telemetry"},
		{"device-metrics-us-2.amazon.com", "suffix", CategorySmartTVTelemetry, false, "Amazon Fire TV / Echo device telemetry"},
		{"fls-na.amazon.com", "suffix", CategorySmartTVTelemetry, false, "Amazon Fire / shopping telemetry beacons"},
		{"data.mistat.xiaomi.com", "suffix", CategorySmartTVTelemetry, false, "Xiaomi IoT / MIUI telemetry"},
		{"tracking.miui.com", "suffix", CategorySmartTVTelemetry, false, "Xiaomi MIUI behavioral tracking"},
		{"telemetry.api.playstation.com", "suffix", CategorySmartTVTelemetry, false, "PlayStation console telemetry"},
		{"metrics.icloud.com", "suffix", CategorySmartTVTelemetry, false, "Apple device diagnostic & usage metrics"},

		// Social graphs & cross-device pixels
		{"connect.facebook.net", "suffix", CategorySocialGraph, false, "Meta Pixel & Facebook SDK"},
		{"graph.facebook.com", "suffix", CategorySocialGraph, false, "Meta Graph API / app event telemetry"},
		{"pixel.facebook.com", "suffix", CategorySocialGraph, false, "Meta conversion pixel"},
		{"an.facebook.com", "suffix", CategorySocialGraph, false, "Meta Audience Network"},
		{"analytics.tiktok.com", "suffix", CategorySocialGraph, false, "TikTok pixel & event analytics"},
		{"log-va.tiktokv.com", "suffix", CategorySocialGraph, false, "TikTok app telemetry"},
		{"ads.tiktok.com", "suffix", CategorySocialGraph, false, "TikTok ad attribution"},
		{"ads-twitter.com", "suffix", CategorySocialGraph, false, "X / Twitter ad pixel"},
		{"analytics.twitter.com", "suffix", CategorySocialGraph, false, "X / Twitter analytics"},
		{"px.ads.linkedin.com", "suffix", CategorySocialGraph, false, "LinkedIn Insight Tag"},
		{"snap.licdn.com", "suffix", CategorySocialGraph, false, "LinkedIn Insight loader"},
		{"tr.snapchat.com", "suffix", CategorySocialGraph, false, "Snapchat conversion pixel"},
		{"ct.pinterest.com", "suffix", CategorySocialGraph, false, "Pinterest conversion tag"},
		{"events.reddit.com", "suffix", CategorySocialGraph, false, "Reddit conversion & pixel events"},
		{"alb.reddit.com", "suffix", CategorySocialGraph, false, "Reddit ad attribution"},

		// DNS bypass canary & DoH bootstrap endpoints
		{"use-application-dns.net", "exact", CategoryDNSBypassCanary, true, "Mozilla Firefox DoH canary domain"},
		{"mask.icloud.com", "exact", CategoryDNSBypassCanary, true, "Apple iCloud Private Relay canary domain"},
		{"mask-h2.icloud.com", "exact", CategoryDNSBypassCanary, true, "Apple iCloud Private Relay HTTP/2 canary domain"},
		{"dns.google", "suffix", CategoryDNSBypassCanary, true, "Google Public DoH/DoT bootstrap domain"},
		{"dns.google.com", "suffix", CategoryDNSBypassCanary, true, "Google Public DoH legacy bootstrap domain"},
		{"cloudflare-dns.com", "suffix", CategoryDNSBypassCanary, true, "Cloudflare 1.1.1.1 DoH bootstrap domain"},
		{"mozilla.cloudflare-dns.com", "suffix", CategoryDNSBypassCanary, true, "Firefox Cloudflare DoH endpoint"},
		{"one.one.one.one", "exact", CategoryDNSBypassCanary, true, "Cloudflare 1.1.1.1 DoH/DoT hostname"},
		{"dns.quad9.net", "suffix", CategoryDNSBypassCanary, true, "Quad9 DoH/DoT bootstrap domain"},
		{"doh.opendns.com", "suffix", CategoryDNSBypassCanary, true, "Cisco OpenDNS DoH bootstrap domain"},
		{"dns.nextdns.io", "suffix", CategoryDNSBypassCanary, true, "NextDNS encrypted DNS bootstrap domain"},
		{"dns.adguard.com", "suffix", CategoryDNSBypassCanary, true, "Public AdGuard DoH endpoint (bypasses local instance)"},
		{"dns.adguard-dns.com", "suffix", CategoryDNSBypassCanary, true, "Public AdGuard DoH endpoint (bypasses local instance)"},
		{"doh.cleanbrowsing.org", "suffix", CategoryDNSBypassCanary, true, "CleanBrowsing DoH bootstrap domain"},
		{"dns.controld.com", "suffix", CategoryDNSBypassCanary, true, "Control D encrypted DNS bootstrap domain"},
		{"dns.alidns.com", "suffix", CategoryDNSBypassCanary, true, "Alibaba public DoH bootstrap domain"},
		{"doh.pub", "suffix", CategoryDNSBypassCanary, true, "DNSPod public DoH bootstrap domain"},
	}

	rules := make([]store.TrackerRule, 0, len(defs))
	for _, d := range defs {
		rules = append(rules, store.TrackerRule{
			Pattern:     d.pattern,
			MatchType:   d.matchType,
			Category:    d.category,
			IsDoHBypass: d.isDoHBypass,
			Description: d.desc,
			Enabled:     true,
			Builtin:     true,
		})
	}
	return rules
}

// Categorizer matches domains against enabled tracker & DoH bypass rules.
type Categorizer struct {
	mu    sync.RWMutex
	rules []store.TrackerRule
}

// NewCategorizer builds a thread-safe Categorizer ordered by match specificity.
func NewCategorizer(rules []store.TrackerRule) *Categorizer {
	c := &Categorizer{}
	c.SetRules(rules)
	return c
}

// SetRules replaces the active rule set with deterministic precedence ordering.
func (c *Categorizer) SetRules(rules []store.TrackerRule) {
	sorted := make([]store.TrackerRule, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		r.Pattern = normalizeDomain(r.Pattern)
		if r.Pattern == "" {
			continue
		}
		sorted = append(sorted, r)
	}

	sort.SliceStable(sorted, func(i, j int) bool {
		// Prioritize DoH bypass / canary rules first so DNS bypasses are always surfaced.
		if sorted[i].IsDoHBypass != sorted[j].IsDoHBypass {
			return sorted[i].IsDoHBypass
		}
		pi := matchTypePriority(sorted[i].MatchType)
		pj := matchTypePriority(sorted[j].MatchType)
		if pi != pj {
			return pi < pj
		}
		// Longer pattern wins (e.g., mozilla.cloudflare-dns.com before cloudflare-dns.com).
		if len(sorted[i].Pattern) != len(sorted[j].Pattern) {
			return len(sorted[i].Pattern) > len(sorted[j].Pattern)
		}
		return sorted[i].Pattern < sorted[j].Pattern
	})

	c.mu.Lock()
	c.rules = sorted
	c.mu.Unlock()
}

// Classify categorizes a domain name.
func (c *Categorizer) Classify(domain string) store.RuleMatchResult {
	norm := normalizeDomain(domain)
	if norm == "" {
		return store.RuleMatchResult{Category: CategoryUnclassified}
	}

	c.mu.RLock()
	rules := c.rules
	c.mu.RUnlock()

	for _, r := range rules {
		if matchesRule(norm, r) {
			return store.RuleMatchResult{
				Category:    r.Category,
				IsDoHBypass: r.IsDoHBypass || r.Category == CategoryDNSBypassCanary,
				MatchedRule: r.Pattern,
			}
		}
	}

	return store.RuleMatchResult{Category: CategoryUnclassified}
}

func matchesRule(domain string, r store.TrackerRule) bool {
	switch r.MatchType {
	case "exact":
		return domain == r.Pattern
	case "contains":
		return strings.Contains(domain, r.Pattern)
	default: // "suffix"
		return domain == r.Pattern || strings.HasSuffix(domain, "."+r.Pattern)
	}
}

func matchTypePriority(mt string) int {
	switch mt {
	case "exact":
		return 0
	case "suffix":
		return 1
	case "contains":
		return 2
	default:
		return 3
	}
}

func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	return strings.TrimSuffix(d, ".")
}
