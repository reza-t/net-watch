package tracker

import (
	"testing"

	"github.com/netwatch/netwatch/internal/store"
)

func TestCategorizerClassifyAndDoHBypass(t *testing.T) {
	cat := NewCategorizer(DefaultRules())

	cases := []struct {
		domain      string
		wantCat     string
		wantDoH     bool
		wantMatched string
	}{
		{"pagead2.googlesyndication.com.", CategoryAds, false, "googlesyndication.com"},
		{"SUB.DOUBLECLICK.NET", CategoryAds, false, "doubleclick.net"},
		{"www.google-analytics.com", CategoryAnalytics, false, "google-analytics.com"},
		{"acr.samsungcloudsolution.com", CategorySmartTVTelemetry, false, "samsungcloudsolution.com"},
		{"connect.facebook.net", CategorySocialGraph, false, "connect.facebook.net"},
		{"dns.google", CategoryDNSBypassCanary, true, "dns.google"},
		{"mozilla.cloudflare-dns.com", CategoryDNSBypassCanary, true, "mozilla.cloudflare-dns.com"},
		{"use-application-dns.net", CategoryDNSBypassCanary, true, "use-application-dns.net"},
		{"example.org", CategoryUnclassified, false, ""},
	}

	for _, tc := range cases {
		got := cat.Classify(tc.domain)
		if got.Category != tc.wantCat || got.IsDoHBypass != tc.wantDoH || got.MatchedRule != tc.wantMatched {
			t.Errorf("Classify(%q) = %+v, want category=%q doh=%v rule=%q",
				tc.domain, got, tc.wantCat, tc.wantDoH, tc.wantMatched)
		}
	}
}

func TestCategorizerDisabledAndCustomRule(t *testing.T) {
	rules := []store.TrackerRule{
		{Pattern: "ads.example.com", MatchType: "exact", Category: CategoryAds, Enabled: false},
		{Pattern: "telemetry", MatchType: "contains", Category: CategoryAnalytics, Enabled: true},
	}
	cat := NewCategorizer(rules)

	if got := cat.Classify("ads.example.com"); got.Category != CategoryUnclassified {
		t.Fatalf("disabled rule should not match, got %+v", got)
	}
	if got := cat.Classify("tv-telemetry.vendor.local"); got.Category != CategoryAnalytics {
		t.Fatalf("contains rule should match analytics, got %+v", got)
	}
}
