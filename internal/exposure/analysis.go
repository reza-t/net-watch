package exposure

import (
	"fmt"
	"sort"
	"strings"

	"github.com/netwatch/netwatch/internal/store"
)

// PortDistribution counts port states across the latest scan.
type PortDistribution struct {
	Open     int `json:"open"`
	Closed   int `json:"closed"`
	Filtered int `json:"filtered"`
	Error    int `json:"error"`
}

// RiskCounts summarizes open-port risk severities.
type RiskCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
}

// AnalysisInsight is a prioritized, human-readable finding and recommendation.
type AnalysisInsight struct {
	Severity       string `json:"severity"` // "critical", "warning", "info", "good"
	Category       string `json:"category"` // "exposure", "network", "dns_privacy", "pcap"
	Title          string `json:"title"`
	Detail         string `json:"detail"`
	Recommendation string `json:"recommendation"`
}

// PostureAnalysis summarizes overall home exposure, privacy posture, and actionable insights.
type PostureAnalysis struct {
	Score            int               `json:"score"`
	Grade            string            `json:"grade"`
	ExposureScore    int               `json:"exposure_score"`
	PrivacyScore     int               `json:"privacy_score"`
	ScannerEngine    string            `json:"scanner_engine"`
	PortDistribution PortDistribution  `json:"port_distribution"`
	RiskCounts       RiskCounts        `json:"risk_counts"`
	Insights         []AnalysisInsight `json:"insights"`
}

// BuildAnalysis evaluates the latest scan, tracker summary, AdGuard health, and PCAP findings.
func BuildAnalysis(
	latestScan *store.ExposureScanDetail,
	trackerSummary *store.TrackerSummary,
	adguardConfigured bool,
	adguardConnected bool,
	externalConfigured bool,
	recentPCAPs []store.PCAPInspection,
) PostureAnalysis {
	analysis := PostureAnalysis{
		ExposureScore: 100,
		PrivacyScore:  100,
		ScannerEngine: "Built-in Go Fingerprinter",
		Insights:      make([]AnalysisInsight, 0),
	}
	if externalConfigured {
		analysis.ScannerEngine = "External / Nmap API"
	}

	// 1. Analyze Exposure Scan
	if latestScan == nil {
		analysis.ExposureScore = 70
		analysis.Insights = append(analysis.Insights, AnalysisInsight{
			Severity:       "info",
			Category:       "exposure",
			Title:          "No exposure scan recorded yet",
			Detail:         "NetWatch has not completed a port audit snapshot yet.",
			Recommendation: "Run an exposure audit from the Exposure tab to check your public IP and router ports.",
		})
	} else {
		scan := latestScan.Scan
		if scan.Perspective == PerspectiveExternalRunner {
			analysis.ScannerEngine = "External / Nmap API (" + scan.RunnerLabel + ")"
		}

		var closedPublicPorts []int
		var filteredPublicCount int
		var openPublicCount int

		for _, f := range latestScan.Findings {
			switch f.State {
			case "open":
				analysis.PortDistribution.Open++
				if f.TargetLabel == "public_ipv4" || f.TargetLabel == "public_ipv6" {
					openPublicCount++
				}
				switch f.RiskLevel {
				case "critical":
					analysis.RiskCounts.Critical++
					analysis.ExposureScore -= 30
				case "high":
					analysis.RiskCounts.High++
					analysis.ExposureScore -= 20
				case "medium":
					analysis.RiskCounts.Medium++
					analysis.ExposureScore -= 10
				case "low":
					analysis.RiskCounts.Low++
					analysis.ExposureScore -= 3
				}

				if strings.Contains(f.TLSInfo, "EXPIRED") {
					analysis.ExposureScore -= 10
					analysis.Insights = append(analysis.Insights, AnalysisInsight{
						Severity:       "warning",
						Category:       "exposure",
						Title:          fmt.Sprintf("Expired TLS certificate on %s port %d", f.TargetLabel, f.Port),
						Detail:         f.TLSInfo,
						Recommendation: "Renew the TLS certificate or close external access to this port.",
					})
				}

				sev := "warning"
				if f.RiskLevel == "critical" || f.RiskLevel == "high" {
					sev = "critical"
				}
				svcLabel := f.ServiceName
				if svcLabel == "" {
					svcLabel = fmt.Sprintf("tcp/%d", f.Port)
				}
				if f.ServiceVersion != "" {
					svcLabel += " (" + f.ServiceVersion + ")"
				}
				analysis.Insights = append(analysis.Insights, AnalysisInsight{
					Severity:       sev,
					Category:       "exposure",
					Title:          fmt.Sprintf("Open %s on %s (%s:%d)", svcLabel, f.TargetLabel, f.TargetHost, f.Port),
					Detail:         firstNonEmpty(f.RiskSummary, f.Note),
					Recommendation: "Confirm this port-forwarding rule is intentional; prefer WireGuard/VPN over exposing admin services directly.",
				})

			case "closed":
				analysis.PortDistribution.Closed++
				if f.TargetLabel == "public_ipv4" || f.TargetLabel == "public_ipv6" {
					closedPublicPorts = append(closedPublicPorts, f.Port)
				}
			case "filtered":
				analysis.PortDistribution.Filtered++
				if f.TargetLabel == "public_ipv4" || f.TargetLabel == "public_ipv6" {
					filteredPublicCount++
				}
			default:
				analysis.PortDistribution.Error++
			}
		}

		// Detect mixed closed (active RST) vs filtered (silent drop) on public IP
		if len(closedPublicPorts) > 0 && filteredPublicCount > 0 {
			sort.Ints(closedPublicPorts)
			analysis.ExposureScore -= 5
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity: "warning",
				Category: "exposure",
				Title:    fmt.Sprintf("Public port(s) %v actively reset (closed) while %d other(s) drop silently", closedPublicPorts, filteredPublicCount),
				Detail:   "Unlike silently filtered ports, an active TCP RST reveals a responding firewall rule, NAT mapping, UPnP port mapping, or ISP/router service (e.g. port 5000 UPnP).",
				Recommendation: "Check your router's Port Forwarding and UPnP/PCP settings and verify from outside the LAN using the Docker Nmap API runner.",
			})
		} else if openPublicCount == 0 && len(latestScan.Findings) > 0 {
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "good",
				Category:       "exposure",
				Title:          "Zero open public TCP ports detected",
				Detail:         fmt.Sprintf("All %d probed public/gateway ports were filtered or closed.", len(latestScan.Findings)),
				Recommendation: "Keep automatic UPnP port forwarding disabled on your router and re-check periodically for diffs.",
			})
		}

		if scan.Perspective == PerspectiveLANInternal {
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "info",
				Category:       "network",
				Title:          "Checks ran from LAN-internal perspective",
				Detail:         "Testing your public IP from inside your home network can be affected by router NAT hairpinning or ISP CGNAT.",
				Recommendation: "Enable the Docker Nmap API runner (`docker compose --profile nmap up -d`) on an external host or VPS for outside-in verification.",
			})
		}

		if scan.IPv4Status == "cgnat_or_private" {
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "info",
				Category:       "network",
				Title:          "DS-Lite / CGNAT detected on IPv4",
				Detail:         scan.IPv4Note,
				Recommendation: "Direct IPv4 port forwarding is blocked by ISP CGNAT; audit IPv6 firewall rules carefully since IPv6 devices are globally routable.",
			})
		} else if scan.IPv6Status == "unavailable" && scan.IPv4Status == "ok" {
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "info",
				Category:       "network",
				Title:          "IPv6 internet connectivity unavailable on this host",
				Detail:         "Only public IPv4 was reachable during this scan; IPv6 exposure could not be verified from this host.",
				Recommendation: "If your ISP assigns a public IPv6 prefix to your router/LAN, run NetWatch or the Nmap runner on a dual-stack host.",
			})
		}
	}

	// 2. Analyze Tracker / AdGuard Privacy Posture
	if !adguardConfigured {
		analysis.PrivacyScore = 60
		analysis.Insights = append(analysis.Insights, AnalysisInsight{
			Severity:       "warning",
			Category:       "dns_privacy",
			Title:          "AdGuard Home integration not configured",
			Detail:         "ADGUARD_URL is unset, so NetWatch cannot audit LAN device trackers or detect DoH canary lookups.",
			Recommendation: "Set ADGUARD_URL (and credentials if enabled) in .env or config.yaml to connect your existing AdGuard Home instance.",
		})
	} else if !adguardConnected {
		analysis.PrivacyScore = 65
		analysis.Insights = append(analysis.Insights, AnalysisInsight{
			Severity:       "warning",
			Category:       "dns_privacy",
			Title:          "AdGuard Home is currently unreachable",
			Detail:         "NetWatch could not complete the latest query log poll from your AdGuard Home instance.",
			Recommendation: "Check ADGUARD_URL, firewall rules, and ADGUARD_USERNAME/ADGUARD_PASSWORD.",
		})
	} else if trackerSummary != nil {
		if trackerSummary.DoHBypassCount > 0 {
			analysis.PrivacyScore -= 20
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "critical",
				Category:       "dns_privacy",
				Title:          fmt.Sprintf("%d DoH / DNS-bypass domain lookup(s) detected in 24h", trackerSummary.DoHBypassCount),
				Detail:         "One or more LAN devices queried encrypted DNS bootstrap or canary domains (e.g., dns.google, cloudflare-dns.com, use-application-dns.net).",
				Recommendation: "Filter these domains in AdGuard Home and inspect the Trackers & Devices tab to identify which device initiated them.",
			})
		}
		if trackerSummary.TotalQueries > 0 {
			if trackerSummary.BlockRatio < 0.05 {
				analysis.PrivacyScore -= 10
				analysis.Insights = append(analysis.Insights, AnalysisInsight{
					Severity:       "info",
					Category:       "dns_privacy",
					Title:          fmt.Sprintf("Low DNS block ratio (%.1f%% across %d queries)", trackerSummary.BlockRatio*100, trackerSummary.TotalQueries),
					Detail:         "AdGuard Home is blocking very few queries compared to typical tracker-filtering blocklists.",
					Recommendation: "Verify AdGuard Home DNS blocklists are enabled and LAN DHCP points clients to AdGuard Home.",
				})
			} else {
				analysis.Insights = append(analysis.Insights, AnalysisInsight{
					Severity:       "good",
					Category:       "dns_privacy",
					Title:          fmt.Sprintf("AdGuard Home actively filtering (%.1f%% blocked in 24h)", trackerSummary.BlockRatio*100),
					Detail:         fmt.Sprintf("%d of %d DNS queries across %d LAN device(s) were blocked.", trackerSummary.BlockedQueries, trackerSummary.TotalQueries, trackerSummary.UniqueClients),
					Recommendation: "Review allowed tracker categories periodically and keep DoH canary domains blocked.",
				})
			}
		}
	}

	// 3. Analyze Recent PCAP Bypass Findings
	if len(recentPCAPs) > 0 {
		latestPCAP := recentPCAPs[0]
		if latestPCAP.BypassCount > 0 {
			analysis.PrivacyScore -= 15
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "critical",
				Category:       "pcap",
				Title:          fmt.Sprintf("%d suspected DNS bypass(es) in latest PCAP (%s)", latestPCAP.BypassCount, latestPCAP.Filename),
				Detail:         "Packet metadata showed hardcoded port 53/853, DoH SNI, or TLS SNI destinations absent from AdGuard Home logs.",
				Recommendation: "Open PCAP Check to inspect the bypassing source device IPs and block port 853/external DNS at your router.",
			})
		}
	}

	analysis.ExposureScore = clampScore(analysis.ExposureScore)
	analysis.PrivacyScore = clampScore(analysis.PrivacyScore)
	analysis.Score = clampScore((analysis.ExposureScore*6 + analysis.PrivacyScore*4) / 10)
	analysis.Grade = scoreToGrade(analysis.Score)

	severityRank := map[string]int{"critical": 0, "warning": 1, "info": 2, "good": 3}
	sort.SliceStable(analysis.Insights, func(i, j int) bool {
		return severityRank[analysis.Insights[i].Severity] < severityRank[analysis.Insights[j].Severity]
	})

	return analysis
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func scoreToGrade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 70:
		return "C"
	case score >= 55:
		return "D"
	default:
		return "F"
	}
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
