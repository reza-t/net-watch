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
	Category       string `json:"category"` // "exposure", "lan", "fritzbox", "network", "dns_privacy", "pcap"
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
	HighRisks        []AnalysisInsight `json:"high_risks"`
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
	return BuildFullAnalysis(
		latestScan,
		trackerSummary,
		adguardConfigured,
		adguardConnected,
		externalConfigured,
		recentPCAPs,
		nil,
		nil,
	)
}

// BuildFullAnalysis evaluates public exposure, LAN device ports, FRITZ!Box port forwards, AdGuard DNS, and PCAPs.
func BuildFullAnalysis(
	latestScan *store.ExposureScanDetail,
	trackerSummary *store.TrackerSummary,
	adguardConfigured bool,
	adguardConnected bool,
	externalConfigured bool,
	recentPCAPs []store.PCAPInspection,
	latestLANAudit *store.LANAuditDetail,
	latestFritz *store.FritzBoxSnapshot,
) PostureAnalysis {
	analysis := PostureAnalysis{
		ExposureScore: 100,
		PrivacyScore:  100,
		ScannerEngine: "Built-in Go Fingerprinter",
		HighRisks:     make([]AnalysisInsight, 0),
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

	// 4. Analyze Latest Full LAN Device & Port Audit
	if latestLANAudit != nil {
		lanCrit := 0
		lanHigh := 0
		for _, host := range latestLANAudit.Hosts {
			hostLabel := firstNonEmpty(host.FritzName, firstNonEmpty(host.AdGuardLabel, firstNonEmpty(host.Hostname, host.IP)))
			for _, p := range host.Ports {
				if p.State != "open" {
					continue
				}
				switch p.RiskLevel {
				case "critical":
					lanCrit++
					analysis.RiskCounts.Critical++
					analysis.ExposureScore -= 10
					analysis.Insights = append(analysis.Insights, AnalysisInsight{
						Severity:       "critical",
						Category:       "lan",
						Title:          fmt.Sprintf("Critical service %s (:%d) open on LAN device %s (%s)", firstNonEmpty(p.ServiceName, "tcp"), p.Port, hostLabel, host.IP),
						Detail:         firstNonEmpty(p.RiskSummary, "High-impact administrative, database, or plaintext service reachable on the LAN."),
						Recommendation: "Restrict access to localhost/VPN, disable unused daemons (Telnet/SMB/Docker API/DB), or firewall to trusted management IPs.",
					})
				case "high":
					lanHigh++
					analysis.RiskCounts.High++
					analysis.ExposureScore -= 5
					analysis.Insights = append(analysis.Insights, AnalysisInsight{
						Severity:       "warning",
						Category:       "lan",
						Title:          fmt.Sprintf("High-risk port %s (:%d) open on LAN device %s (%s)", firstNonEmpty(p.ServiceName, "tcp"), p.Port, hostLabel, host.IP),
						Detail:         firstNonEmpty(p.RiskSummary, "Potentially risky plaintext or sensitive service active on LAN."),
						Recommendation: "Verify whether this service needs to listen on the LAN interface and switch to encrypted alternatives where possible.",
					})
				case "medium":
					analysis.RiskCounts.Medium++
				case "low":
					analysis.RiskCounts.Low++
				}
			}
		}

		if latestLANAudit.Audit.UnseenAdGuardCount > 0 {
			analysis.PrivacyScore -= 10
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "warning",
				Category:       "lan",
				Title:          fmt.Sprintf("%d LAN device(s) active on %s are unseen in AdGuard Home", latestLANAudit.Audit.UnseenAdGuardCount, latestLANAudit.Audit.CIDR),
				Detail:         "Devices active on your network had zero DNS queries recorded in AdGuard Home (possible hardcoded DNS, DoH, or idle IoT).",
				Recommendation: "Open LAN & FRITZ!Box to inspect which devices are missing from AdGuard Home and enforce FRITZ!Box DNS assignment.",
			})
		} else if lanCrit == 0 && lanHigh == 0 && latestLANAudit.Audit.HostCount > 0 {
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "good",
				Category:       "lan",
				Title:          fmt.Sprintf("LAN audit clean across %d active device(s)", latestLANAudit.Audit.HostCount),
				Detail:         fmt.Sprintf("Scanned %s (%d open ports total, 0 critical/high-risk LAN services).", latestLANAudit.Audit.CIDR, latestLANAudit.Audit.OpenPortCount),
				Recommendation: "Re-run LAN audit after adding new IoT, NAS, or smart-home devices.",
			})
		}
	}

	// 5. Analyze FRITZ!Box Port Forwarding & UPnP Pinholes
	if latestFritz != nil {
		enabledRules := 0
		enabledUPnP := 0
		for _, m := range latestFritz.PortMappings {
			if !m.Enabled {
				continue
			}
			enabledRules++
			if m.IsUPnP {
				enabledUPnP++
			}
		}
		if enabledUPnP > 0 {
			analysis.ExposureScore -= 15
			analysis.RiskCounts.High += enabledUPnP
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "critical",
				Category:       "fritzbox",
				Title:          fmt.Sprintf("%d automatic UPnP port pinhole(s) active on FRITZ!Box", enabledUPnP),
				Detail:         "LAN devices opened inbound router ports automatically via UPnP/PCP without manual review.",
				Recommendation: "Disable 'Allow independent port sharing' (UPnP) per device in FRITZ!Box → Internet → Permit Access.",
			})
		}
		if enabledRules > 0 {
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "warning",
				Category:       "fritzbox",
				Title:          fmt.Sprintf("%d enabled port-forwarding rule(s) on FRITZ!Box", enabledRules),
				Detail:         fmt.Sprintf("Router %s (%s) exposes forwarded internal ports to WAN IP %s.", firstNonEmpty(latestFritz.ModelName, "FRITZ!Box"), latestFritz.FirmwareVersion, firstNonEmpty(latestFritz.ExternalIPv4, "unknown")),
				Recommendation: "Review each rule in LAN & FRITZ!Box and prefer FRITZ!Box WireGuard VPN over direct port forwards.",
			})
		} else if latestFritz.Status == "ok" {
			analysis.Insights = append(analysis.Insights, AnalysisInsight{
				Severity:       "good",
				Category:       "fritzbox",
				Title:          "Zero active port-forwarding / UPnP rules on FRITZ!Box",
				Detail:         fmt.Sprintf("%s (FRITZ!OS %s) has no enabled inbound port shares.", firstNonEmpty(latestFritz.ModelName, "FRITZ!Box"), latestFritz.FirmwareVersion),
				Recommendation: "Keep automatic UPnP port sharing disabled.",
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

	for _, ins := range analysis.Insights {
		if ins.Severity == "critical" || ins.Severity == "warning" {
			analysis.HighRisks = append(analysis.HighRisks, ins)
		}
	}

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
