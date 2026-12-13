package exposure

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/netwatch/netwatch/internal/store"
)

func TestFingerprintOpenPort_SSH_HTTP_TLS(t *testing.T) {
	ctx := context.Background()

	// 1. Mock SSH banner listener
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n"))
			_ = c.Close()
		}
	}()
	sshPort := ln.Addr().(*net.TCPAddr).Port
	fpSSH := FingerprintOpenPort(ctx, "127.0.0.1", sshPort, time.Second)
	if !strings.Contains(fpSSH.Banner, "OpenSSH_9.6p1") {
		t.Fatalf("expected SSH banner, got %+v", fpSSH)
	}

	// 2. Mock HTTP Server header
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "NetWatchMock/2.0")
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()
	uHTTP, _ := url.Parse(httpSrv.URL)
	pHTTP, _ := strconv.Atoi(uHTTP.Port())
	httpStatus, serverHdr := probeHTTPHead(ctx, "127.0.0.1", pHTTP, false, time.Second)
	if !strings.Contains(httpStatus, "200 OK") || serverHdr != "NetWatchMock/2.0" {
		t.Fatalf("unexpected HTTP probe result status=%q server=%q", httpStatus, serverHdr)
	}

	// 3. Mock TLS server certificate inspection
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer tlsSrv.Close()
	uTLS, _ := url.Parse(tlsSrv.URL)
	pTLS, _ := strconv.Atoi(uTLS.Port())
	tlsInfo := probeTLS(ctx, "127.0.0.1", pTLS, time.Second)
	if !strings.Contains(tlsInfo, "TLSv1.") {
		t.Fatalf("expected TLS version in tlsInfo, got %q", tlsInfo)
	}
}

func TestBuildAnalysis_ScoringAndInsights(t *testing.T) {
	// Scenario 1: Mixed closed (port 5000) + filtered ports, no AdGuard -> detects mixed reset & missing AdGuard
	scanMixed := &store.ExposureScanDetail{
		Scan: store.ExposureScan{
			ID:          1,
			Perspective: PerspectiveLANInternal,
			RunnerLabel: "local-unprivileged-tcp",
			PublicIPv4:  "198.51.100.10",
			IPv4Status:  "ok",
			IPv6Status:  "unavailable",
		},
		Findings: []store.PortFinding{
			{TargetLabel: "public_ipv4", TargetHost: "198.51.100.10", Port: 80, State: "filtered"},
			{TargetLabel: "public_ipv4", TargetHost: "198.51.100.10", Port: 5000, State: "closed"},
		},
	}
	a1 := BuildAnalysis(scanMixed, nil, false, false, false, nil)
	if a1.PortDistribution.Closed != 1 || a1.PortDistribution.Filtered != 1 {
		t.Fatalf("unexpected port distribution: %+v", a1.PortDistribution)
	}
	foundMixedInsight := false
	for _, ins := range a1.Insights {
		if strings.Contains(ins.Title, "[5000]") {
			foundMixedInsight = true
		}
	}
	if !foundMixedInsight {
		t.Fatalf("expected mixed closed/filtered insight for port 5000, got %+v", a1.Insights)
	}

	// Scenario 2: Critical open port 445 + DoH bypass + PCAP bypass -> low score & Grade D/F
	scanCrit := &store.ExposureScanDetail{
		Scan: store.ExposureScan{
			ID:          2,
			Perspective: PerspectiveExternalRunner,
			RunnerLabel: "docker-nmap",
			PublicIPv4:  "198.51.100.10",
			IPv4Status:  "ok",
		},
		Findings: []store.PortFinding{
			{
				TargetLabel: "public_ipv4",
				TargetHost:  "198.51.100.10",
				Port:        445,
				State:       "open",
				ServiceName: "microsoft-ds",
				RiskLevel:   "critical",
				RiskSummary: "SMB exposed",
			},
		},
	}
	trk := &store.TrackerSummary{
		TotalQueries:   100,
		BlockedQueries: 20,
		BlockRatio:     0.2,
		DoHBypassCount: 3,
		UniqueClients:  2,
	}
	pcaps := []store.PCAPInspection{{Filename: "fritz.eth", BypassCount: 2}}
	a2 := BuildAnalysis(scanCrit, trk, true, true, true, pcaps)
	if a2.RiskCounts.Critical != 1 {
		t.Fatalf("expected 1 critical risk, got %+v", a2.RiskCounts)
	}
	if a2.Score >= 80 {
		t.Fatalf("expected degraded score for critical exposure + DoH + PCAP bypass, got %d (%s)", a2.Score, a2.Grade)
	}
	if !strings.Contains(a2.ScannerEngine, "Nmap") {
		t.Fatalf("expected Nmap engine label, got %q", a2.ScannerEngine)
	}
	_ = fmt.Sprintf("score=%d grade=%s", a2.Score, a2.Grade)
}
