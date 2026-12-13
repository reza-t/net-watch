package exposure

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/store"
)

func TestDetectPublicIPs_CGNATAndFallback(t *testing.T) {
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream error", http.StatusBadGateway)
	}))
	defer failSrv.Close()

	cgnatSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "100.64.42.10\n")
	}))
	defer cgnatSrv.Close()

	st := DetectPublicIPs(context.Background(), nil, []string{failSrv.URL, cgnatSrv.URL}, []string{failSrv.URL}, time.Second)
	if st.PublicIPv4 != "100.64.42.10" {
		t.Fatalf("expected PublicIPv4 100.64.42.10, got %q", st.PublicIPv4)
	}
	if st.IPv4Status != "cgnat_or_private" {
		t.Fatalf("expected cgnat_or_private status, got %q", st.IPv4Status)
	}
	if st.IPv6Status != "unavailable" {
		t.Fatalf("expected unavailable IPv6 status, got %q", st.IPv6Status)
	}
}

func TestServiceRunScan_LANInternalAndDiff(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "test.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	// Ephemeral listening TCP socket for open port test
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen(): %v", err)
	}
	openPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// Ephemeral closed port (find free port and close listener immediately)
	lnClosed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen closed(): %v", err)
	}
	closedPort := lnClosed.Addr().(*net.TCPAddr).Port
	_ = lnClosed.Close()

	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.55")
	}))
	defer ipSrv.Close()

	// Use gateway scan against 127.0.0.1 and no public IP URLs so we don't connect to 203.0.113.55 on the network
	cfg := config.ExposureConfig{
		ScanPorts:   []int{openPort, closedPort},
		GatewayHost: "127.0.0.1",
		ScanTimeout: 500 * time.Millisecond,
	}
	svc := NewService(st, cfg, nil)

	detail1, err := svc.RunScan(ctx, ScanOptions{Mode: "lan"})
	if err != nil {
		t.Fatalf("RunScan 1 error: %v", err)
	}
	if detail1.Scan.Perspective != PerspectiveLANInternal {
		t.Fatalf("expected perspective %q, got %q", PerspectiveLANInternal, detail1.Scan.Perspective)
	}
	if detail1.Scan.OpenCount != 1 {
		t.Fatalf("expected OpenCount=1, got %d (findings=%+v)", detail1.Scan.OpenCount, detail1.Findings)
	}

	// Close the open port and run a second scan -> should detect "closed" diff
	_ = ln.Close()
	detail2, err := svc.RunScan(ctx, ScanOptions{Mode: "lan"})
	if err != nil {
		t.Fatalf("RunScan 2 error: %v", err)
	}
	if detail2.Scan.DiffClosedCount != 1 || len(detail2.Diffs) != 1 {
		t.Fatalf("expected 1 closed diff for port %s, got diffs=%+v", strconv.Itoa(openPort), detail2.Diffs)
	}
	if detail2.Diffs[0].Port != openPort || detail2.Diffs[0].ChangeType != "closed" {
		t.Fatalf("unexpected diff: %+v", detail2.Diffs[0])
	}
}

func TestServiceRunScan_ExternalRunner(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ext.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	ipSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "198.51.100.77")
	}))
	defer ipSrv.Close()

	var authHeader string
	extSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader = r.Header.Get("Authorization")
		var req externalScanRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(externalScanResponse{
			RunnerLabel: "hetzner-external-probe",
			Findings: []externalPortFinding{
				{
					TargetLabel: "public_ipv4",
					TargetHost:  "198.51.100.77",
					Port:        443,
					Protocol:    "tcp",
					State:       "open",
					LatencyMs:   18,
					Note:        "Verified from external probe.",
				},
			},
		})
	}))
	defer extSrv.Close()

	cfg := config.ExposureConfig{
		IPv4CheckURLs:        []string{ipSrv.URL},
		ScanPorts:            []int{443},
		ScanTimeout:          time.Second,
		ExternalScannerURL:   extSrv.URL,
		ExternalScannerToken: "secret-runner-token",
	}
	svc := NewService(st, cfg, nil)
	detail, err := svc.RunScan(ctx, ScanOptions{})
	if err != nil {
		t.Fatalf("RunScan external error: %v", err)
	}
	if authHeader != "Bearer secret-runner-token" {
		t.Fatalf("expected Bearer auth header, got %q", authHeader)
	}
	if detail.Scan.Perspective != PerspectiveExternalRunner {
		t.Fatalf("expected external_runner perspective, got %q", detail.Scan.Perspective)
	}
	if detail.Scan.RunnerLabel != "hetzner-external-probe" || detail.Scan.OpenCount != 1 {
		t.Fatalf("unexpected external scan summary: %+v", detail.Scan)
	}
}
