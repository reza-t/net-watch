package api

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/exposure"
	"github.com/netwatch/netwatch/internal/fritzbox"
	"github.com/netwatch/netwatch/internal/pcap"
	"github.com/netwatch/netwatch/internal/store"
	"github.com/netwatch/netwatch/internal/tracker"
	"github.com/netwatch/netwatch/web"
)

func newTestServer(t *testing.T, maxUploadMB int) (*Server, *store.Store) {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "api.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	if err := st.SeedDefaultRules(ctx, tracker.DefaultRules()); err != nil {
		t.Fatalf("SeedDefaultRules(): %v", err)
	}
	rules, err := st.ListRules(ctx)
	if err != nil {
		t.Fatalf("ListRules(): %v", err)
	}

	cfg := config.Default()
	cfg.PCAP.MaxUploadMB = maxUploadMB
	cat := tracker.NewCategorizer(rules)
	exp := exposure.NewService(st, cfg.Exposure, nil)
	trk := tracker.NewService(st, cfg.AdGuard, cat, nil)
	fb := fritzbox.NewService(st, cfg.FritzBox, nil)
	ins := pcap.NewInspector(st, cat, nil)

	return NewServer(cfg, st, exp, trk, fb, ins, web.StaticFS(), nil), st
}

func fetchCSRF(t *testing.T, h http.Handler) (*http.Cookie, string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/csrf", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/csrf status = %d", rec.Code)
	}
	var payload map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode csrf response: %v", err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected CSRF cookie")
	}
	return cookies[0], payload["csrf_token"]
}

func TestCSRFEnforcementAndRulesCRUD(t *testing.T) {
	srv, _ := newTestServer(t, 5)
	h := srv.Handler()

	// 1. Missing CSRF token -> 403
	req := httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"pattern":"evil.example","match_type":"suffix","category":"ads"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", rec.Code)
	}

	cookie, token := fetchCSRF(t, h)

	// 2. Cross-site Sec-Fetch-Site -> 403 even with token
	req = httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"pattern":"evil.example","match_type":"suffix","category":"ads"}`))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-site request, got %d", rec.Code)
	}

	// 3. Valid CSRF -> 201 Created
	req = httptest.NewRequest(http.MethodPost, "/api/rules", strings.NewReader(`{"pattern":"evil.example","match_type":"suffix","category":"ads"}`))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	req.Header.Set("Content-Type", "application/json")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created, got %d: %s", rec.Code, rec.Body.String())
	}

	// 4. Embedded UI root serves HTML and sets security headers
	req = httptest.NewRequest(http.MethodGet, "/", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /, got %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing expected security headers: %+v", rec.Header())
	}

	// 5. GET /api/analysis returns posture score and insights
	req = httptest.NewRequest(http.MethodGet, "/api/analysis", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on /api/analysis, got %d", rec.Code)
	}
	var analysis exposure.PostureAnalysis
	if err := json.Unmarshal(rec.Body.Bytes(), &analysis); err != nil {
		t.Fatalf("decode analysis response: %v", err)
	}
	if analysis.Grade == "" || len(analysis.Insights) == 0 {
		t.Fatalf("expected non-empty grade and insights, got %+v", analysis)
	}
}

func TestExposureValidation(t *testing.T) {
	srv, _ := newTestServer(t, 5)
	h := srv.Handler()
	cookie, token := fetchCSRF(t, h)

	// Invalid port 70000 -> 400
	req := httptest.NewRequest(http.MethodPost, "/api/exposure/scan", strings.NewReader(`{"ports":[70000]}`))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid port, got %d: %s", rec.Code, rec.Body.String())
	}

	// Invalid gateway host -> 400
	req = httptest.NewRequest(http.MethodPost, "/api/exposure/scan", strings.NewReader(`{"gateway_host":"http://fritz.box/bad"}`))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid gateway host, got %d: %s", rec.Code, rec.Body.String())
	}

	// Chunked request (ContentLength == -1) must still read and validate JSON body
	req = httptest.NewRequest(http.MethodPost, "/api/exposure/scan", strings.NewReader(`{"ports":[99999]}`))
	req.ContentLength = -1
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for chunked invalid port payload, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestResolveLocalDNSIPs(t *testing.T) {
	srv, _ := newTestServer(t, 5)
	srv.cfg.AdGuard.URL = "http://localhost:3000"
	srv.cfg.Exposure.GatewayHost = "192.168.178.1"

	ips := srv.resolveLocalDNSIPs(context.Background())
	if !ips["192.168.178.1"] {
		t.Fatalf("expected gateway IP 192.168.178.1 in resolved localDNSIPs, got %+v", ips)
	}
	if !ips["127.0.0.1"] && !ips["::1"] {
		t.Fatalf("expected localhost to resolve to 127.0.0.1 or ::1 in localDNSIPs, got %+v", ips)
	}
}

func TestScannerStatusAndDiscover(t *testing.T) {
	srv, st := newTestServer(t, 5)
	ctx := context.Background()
	_ = st.UpsertClient(ctx, store.ClientInfo{ClientIP: "192.168.178.10", DisplayName: "NAS"})

	mockRunner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/health":
			_ = json.NewEncoder(w).Encode(runnerHealthResponse{
				Status:        "ok",
				NmapAvailable: true,
				NmapVersion:   "Nmap version 7.95",
				RunnerLabel:   "docker-nmap",
				Tools:         []string{"nmap", "tls-audit", "http-headers", "lan-discovery"},
			})
		case "/discover":
			if r.Header.Get("Authorization") != "Bearer runner-tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(runnerDiscoverResponse{
				CIDR:        "192.168.178.0/24",
				RunnerLabel: "docker-nmap",
				Hosts: []runnerHostMetadata{
					{IP: "192.168.178.10", Hostname: "nas.local", MAC: "00:11:22:33:44:55", Vendor: "Synology", Status: "up"},
					{IP: "192.168.178.77", Hostname: "smart-tv", Status: "up"},
				},
			})
		}
	}))
	defer mockRunner.Close()

	srv.cfg.Exposure.ExternalScannerURL = mockRunner.URL + "/scan"
	srv.cfg.Exposure.ExternalScannerToken = "runner-tok"
	srv.cfg.Exposure.LANSubnet = "192.168.178.0/24"

	h := srv.Handler()

	// 1. GET /api/scanner/status
	req := httptest.NewRequest(http.MethodGet, "/api/scanner/status", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/scanner/status = %d", rec.Code)
	}
	var stPayload map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &stPayload)
	if stPayload["connected"] != true || stPayload["nmap_available"] != true {
		t.Fatalf("unexpected scanner status: %+v", stPayload)
	}

	// 2. POST /api/scanner/discover rejects public CIDR
	cookie, token := fetchCSRF(t, h)
	req = httptest.NewRequest(http.MethodPost, "/api/scanner/discover", strings.NewReader(`{"cidr":"8.8.8.0/24"}`))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for public CIDR, got %d", rec.Code)
	}

	// 3. POST /api/scanner/discover succeeds and cross-references AdGuard clients
	req = httptest.NewRequest(http.MethodPost, "/api/scanner/discover", strings.NewReader(`{}`))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for discover, got %d: %s", rec.Code, rec.Body.String())
	}
	var dResp struct {
		Hosts []enrichedDiscoveredHost `json:"hosts"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &dResp)
	if len(dResp.Hosts) != 2 || !dResp.Hosts[0].SeenInAdGuard || dResp.Hosts[1].SeenInAdGuard {
		t.Fatalf("unexpected enriched discover hosts: %+v", dResp.Hosts)
	}
}

func TestLANAuditEndpoint(t *testing.T) {
	srv, st := newTestServer(t, 5)
	ctx := context.Background()
	_ = st.UpsertClient(ctx, store.ClientInfo{ClientIP: "192.168.178.10", DisplayName: "RezaNAS"})

	mockRunner := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/audit-lan" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(runnerAuditLANResponse{
			CIDR:        "192.168.178.0/24",
			RunnerLabel: "docker-nmap",
			Hosts: []runnerAuditedHost{
				{
					IP:       "192.168.178.10",
					Hostname: "nas.local",
					Status:   "up",
					Ports: []runnerAuditedPort{
						{Port: 445, Protocol: "tcp", State: "open", ServiceName: "microsoft-ds"},
					},
				},
				{
					IP:     "192.168.178.99",
					Status: "up",
					Ports:  []runnerAuditedPort{},
				},
			},
		})
	}))
	defer mockRunner.Close()

	srv.cfg.Exposure.ExternalScannerURL = mockRunner.URL + "/scan"
	srv.cfg.Exposure.LANSubnet = "192.168.178.0/24"
	h := srv.Handler()
	cookie, token := fetchCSRF(t, h)

	req := httptest.NewRequest(http.MethodPost, "/api/lan/audit", strings.NewReader(`{}`))
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/lan/audit = %d: %s", rec.Code, rec.Body.String())
	}

	var detail store.LANAuditDetail
	_ = json.Unmarshal(rec.Body.Bytes(), &detail)
	if detail.Audit.HostCount != 2 || detail.Audit.HighRiskCount != 1 || detail.Audit.UnseenAdGuardCount != 1 {
		t.Fatalf("unexpected LAN audit summary: %+v", detail.Audit)
	}

	// Verify /api/analysis picks up the critical LAN port in HighRisks
	req = httptest.NewRequest(http.MethodGet, "/api/analysis", nil)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var analysis exposure.PostureAnalysis
	_ = json.Unmarshal(rec.Body.Bytes(), &analysis)
	if len(analysis.HighRisks) == 0 || analysis.RiskCounts.Critical == 0 {
		t.Fatalf("expected critical LAN risk in analysis.HighRisks, got %+v", analysis)
	}
}

func TestPCAPUploadLimitAndInspection(t *testing.T) {
	srv, _ := newTestServer(t, 1) // 1 MB limit
	h := srv.Handler()
	cookie, token := fetchCSRF(t, h)

	// 1. Oversized upload (>1MB) -> 413
	var bigBody bytes.Buffer
	mw := multipart.NewWriter(&bigBody)
	fw, _ := mw.CreateFormFile("file", "oversized.pcap")
	_, _ = fw.Write(bytes.Repeat([]byte("A"), 1200*1024))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/pcap/inspect", &bigBody)
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for oversized upload, got %d: %s", rec.Code, rec.Body.String())
	}

	// 2. Valid synthetic .pcap upload -> 200
	var okBody bytes.Buffer
	mw2 := multipart.NewWriter(&okBody)
	fw2, _ := mw2.CreateFormFile("file", "fritz-capture.pcap")
	_, _ = fw2.Write(buildMinimalTestPCAP(time.Now().UTC()))
	_ = mw2.Close()

	req = httptest.NewRequest(http.MethodPost, "/api/pcap/inspect", &okBody)
	req.AddCookie(cookie)
	req.Header.Set(csrfHeaderName, token)
	req.Header.Set("Content-Type", mw2.FormDataContentType())
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid pcap upload, got %d: %s", rec.Code, rec.Body.String())
	}
	var detail store.PCAPInspectionDetail
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode inspect response: %v", err)
	}
	if detail.Inspection.PacketCount != 1 || detail.Inspection.BypassCount != 1 {
		t.Fatalf("unexpected inspection result: %+v", detail.Inspection)
	}
}

func buildMinimalTestPCAP(ts time.Time) []byte {
	srcIP := net.ParseIP("192.168.178.42").To4()
	dstIP := net.ParseIP("8.8.8.8").To4()

	// DNS query for tracker.example -> 8.8.8.8:53
	dns := []byte{
		0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 't', 'r', 'a', 'c', 'k', 'e', 'r', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0,
		0x00, 0x01, 0x00, 0x01,
	}
	udp := make([]byte, 8+len(dns))
	binary.BigEndian.PutUint16(udp[0:2], 55000)
	binary.BigEndian.PutUint16(udp[2:4], 53)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], dns)

	ip := make([]byte, 20+len(udp))
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], uint16(len(ip)))
	ip[8] = 64
	ip[9] = 17
	copy(ip[12:16], srcIP)
	copy(ip[16:20], dstIP)
	copy(ip[20:], udp)

	eth := make([]byte, 14+len(ip))
	binary.BigEndian.PutUint16(eth[12:14], 0x0800)
	copy(eth[14:], ip)

	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0xa1b2c3d4))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(2))
	_ = binary.Write(&buf, binary.LittleEndian, uint16(4))
	_ = binary.Write(&buf, binary.LittleEndian, int32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(65535))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(1))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(ts.Unix()))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(eth)))
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(eth)))
	buf.Write(eth)
	return buf.Bytes()
}
