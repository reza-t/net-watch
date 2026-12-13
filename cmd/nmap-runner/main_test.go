package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/netwatch/netwatch/internal/exposure"
)

const sampleNmapXML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6p1" extrainfo="Ubuntu"/>
      </port>
      <port protocol="tcp" portid="443">
        <state state="filtered" reason="no-response"/>
        <service name="https"/>
      </port>
      <port protocol="tcp" portid="5000">
        <state state="closed" reason="conn-refused"/>
        <service name="upnp"/>
      </port>
    </ports>
  </host>
</nmaprun>`

const sampleDiscoverXML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="192.168.178.1" addrtype="ipv4"/>
    <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="AVM GmbH"/>
    <hostnames><hostname name="fritz.box"/></hostnames>
  </host>
  <host>
    <status state="down"/>
    <address addr="192.168.178.2" addrtype="ipv4"/>
  </host>
</nmaprun>`

func TestHandleScan_AuthValidationAndXMLParsing(t *testing.T) {
	mockExec := func(_ context.Context, host string, ports []int, _ int64) ([]byte, error) {
		return []byte(sampleNmapXML), nil
	}
	mockEnrich := func(_ context.Context, _ string, port int, _ time.Duration) exposure.ServiceFingerprint {
		return exposure.ServiceFingerprint{Banner: "SSH-2.0-OpenSSH_9.6p1"}
	}
	logger := slog.New(slog.NewTextHandler(&strings.Builder{}, nil))
	h := handleScan("top-secret", "docker-nmap-test", mockExec, mockEnrich, logger)

	// 1. Missing/wrong bearer token -> 401
	req := httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(`{"targets":[{"label":"public_ipv4","host":"198.51.100.1"}],"ports":[22,443,5000]}`))
	req.Header.Set("Authorization", "Bearer wrong")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong bearer token, got %d", rec.Code)
	}

	// 2. Flag-injection host -> 400
	req = httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(`{"targets":[{"label":"bad","host":"-oN"}],"ports":[22]}`))
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for flag-like host, got %d", rec.Code)
	}

	// 3. Valid request -> 200 with parsed service/version/state + enriched banner
	req = httptest.NewRequest(http.MethodPost, "/scan", strings.NewReader(`{"targets":[{"label":"public_ipv4","host":"198.51.100.1"}],"ports":[22,443,5000]}`))
	req.Header.Set("Authorization", "Bearer top-secret")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp scanResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.RunnerLabel != "docker-nmap-test" || len(resp.Findings) != 3 {
		t.Fatalf("unexpected response: %+v", resp)
	}
	if resp.Findings[0].State != "open" || resp.Findings[0].ServiceName != "ssh" || !strings.Contains(resp.Findings[0].ServiceVersion, "OpenSSH 9.6p1") || resp.Findings[0].Banner == "" {
		t.Fatalf("unexpected finding[0]: %+v", resp.Findings[0])
	}
	if resp.Findings[1].State != "filtered" || resp.Findings[2].State != "closed" {
		t.Fatalf("unexpected states for ports 443/5000: %+v", resp.Findings)
	}
}

func TestHandleDiscover_CIDRValidationAndXMLParsing(t *testing.T) {
	mockDiscover := func(_ context.Context, cidr string) ([]byte, error) {
		return []byte(sampleDiscoverXML), nil
	}
	logger := slog.New(slog.NewTextHandler(&strings.Builder{}, nil))
	h := handleDiscover("tok", "docker-nmap", mockDiscover, logger)

	// Public CIDR rejected
	req := httptest.NewRequest(http.MethodPost, "/discover", strings.NewReader(`{"cidr":"8.8.8.0/24"}`))
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for public CIDR, got %d", rec.Code)
	}

	// Oversized private CIDR rejected
	req = httptest.NewRequest(http.MethodPost, "/discover", strings.NewReader(`{"cidr":"192.168.0.0/16"}`))
	req.Header.Set("Authorization", "Bearer tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized CIDR, got %d", rec.Code)
	}

	// Valid /24 private CIDR -> 200 with up host only
	req = httptest.NewRequest(http.MethodPost, "/discover", strings.NewReader(`{"cidr":"192.168.178.15/24"}`))
	req.Header.Set("Authorization", "Bearer tok")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid /24, got %d: %s", rec.Code, rec.Body.String())
	}
	var resp discoverResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode discover response: %v", err)
	}
	if resp.CIDR != "192.168.178.0/24" || len(resp.Hosts) != 1 || resp.Hosts[0].Hostname != "fritz.box" || resp.Hosts[0].Vendor != "AVM GmbH" {
		t.Fatalf("unexpected discover response: %+v", resp)
	}
}

const sampleMultiHostOpenXML = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <address addr="192.168.178.1" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="AVM FRITZ!Box"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="Samba"/>
      </port>
    </ports>
  </host>
</nmaprun>`

func TestHandleAuditLAN(t *testing.T) {
	mockDiscover := func(_ context.Context, _ string) ([]byte, error) {
		return []byte(sampleDiscoverXML), nil
	}
	mockPorts := func(_ context.Context, ips []string, _ []int) ([]byte, error) {
		return []byte(sampleMultiHostOpenXML), nil
	}
	mockEnrich := func(_ context.Context, _ string, port int, _ time.Duration) exposure.ServiceFingerprint {
		if port == 80 {
			return exposure.ServiceFingerprint{Banner: "HTTP/1.1 200 OK | missing: CSP,XFO"}
		}
		return exposure.ServiceFingerprint{}
	}
	logger := slog.New(slog.NewTextHandler(&strings.Builder{}, nil))
	h := handleAuditLAN("tok", "docker-nmap", mockDiscover, mockPorts, mockEnrich, logger)

	req := httptest.NewRequest(http.MethodPost, "/audit-lan", strings.NewReader(`{"cidr":"192.168.178.0/24"}`))
	req.Header.Set("Authorization", "Bearer tok")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for /audit-lan, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp auditLANResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode audit-lan response: %v", err)
	}
	if len(resp.Hosts) != 1 || len(resp.Hosts[0].Ports) != 2 {
		t.Fatalf("unexpected audit-lan response: %+v", resp)
	}
	if resp.Hosts[0].Ports[0].Banner == "" || resp.Hosts[0].Ports[1].Port != 445 {
		t.Fatalf("unexpected audited ports: %+v", resp.Hosts[0].Ports)
	}
}
