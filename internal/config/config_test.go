package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadDefaultsAndEnvOverride(t *testing.T) {
	t.Setenv("CONFIG_FILE", filepath.Join(t.TempDir(), "missing.yaml"))
	// Explicit missing CONFIG_FILE must fail loudly.
	if _, err := Load(); err == nil {
		t.Fatalf("expected error for missing explicit CONFIG_FILE")
	}

	// Valid YAML + env override
	yamlPath := filepath.Join(t.TempDir(), "config.yaml")
	yamlContent := `
server:
  bind_addr: "0.0.0.0:9090"
exposure:
  scan_ports: [80, 443]
  custom_ports: [8080]
  gateway_host: "fritz.box"
  scan_timeout: "3s"
adguard:
  url: "http://192.168.178.2:3000"
  password: "super-secret-password"
`
	if err := os.WriteFile(yamlPath, []byte(yamlContent), 0600); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	t.Setenv("CONFIG_FILE", yamlPath)
	t.Setenv("BIND_ADDR", "127.0.0.1:8181")
	t.Setenv("CUSTOM_PORTS", "8443,443")
	t.Setenv("EXTERNAL_SCANNER_TOKEN", "top-secret-token")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() unexpected error: %v", err)
	}

	if cfg.Server.BindAddr != "127.0.0.1:8181" {
		t.Fatalf("expected BIND_ADDR override 127.0.0.1:8181, got %q", cfg.Server.BindAddr)
	}
	if cfg.Exposure.GatewayHost != "fritz.box" {
		t.Fatalf("expected gateway_host fritz.box, got %q", cfg.Exposure.GatewayHost)
	}
	if cfg.Exposure.ScanTimeout != 3*time.Second {
		t.Fatalf("expected scan_timeout 3s, got %s", cfg.Exposure.ScanTimeout)
	}
	wantPorts := []int{80, 443, 8080, 8443}
	if len(cfg.Exposure.ScanPorts) != len(wantPorts) {
		t.Fatalf("expected %v ports, got %v", wantPorts, cfg.Exposure.ScanPorts)
	}
	for i, p := range wantPorts {
		if cfg.Exposure.ScanPorts[i] != p {
			t.Fatalf("port[%d] = %d, want %d", i, cfg.Exposure.ScanPorts[i], p)
		}
	}

	// Ensure SafeLogAttrs never leaks secrets
	for _, attr := range cfg.SafeLogAttrs() {
		s := attr.String()
		if strings.Contains(s, "super-secret-password") || strings.Contains(s, "top-secret-token") {
			t.Fatalf("SafeLogAttrs leaked secret in %q", s)
		}
	}
}

func TestConfigValidation(t *testing.T) {
	cfg := Default()
	cfg.Exposure.ScanPorts = []int{70000}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for port 70000")
	}

	cfg = Default()
	cfg.Exposure.GatewayHost = "http://fritz.box/bad"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for gateway host containing scheme/slash")
	}

	cfg = Default()
	cfg.PCAP.MaxUploadMB = 200
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error for oversized pcap upload limit")
	}

	// Ensure embedded URL userinfo credentials are redacted in SafeLogAttrs
	cfg = Default()
	cfg.AdGuard.URL = "http://admin:embedded-secret@192.168.178.2:3000?token=abc"
	for _, attr := range cfg.SafeLogAttrs() {
		if strings.Contains(attr.String(), "embedded-secret") || strings.Contains(attr.String(), "token=abc") {
			t.Fatalf("SafeLogAttrs leaked URL credential/query in %q", attr.String())
		}
	}
}
