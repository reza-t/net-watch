package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

type runnerHealthResponse struct {
	Status        string   `json:"status"`
	NmapAvailable bool     `json:"nmap_available"`
	NmapVersion   string   `json:"nmap_version"`
	RunnerLabel   string   `json:"runner_label"`
	Tools         []string `json:"tools"`
}

type discoverReqBody struct {
	CIDR string `json:"cidr"`
}

type runnerDiscoverResponse struct {
	CIDR        string               `json:"cidr"`
	RunnerLabel string               `json:"runner_label"`
	Hosts       []runnerHostMetadata `json:"hosts"`
}

type runnerHostMetadata struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
	MAC      string `json:"mac,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
	Status   string `json:"status"`
}

type enrichedDiscoveredHost struct {
	IP            string `json:"ip"`
	Hostname      string `json:"hostname,omitempty"`
	MAC           string `json:"mac,omitempty"`
	Vendor        string `json:"vendor,omitempty"`
	Status        string `json:"status"`
	SeenInAdGuard bool   `json:"seen_in_adguard"`
	AdGuardLabel  string `json:"adguard_label,omitempty"`
}

func deriveRunnerEndpoint(scanURL, path string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(scanURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid EXTERNAL_SCANNER_URL")
	}
	p := strings.TrimRight(u.Path, "/")
	if strings.HasSuffix(p, "/scan") {
		p = strings.TrimSuffix(p, "/scan")
	}
	u.Path = p + path
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func (s *Server) handleScannerStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}

	if strings.TrimSpace(s.cfg.Exposure.ExternalScannerURL) == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"configured":         false,
			"connected":          false,
			"tools":              []string{"go-tcp-fingerprinter", "tls-audit", "http-headers"},
			"default_lan_subnet": s.cfg.Exposure.LANSubnet,
		})
		return
	}

	healthURL, err := deriveRunnerEndpoint(s.cfg.Exposure.ExternalScannerURL, "/health")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"configured":         true,
			"connected":          false,
			"tools":              []string{"go-tcp-fingerprinter", "tls-audit", "http-headers"},
			"default_lan_subnet": s.cfg.Exposure.LANSubnet,
			"error":              err.Error(),
		})
		return
	}

	reqCtx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, healthURL, nil)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"configured":         true,
			"connected":          false,
			"default_lan_subnet": s.cfg.Exposure.LANSubnet,
			"error":              err.Error(),
		})
		return
	}

	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"configured":         true,
			"connected":          false,
			"tools":              []string{"go-tcp-fingerprinter", "tls-audit", "http-headers"},
			"default_lan_subnet": s.cfg.Exposure.LANSubnet,
			"error":              err.Error(),
		})
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeJSON(w, http.StatusOK, map[string]any{
			"configured":         true,
			"connected":          false,
			"default_lan_subnet": s.cfg.Exposure.LANSubnet,
			"error":              fmt.Sprintf("runner returned HTTP %d", resp.StatusCode),
		})
		return
	}

	var hr runnerHealthResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&hr); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"configured":         true,
			"connected":          false,
			"default_lan_subnet": s.cfg.Exposure.LANSubnet,
			"error":              "invalid runner health JSON",
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"configured":         true,
		"connected":          true,
		"runner_label":       hr.RunnerLabel,
		"nmap_available":     hr.NmapAvailable,
		"nmap_version":       hr.NmapVersion,
		"tools":              hr.Tools,
		"default_lan_subnet": s.cfg.Exposure.LANSubnet,
	})
}

func (s *Server) handleScannerDiscover(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}

	if strings.TrimSpace(s.cfg.Exposure.ExternalScannerURL) == "" {
		writeError(w, http.StatusBadRequest, "Nmap runner is not configured (set EXTERNAL_SCANNER_URL or run via Docker Compose)")
		return
	}

	var reqBody discoverReqBody
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 8*1024))
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &reqBody); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON payload")
				return
			}
		}
	}

	cidrStr := strings.TrimSpace(reqBody.CIDR)
	if cidrStr == "" {
		cidrStr = s.cfg.Exposure.LANSubnet
	}
	if cidrStr == "" {
		writeError(w, http.StatusBadRequest, "provide a private LAN CIDR (e.g. 192.168.178.0/24) or set LAN_SUBNET")
		return
	}

	prefix, err := netip.ParsePrefix(cidrStr)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid CIDR: "+err.Error())
		return
	}
	prefix = prefix.Masked()
	if !prefix.Addr().IsPrivate() {
		writeError(w, http.StatusBadRequest, "discovery is restricted to private LAN subnets (RFC 1918 / IPv6 ULA)")
		return
	}
	if prefix.Addr().Is4() && prefix.Bits() < 22 {
		writeError(w, http.StatusBadRequest, "IPv4 subnet too large (minimum /22)")
		return
	}
	if prefix.Addr().Is6() && prefix.Bits() < 120 {
		writeError(w, http.StatusBadRequest, "IPv6 subnet too large (minimum /120)")
		return
	}

	discoverURL, err := deriveRunnerEndpoint(s.cfg.Exposure.ExternalScannerURL, "/discover")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	payloadBytes, _ := json.Marshal(discoverReqBody{CIDR: prefix.String()})
	reqCtx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()

	extReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, discoverURL, bytes.NewReader(payloadBytes))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to build runner discovery request")
		return
	}
	extReq.Header.Set("Content-Type", "application/json")
	if s.cfg.Exposure.ExternalScannerToken != "" {
		extReq.Header.Set("Authorization", "Bearer "+s.cfg.Exposure.ExternalScannerToken)
	}

	resp, err := (&http.Client{Timeout: 50 * time.Second}).Do(extReq)
	if err != nil {
		s.logger.Warn("runner LAN discovery request failed", "component", "api", "operation", "scanner_discover", "cidr", prefix.String(), "error", err.Error())
		writeError(w, http.StatusBadGateway, "runner discovery failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to read runner discovery response")
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("runner discovery returned HTTP %d", resp.StatusCode))
		return
	}

	var rResp runnerDiscoverResponse
	if err := json.Unmarshal(body, &rResp); err != nil {
		writeError(w, http.StatusBadGateway, "invalid runner discovery response JSON")
		return
	}

	knownClients, err := s.store.GetKnownClientIPs(r.Context())
	if err != nil {
		s.logger.Warn("failed to load known clients for discovery cross-reference", "component", "api", "error", err.Error())
		knownClients = map[string]string{}
	}

	enriched := make([]enrichedDiscoveredHost, 0, len(rResp.Hosts))
	for _, h := range rResp.Hosts {
		label, seen := knownClients[h.IP]
		enriched = append(enriched, enrichedDiscoveredHost{
			IP:            h.IP,
			Hostname:      h.Hostname,
			MAC:           h.MAC,
			Vendor:        h.Vendor,
			Status:        h.Status,
			SeenInAdGuard: seen,
			AdGuardLabel:  label,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"cidr":         rResp.CIDR,
		"runner_label": rResp.RunnerLabel,
		"hosts":        enriched,
	})
}
