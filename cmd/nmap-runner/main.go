package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/exposure"
)

type scanRequest struct {
	Targets   []scanTarget `json:"targets"`
	Ports     []int        `json:"ports"`
	TimeoutMs int64        `json:"timeout_ms"`
}

type scanTarget struct {
	Label string `json:"label"`
	Host  string `json:"host"`
}

type scanResponse struct {
	RunnerLabel string        `json:"runner_label"`
	Findings    []portFinding `json:"findings"`
}

type portFinding struct {
	TargetLabel    string `json:"target_label"`
	TargetHost     string `json:"target_host"`
	Port           int    `json:"port"`
	Protocol       string `json:"protocol"`
	State          string `json:"state"`
	LatencyMs      int64  `json:"latency_ms"`
	ServiceName    string `json:"service_name,omitempty"`
	ServiceVersion string `json:"service_version,omitempty"`
	Banner         string `json:"banner,omitempty"`
	TLSInfo        string `json:"tls_info,omitempty"`
	Note           string `json:"note"`
}

type discoverRequest struct {
	CIDR string `json:"cidr"`
}

type discoveredHost struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname,omitempty"`
	MAC      string `json:"mac,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
	Status   string `json:"status"`
}

type discoverResponse struct {
	CIDR        string           `json:"cidr"`
	RunnerLabel string           `json:"runner_label"`
	Hosts       []discoveredHost `json:"hosts"`
}

type auditLANRequest struct {
	CIDR     string `json:"cidr"`
	Ports    []int  `json:"ports"`
	MaxHosts int    `json:"max_hosts"`
}

type auditedHost struct {
	IP       string        `json:"ip"`
	Hostname string        `json:"hostname,omitempty"`
	MAC      string        `json:"mac,omitempty"`
	Vendor   string        `json:"vendor,omitempty"`
	Status   string        `json:"status"`
	Ports    []portFinding `json:"ports"`
}

type auditLANResponse struct {
	CIDR        string        `json:"cidr"`
	RunnerLabel string        `json:"runner_label"`
	Hosts       []auditedHost `json:"hosts"`
}

var defaultLANAuditPorts = []int{
	21, 22, 23, 53, 80, 139, 443, 445, 548, 554, 1883,
	2375, 3000, 3306, 3389, 5000, 5001, 5432, 5900, 6379,
	8080, 8123, 8443, 8888, 9000,
}

type nmapRunXML struct {
	Hosts []nmapHostXML `xml:"host"`
}

type nmapHostXML struct {
	Status    nmapStatusXML    `xml:"status"`
	Addresses []nmapAddressXML `xml:"address"`
	Hostnames nmapHostnamesXML `xml:"hostnames"`
	Ports     nmapPortsXML     `xml:"ports"`
}

type nmapStatusXML struct {
	State string `xml:"state,attr"`
}

type nmapAddressXML struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
	Vendor   string `xml:"vendor,attr"`
}

type nmapHostnamesXML struct {
	Hostnames []nmapHostnameXML `xml:"hostname"`
}

type nmapHostnameXML struct {
	Name string `xml:"name,attr"`
}

type nmapPortsXML struct {
	Ports []nmapPortXML `xml:"port"`
}

type nmapPortXML struct {
	Protocol string         `xml:"protocol,attr"`
	PortID   int            `xml:"portid,attr"`
	State    nmapStateXML   `xml:"state"`
	Service  nmapServiceXML `xml:"service"`
}

type nmapStateXML struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type nmapServiceXML struct {
	Name      string `xml:"name,attr"`
	Product   string `xml:"product,attr"`
	Version   string `xml:"version,attr"`
	ExtraInfo string `xml:"extrainfo,attr"`
}

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	bindAddr := strings.TrimSpace(os.Getenv("NMAP_RUNNER_BIND_ADDR"))
	if bindAddr == "" {
		bindAddr = "0.0.0.0:8090"
	}
	token := strings.TrimSpace(os.Getenv("SCANNER_TOKEN"))
	runnerLabel := strings.TrimSpace(os.Getenv("RUNNER_LABEL"))
	if runnerLabel == "" {
		runnerLabel = "docker-nmap"
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		_, err := exec.LookPath("nmap")
		nmapVer := ""
		if err == nil {
			nmapVer = readNmapVersion(r.Context())
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":         "ok",
			"nmap_available": err == nil,
			"nmap_version":   nmapVer,
			"runner_label":   runnerLabel,
			"tools":          []string{"nmap", "tls-audit", "http-headers", "lan-discovery", "lan-port-audit"},
		})
	})

	mux.HandleFunc("/scan", handleScan(token, runnerLabel, runNmapCommand, exposure.FingerprintOpenPort, logger))
	mux.HandleFunc("/discover", handleDiscover(token, runnerLabel, runNmapDiscoverCommand, logger))
	mux.HandleFunc("/audit-lan", handleAuditLAN(token, runnerLabel, runNmapDiscoverCommand, runNmapLANPortsCommand, exposure.FingerprintOpenPort, logger))

	srv := &http.Server{
		Addr:              bindAddr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()

	logger.Info("starting NetWatch Nmap runner API", "bind_addr", bindAddr, "runner_label", runnerLabel, "token_configured", token != "")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("nmap-runner stopped unexpectedly", "error", err.Error())
		os.Exit(1)
	}
}

type nmapExecFn func(ctx context.Context, host string, ports []int, timeoutMs int64) ([]byte, error)
type enrichOpenFn func(ctx context.Context, host string, port int, timeout time.Duration) exposure.ServiceFingerprint
type nmapDiscoverFn func(ctx context.Context, cidr string) ([]byte, error)
type nmapLANPortsFn func(ctx context.Context, ips []string, ports []int) ([]byte, error)

func checkBearerToken(r *http.Request, token string) bool {
	if token == "" {
		return true
	}
	got := strings.TrimPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer ")
	return len(got) == len(token) && subtle.ConstantTimeCompare([]byte(got), []byte(token)) == 1
}

func handleScan(token, runnerLabel string, execFn nmapExecFn, enrichFn enrichOpenFn, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !checkBearerToken(r, token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		var req scanRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
			return
		}
		if len(req.Targets) == 0 || len(req.Targets) > 8 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "targets must contain 1..8 entries"})
			return
		}
		if len(req.Ports) == 0 || len(req.Ports) > config.MaxScanPorts {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("ports must contain 1..%d entries", config.MaxScanPorts)})
			return
		}
		for _, p := range req.Ports {
			if p < 1 || p > 65535 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid port %d", p)})
				return
			}
		}
		for _, t := range req.Targets {
			if strings.HasPrefix(strings.TrimSpace(t.Host), "-") {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid target host"})
				return
			}
			if err := config.ValidateHost(t.Host); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid target host: " + err.Error()})
				return
			}
		}

		allFindings := make([]portFinding, 0, len(req.Targets)*len(req.Ports))
		for _, target := range req.Targets {
			start := time.Now()
			xmlOut, err := execFn(r.Context(), target.Host, req.Ports, req.TimeoutMs)
			elapsedMs := time.Since(start).Milliseconds()
			if err != nil {
				logger.Error("nmap scan execution failed", "target_label", target.Label, "host", target.Host, "error", err.Error())
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "nmap execution failed: " + err.Error()})
				return
			}
			parsed, err := parseNmapXML(xmlOut, target.Label, target.Host, req.Ports, elapsedMs)
			if err != nil {
				logger.Error("failed to parse nmap XML", "target_label", target.Label, "error", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to parse nmap output"})
				return
			}
			if enrichFn != nil {
				for i := range parsed {
					if parsed[i].State != "open" {
						continue
					}
					fp := enrichFn(r.Context(), target.Host, parsed[i].Port, 1500*time.Millisecond)
					if parsed[i].ServiceName == "" && fp.ServiceName != "" {
						parsed[i].ServiceName = fp.ServiceName
					}
					if parsed[i].ServiceVersion == "" && fp.ServiceVersion != "" {
						parsed[i].ServiceVersion = fp.ServiceVersion
					}
					parsed[i].Banner = fp.Banner
					parsed[i].TLSInfo = fp.TLSInfo
				}
			}
			allFindings = append(allFindings, parsed...)
		}

		writeJSON(w, http.StatusOK, scanResponse{
			RunnerLabel: runnerLabel,
			Findings:    allFindings,
		})
	}
}

func handleDiscover(token, runnerLabel string, execFn nmapDiscoverFn, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !checkBearerToken(r, token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		var req discoverRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 8*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
			return
		}
		prefix, err := ValidatePrivateCIDR(req.CIDR)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		xmlOut, err := execFn(r.Context(), prefix.String())
		if err != nil {
			logger.Error("nmap discovery execution failed", "cidr", prefix.String(), "error", err.Error())
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "nmap discovery failed: " + err.Error()})
			return
		}
		hosts, err := parseNmapDiscoverXML(xmlOut)
		if err != nil {
			logger.Error("failed to parse nmap discovery XML", "cidr", prefix.String(), "error", err.Error())
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to parse nmap discovery output"})
			return
		}

		writeJSON(w, http.StatusOK, discoverResponse{
			CIDR:        prefix.String(),
			RunnerLabel: runnerLabel,
			Hosts:       hosts,
		})
	}
}

func handleAuditLAN(token, runnerLabel string, discoverFn nmapDiscoverFn, scanPortsFn nmapLANPortsFn, enrichFn enrichOpenFn, logger *slog.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
			return
		}
		if !checkBearerToken(r, token) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}

		var req auditLANRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON payload"})
			return
		}
		prefix, err := ValidatePrivateCIDR(req.CIDR)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}

		ports := req.Ports
		if len(ports) == 0 {
			ports = defaultLANAuditPorts
		}
		if len(ports) > 64 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ports must contain at most 64 entries for LAN audit"})
			return
		}
		for _, p := range ports {
			if p < 1 || p > 65535 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid port %d", p)})
				return
			}
		}

		maxHosts := req.MaxHosts
		if maxHosts <= 0 || maxHosts > 128 {
			maxHosts = 64
		}

		discXML, err := discoverFn(r.Context(), prefix.String())
		if err != nil {
			logger.Error("nmap LAN discovery failed", "cidr", prefix.String(), "error", err.Error())
			writeJSON(w, http.StatusBadGateway, map[string]string{"error": "nmap discovery failed: " + err.Error()})
			return
		}
		discHosts, err := parseNmapDiscoverXML(discXML)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to parse nmap discovery output"})
			return
		}
		if len(discHosts) > maxHosts {
			discHosts = discHosts[:maxHosts]
		}

		audited := make([]auditedHost, 0, len(discHosts))
		ips := make([]string, 0, len(discHosts))
		hostIdxByIP := make(map[string]int, len(discHosts))
		for _, h := range discHosts {
			hostIdxByIP[h.IP] = len(audited)
			audited = append(audited, auditedHost{
				IP:       h.IP,
				Hostname: h.Hostname,
				MAC:      h.MAC,
				Vendor:   h.Vendor,
				Status:   h.Status,
				Ports:    make([]portFinding, 0),
			})
			ips = append(ips, h.IP)
		}

		if len(ips) > 0 {
			scanXML, err := scanPortsFn(r.Context(), ips, ports)
			if err != nil {
				logger.Error("nmap LAN port audit failed", "cidr", prefix.String(), "hosts", len(ips), "error", err.Error())
				writeJSON(w, http.StatusBadGateway, map[string]string{"error": "nmap LAN port audit failed: " + err.Error()})
				return
			}
			portsByIP, err := parseNmapMultiHostOpenXML(scanXML)
			if err != nil {
				logger.Error("failed to parse nmap LAN port audit XML", "cidr", prefix.String(), "error", err.Error())
				writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to parse nmap LAN port output"})
				return
			}
			for ip, openPorts := range portsByIP {
				idx, ok := hostIdxByIP[ip]
				if !ok {
					continue
				}
				if enrichFn != nil {
					for i := range openPorts {
						fp := enrichFn(r.Context(), ip, openPorts[i].Port, 1000*time.Millisecond)
						if openPorts[i].ServiceName == "" && fp.ServiceName != "" {
							openPorts[i].ServiceName = fp.ServiceName
						}
						if openPorts[i].ServiceVersion == "" && fp.ServiceVersion != "" {
							openPorts[i].ServiceVersion = fp.ServiceVersion
						}
						openPorts[i].Banner = fp.Banner
						openPorts[i].TLSInfo = fp.TLSInfo
					}
				}
				audited[idx].Ports = openPorts
			}
		}

		writeJSON(w, http.StatusOK, auditLANResponse{
			CIDR:        prefix.String(),
			RunnerLabel: runnerLabel,
			Hosts:       audited,
		})
	}
}

func runNmapLANPortsCommand(ctx context.Context, ips []string, ports []int) ([]byte, error) {
	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(p)
	}
	args := []string{
		"-sT",
		"-sV",
		"--version-light",
		"-Pn",
		"-n",
		"-T4",
		"--open",
		"--max-retries", "1",
		"--host-timeout", "15s",
		"-p", strings.Join(portStrs, ","),
		"-oX", "-",
	}
	if len(ips) > 0 && strings.Contains(ips[0], ":") {
		args = append(args, "-6")
	}
	args = append(args, ips...)

	runCtx, cancel := context.WithTimeout(ctx, 110*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "nmap", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func parseNmapMultiHostOpenXML(raw []byte) (map[string][]portFinding, error) {
	var run nmapRunXML
	if err := xml.Unmarshal(raw, &run); err != nil {
		return nil, err
	}
	out := make(map[string][]portFinding, len(run.Hosts))
	for _, host := range run.Hosts {
		var ip string
		for _, a := range host.Addresses {
			if a.AddrType == "ipv4" || a.AddrType == "ipv6" {
				ip = a.Addr
				break
			}
		}
		if ip == "" {
			continue
		}
		findings := make([]portFinding, 0)
		for _, p := range host.Ports.Ports {
			if normalizeNmapState(p.State.State) != "open" {
				continue
			}
			verParts := make([]string, 0, 3)
			if p.Service.Product != "" {
				verParts = append(verParts, p.Service.Product)
			}
			if p.Service.Version != "" {
				verParts = append(verParts, p.Service.Version)
			}
			if p.Service.ExtraInfo != "" {
				verParts = append(verParts, p.Service.ExtraInfo)
			}
			proto := p.Protocol
			if proto == "" {
				proto = "tcp"
			}
			findings = append(findings, portFinding{
				TargetLabel:    "lan_host",
				TargetHost:     ip,
				Port:           p.PortID,
				Protocol:       proto,
				State:          "open",
				ServiceName:    p.Service.Name,
				ServiceVersion: strings.Join(verParts, " "),
				Note:           "Open port discovered on LAN device.",
			})
		}
		out[ip] = findings
	}
	return out, nil
}

// ValidatePrivateCIDR allows only bounded RFC1918 / ULA LAN ranges for host discovery.
func ValidatePrivateCIDR(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q: %w", raw, err)
	}
	p = p.Masked()
	addr := p.Addr()
	if !addr.IsPrivate() {
		return netip.Prefix{}, fmt.Errorf("CIDR %q must be a private LAN subnet (RFC 1918 or IPv6 ULA)", p.String())
	}
	if addr.Is4() && p.Bits() < 22 {
		return netip.Prefix{}, fmt.Errorf("IPv4 subnet %q is too large (minimum /22, max 1024 hosts)", p.String())
	}
	if addr.Is6() && p.Bits() < 120 {
		return netip.Prefix{}, fmt.Errorf("IPv6 subnet %q is too large (minimum /120)", p.String())
	}
	return p, nil
}

func runNmapDiscoverCommand(ctx context.Context, cidr string) ([]byte, error) {
	args := []string{
		"-sn",
		"-PS22,80,443,53,445,8080",
		"-T4",
		"--host-timeout", "5s",
		"-oX", "-",
		cidr,
	}
	runCtx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, "nmap", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func parseNmapDiscoverXML(raw []byte) ([]discoveredHost, error) {
	var run nmapRunXML
	if err := xml.Unmarshal(raw, &run); err != nil {
		return nil, err
	}
	hosts := make([]discoveredHost, 0, len(run.Hosts))
	for _, h := range run.Hosts {
		if h.Status.State != "" && h.Status.State != "up" {
			continue
		}
		var dh discoveredHost
		dh.Status = "up"
		for _, a := range h.Addresses {
			switch a.AddrType {
			case "ipv4", "ipv6":
				if dh.IP == "" {
					dh.IP = a.Addr
				}
			case "mac":
				dh.MAC = a.Addr
				dh.Vendor = a.Vendor
			}
		}
		if len(h.Hostnames.Hostnames) > 0 {
			dh.Hostname = h.Hostnames.Hostnames[0].Name
		}
		if dh.IP != "" {
			hosts = append(hosts, dh)
		}
	}
	return hosts, nil
}

func readNmapVersion(ctx context.Context) string {
	vCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(vCtx, "nmap", "--version").Output()
	if err != nil {
		return ""
	}
	line := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	return strings.TrimSpace(line)
}

func runNmapCommand(ctx context.Context, host string, ports []int, timeoutMs int64) ([]byte, error) {
	portStrs := make([]string, len(ports))
	for i, p := range ports {
		portStrs[i] = strconv.Itoa(p)
	}
	if timeoutMs <= 0 {
		timeoutMs = 2000
	}
	hostTimeout := time.Duration(len(ports))*time.Duration(timeoutMs)*time.Millisecond + 15*time.Second
	if hostTimeout < 20*time.Second {
		hostTimeout = 20 * time.Second
	}
	if hostTimeout > 120*time.Second {
		hostTimeout = 120 * time.Second
	}

	args := []string{
		"-sT",             // Unprivileged TCP connect scan (no CAP_NET_RAW needed)
		"-sV",             // Service/version detection
		"--version-light", // Fast version probes
		"-Pn",             // Skip ping discovery so firewalled hosts still get port-probed
		"-n",              // Skip reverse DNS
		"-T4",
		"--max-retries", "1",
		"--host-timeout", fmt.Sprintf("%ds", int(hostTimeout.Seconds())),
		"-p", strings.Join(portStrs, ","),
		"-oX", "-",
	}
	if strings.Contains(host, ":") {
		args = append(args, "-6")
	}
	args = append(args, host)

	runCtx, cancel := context.WithTimeout(ctx, hostTimeout+5*time.Second)
	defer cancel()

	cmd := exec.CommandContext(runCtx, "nmap", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func parseNmapXML(raw []byte, targetLabel, targetHost string, requestedPorts []int, totalElapsedMs int64) ([]portFinding, error) {
	var run nmapRunXML
	if err := xml.Unmarshal(raw, &run); err != nil {
		return nil, err
	}

	avgLatency := int64(0)
	if len(requestedPorts) > 0 {
		avgLatency = totalElapsedMs / int64(len(requestedPorts))
	}

	byPort := make(map[int]portFinding, len(requestedPorts))
	for _, host := range run.Hosts {
		for _, p := range host.Ports.Ports {
			state := normalizeNmapState(p.State.State)
			verParts := make([]string, 0, 3)
			if p.Service.Product != "" {
				verParts = append(verParts, p.Service.Product)
			}
			if p.Service.Version != "" {
				verParts = append(verParts, p.Service.Version)
			}
			if p.Service.ExtraInfo != "" {
				verParts = append(verParts, p.Service.ExtraInfo)
			}
			note := "Nmap state: " + p.State.State
			if p.State.Reason != "" {
				note += " (" + p.State.Reason + ")"
			}
			proto := p.Protocol
			if proto == "" {
				proto = "tcp"
			}
			byPort[p.PortID] = portFinding{
				TargetLabel:    targetLabel,
				TargetHost:     targetHost,
				Port:           p.PortID,
				Protocol:       proto,
				State:          state,
				LatencyMs:      avgLatency,
				ServiceName:    p.Service.Name,
				ServiceVersion: strings.Join(verParts, " "),
				Note:           note,
			}
		}
	}

	findings := make([]portFinding, 0, len(requestedPorts))
	for _, port := range requestedPorts {
		if f, ok := byPort[port]; ok {
			findings = append(findings, f)
		} else {
			findings = append(findings, portFinding{
				TargetLabel: targetLabel,
				TargetHost:  targetHost,
				Port:        port,
				Protocol:    "tcp",
				State:       "filtered",
				LatencyMs:   avgLatency,
				Note:        "Port omitted from Nmap output (treated as filtered).",
			})
		}
	}
	return findings, nil
}

func normalizeNmapState(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "open":
		return "open"
	case "closed":
		return "closed"
	default:
		return "filtered"
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
