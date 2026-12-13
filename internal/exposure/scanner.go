package exposure

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/store"
)

const (
	PerspectiveLANInternal    = "lan_internal"
	PerspectiveExternalRunner = "external_runner"
	maxScanWorkers            = 16
)

// ScanOptions configures an on-demand or scheduled exposure scan.
type ScanOptions struct {
	Ports       []int
	GatewayHost string
	Mode        string // "", "auto", "lan", "external"
}

type scanTarget struct {
	Label string
	Host  string
}

type externalScanRequest struct {
	Targets   []externalTarget `json:"targets"`
	Ports     []int            `json:"ports"`
	TimeoutMs int64            `json:"timeout_ms"`
}

type externalTarget struct {
	Label string `json:"label"`
	Host  string `json:"host"`
}

type externalScanResponse struct {
	RunnerLabel string                `json:"runner_label"`
	Findings    []externalPortFinding `json:"findings"`
}

type externalPortFinding struct {
	TargetLabel    string `json:"target_label"`
	TargetHost     string `json:"target_host"`
	Port           int    `json:"port"`
	Protocol       string `json:"protocol"`
	State          string `json:"state"`
	LatencyMs      int64  `json:"latency_ms"`
	Note           string `json:"note"`
	ServiceName    string `json:"service_name"`
	ServiceVersion string `json:"service_version"`
	Banner         string `json:"banner"`
	TLSInfo        string `json:"tls_info"`
	RiskLevel      string `json:"risk_level"`
	RiskSummary    string `json:"risk_summary"`
}

// Service performs public IP detection, TCP port scans, diff computation, and persistence.
type Service struct {
	store  *store.Store
	cfg    config.ExposureConfig
	logger *slog.Logger
	mu     sync.Mutex
}

// NewService constructs an exposure audit service.
func NewService(st *store.Store, cfg config.ExposureConfig, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	return &Service{
		store:  st,
		cfg:    cfg,
		logger: logger,
	}
}

// RunScan executes a full exposure audit and persists the snapshot + diffs to SQLite.
func (s *Service) RunScan(ctx context.Context, opts ScanOptions) (*store.ExposureScanDetail, error) {
	if !s.mu.TryLock() {
		return nil, errors.New("an exposure scan is already in progress")
	}
	defer s.mu.Unlock()

	startedAt := time.Now().UTC()

	ports := opts.Ports
	if len(ports) == 0 {
		ports = s.cfg.ScanPorts
	}
	gatewayHost := opts.GatewayHost
	if gatewayHost == "" {
		gatewayHost = s.cfg.GatewayHost
	}

	perspective := PerspectiveLANInternal
	runnerLabel := "local-unprivileged-tcp"
	useExternal := false
	switch opts.Mode {
	case "external":
		if s.cfg.ExternalScannerURL == "" {
			return nil, errors.New("external scan mode requested, but EXTERNAL_SCANNER_URL is not configured")
		}
		useExternal = true
	case "lan":
		useExternal = false
	default:
		if s.cfg.ExternalScannerURL != "" {
			useExternal = true
		}
	}
	if useExternal {
		perspective = PerspectiveExternalRunner
		runnerLabel = "external-webhook"
		// External runner checks public targets only; don't imply local gateway was scanned externally.
		gatewayHost = ""
	}

	ipStatus := DetectPublicIPs(ctx, s.logger, s.cfg.IPv4CheckURLs, s.cfg.IPv6CheckURLs, s.cfg.ScanTimeout)

	var targets []scanTarget
	if ipStatus.IPv4Status == "ok" && ipStatus.PublicIPv4 != "" {
		targets = append(targets, scanTarget{Label: "public_ipv4", Host: ipStatus.PublicIPv4})
	}
	if ipStatus.IPv6Status == "ok" && ipStatus.PublicIPv6 != "" {
		targets = append(targets, scanTarget{Label: "public_ipv6", Host: ipStatus.PublicIPv6})
	}
	if gatewayHost != "" && !useExternal {
		targets = append(targets, scanTarget{Label: "gateway", Host: gatewayHost})
	}

	var findings []store.PortFinding
	var scanErr error
	if len(targets) > 0 {
		if useExternal {
			var extLabel string
			findings, extLabel, scanErr = s.runExternalScan(ctx, targets, ports)
			if extLabel != "" {
				runnerLabel = extLabel
			}
			// If gateway is also configured while scanning public IPs externally, scan gateway locally?
			// Keeping external_runner strictly external prevents mixing perspectives in one scan snapshot.
		} else {
			findings = s.runLocalTCPScan(ctx, targets, ports)
		}
	}

	finishedAt := time.Now().UTC()
	scan := store.ExposureScan{
		StartedAt:   startedAt,
		FinishedAt:  finishedAt,
		Perspective: perspective,
		RunnerLabel: runnerLabel,
		PublicIPv4:  ipStatus.PublicIPv4,
		IPv4Status:  ipStatus.IPv4Status,
		IPv4Note:    ipStatus.IPv4Note,
		PublicIPv6:  ipStatus.PublicIPv6,
		IPv6Status:  ipStatus.IPv6Status,
		IPv6Note:    ipStatus.IPv6Note,
		GatewayHost: gatewayHost,
		Status:      "completed",
	}

	if scanErr != nil {
		scan.Status = "failed"
		scan.ErrorMessage = scanErr.Error()
		if _, err := s.store.SaveExposureScan(ctx, &scan, nil, nil); err != nil {
			s.logger.Error("failed to persist failed exposure scan",
				"component", "exposure",
				"operation", "save_failed_scan",
				"error", err.Error(),
			)
		}
		return nil, scanErr
	}

	openCount := 0
	for _, f := range findings {
		if f.State == "open" {
			openCount++
		}
	}
	scan.OpenCount = openCount

	prev, err := s.store.GetLatestExposureScan(ctx, perspective)
	if err != nil {
		s.logger.Warn("could not load previous exposure scan for diffing",
			"component", "exposure",
			"operation", "load_previous_scan",
			"perspective", perspective,
			"error", err.Error(),
		)
	}

	var diffs []store.ExposureDiff
	if prev != nil {
		diffs = ComputeDiffs(prev.Findings, findings, prev.Scan.ID, finishedAt)
		for _, d := range diffs {
			if d.ChangeType == "opened" {
				scan.DiffOpenedCount++
			} else if d.ChangeType == "closed" {
				scan.DiffClosedCount++
			}
		}
	}

	if _, err := s.store.SaveExposureScan(ctx, &scan, findings, diffs); err != nil {
		return nil, fmt.Errorf("persist exposure scan: %w", err)
	}

	s.logger.Info("exposure scan completed",
		"component", "exposure",
		"operation", "run_scan",
		"scan_id", scan.ID,
		"perspective", perspective,
		"targets", len(targets),
		"ports_per_target", len(ports),
		"open_count", scan.OpenCount,
		"diff_opened", scan.DiffOpenedCount,
		"diff_closed", scan.DiffClosedCount,
		"duration_ms", finishedAt.Sub(startedAt).Milliseconds(),
	)

	return &store.ExposureScanDetail{
		Scan:     scan,
		Findings: findings,
		Diffs:    diffs,
	}, nil
}

// StartBackgroundLoop runs periodic exposure scans if ScanInterval > 0.
func (s *Service) StartBackgroundLoop(ctx context.Context) {
	if s.cfg.ScanInterval <= 0 {
		s.logger.Info("periodic exposure scanning disabled", "component", "exposure", "operation", "scheduler")
		return
	}

	// Perform an initial scan shortly after startup so Overview has live data.
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		if _, err := s.RunScan(ctx, ScanOptions{}); err != nil {
			s.logger.Warn("initial exposure scan failed",
				"component", "exposure",
				"operation", "initial_scan",
				"error", err.Error(),
			)
		}
	}

	ticker := time.NewTicker(s.cfg.ScanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.RunScan(ctx, ScanOptions{}); err != nil {
				s.logger.Warn("scheduled exposure scan failed",
					"component", "exposure",
					"operation", "scheduled_scan",
					"error", err.Error(),
				)
			}
		}
	}
}

func (s *Service) runLocalTCPScan(ctx context.Context, targets []scanTarget, ports []int) []store.PortFinding {
	type job struct {
		target scanTarget
		port   int
		idx    int
	}

	total := len(targets) * len(ports)
	results := make([]store.PortFinding, total)
	jobs := make(chan job, total)

	idx := 0
	for _, t := range targets {
		for _, p := range ports {
			jobs <- job{target: t, port: p, idx: idx}
			idx++
		}
	}
	close(jobs)

	workers := maxScanWorkers
	if total < workers {
		workers = total
	}
	if workers < 1 {
		workers = 1
	}

	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := &net.Dialer{Timeout: s.cfg.ScanTimeout}
			for j := range jobs {
				if ctx.Err() != nil {
					results[j.idx] = store.PortFinding{
						TargetLabel: j.target.Label,
						TargetHost:  j.target.Host,
						Port:        j.port,
						Protocol:    "tcp",
						State:       "error",
						Note:        "scan cancelled",
					}
					continue
				}
				results[j.idx] = checkTCPPort(ctx, dialer, j.target, j.port, s.cfg.ScanTimeout)
			}
		}()
	}
	wg.Wait()
	return results
}

func checkTCPPort(ctx context.Context, dialer *net.Dialer, target scanTarget, port int, timeout time.Duration) store.PortFinding {
	addr := net.JoinHostPort(target.Host, strconv.Itoa(port))
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	latency := time.Since(start).Milliseconds()

	svcName, riskLevel, riskSummary := PortKnowledge(port)

	finding := store.PortFinding{
		TargetLabel: target.Label,
		TargetHost:  target.Host,
		Port:        port,
		Protocol:    "tcp",
		LatencyMs:   latency,
		ServiceName: svcName,
		RiskLevel:   "info",
	}

	if err == nil {
		_ = conn.Close()
		finding.State = "open"
		finding.RiskLevel = riskLevel
		finding.RiskSummary = riskSummary
		fp := FingerprintOpenPort(ctx, target.Host, port, timeout)
		if fp.ServiceName != "" {
			finding.ServiceName = fp.ServiceName
		}
		finding.ServiceVersion = fp.ServiceVersion
		finding.Banner = fp.Banner
		finding.TLSInfo = fp.TLSInfo
		if target.Label == "public_ipv4" || target.Label == "public_ipv6" {
			finding.Note = "Verified from LAN perspective (may reflect NAT hairpinning rather than true external reachability)."
		} else {
			finding.Note = "Port accepted TCP connection on local gateway."
		}
		return finding
	}

	var netErr net.Error
	if errors.Is(err, syscall.ECONNREFUSED) {
		finding.State = "closed"
		finding.Note = "Connection refused."
	} else if errors.As(err, &netErr) && netErr.Timeout() {
		finding.State = "filtered"
		finding.Note = "Timed out (filtered or unreachable)."
	} else {
		finding.State = "filtered"
		finding.Note = err.Error()
	}
	return finding
}

func (s *Service) runExternalScan(ctx context.Context, targets []scanTarget, ports []int) ([]store.PortFinding, string, error) {
	reqPayload := externalScanRequest{
		Targets:   make([]externalTarget, 0, len(targets)),
		Ports:     ports,
		TimeoutMs: s.cfg.ScanTimeout.Milliseconds(),
	}
	for _, t := range targets {
		reqPayload.Targets = append(reqPayload.Targets, externalTarget{Label: t.Label, Host: t.Host})
	}

	body, err := json.Marshal(reqPayload)
	if err != nil {
		return nil, "", fmt.Errorf("marshal external scan request: %w", err)
	}

	timeout := s.cfg.ScanTimeout*time.Duration(len(ports)) + 10*time.Second
	if timeout < 15*time.Second {
		timeout = 15 * time.Second
	}
	if timeout > 90*time.Second {
		timeout = 90 * time.Second
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.cfg.ExternalScannerURL, bytes.NewReader(body))
	if err != nil {
		return nil, "", fmt.Errorf("build external scanner request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "NetWatch/1.0")
	if s.cfg.ExternalScannerToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.cfg.ExternalScannerToken)
	}

	safeExternalURL := config.RedactURL(s.cfg.ExternalScannerURL)
	client := &http.Client{Timeout: timeout}
	start := time.Now()
	resp, err := client.Do(req)
	durationMs := time.Since(start).Milliseconds()
	if err != nil {
		s.logger.Error("external scanner webhook request failed",
			"component", "exposure",
			"operation", "external_scan",
			"target", safeExternalURL,
			"duration_ms", durationMs,
			"error", err.Error(),
		)
		return nil, "", fmt.Errorf("external scanner request failed: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, "", fmt.Errorf("read external scanner response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		s.logger.Error("external scanner returned non-2xx status",
			"component", "exposure",
			"operation", "external_scan",
			"target", safeExternalURL,
			"status_code", resp.StatusCode,
			"duration_ms", durationMs,
		)
		return nil, "", fmt.Errorf("external scanner returned HTTP %d", resp.StatusCode)
	}

	var extResp externalScanResponse
	if err := json.Unmarshal(respBytes, &extResp); err != nil {
		return nil, "", fmt.Errorf("decode external scanner response: %w", err)
	}

	findings := make([]store.PortFinding, 0, len(extResp.Findings))
	for _, f := range extResp.Findings {
		proto := f.Protocol
		if proto == "" {
			proto = "tcp"
		}
		state := f.State
		switch state {
		case "open", "closed", "filtered", "error":
		default:
			state = "filtered"
		}
		svcName, knownRisk, knownSummary := PortKnowledge(f.Port)
		if f.ServiceName != "" {
			svcName = sanitizeASCII(f.ServiceName, 48)
		}
		riskLevel := f.RiskLevel
		riskSummary := f.RiskSummary
		if state == "open" {
			if riskLevel == "" {
				riskLevel = knownRisk
			}
			if riskSummary == "" {
				riskSummary = knownSummary
			}
		} else {
			riskLevel = "info"
		}
		findings = append(findings, store.PortFinding{
			TargetLabel:    f.TargetLabel,
			TargetHost:     f.TargetHost,
			Port:           f.Port,
			Protocol:       proto,
			State:          state,
			LatencyMs:      f.LatencyMs,
			Note:           f.Note,
			ServiceName:    svcName,
			ServiceVersion: sanitizeASCII(f.ServiceVersion, 80),
			Banner:         sanitizeASCII(f.Banner, 160),
			TLSInfo:        sanitizeASCII(f.TLSInfo, 160),
			RiskLevel:      riskLevel,
			RiskSummary:    sanitizeASCII(riskSummary, 220),
		})
	}
	return findings, extResp.RunnerLabel, nil
}
