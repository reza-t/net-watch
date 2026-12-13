package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/netwatch/netwatch/internal/exposure"
	"github.com/netwatch/netwatch/internal/store"
)

type lanAuditRequestBody struct {
	CIDR     string `json:"cidr"`
	Ports    []int  `json:"ports"`
	MaxHosts int    `json:"max_hosts"`
}

type runnerAuditLANResponse struct {
	CIDR        string              `json:"cidr"`
	RunnerLabel string              `json:"runner_label"`
	Hosts       []runnerAuditedHost `json:"hosts"`
}

type runnerAuditedHost struct {
	IP       string                `json:"ip"`
	Hostname string                `json:"hostname"`
	MAC      string                `json:"mac"`
	Vendor   string                `json:"vendor"`
	Status   string                `json:"status"`
	Ports    []runnerAuditedPort   `json:"ports"`
}

type runnerAuditedPort struct {
	Port           int    `json:"port"`
	Protocol       string `json:"protocol"`
	State          string `json:"state"`
	ServiceName    string `json:"service_name"`
	ServiceVersion string `json:"service_version"`
	Banner         string `json:"banner"`
	TLSInfo        string `json:"tls_info"`
}

func (s *Server) handleLANAudits(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		latest, err := s.store.GetLatestLANAudit(r.Context())
		if err != nil {
			s.logger.Error("failed to load latest LAN audit", "component", "api", "error", err.Error())
			writeError(w, http.StatusInternalServerError, "failed to load LAN audit")
			return
		}
		history, err := s.store.ListLANAudits(r.Context(), 15)
		if err != nil {
			s.logger.Warn("failed to list LAN audits", "component", "api", "error", err.Error())
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"latest":             latest,
			"history":            history,
			"default_lan_subnet": s.cfg.Exposure.LANSubnet,
		})

	case http.MethodPost:
		s.handleRunLANAudit(w, r)

	default:
		writeMethodNotAllowed(w, "GET, POST")
	}
}

func (s *Server) handleLANAuditByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/lan/audit/")
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid LAN audit id")
		return
	}
	detail, err := s.store.GetLANAuditByID(r.Context(), id)
	if err != nil {
		s.logger.Error("failed to load LAN audit by id", "component", "api", "audit_id", id, "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to load LAN audit")
		return
	}
	if detail == nil {
		writeError(w, http.StatusNotFound, "LAN audit not found")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleRunLANAudit(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(s.cfg.Exposure.ExternalScannerURL) == "" {
		writeError(w, http.StatusBadRequest, "Nmap runner is not configured (EXTERNAL_SCANNER_URL required for full LAN port audit)")
		return
	}

	var req lanAuditRequestBody
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 16*1024))
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON payload")
				return
			}
		}
	}

	cidrStr := strings.TrimSpace(req.CIDR)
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
		writeError(w, http.StatusBadRequest, "LAN audit is restricted to private subnets (RFC 1918 / IPv6 ULA)")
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

	var validatedPorts []int
	if len(req.Ports) > 0 {
		if len(req.Ports) > 64 {
			writeError(w, http.StatusBadRequest, "maximum 64 ports allowed for full LAN audit")
			return
		}
		vp, err := ValidatePorts(req.Ports)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		validatedPorts = vp
	}

	auditURL, err := deriveRunnerEndpoint(s.cfg.Exposure.ExternalScannerURL, "/audit-lan")
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	startedAt := time.Now().UTC()
	payloadBytes, _ := json.Marshal(lanAuditRequestBody{
		CIDR:     prefix.String(),
		Ports:    validatedPorts,
		MaxHosts: req.MaxHosts,
	})

	reqCtx, cancel := context.WithTimeout(r.Context(), 120*time.Second)
	defer cancel()

	extReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, auditURL, bytes.NewReader(payloadBytes))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create runner LAN audit request")
		return
	}
	extReq.Header.Set("Content-Type", "application/json")
	if s.cfg.Exposure.ExternalScannerToken != "" {
		extReq.Header.Set("Authorization", "Bearer "+s.cfg.Exposure.ExternalScannerToken)
	}

	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(extReq)
	if err != nil {
		s.logger.Warn("runner LAN port audit failed", "component", "api", "operation", "lan_audit", "cidr", prefix.String(), "error", err.Error())
		writeError(w, http.StatusBadGateway, "LAN audit runner request failed: "+err.Error())
		return
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		writeError(w, http.StatusBadGateway, "failed to read runner LAN audit response")
		return
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		writeError(w, http.StatusBadGateway, fmt.Sprintf("runner LAN audit returned HTTP %d", resp.StatusCode))
		return
	}

	var rResp runnerAuditLANResponse
	if err := json.Unmarshal(body, &rResp); err != nil {
		writeError(w, http.StatusBadGateway, "invalid runner LAN audit JSON")
		return
	}

	activity24h, err := s.store.GetClientActivity24h(r.Context(), time.Now().UTC().Add(-24*time.Hour))
	if err != nil {
		s.logger.Warn("failed to load 24h AdGuard client activity for LAN audit", "component", "api", "error", err.Error())
		activity24h = map[string]store.ClientActivity{}
	}

	fritzByIP := make(map[string]store.FritzBoxHost)
	if latestFritz, err := s.store.GetLatestFritzBoxSnapshot(r.Context()); err == nil && latestFritz != nil {
		for _, fh := range latestFritz.Hosts {
			fritzByIP[fh.IP] = fh
		}
	}

	hosts := make([]store.LANHost, 0, len(rResp.Hosts))
	totalOpen := 0
	highRiskHosts := 0
	unseenCount := 0

	for _, rh := range rResp.Hosts {
		act, seen := activity24h[rh.IP]
		if !seen {
			unseenCount++
		}
		fh := fritzByIP[rh.IP]
		mac := rh.MAC
		if mac == "" {
			mac = fh.MAC
		}

		hostRisk := "clean"
		ports := make([]store.LANHostPort, 0, len(rh.Ports))
		for _, rp := range rh.Ports {
			svc, risk, summary := exposure.PortKnowledge(rp.Port)
			if rp.ServiceName != "" {
				svc = rp.ServiceName
			}
			proto := rp.Protocol
			if proto == "" {
				proto = "tcp"
			}
			if riskRank(risk) < riskRank(hostRisk) {
				hostRisk = risk
			}
			ports = append(ports, store.LANHostPort{
				Port:           rp.Port,
				Protocol:       proto,
				State:          "open",
				ServiceName:    svc,
				ServiceVersion: rp.ServiceVersion,
				Banner:         rp.Banner,
				TLSInfo:        rp.TLSInfo,
				RiskLevel:      risk,
				RiskSummary:    summary,
			})
			totalOpen++
		}
		if hostRisk == "critical" || hostRisk == "high" {
			highRiskHosts++
		}

		hosts = append(hosts, store.LANHost{
			IP:            rh.IP,
			Hostname:      rh.Hostname,
			MAC:           mac,
			Vendor:        rh.Vendor,
			FritzName:     fh.HostName,
			SeenInAdGuard: seen,
			AdGuardLabel:  act.DisplayName,
			QueryCount24h: act.Total24h,
			DoHHits24h:    act.DoHHits24h,
			RiskLevel:     hostRisk,
			OpenPortCount: len(ports),
			Ports:         ports,
		})
	}

	audit := store.LANAudit{
		CIDR:               rResp.CIDR,
		StartedAt:          startedAt,
		FinishedAt:         time.Now().UTC(),
		RunnerLabel:        rResp.RunnerLabel,
		HostCount:          len(hosts),
		OpenPortCount:      totalOpen,
		HighRiskCount:      highRiskHosts,
		UnseenAdGuardCount: unseenCount,
		Status:             "completed",
	}

	if _, err := s.store.SaveLANAudit(r.Context(), &audit, hosts); err != nil {
		s.logger.Error("failed to save LAN audit", "component", "api", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to save LAN audit")
		return
	}

	s.logger.Info("LAN device & port audit completed",
		"component", "api",
		"operation", "lan_audit",
		"cidr", audit.CIDR,
		"hosts", audit.HostCount,
		"open_ports", audit.OpenPortCount,
		"high_risk_hosts", audit.HighRiskCount,
		"unseen_adguard", audit.UnseenAdGuardCount,
	)

	writeJSON(w, http.StatusOK, store.LANAuditDetail{
		Audit: audit,
		Hosts: hosts,
	})
}

func (s *Server) handleFritzBoxStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	snap, err := s.store.GetLatestFritzBoxSnapshot(r.Context())
	if err != nil {
		s.logger.Error("failed to load FRITZ!Box snapshot", "component", "api", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to load FRITZ!Box snapshot")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   s.fritzbox.Status(),
		"snapshot": snap,
	})
}

func (s *Server) handleFritzBoxSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	snap, err := s.fritzbox.SyncOnce(r.Context())
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "not configured") {
			status = http.StatusBadRequest
		} else if strings.Contains(err.Error(), "already in progress") {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{
			"error":  err.Error(),
			"status": s.fritzbox.Status(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":   s.fritzbox.Status(),
		"snapshot": snap,
	})
}

func riskRank(level string) int {
	switch level {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}
