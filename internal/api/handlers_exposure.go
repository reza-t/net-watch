package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/netwatch/netwatch/internal/exposure"
)

type triggerScanRequest struct {
	Ports       []int  `json:"ports"`
	GatewayHost string `json:"gateway_host"`
	Mode        string `json:"mode"`
}

func (s *Server) handleExposureScans(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	limit := 20
	if raw := r.URL.Query().Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 100 {
			limit = n
		}
	}

	scans, err := s.store.ListExposureScans(r.Context(), limit)
	if err != nil {
		s.logger.Error("failed to list exposure scans", "component", "api", "operation", "list_exposure_scans", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to list exposure scans")
		return
	}
	latest, err := s.store.GetLatestExposureScan(r.Context(), "")
	if err != nil {
		s.logger.Error("failed to load latest exposure scan", "component", "api", "operation", "latest_exposure_scan", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to load latest exposure scan")
		return
	}

	agStatus := s.tracker.Status()
	analysis := exposure.BuildAnalysis(latest, nil, agStatus.Configured, agStatus.Connected, s.cfg.Exposure.ExternalScannerURL != "", nil)

	writeJSON(w, http.StatusOK, map[string]any{
		"latest":                      latest,
		"history":                     scans,
		"analysis":                    analysis,
		"default_ports":               s.cfg.Exposure.ScanPorts,
		"default_gateway_host":        s.cfg.Exposure.GatewayHost,
		"external_scanner_configured": s.cfg.Exposure.ExternalScannerURL != "",
	})
}

func (s *Server) handleExposureScanByID(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	rawID := strings.TrimPrefix(r.URL.Path, "/api/exposure/scans/")
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid scan id")
		return
	}

	detail, err := s.store.GetExposureScanByID(r.Context(), id)
	if err != nil {
		s.logger.Error("failed to load exposure scan by ID", "component", "api", "scan_id", id, "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to load exposure scan")
		return
	}
	if detail == nil {
		writeError(w, http.StatusNotFound, "exposure scan not found")
		return
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Server) handleExposureTrigger(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}

	var req triggerScanRequest
	if r.Body != nil {
		body, err := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		if err != nil {
			writeError(w, http.StatusBadRequest, "failed to read request body")
			return
		}
		if len(strings.TrimSpace(string(body))) > 0 {
			if err := json.Unmarshal(body, &req); err != nil {
				writeError(w, http.StatusBadRequest, "invalid JSON payload")
				return
			}
		}
	}

	var ports []int
	if len(req.Ports) > 0 {
		validated, err := ValidatePorts(req.Ports)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		ports = validated
	}

	gateway := strings.TrimSpace(req.GatewayHost)
	if gateway != "" {
		if err := ValidateHost(gateway); err != nil {
			writeError(w, http.StatusBadRequest, "invalid gateway_host: "+err.Error())
			return
		}
	}

	mode := strings.TrimSpace(req.Mode)
	switch mode {
	case "", "auto", "lan", "external":
	default:
		writeError(w, http.StatusBadRequest, "invalid scan mode (allowed: auto, lan, external)")
		return
	}

	detail, err := s.exposure.RunScan(r.Context(), exposure.ScanOptions{
		Ports:       ports,
		GatewayHost: gateway,
		Mode:        mode,
	})
	if err != nil {
		status := http.StatusInternalServerError
		if strings.Contains(err.Error(), "already in progress") {
			status = http.StatusConflict
		} else if strings.Contains(err.Error(), "not configured") {
			status = http.StatusBadRequest
		}
		s.logger.Warn("exposure scan trigger returned error", "component", "api", "operation", "trigger_scan", "error", err.Error())
		writeError(w, status, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, detail)
}
