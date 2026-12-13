package api

import (
	"context"
	"net/http"
	"time"

	"github.com/netwatch/netwatch/internal/exposure"
	"github.com/netwatch/netwatch/internal/store"
)

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"time":    time.Now().UTC().Format(time.RFC3339),
		"adguard": s.tracker.Status(),
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	latestScan, trackerSummary, recentPCAPs, analysis, err := s.gatherPostureSnapshot(r.Context())
	if err != nil {
		s.logger.Error("failed to build overview posture snapshot",
			"component", "api",
			"operation", "overview",
			"error", err.Error(),
		)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"latest_scan":        latestScan,
		"tracker_summary":    trackerSummary,
		"adguard_status":     s.tracker.Status(),
		"recent_inspections": recentPCAPs,
		"analysis":           analysis,
		"config": map[string]any{
			"gateway_host":                s.cfg.Exposure.GatewayHost,
			"external_scanner_configured": s.cfg.Exposure.ExternalScannerURL != "",
			"pcap_max_upload_mb":          s.cfg.PCAP.MaxUploadMB,
			"default_scan_ports":          s.cfg.Exposure.ScanPorts,
		},
	})
}

func (s *Server) handleAnalysis(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	_, _, _, analysis, err := s.gatherPostureSnapshot(r.Context())
	if err != nil {
		s.logger.Error("failed to compute security posture analysis",
			"component", "api",
			"operation", "analysis",
			"error", err.Error(),
		)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, analysis)
}

func (s *Server) gatherPostureSnapshot(ctx context.Context) (
	*store.ExposureScanDetail,
	*store.TrackerSummary,
	[]store.PCAPInspection,
	exposure.PostureAnalysis,
	error,
) {
	latestScan, err := s.store.GetLatestExposureScan(ctx, "")
	if err != nil {
		return nil, nil, nil, exposure.PostureAnalysis{}, err
	}

	since24h := time.Now().UTC().Add(-24 * time.Hour)
	trackerSummary, err := s.store.GetTrackerSummary(ctx, since24h)
	if err != nil {
		return nil, nil, nil, exposure.PostureAnalysis{}, err
	}

	recentPCAPs, err := s.store.ListPCAPInspections(ctx, 5)
	if err != nil {
		s.logger.Warn("failed to load recent PCAP inspections for overview",
			"component", "api",
			"operation", "overview",
			"error", err.Error(),
		)
	}

	agStatus := s.tracker.Status()
	analysis := exposure.BuildAnalysis(
		latestScan,
		trackerSummary,
		agStatus.Configured,
		agStatus.Connected,
		s.cfg.Exposure.ExternalScannerURL != "",
		recentPCAPs,
	)

	return latestScan, trackerSummary, recentPCAPs, analysis, nil
}
