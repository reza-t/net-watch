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
		"status":   "ok",
		"time":     time.Now().UTC().Format(time.RFC3339),
		"adguard":  s.tracker.Status(),
		"fritzbox": s.fritzbox.Status(),
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	snap, err := s.gatherPostureSnapshot(r.Context())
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
		"latest_scan":        snap.latestScan,
		"latest_lan_audit":   snap.latestLANAudit,
		"latest_fritzbox":    snap.latestFritz,
		"fritzbox_status":    s.fritzbox.Status(),
		"tracker_summary":    snap.trackerSummary,
		"adguard_status":     s.tracker.Status(),
		"recent_inspections": snap.recentPCAPs,
		"analysis":           snap.analysis,
		"config": map[string]any{
			"gateway_host":                s.cfg.Exposure.GatewayHost,
			"lan_subnet":                  s.cfg.Exposure.LANSubnet,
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
	snap, err := s.gatherPostureSnapshot(r.Context())
	if err != nil {
		s.logger.Error("failed to compute security posture analysis",
			"component", "api",
			"operation", "analysis",
			"error", err.Error(),
		)
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, snap.analysis)
}

type postureSnapshot struct {
	latestScan     *store.ExposureScanDetail
	latestLANAudit *store.LANAuditDetail
	latestFritz    *store.FritzBoxSnapshot
	trackerSummary *store.TrackerSummary
	recentPCAPs    []store.PCAPInspection
	analysis       exposure.PostureAnalysis
}

func (s *Server) gatherPostureSnapshot(ctx context.Context) (postureSnapshot, error) {
	var out postureSnapshot
	var err error

	out.latestScan, err = s.store.GetLatestExposureScan(ctx, "")
	if err != nil {
		return out, err
	}

	since24h := time.Now().UTC().Add(-24 * time.Hour)
	out.trackerSummary, err = s.store.GetTrackerSummary(ctx, since24h)
	if err != nil {
		return out, err
	}

	out.recentPCAPs, err = s.store.ListPCAPInspections(ctx, 5)
	if err != nil {
		s.logger.Warn("failed to load recent PCAP inspections for overview",
			"component", "api",
			"operation", "overview",
			"error", err.Error(),
		)
	}

	out.latestLANAudit, err = s.store.GetLatestLANAudit(ctx)
	if err != nil {
		s.logger.Warn("failed to load latest LAN audit for overview", "component", "api", "error", err.Error())
	}

	out.latestFritz, err = s.store.GetLatestFritzBoxSnapshot(ctx)
	if err != nil {
		s.logger.Warn("failed to load latest FRITZ!Box snapshot for overview", "component", "api", "error", err.Error())
	}

	agStatus := s.tracker.Status()
	out.analysis = exposure.BuildFullAnalysis(
		out.latestScan,
		out.trackerSummary,
		agStatus.Configured,
		agStatus.Connected,
		s.cfg.Exposure.ExternalScannerURL != "",
		out.recentPCAPs,
		out.latestLANAudit,
		out.latestFritz,
	)

	return out, nil
}
