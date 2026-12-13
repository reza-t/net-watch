package api

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/netwatch/netwatch/internal/store"
	"github.com/netwatch/netwatch/internal/tracker"
)

func (s *Server) handleTrackerSummary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	dur, label := tracker.ParseWindow(r.URL.Query().Get("window"))
	since := time.Now().UTC().Add(-dur)

	summary, err := s.store.GetTrackerSummary(r.Context(), since)
	if err != nil {
		s.logger.Error("failed to query tracker summary", "component", "api", "operation", "tracker_summary", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to load tracker summary")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"window":         label,
		"summary":        summary,
		"adguard_status": s.tracker.Status(),
	})
}

func (s *Server) handleTrackerEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	q := r.URL.Query()
	dur, label := tracker.ParseWindow(q.Get("window"))
	limit := 200
	if raw := q.Get("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 && n <= 1000 {
			limit = n
		}
	}

	events, err := s.store.QueryTrackerEvents(r.Context(), store.TrackerEventFilter{
		ClientIP: strings.TrimSpace(q.Get("client")),
		Category: strings.TrimSpace(q.Get("category")),
		Status:   strings.TrimSpace(q.Get("status")),
		Search:   strings.TrimSpace(q.Get("q")),
		Since:    time.Now().UTC().Add(-dur),
		Limit:    limit,
	})
	if err != nil {
		s.logger.Error("failed to query tracker events", "component", "api", "operation", "tracker_events", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to query tracker events")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"window": label,
		"events": events,
	})
}

func (s *Server) handleTrackerTimeline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	q := r.URL.Query()
	dur, label := tracker.ParseWindow(q.Get("window"))
	bucketMins := 60
	switch label {
	case "1h":
		bucketMins = 5
	case "6h":
		bucketMins = 30
	case "7d":
		bucketMins = 360
	}

	buckets, err := s.store.GetClientTimeline(r.Context(), strings.TrimSpace(q.Get("client")), time.Now().UTC().Add(-dur), bucketMins)
	if err != nil {
		s.logger.Error("failed to query client timeline", "component", "api", "operation", "tracker_timeline", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to load timeline")
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"window":         label,
		"bucket_minutes": bucketMins,
		"buckets":        buckets,
	})
}

func (s *Server) handleTrackerExplain(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	q := r.URL.Query()
	expl, err := tracker.BuildAdExplanation(r.Context(), s.store, strings.TrimSpace(q.Get("client")), q.Get("window"))
	if err != nil {
		s.logger.Error("failed to build ad explanation", "component", "api", "operation", "tracker_explain", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "failed to build explanation")
		return
	}
	writeJSON(w, http.StatusOK, expl)
}

func (s *Server) handleTrackerSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	inserted, err := s.tracker.SyncOnce(r.Context())
	if err != nil {
		status := http.StatusBadGateway
		if strings.Contains(err.Error(), "not configured") {
			status = http.StatusBadRequest
		} else if strings.Contains(err.Error(), "already in progress") {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{
			"error":          err.Error(),
			"adguard_status": s.tracker.Status(),
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"inserted":       inserted,
		"adguard_status": s.tracker.Status(),
	})
}

type createRuleRequest struct {
	Pattern     string `json:"pattern"`
	MatchType   string `json:"match_type"`
	Category    string `json:"category"`
	IsDoHBypass bool   `json:"is_doh_bypass"`
	Description string `json:"description"`
}

type patchRuleRequest struct {
	Enabled bool `json:"enabled"`
}

func (s *Server) handleRulesCollection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		rules, err := s.store.ListRules(r.Context())
		if err != nil {
			s.logger.Error("failed to list tracker rules", "component", "api", "operation", "list_rules", "error", err.Error())
			writeError(w, http.StatusInternalServerError, "failed to list rules")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"rules": rules})

	case http.MethodPost:
		var req createRuleRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 16*1024)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		if req.MatchType == "" {
			req.MatchType = "suffix"
		}
		if err := ValidateRuleInput(req.Pattern, req.MatchType, req.Category); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		isDoH := req.IsDoHBypass || req.Category == tracker.CategoryDNSBypassCanary
		created, err := s.store.CreateRule(r.Context(), store.TrackerRule{
			Pattern:     req.Pattern,
			MatchType:   req.MatchType,
			Category:    req.Category,
			IsDoHBypass: isDoH,
			Description: strings.TrimSpace(req.Description),
		})
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "unique") {
				writeError(w, http.StatusConflict, "a rule with this pattern already exists")
				return
			}
			s.logger.Error("failed to create tracker rule", "component", "api", "operation", "create_rule", "error", err.Error())
			writeError(w, http.StatusInternalServerError, "failed to create rule")
			return
		}
		if err := s.tracker.ReloadRules(r.Context(), true); err != nil {
			s.logger.Warn("failed to reload/recategorize after rule create", "component", "api", "error", err.Error())
		}
		writeJSON(w, http.StatusCreated, created)

	default:
		writeMethodNotAllowed(w, "GET, POST")
	}
}

func (s *Server) handleRuleItem(w http.ResponseWriter, r *http.Request) {
	rawID := strings.TrimPrefix(r.URL.Path, "/api/rules/")
	id, err := strconv.ParseInt(rawID, 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}

	switch r.Method {
	case http.MethodPatch:
		var req patchRuleRequest
		if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024)).Decode(&req); err != nil {
			writeError(w, http.StatusBadRequest, "invalid JSON payload")
			return
		}
		updated, err := s.store.UpdateRuleEnabled(r.Context(), id, req.Enabled)
		if err != nil {
			s.logger.Error("failed to update rule", "component", "api", "rule_id", id, "error", err.Error())
			writeError(w, http.StatusInternalServerError, "failed to update rule")
			return
		}
		if !updated {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
		if err := s.tracker.ReloadRules(r.Context(), true); err != nil {
			s.logger.Warn("failed to reload/recategorize after rule toggle", "component", "api", "error", err.Error())
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "enabled": req.Enabled})

	case http.MethodDelete:
		deleted, isBuiltin, err := s.store.DeleteRule(r.Context(), id)
		if err != nil {
			s.logger.Error("failed to delete rule", "component", "api", "rule_id", id, "error", err.Error())
			writeError(w, http.StatusInternalServerError, "failed to delete rule")
			return
		}
		if isBuiltin {
			writeError(w, http.StatusBadRequest, "built-in rules cannot be deleted; disable them instead")
			return
		}
		if !deleted {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
		if err := s.tracker.ReloadRules(r.Context(), true); err != nil {
			s.logger.Warn("failed to reload/recategorize after rule delete", "component", "api", "error", err.Error())
		}
		writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})

	default:
		writeMethodNotAllowed(w, "PATCH, DELETE")
	}
}
