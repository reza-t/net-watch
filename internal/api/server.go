package api

import (
	"encoding/json"
	"io/fs"
	"log/slog"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/exposure"
	"github.com/netwatch/netwatch/internal/fritzbox"
	"github.com/netwatch/netwatch/internal/pcap"
	"github.com/netwatch/netwatch/internal/store"
	"github.com/netwatch/netwatch/internal/tracker"
)

// Server wires HTTP routes, security middlewares, and embedded static UI assets.
type Server struct {
	cfg       config.Config
	store     *store.Store
	exposure  *exposure.Service
	tracker   *tracker.Service
	fritzbox  *fritzbox.Service
	inspector *pcap.Inspector
	logger    *slog.Logger
	staticFS  fs.FS
	handler   http.Handler
}

// NewServer constructs the NetWatch HTTP API + embedded SPA server.
func NewServer(
	cfg config.Config,
	st *store.Store,
	exp *exposure.Service,
	trk *tracker.Service,
	fb *fritzbox.Service,
	ins *pcap.Inspector,
	staticFS fs.FS,
	logger *slog.Logger,
) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	if fb == nil {
		fb = fritzbox.NewService(st, cfg.FritzBox, logger)
	}
	s := &Server{
		cfg:       cfg,
		store:     st,
		exposure:  exp,
		tracker:   trk,
		fritzbox:  fb,
		inspector: ins,
		logger:    logger,
		staticFS:  staticFS,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/health", s.handleHealth)
	mux.HandleFunc("/api/csrf", s.handleCSRFToken)
	mux.HandleFunc("/api/overview", s.handleOverview)
	mux.HandleFunc("/api/analysis", s.handleAnalysis)

	mux.HandleFunc("/api/exposure/scan", s.handleExposureTrigger)
	mux.HandleFunc("/api/exposure/scans", s.handleExposureScans)
	mux.HandleFunc("/api/exposure/scans/", s.handleExposureScanByID)
	mux.HandleFunc("/api/scanner/status", s.handleScannerStatus)
	mux.HandleFunc("/api/scanner/discover", s.handleScannerDiscover)
	mux.HandleFunc("/api/lan/audit", s.handleLANAudits)
	mux.HandleFunc("/api/lan/audit/", s.handleLANAuditByID)
	mux.HandleFunc("/api/fritzbox/status", s.handleFritzBoxStatus)
	mux.HandleFunc("/api/fritzbox/sync", s.handleFritzBoxSync)

	mux.HandleFunc("/api/trackers/summary", s.handleTrackerSummary)
	mux.HandleFunc("/api/trackers/events", s.handleTrackerEvents)
	mux.HandleFunc("/api/trackers/timeline", s.handleTrackerTimeline)
	mux.HandleFunc("/api/trackers/explain", s.handleTrackerExplain)
	mux.HandleFunc("/api/trackers/sync", s.handleTrackerSync)

	mux.HandleFunc("/api/rules", s.handleRulesCollection)
	mux.HandleFunc("/api/rules/", s.handleRuleItem)

	mux.HandleFunc("/api/pcap/inspect", s.handlePCAPInspect)
	mux.HandleFunc("/api/pcap/inspections", s.handlePCAPInspections)
	mux.HandleFunc("/api/pcap/inspections/", s.handlePCAPInspectionByID)
	mux.HandleFunc("/api/pcap/fritzbox/interfaces", s.handlePCAPFritzBoxInterfaces)
	mux.HandleFunc("/api/pcap/capture", s.handlePCAPFritzBoxCapture)

	fileServer := http.FileServer(http.FS(staticFS))
	mux.Handle("/", ensureCSRFCookieOnRoot(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "API endpoint not found")
			return
		}
		fileServer.ServeHTTP(w, r)
	}), logger))

	h := s.csrfMiddleware(mux)
	h = s.securityHeadersMiddleware(h)
	h = s.loggingAndRecoveryMiddleware(h)
	s.handler = h
	return s
}

// Handler returns the root http.Handler.
func (s *Server) Handler() http.Handler {
	return s.handler
}

func (s *Server) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
		next.ServeHTTP(w, r)
	})
}

type statusCapturingWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (w *statusCapturingWriter) WriteHeader(code int) {
	w.status = code
	w.wroteHeader = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusCapturingWriter) Write(p []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
	}
	return w.ResponseWriter.Write(p)
}

func (s *Server) loggingAndRecoveryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusCapturingWriter{ResponseWriter: w, status: http.StatusOK}

		defer func() {
			if rec := recover(); rec != nil {
				s.logger.Error("recovered from panic in HTTP handler",
					"component", "api",
					"operation", "http_request",
					"method", r.Method,
					"path", r.URL.Path,
					"panic", rec,
					"stack", string(debug.Stack()),
				)
				if !sw.wroteHeader {
					writeError(sw, http.StatusInternalServerError, "internal server error")
				}
			}
		}()

		next.ServeHTTP(sw, r)

		if strings.HasPrefix(r.URL.Path, "/api/") {
			s.logger.Debug("handled API request",
				"component", "api",
				"method", r.Method,
				"path", r.URL.Path,
				"status", sw.status,
				"duration_ms", time.Since(start).Milliseconds(),
			)
		}
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeMethodNotAllowed(w http.ResponseWriter, allowed string) {
	w.Header().Set("Allow", allowed)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}
