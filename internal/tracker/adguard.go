package tracker

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/store"
)

// AdGuardStatus exposes sanitized health and sync state for the UI/API.
type AdGuardStatus struct {
	Configured   bool      `json:"configured"`
	Connected    bool      `json:"connected"`
	AdGuardURL   string    `json:"adguard_url,omitempty"`
	LastSyncAt   time.Time `json:"last_sync_at,omitempty"`
	LastInserted int       `json:"last_inserted"`
	LastError    string    `json:"last_error,omitempty"`
}

// Service polls an existing AdGuard Home instance and manages tracker rules.
type Service struct {
	store       *store.Store
	cfg         config.AdGuardConfig
	categorizer *Categorizer
	client      *http.Client
	logger      *slog.Logger

	syncMu   sync.Mutex
	statusMu sync.RWMutex
	status   AdGuardStatus
}

// NewService constructs an AdGuard Home poller and rule categorizer.
func NewService(st *store.Store, cfg config.AdGuardConfig, cat *Categorizer, logger *slog.Logger) *Service {
	if logger == nil {
		logger = slog.Default()
	}
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: cfg.TLSInsecureSkipVerify, //nolint:gosec // explicit opt-in for self-signed LAN AdGuard cert
		},
	}
	httpClient := &http.Client{
		Timeout:   15 * time.Second,
		Transport: transport,
	}

	return &Service{
		store:       st,
		cfg:         cfg,
		categorizer: cat,
		client:      httpClient,
		logger:      logger,
		status: AdGuardStatus{
			Configured: strings.TrimSpace(cfg.URL) != "",
			AdGuardURL: sanitizeURL(cfg.URL),
		},
	}
}

// Status returns the current sanitized AdGuard Home connection status.
func (s *Service) Status() AdGuardStatus {
	s.statusMu.RLock()
	defer s.statusMu.RUnlock()
	return s.status
}

// Categorizer returns the live domain categorizer.
func (s *Service) Categorizer() *Categorizer {
	return s.categorizer
}

// ReloadRules refreshes the in-memory categorizer from SQLite and optionally reclassifies existing events.
func (s *Service) ReloadRules(ctx context.Context, recategorize bool) error {
	rules, err := s.store.ListRules(ctx)
	if err != nil {
		return fmt.Errorf("load tracker rules: %w", err)
	}
	s.categorizer.SetRules(rules)
	if recategorize {
		if err := s.store.RecategorizeAllEvents(ctx, s.categorizer.Classify); err != nil {
			return fmt.Errorf("recategorize stored events: %w", err)
		}
	}
	return nil
}

// SyncOnce polls the configured AdGuard Home instance once and stores deduplicated DNS events.
func (s *Service) SyncOnce(ctx context.Context) (int, error) {
	if strings.TrimSpace(s.cfg.URL) == "" {
		return 0, errors.New("ADGUARD_URL is not configured")
	}
	if !s.syncMu.TryLock() {
		return 0, errors.New("AdGuard Home sync is already in progress")
	}
	defer s.syncMu.Unlock()

	start := time.Now()
	baseURL := strings.TrimRight(strings.TrimSpace(s.cfg.URL), "/")
	safeTarget := sanitizeURL(baseURL)

	// Best-effort client metadata sync so device names appear cleanly.
	if err := s.syncClients(ctx, baseURL); err != nil {
		s.logger.Warn("AdGuard Home client metadata fetch failed; continuing with query log sync",
			"component", "tracker",
			"operation", "adguard_sync_clients",
			"target", safeTarget,
			"error", err.Error(),
		)
	}

	limit := s.cfg.QueryLimit
	if limit <= 0 {
		limit = 1000
	}
	qURL := fmt.Sprintf("%s/control/querylog?limit=%d&response_status=all", baseURL, limit)

	body, err := s.doAdGuardGet(ctx, qURL)
	if err != nil {
		s.recordStatus(false, 0, err.Error())
		s.logger.Error("AdGuard Home query log poll failed",
			"component", "tracker",
			"operation", "adguard_sync_querylog",
			"target", safeTarget,
			"duration_ms", time.Since(start).Milliseconds(),
			"error", err.Error(),
		)
		return 0, err
	}

	var qlResp adguardQueryLogResponse
	if err := json.Unmarshal(body, &qlResp); err != nil {
		errMsg := fmt.Sprintf("decode AdGuard Home querylog JSON: %v", err)
		s.recordStatus(false, 0, errMsg)
		return 0, errors.New(errMsg)
	}

	events := make([]store.TrackerEvent, 0, len(qlResp.Data))
	seenClients := make(map[string]store.ClientInfo)

	for _, entry := range qlResp.Data {
		qName := entry.Question.Name
		if qName == "" {
			qName = entry.Question.Host
		}
		domain := normalizeDomain(qName)
		if domain == "" {
			continue
		}
		clientIP := strings.TrimSpace(entry.Client)
		if clientIP == "" {
			clientIP = "unknown"
		}
		queriedAt := parseAdGuardTime(entry.Time)
		hashTimeKey := ""
		if queriedAt.IsZero() {
			rawTime := strings.TrimSpace(entry.Time)
			if rawTime == "" {
				s.logger.Warn("skipping AdGuard Home query log entry with missing timestamp",
					"component", "tracker",
					"operation", "adguard_sync_querylog",
					"domain", domain,
				)
				continue
			}
			s.logger.Warn("AdGuard Home query log entry has unrecognized timestamp format; using raw timestamp for deduplication",
				"component", "tracker",
				"operation", "adguard_sync_querylog",
				"raw_time", rawTime,
			)
			queriedAt = time.Now().UTC()
			hashTimeKey = "raw:" + rawTime
		} else {
			hashTimeKey = queriedAt.UTC().Format(time.RFC3339Nano)
		}

		clientName := strings.TrimSpace(entry.ClientInfo.Name)
		blocked := isAdGuardBlocked(entry.Reason)
		cls := s.categorizer.Classify(domain)
		hash := computeEventHash(hashTimeKey, clientIP, domain, entry.Question.Type, entry.Reason)

		events = append(events, store.TrackerEvent{
			DedupHash:   hash,
			QueriedAt:   queriedAt,
			ClientIP:    clientIP,
			ClientName:  clientName,
			Domain:      domain,
			QueryType:   strings.TrimSpace(entry.Question.Type),
			Blocked:     blocked,
			Reason:      strings.TrimSpace(entry.Reason),
			Status:      strings.TrimSpace(entry.Status),
			Category:    cls.Category,
			IsDoHBypass: cls.IsDoHBypass,
			MatchedRule: cls.MatchedRule,
		})

		cInfo, ok := seenClients[clientIP]
		if !ok {
			cInfo = store.ClientInfo{
				ClientIP:    clientIP,
				DisplayName: clientName,
				FirstSeen:   queriedAt,
				LastSeen:    queriedAt,
			}
		} else {
			if cInfo.DisplayName == "" && clientName != "" {
				cInfo.DisplayName = clientName
			}
			if queriedAt.Before(cInfo.FirstSeen) {
				cInfo.FirstSeen = queriedAt
			}
			if queriedAt.After(cInfo.LastSeen) {
				cInfo.LastSeen = queriedAt
			}
		}
		seenClients[clientIP] = cInfo
	}

	if len(seenClients) > 0 {
		clientBatch := make([]store.ClientInfo, 0, len(seenClients))
		for _, ci := range seenClients {
			clientBatch = append(clientBatch, ci)
		}
		if err := s.store.UpsertClientsBatch(ctx, clientBatch); err != nil {
			s.logger.Warn("failed to upsert AdGuard client metadata batch",
				"component", "tracker",
				"operation", "upsert_clients",
				"count", len(clientBatch),
				"error", err.Error(),
			)
		}
	}

	inserted, err := s.store.InsertTrackerEvents(ctx, events)
	if err != nil {
		s.recordStatus(false, 0, err.Error())
		return 0, err
	}

	s.recordStatus(true, inserted, "")
	s.logger.Info("AdGuard Home query log synced",
		"component", "tracker",
		"operation", "adguard_sync",
		"target", safeTarget,
		"fetched", len(events),
		"inserted", inserted,
		"duration_ms", time.Since(start).Milliseconds(),
	)
	return inserted, nil
}

// StartBackgroundLoop periodically polls AdGuard Home when ADGUARD_URL is configured.
func (s *Service) StartBackgroundLoop(ctx context.Context) {
	if strings.TrimSpace(s.cfg.URL) == "" {
		s.logger.Info("AdGuard Home polling disabled (ADGUARD_URL not set)", "component", "tracker", "operation", "scheduler")
		return
	}

	// Immediate first sync on startup
	if _, err := s.SyncOnce(ctx); err != nil {
		s.logger.Warn("initial AdGuard Home sync failed",
			"component", "tracker",
			"operation", "initial_sync",
			"target", sanitizeURL(s.cfg.URL),
			"error", err.Error(),
		)
	}

	ticker := time.NewTicker(s.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := s.SyncOnce(ctx); err != nil {
				s.logger.Warn("scheduled AdGuard Home sync failed",
					"component", "tracker",
					"operation", "scheduled_sync",
					"target", sanitizeURL(s.cfg.URL),
					"error", err.Error(),
				)
			}
		}
	}
}

func (s *Service) syncClients(ctx context.Context, baseURL string) error {
	body, err := s.doAdGuardGet(ctx, baseURL+"/control/clients")
	if err != nil {
		return err
	}
	var resp adguardClientsResponse
	if err := json.Unmarshal(body, &resp); err != nil {
		return fmt.Errorf("decode /control/clients JSON: %w", err)
	}
	now := time.Now().UTC()
	batch := make([]store.ClientInfo, 0, len(resp.Clients)+len(resp.AutoClients))
	for _, c := range resp.Clients {
		for _, id := range c.IDs {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			batch = append(batch, store.ClientInfo{
				ClientIP:    id,
				DisplayName: strings.TrimSpace(c.Name),
				Tags:        c.Tags,
				FirstSeen:   now,
				LastSeen:    now,
			})
		}
	}
	for _, ac := range resp.AutoClients {
		ip := strings.TrimSpace(ac.IP)
		if ip == "" {
			continue
		}
		batch = append(batch, store.ClientInfo{
			ClientIP:    ip,
			DisplayName: strings.TrimSpace(ac.Name),
			FirstSeen:   now,
			LastSeen:    now,
		})
	}
	return s.store.UpsertClientsBatch(ctx, batch)
}

func (s *Service) doAdGuardGet(ctx context.Context, targetURL string) ([]byte, error) {
	reqCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build AdGuard request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "NetWatch/1.0")
	if s.cfg.Username != "" || s.cfg.Password != "" {
		req.SetBasicAuth(s.cfg.Username, s.cfg.Password)
	}

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("connect to AdGuard Home at %s: %w", sanitizeURL(targetURL), err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return nil, fmt.Errorf("read AdGuard Home response: %w", err)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("AdGuard Home authentication failed (HTTP %d); check ADGUARD_USERNAME / ADGUARD_PASSWORD", resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("AdGuard Home returned HTTP %d", resp.StatusCode)
	}
	return body, nil
}

func (s *Service) recordStatus(connected bool, inserted int, lastErr string) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	s.status.Connected = connected
	s.status.LastSyncAt = time.Now().UTC()
	s.status.LastInserted = inserted
	s.status.LastError = lastErr
}

func isAdGuardBlocked(reason string) bool {
	return strings.HasPrefix(reason, "Filtered")
}

func parseAdGuardTime(raw string) time.Time {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		return t.UTC()
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC()
	}
	if sec, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return time.Unix(sec, 0).UTC()
	}
	return time.Time{}
}

func computeEventHash(timeKey, clientIP, domain, qType, reason string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, timeKey)
	_, _ = io.WriteString(h, "|")
	_, _ = io.WriteString(h, clientIP)
	_, _ = io.WriteString(h, "|")
	_, _ = io.WriteString(h, domain)
	_, _ = io.WriteString(h, "|")
	_, _ = io.WriteString(h, qType)
	_, _ = io.WriteString(h, "|")
	_, _ = io.WriteString(h, reason)
	return hex.EncodeToString(h.Sum(nil))
}

func sanitizeURL(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

type adguardQueryLogResponse struct {
	Data []adguardQueryLogEntry `json:"data"`
}

type adguardQueryLogEntry struct {
	Time       string             `json:"time"`
	Client     string             `json:"client"`
	Reason     string             `json:"reason"`
	Status     string             `json:"status"`
	ClientInfo adguardClientLabel `json:"client_info"`
	Question   adguardQuestion    `json:"question"`
}

type adguardClientLabel struct {
	Name string `json:"name"`
}

type adguardQuestion struct {
	Name string `json:"name"`
	Host string `json:"host"`
	Type string `json:"type"`
}

type adguardClientsResponse struct {
	Clients     []adguardClientEntry     `json:"clients"`
	AutoClients []adguardAutoClientEntry `json:"auto_clients"`
}

type adguardClientEntry struct {
	Name string   `json:"name"`
	IDs  []string `json:"ids"`
	Tags []string `json:"tags"`
}

type adguardAutoClientEntry struct {
	IP   string `json:"ip"`
	Name string `json:"name"`
}
