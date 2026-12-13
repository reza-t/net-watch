package tracker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/store"
)

func TestAdGuardServiceSyncAndDeduplication(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ag.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	if err := st.SeedDefaultRules(ctx, DefaultRules()); err != nil {
		t.Fatalf("SeedDefaultRules(): %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	var authUser, authPass string
	var authOK bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		authUser, authPass, authOK = u, p, ok
		if !ok || u != "admin" || p != "secret-pass" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}

		switch r.URL.Path {
		case "/control/clients":
			_ = json.NewEncoder(w).Encode(adguardClientsResponse{
				Clients: []adguardClientEntry{
					{Name: "Living Room TV", IDs: []string{"192.168.178.40"}},
				},
			})
		case "/control/querylog":
			_ = json.NewEncoder(w).Encode(adguardQueryLogResponse{
				Data: []adguardQueryLogEntry{
					{
						Time:     now.Add(-5 * time.Minute).Format(time.RFC3339),
						Client:   "192.168.178.40",
						Reason:   "FilteredBlackList",
						Status:   "NOERROR",
						Question: adguardQuestion{Name: "samsungacr.com.", Type: "A"},
					},
					{
						Time:     now.Add(-4 * time.Minute).Format(time.RFC3339),
						Client:   "192.168.178.55",
						Reason:   "NotFilteredNotFound",
						Status:   "NOERROR",
						Question: adguardQuestion{Name: "dns.google", Type: "AAAA"},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	svc := NewService(st, config.AdGuardConfig{
		URL:          srv.URL,
		Username:     "admin",
		Password:     "secret-pass",
		PollInterval: time.Minute,
		QueryLimit:   100,
	}, NewCategorizer(DefaultRules()), nil)

	inserted, err := svc.SyncOnce(ctx)
	if err != nil {
		t.Fatalf("SyncOnce() 1 error: %v", err)
	}
	if !authOK || authUser != "admin" || authPass != "secret-pass" {
		t.Fatalf("BasicAuth was not sent properly")
	}
	if inserted != 2 {
		t.Fatalf("expected 2 inserted events, got %d", inserted)
	}

	// Second poll with same log entries must deduplicate to 0 new inserts.
	inserted2, err := svc.SyncOnce(ctx)
	if err != nil {
		t.Fatalf("SyncOnce() 2 error: %v", err)
	}
	if inserted2 != 0 {
		t.Fatalf("expected 0 inserted on duplicate poll, got %d", inserted2)
	}

	summary, err := st.GetTrackerSummary(ctx, now.Add(-time.Hour))
	if err != nil {
		t.Fatalf("GetTrackerSummary() error: %v", err)
	}
	if summary.TotalQueries != 2 || summary.BlockedQueries != 1 || summary.DoHBypassCount != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	if summary.Clients[0].DisplayName != "Living Room TV" && summary.Clients[1].DisplayName != "Living Room TV" {
		t.Fatalf("expected Living Room TV client label in summary: %+v", summary.Clients)
	}

	// Explainer smoke test
	expl, err := BuildAdExplanation(ctx, st, "192.168.178.40", "24h")
	if err != nil {
		t.Fatalf("BuildAdExplanation() error: %v", err)
	}
	if expl.BlockedHit != 1 {
		t.Fatalf("expected 1 blocked hit in explainer, got %+v", expl)
	}
}

func TestAdGuardServiceAuthErrorDoesNotLeakPassword(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ag-err.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusUnauthorized)
	}))
	defer srv.Close()

	svc := NewService(st, config.AdGuardConfig{
		URL:          srv.URL,
		Username:     "admin",
		Password:     "ultra-secret-pw",
		PollInterval: time.Minute,
		QueryLimit:   50,
	}, NewCategorizer(DefaultRules()), nil)

	_, err = svc.SyncOnce(ctx)
	if err == nil {
		t.Fatal("expected auth error")
	}
	if strings.Contains(err.Error(), "ultra-secret-pw") || strings.Contains(svc.Status().LastError, "ultra-secret-pw") {
		t.Fatalf("error leaked password: %v", err)
	}
}

func TestAdGuardServiceLegacyHostAndRawTimeDedup(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "ag-legacy.db"), nil)
	if err != nil {
		t.Fatalf("store.Open(): %v", err)
	}
	defer st.Close()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/control/clients":
			_ = json.NewEncoder(w).Encode(adguardClientsResponse{})
		case "/control/querylog":
			_ = json.NewEncoder(w).Encode(adguardQueryLogResponse{
				Data: []adguardQueryLogEntry{
					{
						Time:     "custom-unparsed-time-token",
						Client:   "192.168.178.99",
						Reason:   "NotFilteredNotFound",
						Question: adguardQuestion{Host: "legacy-host.doubleclick.net", Type: "A"},
					},
				},
			})
		}
	}))
	defer srv.Close()

	svc := NewService(st, config.AdGuardConfig{
		URL:          srv.URL,
		PollInterval: time.Minute,
		QueryLimit:   50,
	}, NewCategorizer(DefaultRules()), nil)

	n1, err := svc.SyncOnce(ctx)
	if err != nil || n1 != 1 {
		t.Fatalf("first SyncOnce() n=%d err=%v", n1, err)
	}
	n2, err := svc.SyncOnce(ctx)
	if err != nil || n2 != 0 {
		t.Fatalf("second SyncOnce() expected 0 duplicates, got n=%d err=%v", n2, err)
	}
}
