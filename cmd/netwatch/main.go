package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/netwatch/netwatch/internal/api"
	"github.com/netwatch/netwatch/internal/config"
	"github.com/netwatch/netwatch/internal/exposure"
	"github.com/netwatch/netwatch/internal/fritzbox"
	"github.com/netwatch/netwatch/internal/pcap"
	"github.com/netwatch/netwatch/internal/store"
	"github.com/netwatch/netwatch/internal/tracker"
	"github.com/netwatch/netwatch/web"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.New(slog.NewTextHandler(os.Stderr, nil)).Error("failed to load configuration",
			"component", "main",
			"operation", "load_config",
			"error", err.Error(),
		)
		os.Exit(1)
	}

	logger := initLogger(cfg)
	attrs := make([]any, 0, len(cfg.SafeLogAttrs())+2)
	attrs = append(attrs, "component", "main", "operation", "startup")
	for _, a := range cfg.SafeLogAttrs() {
		attrs = append(attrs, a)
	}
	logger.Info("starting NetWatch", attrs...)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	st, err := store.Open(ctx, cfg.Storage.DBPath, logger)
	if err != nil {
		logger.Error("failed to initialize SQLite store",
			"component", "main",
			"operation", "open_store",
			"db_path", cfg.Storage.DBPath,
			"error", err.Error(),
		)
		os.Exit(1)
	}
	defer func() {
		if closeErr := st.Close(); closeErr != nil {
			logger.Warn("error closing SQLite store", "component", "main", "error", closeErr.Error())
		}
	}()

	if err := st.SeedDefaultRules(ctx, tracker.DefaultRules()); err != nil {
		logger.Error("failed to seed default tracker rules",
			"component", "main",
			"operation", "seed_rules",
			"error", err.Error(),
		)
		os.Exit(1)
	}
	rules, err := st.ListRules(ctx)
	if err != nil {
		logger.Error("failed to load tracker rules",
			"component", "main",
			"operation", "load_rules",
			"error", err.Error(),
		)
		os.Exit(1)
	}

	categorizer := tracker.NewCategorizer(rules)
	exposureSvc := exposure.NewService(st, cfg.Exposure, logger)
	trackerSvc := tracker.NewService(st, cfg.AdGuard, categorizer, logger)
	fritzSvc := fritzbox.NewService(st, cfg.FritzBox, logger)
	pcapInspector := pcap.NewInspector(st, categorizer, logger)

	srv := api.NewServer(cfg, st, exposureSvc, trackerSvc, fritzSvc, pcapInspector, web.StaticFS(), logger)

	httpServer := &http.Server{
		Addr:              cfg.Server.BindAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	var bgWG sync.WaitGroup
	bgWG.Add(3)
	go func() {
		defer bgWG.Done()
		exposureSvc.StartBackgroundLoop(ctx)
	}()
	go func() {
		defer bgWG.Done()
		trackerSvc.StartBackgroundLoop(ctx)
	}()
	go func() {
		defer bgWG.Done()
		fritzSvc.StartBackgroundLoop(ctx)
	}()

	errCh := make(chan error, 1)
	go func() {
		logger.Info("HTTP server listening",
			"component", "main",
			"operation", "listen",
			"bind_addr", cfg.Server.BindAddr,
		)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
		close(errCh)
	}()

	select {
	case <-ctx.Done():
		logger.Info("shutdown signal received; draining HTTP server", "component", "main", "operation", "shutdown")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpServer.Shutdown(shutdownCtx); err != nil {
			logger.Warn("HTTP server shutdown timed out", "component", "main", "error", err.Error())
		}
		waitDone := make(chan struct{})
		go func() {
			bgWG.Wait()
			close(waitDone)
		}()
		select {
		case <-waitDone:
		case <-shutdownCtx.Done():
			logger.Warn("background worker shutdown timed out", "component", "main", "operation", "shutdown")
		}
	case err := <-errCh:
		if err != nil {
			logger.Error("HTTP server stopped unexpectedly", "component", "main", "error", err.Error())
			stop()
			bgWG.Wait()
			os.Exit(1)
		}
	}
}

func initLogger(cfg config.Config) *slog.Logger {
	opts := &slog.HandlerOptions{
		Level: cfg.SlogLevel(),
	}
	if cfg.Log.Format == "json" {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}
