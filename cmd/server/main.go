package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Luca388/go-fileshare/internal/config"
	"github.com/Luca388/go-fileshare/internal/handler"
	"github.com/Luca388/go-fileshare/internal/storage"
)

func main() {
	logger := slog.New(slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))

	cfg, err := config.Load()
	if err != nil {
		logger.Error("load config failed", "err", err)
		os.Exit(1)
	}

	store, err := storage.NewLocalStore(cfg.StorageDir, cfg.FileTTL, cfg.MaxStorageBytes, cfg.MaxDownloadsPerFile)
	if err != nil {
		logger.Error("init local storage failed", "err", err)
		os.Exit(1)
	}
	defer func() {
		if err := store.Close(); err != nil {
			logger.Error("close storage failed", "err", err)
		}
	}()

	h, err := handler.New(cfg, store, logger)
	if err != nil {
		logger.Error("init handler failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Periodically delete expired files so disk usage stays bounded.
	go runCleanupLoop(ctx, store, cfg.CleanupInterval, logger)

	srv := &http.Server{
		Addr:              cfg.BindAddr + ":" + cfg.Port,
		Handler:           h.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		logger.Info("go-fileshare server starting",
			"addr", srv.Addr,
			"storage_dir", cfg.StorageDir,
			"max_upload_mb", cfg.MaxUploadBytes>>20,
			"max_storage_mb", cfg.MaxStorageBytes>>20,
			"max_downloads_per_file", cfg.MaxDownloadsPerFile,
			"daily_egress_mb", cfg.DailyEgressBytes>>20,
			"file_ttl_hours", int(cfg.FileTTL.Hours()),
		)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("http server error", "err", err)
			stop()
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down server gracefully")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		logger.Error("graceful shutdown error", "err", err)
	}
	logger.Info("server stopped")
}

func runCleanupLoop(ctx context.Context, store storage.Store, interval time.Duration, logger *slog.Logger) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			removed, err := store.CleanupExpired(time.Now().UTC())
			if err != nil {
				logger.Warn("expired file cleanup failed", "err", err)
				continue
			}
			if removed > 0 {
				logger.Info("cleaned expired files", "count", removed)
			}
		}
	}
}
