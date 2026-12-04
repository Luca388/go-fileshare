package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Config holds runtime configuration loaded from environment variables.
type Config struct {
	BindAddr        string
	Port            string
	StorageDir      string
	BaseURL         string
	MaxUploadBytes  int64
	FileTTL         time.Duration
	CleanupInterval time.Duration
	RateLimitPerMin int
	TrustProxy      bool
}

// Load reads configuration from environment variables with safe defaults.
func Load() (Config, error) {
	port := getEnv("PORT", "8080")
	storageDir := getEnv("STORAGE_DIR", "./data/uploads")
	absStorageDir, err := filepath.Abs(storageDir)
	if err != nil {
		return Config{}, fmt.Errorf("resolve STORAGE_DIR: %w", err)
	}

	maxUploadMB, err := getEnvInt("MAX_UPLOAD_MB", 10)
	if err != nil || maxUploadMB <= 0 {
		return Config{}, fmt.Errorf("invalid MAX_UPLOAD_MB: must be a positive integer")
	}

	ttlHours, err := getEnvInt("FILE_TTL_HOURS", 24)
	if err != nil || ttlHours <= 0 {
		return Config{}, fmt.Errorf("invalid FILE_TTL_HOURS: must be a positive integer")
	}

	cleanupMinutes, err := getEnvInt("CLEANUP_INTERVAL_MINUTES", 10)
	if err != nil || cleanupMinutes <= 0 {
		return Config{}, fmt.Errorf("invalid CLEANUP_INTERVAL_MINUTES: must be a positive integer")
	}

	rateLimit, err := getEnvInt("RATE_LIMIT_PER_MIN", 30)
	if err != nil || rateLimit <= 0 {
		return Config{}, fmt.Errorf("invalid RATE_LIMIT_PER_MIN: must be a positive integer")
	}

	trustProxy := strings.EqualFold(getEnv("TRUST_PROXY", "true"), "true")
	baseURL := strings.TrimRight(strings.TrimSpace(os.Getenv("BASE_URL")), "/")

	return Config{
		BindAddr:        strings.TrimSpace(os.Getenv("BIND_ADDR")),
		Port:            port,
		StorageDir:      absStorageDir,
		BaseURL:         baseURL,
		MaxUploadBytes:  int64(maxUploadMB) << 20, // MB to bytes
		FileTTL:         time.Duration(ttlHours) * time.Hour,
		CleanupInterval: time.Duration(cleanupMinutes) * time.Minute,
		RateLimitPerMin: rateLimit,
		TrustProxy:      trustProxy,
	}, nil
}

func getEnv(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func getEnvInt(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	return strconv.Atoi(raw)
}
