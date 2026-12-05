package config

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/joho/godotenv"
)

type Backend struct {
	URL    string
	Weight int
}

type Config struct {
	Port        int
	BackendURLs []Backend
	SecPassword string

	EncryptedRequestOnly bool
	AllowLegacyCryptoV1  bool
	EnablePathMap        bool

	HealthCheckEnabled  bool
	HealthCheckInterval time.Duration
	HealthCheckTimeout  time.Duration
	HealthCheckPath     string

	ProxyTimeout time.Duration

	// Opt-in release-number updates; require a platform-selection download page.
	ClientForceUpdate        bool
	ClientUpdateDownloadPage string

	AllowedOrigins []string
	TrustedProxies []string

	LogLevel string

	// Client-display tweaks. The middleware exposes these to the
	// client via /api/v1/scloud/display so the operator can adjust
	// what users see without rebuilding the desktop app.
	LatencyDiscount float64 // multiplier applied to displayed latency
	LatencyFloorMs  int     // minimum number to show (avoids "1ms" looks-fake)

	// Agent OEM identification token. When non-empty, every forwarded
	// request gets an X-Agent-Token: <token> header so the upstream
	// AgentOEM plugin (cedar2025/Xboard) can resolve this middleware
	// instance back to a specific reseller. One instance = one brand.
	// Leave empty to forward without identifying.
	AgentToken string

	// Crisp website id for the brand this instance fronts. The legacy
	// /api/v1/support page uses it to render the Web Chat SDK. The native
	// iOS endpoint may read the same value only after its independent opt-in
	// is enabled. One instance = one brand.
	CrispWebsiteID string

	// Independent opt-in for the native iOS Crisp config endpoint. It defaults
	// off and never changes the legacy /api/v1/support page's behaviour.
	CrispIOSSupportEnabled bool

	// Stable, non-display provider identifier returned only by the anonymous
	// Crisp config endpoint. It must not be a user id, domain, brand display
	// name, or other mutable copy. Missing/invalid values fail only that new
	// endpoint closed; they must not stop middleware startup because legacy
	// clients do not use this field.
	CrispProviderID string

	// Site / brand name shown to the Crisp agent (session:data "site"), so
	// one Crisp inbox handling several brands can tell which site the user
	// is from. = station.json `brand` (e.g. "CucuCloud"). Optional.
	SiteName string
}

// Load reads configuration from environment variables. If envFile is
// non-empty it is loaded first. When envFile is unset, Load looks for
// `.env` next to the running binary, then in the current working
// directory.
func Load(envFile ...string) (*Config, error) {
	loaded := false
	for _, f := range envFile {
		if f == "" {
			continue
		}
		if _, err := os.Stat(f); err == nil {
			if err := godotenv.Load(f); err == nil {
				loaded = true
			}
		}
	}
	if !loaded {
		if exe, err := os.Executable(); err == nil {
			beside := filepath.Join(filepath.Dir(exe), ".env")
			if _, err := os.Stat(beside); err == nil {
				_ = godotenv.Load(beside)
			}
		}
	}
	_ = godotenv.Load()

	cfg := &Config{
		Port:                 getEnvInt("PORT", 3000),
		SecPassword:          os.Getenv("SEC_PASSWORD"),
		EncryptedRequestOnly: getEnvBool("ENCRYPTED_REQUEST_ONLY", false),
		AllowLegacyCryptoV1:  getEnvBool("ALLOW_LEGACY_CRYPTO_V1", true),
		EnablePathMap:        getEnvBool("ENABLE_PATH_MAP", true),

		HealthCheckEnabled:  getEnvBool("HEALTH_CHECK_ENABLED", true),
		HealthCheckInterval: time.Duration(getEnvInt("HEALTH_CHECK_INTERVAL_SECONDS", 30)) * time.Second,
		HealthCheckTimeout:  time.Duration(getEnvInt("HEALTH_CHECK_TIMEOUT_SECONDS", 5)) * time.Second,
		HealthCheckPath:     getEnv("HEALTH_CHECK_PATH", "/api/v1/guest/comm/config"),

		ProxyTimeout:             time.Duration(getEnvInt("PROXY_TIMEOUT_SECONDS", 30)) * time.Second,
		ClientForceUpdate:        getEnvBool("CLIENT_FORCE_UPDATE", false),
		ClientUpdateDownloadPage: strings.TrimSpace(os.Getenv("CLIENT_UPDATE_DOWNLOAD_PAGE")),

		AllowedOrigins: splitCSV(getEnv("ALLOWED_ORIGINS", "*")),
		TrustedProxies: splitCSV(getEnv("TRUSTED_PROXIES", "")),

		LogLevel: getEnv("LOG_LEVEL", "info"),

		LatencyDiscount: getEnvFloat("LATENCY_DISCOUNT", 1.0),
		LatencyFloorMs:  getEnvInt("LATENCY_FLOOR_MS", 0),

		AgentToken: strings.TrimSpace(os.Getenv("AGENT_TOKEN")),

		CrispWebsiteID:         strings.TrimSpace(os.Getenv("CRISP_WEBSITE_ID")),
		CrispIOSSupportEnabled: getEnvBool("CRISP_IOS_SUPPORT_ENABLED", false),
		CrispProviderID:        strings.TrimSpace(os.Getenv("CRISP_PROVIDER_ID")),
		SiteName:               strings.TrimSpace(os.Getenv("SITE_NAME")),
	}

	if cfg.SecPassword == "" {
		return nil, fmt.Errorf("SEC_PASSWORD is required")
	}

	backendsRaw := os.Getenv("BACKEND_URLS")
	if backendsRaw == "" {
		backendsRaw = os.Getenv("BACKEND_DOMAIN")
	}
	if backendsRaw == "" {
		return nil, fmt.Errorf("BACKEND_URLS (or BACKEND_DOMAIN) is required")
	}

	for _, item := range splitCSV(backendsRaw) {
		weight := 1
		url := item
		if idx := strings.Index(item, "|"); idx >= 0 {
			url = strings.TrimSpace(item[:idx])
			if w, err := strconv.Atoi(strings.TrimSpace(item[idx+1:])); err == nil && w > 0 {
				weight = w
			}
		}
		url = strings.TrimRight(url, "/")
		if url == "" {
			continue
		}
		cfg.BackendURLs = append(cfg.BackendURLs, Backend{URL: url, Weight: weight})
	}

	if len(cfg.BackendURLs) == 0 {
		return nil, fmt.Errorf("no valid backend URLs parsed from BACKEND_URLS")
	}

	return cfg, nil
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvInt(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func getEnvFloat(key string, def float64) float64 {
	if v := os.Getenv(key); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}

func getEnvBool(key string, def bool) bool {
	if v := os.Getenv(key); v != "" {
		v = strings.ToLower(strings.TrimSpace(v))
		return v == "1" || v == "true" || v == "yes" || v == "on"
	}
	return def
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
