package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"

	"xboard-middleware/internal/config"
	"xboard-middleware/internal/crypto"
	"xboard-middleware/internal/handler"
	"xboard-middleware/internal/httpmw"
	"xboard-middleware/internal/pathmap"
	"xboard-middleware/internal/proxy"
)

// Version is overridden at build time via -ldflags="-X main.Version=v1.0.0".
var Version = "dev"

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "init":
			if err := runInit(os.Args[2:]); err != nil {
				log.Fatalf("init: %v", err)
			}
			return
		case "version", "-version", "--version":
			printVersion()
			return
		case "help", "-help", "--help", "-h":
			printHelp()
			return
		}
	}

	envFile := flag.String("env-file", "", "path to .env file (default: ./.env next to the binary)")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		printVersion()
		return
	}

	cfg, err := config.Load(*envFile)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	cph, err := crypto.NewCipher(cfg.SecPassword)
	if err != nil {
		log.Fatalf("crypto: %v", err)
	}

	pm := pathmap.New(cfg.SecPassword)

	bal, err := proxy.NewBalancer(cfg)
	if err != nil {
		log.Fatalf("balancer: %v", err)
	}
	rootCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if cfg.HealthCheckEnabled {
		bal.StartHealthChecks(rootCtx)
	}

	if strings.ToLower(cfg.LogLevel) == "debug" {
		gin.SetMode(gin.DebugMode)
	} else {
		gin.SetMode(gin.ReleaseMode)
	}

	r := gin.New()
	r.Use(gin.Recovery())

	if len(cfg.TrustedProxies) > 0 {
		_ = r.SetTrustedProxies(cfg.TrustedProxies)
	} else {
		_ = r.SetTrustedProxies(nil)
	}

	// This must run before CORS: native Crisp config is encrypted-only and
	// must not acquire a browser-visible OPTIONS response from the global
	// compatibility CORS policy used by older clients.
	r.Use(httpmw.RejectPreflightForEncryptedOnlyPath(pm, pathmap.CrispSupportConfigPath))
	r.Use(cors.New(cors.Config{
		AllowOrigins:     cfg.AllowedOrigins,
		AllowMethods:     []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Origin", "Content-Type", "Authorization", "Accept", "X-Requested-With", "x-salt", "x-encrypt-response", "x-crypto-version"},
		ExposeHeaders:    []string{"Content-Length", "x-encrypt-response", "x-crypto-version"},
		AllowCredentials: false,
		MaxAge:           12 * time.Hour,
	}))

	// Admin-only endpoints. Hidden behind X-Admin-Token; if ADMIN_TOKEN is
	// not set in the environment, AdminGate 404s every request — so the
	// /admin/* prefix is invisible to public scanners.
	adminToken := os.Getenv("ADMIN_TOKEN")
	admin := r.Group("/admin", httpmw.AdminGate(adminToken))
	admin.GET("/status", handler.Status(cfg, bal))
	admin.GET("/healthz", handler.HealthZ(bal))
	admin.GET("/pathmap", handler.Pathmap(cfg.SecPassword))

	// Final dispatcher: a small middleware-handled API + fallthrough to
	// reverse proxy. After Encrypt has resolved any obfuscated SHA-1
	// path back to its real `/api/v1/...` form, we check whether the
	// path is one we serve locally (e.g. /api/v1/scloud/display) and
	// short-circuit; otherwise we forward to the Xboard backend.
	//
	// Subscribe hook: Xboard's /client/subscribe controller picks YAML
	// format from either ?flag= or User-Agent. Browser UA + missing
	// flag => stripped Clash YAML with no anytls / hysteria2 / vless+xtls.
	// We inject ?flag=meta server-side so the client never has to know
	// or send it (client→middleware traffic stays uniform; subscribe
	// requests fingerprint-match every other API call). Only fills it
	// in if the client didn't already pass a flag — power users can
	// still override with flag=clash etc.
	proxyHandler := proxy.Handler(bal, cfg.ProxyTimeout, cfg.AgentToken, proxy.ClientUpdatePolicy{
		Enabled: cfg.ClientForceUpdate, DownloadPage: cfg.ClientUpdateDownloadPage,
	})
	supportHandler := handler.Support(cfg, bal)
	supportConfigHandler := handler.SupportConfig(cfg)
	dispatch := func(c *gin.Context) {
		switch c.Request.URL.Path {
		case pathmap.CrispSupportConfigPath:
			// 原生 iOS 匿名客服配置。只返回闭合 schema 的 provider 归属与
			// Website ID；handler 会再次强制加密 GET 并拒绝任何登录态。
			supportConfigHandler(c)
			return
		case "/api/v1/support":
			// 在线客服页 (Crisp): 服务端拿 token 查用户信息, 渲染带身份的
			// Crisp HTML。从中间件真实 https origin 供出去, SDK 才肯初始化。
			supportHandler(c)
			return
		case "/api/v1/scloud/display":
			c.JSON(http.StatusOK, gin.H{
				"status":  "success",
				"message": "操作成功",
				"data": gin.H{
					"latency_discount": cfg.LatencyDiscount,
					"latency_floor_ms": cfg.LatencyFloorMs,
				},
				"error": nil,
			})
			return
		case "/api/v1/client/subscribe":
			q := c.Request.URL.Query()
			if q.Get("flag") == "" {
				q.Set("flag", "meta")
				c.Request.URL.RawQuery = q.Encode()
			}
		}
		proxyHandler(c)
	}

	// Proxy chain — order matters:
	//   1. InjectCipher: makes cipher available downstream
	//   2. Encrypt:      select protocol, decrypt body/query, resolve path
	//   3. ValidatePath: 404 anything not under /api/v1/* (after resolve)
	//   4. Buffer + maybe-encrypt response wrapper
	//   5. Dispatcher: middleware-local handler OR reverse proxy
	chain := []gin.HandlerFunc{
		httpmw.InjectCipher(cph),
		httpmw.EncryptWithOptions(cph, pm, httpmw.EncryptOptions{
			RequireEncrypted: cfg.EncryptedRequestOnly,
			AllowLegacyV1:    cfg.AllowLegacyCryptoV1,
		}),
		httpmw.ValidatePath(),
		httpmw.BufferAndMaybeEncrypt(),
		dispatch,
	}

	mws := chain[:len(chain)-1]
	final := chain[len(chain)-1]
	api := r.Group("/api/v1", mws...)
	api.Any("/*path", final)

	// Anything else — including obfuscated 40-char SHA-1 paths at the root,
	// and any garbage probes — goes through the same chain. Encrypt rewrites
	// SHA-1 paths to /api/v1/*; ValidatePath 404s anything that isn't.
	r.NoRoute(chain...)

	addr := fmt.Sprintf(":%d", cfg.Port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           r,
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("xboard-middleware listening on %s", addr)
		log.Printf("backends: %d configured", len(bal.Backends()))
		for _, bk := range bal.Backends() {
			log.Printf("  - %s (weight=%d)", bk.URL, bk.Weight)
		}
		if cfg.EnablePathMap {
			log.Printf("path obfuscation: enabled (clients may send sha1(path#password) instead of /api/v1/...)")
		}
		if cfg.AgentToken != "" {
			// Don't log the token itself (leaks it to journald / docker logs).
			log.Printf("AgentOEM identification: enabled (X-Agent-Token will be injected on every upstream request; %d chars)", len(cfg.AgentToken))
		} else {
			log.Printf("AgentOEM identification: disabled (no AGENT_TOKEN set)")
		}
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("listen: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	log.Println("shutting down...")
	shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer shutdownCancel()
	_ = srv.Shutdown(shutdownCtx)
}

func printVersion() {
	fmt.Printf("xboard-middleware %s (%s/%s, %s)\n", Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
}

func printHelp() {
	fmt.Println(`xboard-middleware — encrypted forwarder for Xboard panels.

Usage:
  middleware [--env-file PATH]   start the server (config from .env / env vars)
  middleware init [--force]      generate .env beside the binary with a random SEC_PASSWORD
  middleware version             print version and exit
  middleware help                show this help

Required env: SEC_PASSWORD, BACKEND_URLS. See .env.example.`)
}

// runInit writes a starter .env next to the binary, with a freshly
// generated SEC_PASSWORD and placeholder BACKEND_URLS.
func runInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	force := fs.Bool("force", false, "overwrite existing .env")
	out := fs.String("out", "", "output path (default: .env beside the binary)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	target := *out
	if target == "" {
		exe, err := os.Executable()
		if err != nil {
			return fmt.Errorf("locate binary: %w", err)
		}
		target = filepath.Join(filepath.Dir(exe), ".env")
	}

	if _, err := os.Stat(target); err == nil && !*force {
		return fmt.Errorf("%s already exists (pass --force to overwrite)", target)
	}

	pwBytes := make([]byte, 24)
	if _, err := rand.Read(pwBytes); err != nil {
		return fmt.Errorf("generate password: %w", err)
	}
	password := hex.EncodeToString(pwBytes)

	adminBytes := make([]byte, 16)
	if _, err := rand.Read(adminBytes); err != nil {
		return fmt.Errorf("generate admin token: %w", err)
	}
	adminToken := hex.EncodeToString(adminBytes)

	body := fmt.Sprintf(`# xboard-middleware — generated by 'middleware init' on %s
#
# Required: fill in BACKEND_URLS with your Xboard panel address(es).
# The client must use the SAME SEC_PASSWORD as below.

PORT=3000

# One or more Xboard backends, comma-separated. Optional |weight per item.
# BACKEND_URLS=https://panel.example.com,https://panel-backup.example.com|2
BACKEND_URLS=https://CHANGE-ME.example.com

SEC_PASSWORD=%s

# Reject plaintext requests once your client is confirmed to encrypt.
ENCRYPTED_REQUEST_ONLY=false
# Accept legacy v1 encrypted requests using x-salt.
ALLOW_LEGACY_CRYPTO_V1=true
ENABLE_PATH_MAP=true

HEALTH_CHECK_ENABLED=true
HEALTH_CHECK_INTERVAL_SECONDS=30
HEALTH_CHECK_TIMEOUT_SECONDS=5
HEALTH_CHECK_PATH=/api/v1/guest/comm/config

PROXY_TIMEOUT_SECONDS=30

# Required client updates use the panel's release numbers (e.g. 5.1.9).
# Publish all platform installers first. Use a platform-selection page,
# because old Win7/Win10/Linux clients share the Windows download field.
CLIENT_FORCE_UPDATE=false
CLIENT_UPDATE_DOWNLOAD_PAGE=

ALLOWED_ORIGINS=*
# Set to 127.0.0.1 (or your panel proxy IP/CIDR) when fronted by Nginx
# so X-Forwarded-For is honoured.
TRUSTED_PROXIES=127.0.0.1

LOG_LEVEL=info

# Token for /admin/status, /admin/healthz, /admin/pathmap.
# Pass via header  X-Admin-Token: %[3]s
# Or via URL query ?token=%[3]s   (bookmark-friendly)
# Leave blank to fully disable /admin/*.
ADMIN_TOKEN=%[3]s

# AgentOEM identification — required only if this middleware fronts a
# reseller-branded build. The Xboard AgentOEM plugin reads this header
# to attribute orders / filter payment methods per reseller.
# Get the value from the Xboard admin panel after creating an agent.
# Leave blank for a non-OEM (vanilla) deployment.
AGENT_TOKEN=

# Crisp website id for this brand (Crisp dashboard → Settings → Setup).
# Always powers the legacy /api/v1/support?token= HTML page. The native iOS
# endpoint reads it only after CRISP_IOS_SUPPORT_ENABLED is explicitly enabled.
CRISP_WEBSITE_ID=

# Independent opt-in for native iOS Crisp support. Default false. This flag
# never changes the legacy support page or any other platform's behaviour.
CRISP_IOS_SUPPORT_ENABLED=false

# Stable non-display id for this provider, used only by the native iOS
# anonymous config response. Allowed: A-Z a-z 0-9 . _ - (1-64 chars).
# Missing/invalid values fail only that endpoint closed; legacy clients keep
# working. Use the same value on every primary/failover endpoint for a brand.
CRISP_PROVIDER_ID=

# Site / brand name shown to the Crisp agent (= station.json brand, e.g.
# CucuCloud). Lets one Crisp inbox tell which site a user is from. Optional.
SITE_NAME=
`, time.Now().Format("2006-01-02 15:04:05"), password, adminToken)

	if err := os.WriteFile(target, []byte(body), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", target, err)
	}
	fmt.Printf("wrote %s\n", target)
	fmt.Printf("  SEC_PASSWORD = %s\n", password)
	fmt.Printf("  ADMIN_TOKEN  = %s\n", adminToken)
	fmt.Println("  BACKEND_URLS = (placeholder, edit before starting)")
	return nil
}
