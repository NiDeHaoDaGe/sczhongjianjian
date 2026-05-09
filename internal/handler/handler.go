package handler

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"

	"xboard-middleware/internal/config"
	"xboard-middleware/internal/pathmap"
	"xboard-middleware/internal/proxy"
)

// Status renders an HTML page summarising configured features.
func Status(cfg *config.Config, bal *proxy.Balancer) gin.HandlerFunc {
	return func(c *gin.Context) {
		var sb strings.Builder
		sb.WriteString(`<!doctype html><html><head><meta charset="utf-8"><title>Xboard Middleware</title>`)
		sb.WriteString(`<style>body{font-family:system-ui,sans-serif;max-width:760px;margin:40px auto;padding:0 16px;color:#222}h1{font-size:20px}h2{font-size:16px;margin-top:24px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #e5e5e5;padding:6px 10px;text-align:left;font-size:14px}.ok{color:#0a7d18}.bad{color:#c32}</style>`)
		sb.WriteString(`</head><body>`)
		sb.WriteString(`<h1>Xboard Middleware</h1>`)
		sb.WriteString(`<p>Encrypted forwarding service for Xboard. All <code>/api/v1/*</code> traffic is proxied to the configured backend pool.</p>`)

		sb.WriteString(`<h2>Features</h2><table>`)
		fmt.Fprintf(&sb, `<tr><th>Encrypted requests</th><td>%s</td></tr>`, ynRequired(cfg.EncryptedRequestOnly))
		fmt.Fprintf(&sb, `<tr><th>Path obfuscation</th><td>%s</td></tr>`, yn(cfg.EnablePathMap))
		sb.WriteString(`</table>`)

		sb.WriteString(`<h2>Backends</h2><table><tr><th>URL</th><th>Weight</th><th>Status</th></tr>`)
		for _, bk := range bal.Backends() {
			state := `<span class="bad">DOWN</span>`
			if bk.Healthy() {
				state = `<span class="ok">UP</span>`
			}
			fmt.Fprintf(&sb, `<tr><td>%s</td><td>%d</td><td>%s</td></tr>`, bk.URL.String(), bk.Weight, state)
		}
		sb.WriteString(`</table>`)
		sb.WriteString(`</body></html>`)
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(sb.String()))
	}
}

// HealthZ returns 200 if at least one backend is alive, 503 otherwise.
func HealthZ(bal *proxy.Balancer) gin.HandlerFunc {
	return func(c *gin.Context) {
		alive := 0
		for _, bk := range bal.Backends() {
			if bk.Healthy() {
				alive++
			}
		}
		if alive == 0 {
			c.JSON(http.StatusServiceUnavailable, gin.H{"status": "down", "alive": 0})
			return
		}
		c.JSON(http.StatusOK, gin.H{"status": "ok", "alive": alive, "total": len(bal.Backends())})
	}
}

// Pathmap dumps the obfuscated → real path table. Usually for development
// only; gate behind an admin token in production.
func Pathmap(password string) gin.HandlerFunc {
	return func(c *gin.Context) {
		out := make(map[string]string, len(pathmap.XboardPaths))
		for _, p := range pathmap.XboardPaths {
			out[pathmap.HashFor(p, password)] = p
		}
		c.JSON(http.StatusOK, out)
	}
}

func yn(b bool) string {
	if b {
		return `<span class="ok">enabled</span>`
	}
	return `<span class="bad">disabled</span>`
}

func ynRequired(b bool) string {
	if b {
		return `<span class="ok">required</span>`
	}
	return `optional`
}
