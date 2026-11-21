package proxy

import (
	"net/http"
	"net/http/httputil"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

// Hop-by-hop headers that should never be forwarded.
var hopHeaders = []string{
	"Connection",
	"Proxy-Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Te",
	"Trailer",
	"Transfer-Encoding",
	"Upgrade",
}

// Headers we strip from the inbound request before forwarding because
// they would conflict with the upstream connection or leak middleware
// internals. We also strip Accept-Encoding so the backend never gzips —
// otherwise BufferAndMaybeEncrypt would encrypt gzipped bytes that the
// client cannot meaningfully decompress (Content-Encoding can't be
// expressed inside an opaque encrypted body).
var stripInbound = []string{
	"x-salt",
	"x-encrypt-response",
	"Host",
	"Accept-Encoding",
}

// Headers we strip from the upstream response before relaying.
var stripOutbound = []string{
	"Transfer-Encoding",
	"Content-Encoding", // we never forwarded an Accept-Encoding so this should be absent, but be safe
	"Content-Length",   // BufferAndMaybeEncrypt will recompute
}

// Handler returns a gin handler that proxies the current request to a
// backend selected by the balancer. If agentToken is non-empty, it is
// injected as an X-Agent-Token header on every upstream request so the
// AgentOEM plugin on the Xboard panel can attribute traffic to this
// reseller. The injection overwrites any same-name header from the
// client so an end-user cannot impersonate another reseller by sending
// their own X-Agent-Token.
func Handler(bal *Balancer, timeout time.Duration, agentToken string, updates ...ClientUpdatePolicy) gin.HandlerFunc {
	return func(c *gin.Context) {
		isVersionRequest := c.Request.URL.Path == clientVersionPath
		bk := bal.Pick()
		if bk == nil {
			c.JSON(http.StatusBadGateway, gin.H{"message": "no backend available"})
			return
		}

		rp := httputil.NewSingleHostReverseProxy(bk.URL)

		originalDirector := rp.Director
		rp.Director = func(req *http.Request) {
			originalDirector(req)
			// httputil.NewSingleHostReverseProxy sets Host to the inbound
			// request's host; we want the upstream's host so HTTPS SNI works.
			req.Host = bk.URL.Host
			for _, h := range stripInbound {
				req.Header.Del(h)
			}
			for _, h := range hopHeaders {
				req.Header.Del(h)
			}
			// Always drop any client-supplied X-Agent-Token. If we're an
			// OEM-branded middleware we set it ourselves below; if not,
			// the upstream should never see one (otherwise the client
			// could impersonate a reseller).
			req.Header.Del("X-Agent-Token")
			if agentToken != "" {
				req.Header.Set("X-Agent-Token", agentToken)
			}
			// Forward client IP via X-Forwarded-For chain.
			if prior := req.Header.Get("X-Forwarded-For"); prior != "" {
				req.Header.Set("X-Forwarded-For", prior+", "+clientIP(c))
			} else {
				req.Header.Set("X-Forwarded-For", clientIP(c))
			}
			req.Header.Set("X-Forwarded-Proto", forwardedProto(c))
			req.Header.Set("X-Forwarded-Host", c.Request.Host)
		}

		rp.ModifyResponse = func(resp *http.Response) error {
			for _, h := range stripOutbound {
				resp.Header.Del(h)
			}
			if isVersionRequest && len(updates) != 0 {
				updates[0].apply(resp)
			}
			return nil
		}

		rp.ErrorHandler = func(rw http.ResponseWriter, req *http.Request, err error) {
			rw.WriteHeader(http.StatusBadGateway)
			_, _ = rw.Write([]byte(`{"message":"upstream error"}`))
		}

		rp.Transport = &http.Transport{
			ResponseHeaderTimeout: timeout,
			IdleConnTimeout:       90 * time.Second,
		}

		rp.ServeHTTP(c.Writer, c.Request)
	}
}

func clientIP(c *gin.Context) string {
	if xrip := c.Request.Header.Get("X-Real-IP"); xrip != "" {
		return xrip
	}
	if xff := c.Request.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.Index(xff, ","); i >= 0 {
			return strings.TrimSpace(xff[:i])
		}
		return xff
	}
	return c.ClientIP()
}

func forwardedProto(c *gin.Context) string {
	if c.Request.TLS != nil {
		return "https"
	}
	if p := c.Request.Header.Get("X-Forwarded-Proto"); p != "" {
		return p
	}
	return "http"
}
