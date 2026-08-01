package handler

import (
	"net/http"
	"net/textproto"
	"regexp"
	"strings"

	"github.com/gin-gonic/gin"

	"xboard-middleware/internal/config"
	"xboard-middleware/internal/httpmw"
)

const supportConfigSchemaVersion = 1

var (
	providerIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	websiteIDPattern  = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

// SupportConfig returns only the anonymous, closed-schema configuration needed
// by the native iOS Crisp SDK. Native support has an independent, default-off
// opt-in. Once enabled, it shares CRISP_WEBSITE_ID with the legacy
// /api/v1/support page so one middleware instance cannot drift between two
// workspaces, but it never reads an account session or contacts Xboard.
//
// This handler is intentionally stricter than the middleware's global mode:
// even when ENCRYPTED_REQUEST_ONLY=false for older clients, this endpoint still
// requires a successfully decrypted request and rejects identity-bearing input.
func SupportConfig(cfg *config.Config) gin.HandlerFunc {
	return func(c *gin.Context) {
		if !validAnonymousSupportConfigRequest(c) {
			httpmw.RespondNotFound(c)
			return
		}

		providerID := strings.TrimSpace(cfg.CrispProviderID)
		if !providerIDPattern.MatchString(providerID) {
			httpmw.RespondNotFound(c)
			return
		}

		data := supportConfigData{
			SchemaVersion: supportConfigSchemaVersion,
			Enabled:       false,
			ProviderID:    providerID,
		}

		if cfg.CrispIOSSupportEnabled {
			websiteID := strings.TrimSpace(cfg.CrispWebsiteID)
			if !websiteIDPattern.MatchString(websiteID) {
				httpmw.RespondNotFound(c)
				return
			}
			canonicalWebsiteID := strings.ToLower(websiteID)
			data.Enabled = true
			data.WebsiteID = &canonicalWebsiteID
		}

		// BufferAndMaybeEncrypt also enforces these headers, but setting them at
		// the source keeps the handler safe if its middleware composition changes.
		c.Header("Cache-Control", "no-store")
		c.Header("Pragma", "no-cache")
		c.Header("Expires", "0")
		c.JSON(http.StatusOK, supportConfigEnvelope{Data: data})
	}
}

func validAnonymousSupportConfigRequest(c *gin.Context) bool {
	if c.Request.Method != http.MethodGet || !httpmw.IsEncrypted(c) {
		return false
	}
	if c.Request.URL.RawQuery != "" || c.Request.URL.ForceQuery {
		return false
	}
	if c.Request.ContentLength != 0 || len(c.Request.TransferEncoding) != 0 {
		return false
	}
	for _, header := range []string{
		"Authorization",
		"Cookie",
		"Proxy-Authorization",
		"X-Agent-Token",
	} {
		if _, present := c.Request.Header[textproto.CanonicalMIMEHeaderKey(header)]; present {
			return false
		}
	}
	return true
}

type supportConfigEnvelope struct {
	Data supportConfigData `json:"data"`
}

type supportConfigData struct {
	SchemaVersion int     `json:"schema_version"`
	Enabled       bool    `json:"enabled"`
	ProviderID    string  `json:"provider_id"`
	WebsiteID     *string `json:"website_id,omitempty"`
}
