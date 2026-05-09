package httpmw

import (
	"net/http"
	"strings"

	"github.com/gin-gonic/gin"
)

// nginx404Body is byte-for-byte identical to nginx's default 404 page,
// version stripped from the footer to avoid pinning a specific release.
const nginx404Body = `<html>
<head><title>404 Not Found</title></head>
<body>
<center><h1>404 Not Found</h1></center>
<hr><center>nginx</center>
</body>
</html>
`

// RespondNotFound writes a generic nginx-looking 404. Used for *every*
// rejection path — unknown route, missing x-salt, decryption failure,
// admin-token mismatch — so a probe can't distinguish "wrong route"
// from "wrong key" from "we exist". Aborts the gin pipeline.
func RespondNotFound(c *gin.Context) {
	c.Header("Server", "nginx")
	c.Data(http.StatusNotFound, "text/html", []byte(nginx404Body))
	c.Abort()
}

// ValidatePath rejects (with 404) any request whose final path is not
// under /api/v1/. Runs *after* Encrypt has had a chance to resolve a
// SHA-1 obfuscated path back to its real one, so legitimate obfuscated
// requests pass through.
func ValidatePath() gin.HandlerFunc {
	return func(c *gin.Context) {
		if strings.HasPrefix(c.Request.URL.Path, "/api/v1/") {
			c.Next()
			return
		}
		RespondNotFound(c)
	}
}

// AdminGate guards admin endpoints. When the configured token is empty
// (i.e. ADMIN_TOKEN env unset) or neither the header nor the `token`
// query param match, the request is silently 404'd — admin paths are
// completely invisible to anyone without the token.
//
// The query-param fallback is for browser bookmarks (Chrome can't add a
// custom header without an extension). Treat the URL as a secret: it
// shows up in browser history and any nginx access log on the path.
func AdminGate(token string) gin.HandlerFunc {
	return func(c *gin.Context) {
		if token == "" {
			RespondNotFound(c)
			return
		}
		if c.GetHeader("X-Admin-Token") == token || c.Query("token") == token {
			c.Next()
			return
		}
		RespondNotFound(c)
	}
}

