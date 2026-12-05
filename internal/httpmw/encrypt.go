package httpmw

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/gin-gonic/gin"

	"xboard-middleware/internal/crypto"
	"xboard-middleware/internal/pathmap"
)

// RejectPreflightForEncryptedOnlyPath prevents the global browser CORS
// middleware from answering OPTIONS before an encrypted-only local endpoint
// reaches Encrypt. Other paths retain their existing CORS behaviour.
func RejectPreflightForEncryptedOnlyPath(pm *pathmap.Map, protectedPath string) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		if ctx.Request.Method == http.MethodOptions {
			if realPath, known := pm.Resolve(ctx.Request.URL.Path); known && realPath == protectedPath {
				RespondNotFound(ctx)
				return
			}
		}
		ctx.Next()
	}
}

const (
	HeaderSalt            = "x-salt"
	HeaderEncryptResponse = "x-encrypt-response"
	HeaderCryptoVersion   = "x-crypto-version"
)

// ctxKey is used to stash decoded state on the gin context.
type ctxKey string

const (
	ctxIV            ctxKey = "mw.iv"
	ctxEncrypted     ctxKey = "mw.encrypted"
	ctxNeedRespEnc   ctxKey = "mw.need_resp_encrypt"
	ctxCryptoVersion ctxKey = "mw.crypto_version"
)

type EncryptOptions struct {
	RequireEncrypted bool
	AllowLegacyV1    bool
}

// Encrypt decrypts requests and allows legacy v1 clients.
func Encrypt(c *crypto.Cipher, pm *pathmap.Map, requireEncrypted bool) gin.HandlerFunc {
	return EncryptWithOptions(c, pm, EncryptOptions{RequireEncrypted: requireEncrypted, AllowLegacyV1: true})
}

// EncryptWithOptions decrypts requests, resolves obfuscated paths, and records
// the protocol for response encryption.
func EncryptWithOptions(c *crypto.Cipher, pm *pathmap.Map, opts EncryptOptions) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		version := strings.TrimSpace(ctx.GetHeader(HeaderCryptoVersion))
		saltHeader := ctx.GetHeader(HeaderSalt)
		encryptResp := isTruthy(ctx.GetHeader(HeaderEncryptResponse))

		var protocol int
		var iv []byte
		var decrypt func(string) ([]byte, error)
		switch version {
		case "2":
			protocol = 2
			decrypt = c.DecryptV2
		case "", "1":
			if saltHeader == "" {
				// 客服 WebView 直接加载 /api/v1/support，需要保留明文访问。
				if version == "1" || (opts.RequireEncrypted && ctx.Request.URL.Path != "/api/v1/support") {
					RespondNotFound(ctx)
					return
				}
				ctx.Next()
				return
			}
			if !opts.AllowLegacyV1 {
				RespondNotFound(ctx)
				return
			}
			var err error
			iv, err = crypto.DecodeIV(saltHeader)
			if err != nil {
				RespondNotFound(ctx)
				return
			}
			protocol = 1
			decrypt = func(value string) ([]byte, error) {
				return c.Decrypt(value, iv)
			}
		default:
			RespondNotFound(ctx)
			return
		}

		// Resolve obfuscated path.
		if real, ok := pm.Resolve(ctx.Request.URL.Path); ok {
			ctx.Request.URL.Path = real
			// Re-attach raw path so reverse proxies don't double-escape.
			ctx.Request.URL.RawPath = ""
		}

		// Decrypt query string values.
		if rawQuery := ctx.Request.URL.RawQuery; rawQuery != "" {
			if decrypted, err := decryptQuery(rawQuery, decrypt, protocol == 1); err == nil {
				ctx.Request.URL.RawQuery = decrypted
			} else {
				RespondNotFound(ctx)
				return
			}
		}

		// Decrypt body.
		if ctx.Request.Body != nil && ctx.Request.ContentLength != 0 {
			body, err := io.ReadAll(ctx.Request.Body)
			_ = ctx.Request.Body.Close()
			if err != nil {
				RespondNotFound(ctx)
				return
			}
			body = bytes.TrimSpace(body)
			if len(body) > 0 {
				plain, err := decrypt(string(body))
				if err != nil {
					RespondNotFound(ctx)
					return
				}
				ctx.Request.Body = io.NopCloser(bytes.NewReader(plain))
				ctx.Request.ContentLength = int64(len(plain))
				ctx.Request.Header.Set("Content-Length", itoa(len(plain)))
				// If the inner payload looks like form data, leave content-type
				// alone; otherwise default to JSON which Xboard expects.
				if ct := ctx.Request.Header.Get("Content-Type"); ct == "" {
					ctx.Request.Header.Set("Content-Type", "application/json")
				}
			}
		}

		// Persist the protocol and flags for the response writer wrapper.
		if protocol == 1 {
			ctx.Set(string(ctxIV), iv)
		}
		ctx.Set(string(ctxCryptoVersion), protocol)
		ctx.Set(string(ctxEncrypted), true)
		ctx.Set(string(ctxNeedRespEnc), encryptResp)

		// Strip headers that must not leak to the upstream.
		ctx.Request.Header.Del(HeaderCryptoVersion)
		ctx.Request.Header.Del(HeaderSalt)
		ctx.Request.Header.Del(HeaderEncryptResponse)

		ctx.Next()
	}
}

// EncryptResponseBody encrypts a buffered body if the request asked for it.
// Returns the (possibly transformed) body and whether encryption was applied.
func EncryptResponseBody(ctx *gin.Context, body []byte) ([]byte, bool, error) {
	wantEncrypt, _ := ctx.Get(string(ctxNeedRespEnc))
	if wantEncrypt != true {
		return body, false, nil
	}
	version := ctx.GetInt(string(ctxCryptoVersion))
	ivAny, _ := ctx.Get(string(ctxIV))
	iv, _ := ivAny.([]byte)
	if version != 2 && len(iv) != crypto.IVLength {
		return body, false, errors.New("missing iv for response encryption")
	}
	cAny, _ := ctx.Get(string(ctxCipher))
	cph, _ := cAny.(*crypto.Cipher)
	if cph == nil {
		return body, false, errors.New("missing cipher for response encryption")
	}
	var enc string
	var err error
	if version == 2 {
		enc, err = cph.EncryptV2(body)
	} else {
		enc, err = cph.Encrypt(body, iv)
	}
	if err != nil {
		return body, false, err
	}
	return []byte(enc), true, nil
}

// CipherInjector stashes the cipher onto the context so EncryptResponseBody
// (and downstream handlers) can find it without a global.
const ctxCipher ctxKey = "mw.cipher"

func InjectCipher(c *crypto.Cipher) gin.HandlerFunc {
	return func(ctx *gin.Context) {
		ctx.Set(string(ctxCipher), c)
		ctx.Next()
	}
}

// IsEncrypted reports whether the current request was decrypted by Encrypt.
func IsEncrypted(ctx *gin.Context) bool {
	v, ok := ctx.Get(string(ctxEncrypted))
	return ok && v == true
}

func decryptQuery(rawQuery string, decrypt func(string) ([]byte, error), allowPlaintext bool) (string, error) {
	values, err := url.ParseQuery(rawQuery)
	if err != nil {
		return "", err
	}
	out := url.Values{}
	for k, vs := range values {
		for _, v := range vs {
			if v == "" {
				out.Add(k, v)
				continue
			}
			plain, err := decrypt(v)
			if err != nil {
				if !allowPlaintext {
					return "", err
				}
				// Tolerate unencrypted query values (e.g. cache-busting params).
				out.Add(k, v)
				continue
			}
			out.Add(k, string(plain))
		}
	}
	return out.Encode(), nil
}

func isTruthy(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	return s == "1" || s == "true" || s == "yes" || s == "on"
}

func itoa(n int) string {
	// avoids importing strconv just for this
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
