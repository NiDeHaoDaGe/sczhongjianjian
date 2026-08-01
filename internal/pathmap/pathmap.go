package pathmap

import (
	"crypto/sha1"
	"encoding/hex"
)

// CrispSupportConfigPath is middleware-local but participates in the same
// obfuscated path map as Xboard routes. Keeping one constant prevents the
// dispatcher, CORS guard, and tests from drifting to different paths.
const CrispSupportConfigPath = "/api/v1/guest/support/config"

// XboardPaths is the canonical list of Xboard /api/v1/* paths a client
// is expected to use through the middleware. These are derived from
// app/Http/Routes/V1/{Passport,Guest,User,Client}Route.php.
//
// The middleware accepts both the original path and the obfuscated
// SHA-1 hash form `${path}#${password}` (matching the reference
// TypeScript service so existing JS clients keep working).
var XboardPaths = []string{
	// Passport
	"/api/v1/passport/auth/register",
	"/api/v1/passport/auth/login",
	"/api/v1/passport/auth/token2Login",
	"/api/v1/passport/auth/forget",
	"/api/v1/passport/auth/getQuickLoginUrl",
	"/api/v1/passport/auth/loginWithMailLink",
	"/api/v1/passport/comm/sendEmailVerify",
	"/api/v1/passport/comm/pv",

	// Guest
	"/api/v1/guest/plan/fetch",
	"/api/v1/guest/telegram/webhook",
	"/api/v1/guest/comm/config",
	// Middleware-local anonymous Crisp workspace configuration. Unlike the
	// legacy /api/v1/support HTML page, this path is encrypted-only and never
	// forwards account state or a request to the Xboard backend.
	CrispSupportConfigPath,
	// payment/notify is path-parameterised; handled by prefix match below.

	// User
	"/api/v1/user/info",
	"/api/v1/user/getSubscribe",
	"/api/v1/user/resetSecurity",
	"/api/v1/user/checkLogin",
	"/api/v1/user/changePassword",
	"/api/v1/user/update",
	"/api/v1/user/transfer",
	"/api/v1/user/getQuickLoginUrl",
	"/api/v1/user/getStat",
	"/api/v1/user/getActiveSession",
	"/api/v1/user/removeActiveSession",
	"/api/v1/user/account/delete",

	"/api/v1/user/order/save",
	"/api/v1/user/order/checkout",
	"/api/v1/user/order/check",
	"/api/v1/user/order/cancel",
	"/api/v1/user/order/getPaymentMethod",
	"/api/v1/user/order/fetch",
	"/api/v1/user/order/detail",

	"/api/v1/user/plan/fetch",

	"/api/v1/user/invite/save",
	"/api/v1/user/invite/fetch",
	"/api/v1/user/invite/details",

	"/api/v1/user/notice/fetch",

	"/api/v1/user/ticket/fetch",
	"/api/v1/user/ticket/save",
	"/api/v1/user/ticket/reply",
	"/api/v1/user/ticket/close",
	"/api/v1/user/ticket/withdraw",

	"/api/v1/user/server/fetch",

	"/api/v1/user/coupon/check",

	"/api/v1/user/giftcard/redeem",
	"/api/v1/user/giftcard/history",
	"/api/v1/user/giftcard/types",

	"/api/v1/user/comm/config",
	"/api/v1/user/telegram/getBotInfo",
	"/api/v1/user/comm/getStripePublicKey",

	"/api/v1/user/knowledge/fetch",
	"/api/v1/user/knowledge/category",

	"/api/v1/user/stat/getTrafficLog",

	// Client
	"/api/v1/client/subscribe",
	"/api/v1/client/app/getConfig",
	"/api/v1/client/app/getVersion",

	// SCloud — middleware-handled, not proxied to backend.
	"/api/v1/scloud/display",
}

// PrefixPaths are paths that should be matched by prefix because they
// have variable trailing segments. Anything starting with a prefix below
// is treated as a known Xboard path and forwarded as-is (no obfuscation).
var PrefixPaths = []string{
	"/api/v1/guest/payment/notify/",
}

// Map holds hash → real-path lookups.
type Map struct {
	hashToPath map[string]string
}

// New builds a hash → path map by hashing each known path with `#${password}`.
// The hash format matches the reference implementation:
//
//	sha1_hex(`${path}#${password}`)
func New(password string, extra ...string) *Map {
	m := &Map{hashToPath: make(map[string]string, len(XboardPaths)+len(extra))}
	all := append([]string{}, XboardPaths...)
	all = append(all, extra...)
	for _, p := range all {
		h := hashPath(p, password)
		m.hashToPath[h] = p
	}
	return m
}

// Resolve returns the original path for a given inbound URL path.
// Lookup order:
//  1. exact known path  → return as-is
//  2. registered prefix → return as-is (e.g. /api/v1/guest/payment/notify/...)
//  3. SHA-1 hash hit    → return mapped real path
//  4. otherwise         → return path unchanged + ok=false
func (m *Map) Resolve(path string) (string, bool) {
	for _, p := range XboardPaths {
		if p == path {
			return path, true
		}
	}
	for _, p := range PrefixPaths {
		if len(path) >= len(p) && path[:len(p)] == p {
			return path, true
		}
	}
	if real, ok := m.hashToPath[trimSlash(path)]; ok {
		return real, true
	}
	return path, false
}

// HashFor returns the obfuscated path for a real path under the given password.
// Useful for clients (or for printing the table on startup).
func HashFor(realPath, password string) string {
	return "/" + hashPath(realPath, password)
}

func hashPath(path, password string) string {
	h := sha1.Sum([]byte(path + "#" + password))
	return hex.EncodeToString(h[:])
}

func trimSlash(s string) string {
	if len(s) > 0 && s[0] == '/' {
		return s[1:]
	}
	return s
}
