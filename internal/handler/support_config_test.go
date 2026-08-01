package handler

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"xboard-middleware/internal/config"
	"xboard-middleware/internal/crypto"
	"xboard-middleware/internal/httpmw"
	"xboard-middleware/internal/pathmap"
)

const (
	testSupportConfigPassword = "test-support-config-password"
	testSupportConfigPath     = pathmap.CrispSupportConfigPath
)

func TestSupportConfigEnabledUsesClosedEncryptedSchema(t *testing.T) {
	cfg := &config.Config{
		CrispProviderID:        "provider_stable-1",
		CrispWebsiteID:         "00000000-0000-4000-8000-00000000000A",
		CrispIOSSupportEnabled: true,
	}
	router, cph := newSupportConfigTestRouter(t, cfg, false)
	recorder, iv := performSupportConfigRequest(t, router, cph, http.MethodGet, "", nil, nil, true)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", recorder.Code)
	}
	if got := recorder.Header().Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("Content-Type = %q, want encrypted text/plain", got)
	}
	if !strings.Contains(recorder.Header().Get("Cache-Control"), "no-store") {
		t.Fatalf("Cache-Control = %q, want no-store", recorder.Header().Get("Cache-Control"))
	}

	body := decryptSupportConfigResponse(t, cph, iv, recorder.Body.String())
	var decoded map[string]map[string]any
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(decoded) != 1 || len(decoded["data"]) != 4 {
		t.Fatalf("unexpected closed schema: %s", body)
	}
	data := decoded["data"]
	if data["schema_version"] != float64(1) || data["enabled"] != true {
		t.Fatalf("unexpected protocol fields: %s", body)
	}
	if data["provider_id"] != "provider_stable-1" {
		t.Fatalf("provider_id = %#v", data["provider_id"])
	}
	if data["website_id"] != "00000000-0000-4000-8000-00000000000a" {
		t.Fatalf("website_id = %#v, want canonical lower-case", data["website_id"])
	}
}

func TestSupportConfigDefaultsDisabledAndIgnoresLegacyWebsiteID(t *testing.T) {
	tests := []struct {
		name      string
		websiteID string
	}{
		{name: "empty website id"},
		{name: "valid legacy website id", websiteID: "00000000-0000-4000-8000-00000000000A"},
		{name: "invalid legacy website id", websiteID: "not-a-uuid"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{
				CrispProviderID: "provider.disabled",
				CrispWebsiteID:  tc.websiteID,
			}
			router, cph := newSupportConfigTestRouter(t, cfg, false)
			recorder, iv := performSupportConfigRequest(t, router, cph, http.MethodGet, "", nil, nil, true)

			body := decryptSupportConfigResponse(t, cph, iv, recorder.Body.String())
			var decoded map[string]map[string]any
			if err := json.Unmarshal(body, &decoded); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			data := decoded["data"]
			if recorder.Code != http.StatusOK || data["enabled"] != false {
				t.Fatalf("unexpected disabled response (status=%d): %s", recorder.Code, body)
			}
			if len(data) != 3 {
				t.Fatalf("disabled schema has unknown/conflicting fields: %s", body)
			}
			if _, exists := data["website_id"]; exists {
				t.Fatalf("disabled response must omit website_id: %s", body)
			}
		})
	}
}

func TestSupportConfigRejectsIdentityAndNonAnonymousInputs(t *testing.T) {
	cfg := &config.Config{
		CrispProviderID:        "provider-1",
		CrispWebsiteID:         "00000000-0000-4000-8000-000000000000",
		CrispIOSSupportEnabled: true,
	}

	tests := []struct {
		name      string
		method    string
		suffix    string
		headers   map[string]string
		body      []byte
		encrypted bool
	}{
		{name: "authorization", method: http.MethodGet, headers: map[string]string{"Authorization": "Bearer secret"}, encrypted: true},
		{name: "empty authorization header", method: http.MethodGet, headers: map[string]string{"Authorization": ""}, encrypted: true},
		{name: "cookie", method: http.MethodGet, headers: map[string]string{"Cookie": "session=secret"}, encrypted: true},
		{name: "agent token", method: http.MethodGet, headers: map[string]string{"X-Agent-Token": "agent"}, encrypted: true},
		{name: "query", method: http.MethodGet, suffix: "?unexpected=1", encrypted: true},
		{name: "body", method: http.MethodGet, body: []byte(`{"unexpected":true}`), encrypted: true},
		{name: "wrong method", method: http.MethodPost, encrypted: true},
		{name: "plaintext even when globally allowed", method: http.MethodGet, encrypted: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			router, cph := newSupportConfigTestRouter(t, cfg, false)
			recorder, _ := performSupportConfigRequest(t, router, cph, tc.method, tc.suffix, tc.headers, tc.body, tc.encrypted)
			if recorder.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want generic 404", recorder.Code)
			}
		})
	}
}

func TestSupportConfigFailsClosedWithoutValidConfiguration(t *testing.T) {
	tests := []struct {
		name string
		cfg  *config.Config
	}{
		{name: "missing provider id", cfg: &config.Config{CrispWebsiteID: "00000000-0000-4000-8000-000000000000", CrispIOSSupportEnabled: true}},
		{name: "display name provider id", cfg: &config.Config{CrispProviderID: "品牌 A"}},
		{name: "enabled without website id", cfg: &config.Config{CrispProviderID: "provider-1", CrispIOSSupportEnabled: true}},
		{name: "enabled with invalid website id", cfg: &config.Config{CrispProviderID: "provider-1", CrispWebsiteID: "not-a-uuid", CrispIOSSupportEnabled: true}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			router, cph := newSupportConfigTestRouter(t, tc.cfg, false)
			recorder, _ := performSupportConfigRequest(t, router, cph, http.MethodGet, "", nil, nil, true)
			if recorder.Code != http.StatusNotFound {
				t.Fatalf("status = %d, want fail-closed 404", recorder.Code)
			}
		})
	}
}

func newSupportConfigTestRouter(t *testing.T, cfg *config.Config, requireEncrypted bool) (*gin.Engine, *crypto.Cipher) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	cph, err := crypto.NewCipher(testSupportConfigPassword)
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}
	pm := pathmap.New(testSupportConfigPassword)
	supportConfigHandler := SupportConfig(cfg)
	dispatch := func(c *gin.Context) {
		if c.Request.URL.Path != testSupportConfigPath {
			httpmw.RespondNotFound(c)
			return
		}
		supportConfigHandler(c)
	}
	chain := []gin.HandlerFunc{
		httpmw.InjectCipher(cph),
		httpmw.Encrypt(cph, pm, requireEncrypted),
		httpmw.ValidatePath(),
		httpmw.BufferAndMaybeEncrypt(),
		dispatch,
	}
	router := gin.New()
	api := router.Group("/api/v1", chain[:len(chain)-1]...)
	api.Any("/*path", chain[len(chain)-1])
	router.NoRoute(chain...)
	return router, cph
}

func performSupportConfigRequest(
	t *testing.T,
	router *gin.Engine,
	cph *crypto.Cipher,
	method string,
	suffix string,
	headers map[string]string,
	body []byte,
	encrypted bool,
) (*httptest.ResponseRecorder, []byte) {
	t.Helper()
	iv := bytes.Repeat([]byte{0x2a}, crypto.IVLength)
	requestPath := testSupportConfigPath + suffix
	var requestBody *bytes.Reader
	if encrypted {
		requestPath = pathmap.HashFor(testSupportConfigPath, testSupportConfigPassword) + suffix
		if len(body) > 0 {
			ciphertext, err := cph.Encrypt(body, iv)
			if err != nil {
				t.Fatalf("encrypt request body: %v", err)
			}
			requestBody = bytes.NewReader([]byte(ciphertext))
		}
	}
	if requestBody == nil {
		requestBody = bytes.NewReader(nil)
	}

	request := httptest.NewRequest(method, requestPath, requestBody)
	if encrypted {
		request.Header.Set(httpmw.HeaderSalt, base64.StdEncoding.EncodeToString(iv))
		request.Header.Set(httpmw.HeaderEncryptResponse, "1")
	}
	for key, value := range headers {
		request.Header.Set(key, value)
	}
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)
	return recorder, iv
}

func decryptSupportConfigResponse(t *testing.T, cph *crypto.Cipher, iv []byte, ciphertext string) []byte {
	t.Helper()
	body, err := cph.Decrypt(strings.TrimSpace(ciphertext), iv)
	if err != nil {
		t.Fatalf("decrypt response: %v", err)
	}
	return body
}
