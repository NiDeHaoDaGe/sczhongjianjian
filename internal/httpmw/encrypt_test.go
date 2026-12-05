package httpmw

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"xboard-middleware/internal/crypto"
	"xboard-middleware/internal/pathmap"
)

func TestEncryptedOnlyModeKeepsLegacySupportPlaintextException(t *testing.T) {
	gin.SetMode(gin.TestMode)
	cph, err := crypto.NewCipher("legacy-support-test-password")
	if err != nil {
		t.Fatalf("cipher: %v", err)
	}

	tests := []struct {
		name        string
		path        string
		wantStatus  int
		wantReached bool
	}{
		{name: "legacy support remains available to WebView", path: "/api/v1/support", wantStatus: http.StatusNoContent, wantReached: true},
		{name: "native config never gains plaintext exception", path: "/api/v1/guest/support/config", wantStatus: http.StatusNotFound, wantReached: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reached := false
			router := gin.New()
			router.Use(Encrypt(cph, pathmap.New("legacy-support-test-password"), true))
			router.Any("/api/v1/*path", func(c *gin.Context) {
				reached = true
				c.Status(http.StatusNoContent)
			})

			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodGet, tc.path, nil)
			router.ServeHTTP(recorder, request)

			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tc.wantStatus)
			}
			if reached != tc.wantReached {
				t.Fatalf("downstream reached = %v, want %v", reached, tc.wantReached)
			}
		})
	}
}

func TestEncryptedOnlyPathPreflightIsRejectedBeforeCORS(t *testing.T) {
	gin.SetMode(gin.TestMode)
	password := "preflight-test-password"
	pm := pathmap.New(password)

	tests := []struct {
		name        string
		path        string
		wantStatus  int
		wantReached bool
	}{
		{name: "real protected path", path: pathmap.CrispSupportConfigPath, wantStatus: http.StatusNotFound, wantReached: false},
		{name: "obfuscated protected path", path: pathmap.HashFor(pathmap.CrispSupportConfigPath, password), wantStatus: http.StatusNotFound, wantReached: false},
		{name: "legacy support keeps existing CORS path", path: "/api/v1/support", wantStatus: http.StatusNoContent, wantReached: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			reached := false
			router := gin.New()
			router.Use(RejectPreflightForEncryptedOnlyPath(pm, pathmap.CrispSupportConfigPath))
			router.NoRoute(func(c *gin.Context) {
				reached = true
				c.Status(http.StatusNoContent)
			})

			recorder := httptest.NewRecorder()
			request := httptest.NewRequest(http.MethodOptions, tc.path, nil)
			router.ServeHTTP(recorder, request)

			if recorder.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", recorder.Code, tc.wantStatus)
			}
			if reached != tc.wantReached {
				t.Fatalf("downstream reached = %v, want %v", reached, tc.wantReached)
			}
		})
	}
}

type wireProtocolVectors struct {
	Secret    string `json:"secret"`
	V2Request struct {
		RealPath       string `json:"real_path"`
		ObfuscatedPath string `json:"obfuscated_path"`
		Query          []struct {
			Key        string `json:"key"`
			Plaintext  string `json:"plaintext"`
			NonceHex   string `json:"nonce_hex"`
			Ciphertext string `json:"ciphertext_b64"`
		} `json:"query"`
		BodyPlaintext  string `json:"body_plaintext"`
		BodyNonceHex   string `json:"body_nonce_hex"`
		BodyCiphertext string `json:"body_ciphertext_b64"`
	} `json:"v2_request"`
	V2Response struct {
		Plaintext string `json:"plaintext"`
	} `json:"v2_response"`
	V1Legacy struct {
		Salt               string `json:"x_salt_b64"`
		RequestPlaintext   string `json:"request_body_plaintext"`
		RequestCiphertext  string `json:"request_body_ciphertext_b64"`
		ResponseCiphertext string `json:"response_ciphertext_b64"`
		ResponsePlaintext  string `json:"response_plaintext"`
	} `json:"v1_legacy"`
	Rejected struct {
		Versions  []string `json:"unsupported_version_headers"`
		Truncated string   `json:"truncated_v2_payload_b64"`
		Invalid   string   `json:"invalid_base64"`
		Tampered  string   `json:"tampered_v2_payload_b64"`
		Legacy    string   `json:"v1_payload_as_v2_b64"`
	} `json:"rejected_cases"`
}

func loadWireProtocolVectors(t *testing.T) (wireProtocolVectors, *crypto.Cipher) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	var vectors wireProtocolVectors
	data, err := os.ReadFile("testdata/wire_protocol_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	cipher, err := crypto.NewCipher(vectors.Secret)
	if err != nil {
		t.Fatal(err)
	}
	return vectors, cipher
}

func wireProtocolRouter(cph *crypto.Cipher, secret string, opts EncryptOptions, upstream gin.HandlerFunc) *gin.Engine {
	router := gin.New()
	router.NoRoute(InjectCipher(cph), EncryptWithOptions(cph, pathmap.New(secret), opts),
		ValidatePath(), BufferAndMaybeEncrypt(), upstream)
	return router
}

func checkDecryptedRequest(t *testing.T, c *gin.Context, version int, path, body string, query url.Values) {
	t.Helper()
	if !IsEncrypted(c) || c.GetInt(string(ctxCryptoVersion)) != version {
		t.Fatalf("request encryption state: encrypted = %v, version = %d", IsEncrypted(c), c.GetInt(string(ctxCryptoVersion)))
	}
	req := c.Request
	if req.URL.Path != path || req.URL.RawPath != "" {
		t.Fatalf("upstream path = %q (raw %q), want %q", req.URL.Path, req.URL.RawPath, path)
	}
	if got := req.URL.Query(); !reflect.DeepEqual(got, query) {
		t.Fatalf("upstream query = %v, want %v", got, query)
	}
	plain, err := io.ReadAll(req.Body)
	if err != nil || string(plain) != body {
		t.Fatalf("upstream body = %q, %v, want %q", plain, err, body)
	}
	if req.ContentLength != int64(len(body)) || req.Header.Get("Content-Length") != strconv.Itoa(len(body)) {
		t.Fatalf("upstream Content-Length = %d (header %q), want %d", req.ContentLength, req.Header.Get("Content-Length"), len(body))
	}
	if got := req.Header.Get("Content-Type"); got != "application/json" {
		t.Fatalf("upstream Content-Type = %q, want application/json", got)
	}
	for _, header := range []string{HeaderCryptoVersion, HeaderSalt, HeaderEncryptResponse} {
		if len(req.Header.Values(header)) != 0 {
			t.Errorf("upstream received %s", header)
		}
	}
}

func TestWireProtocolV2RoundTrip(t *testing.T) {
	vectors, cph := loadWireProtocolVectors(t)
	request := vectors.V2Request
	requestNonces := map[string]bool{request.BodyNonceHex: true}
	for _, field := range request.Query {
		requestNonces[field.NonceHex] = true
	}

	for _, responseHeader := range []string{"1", ""} {
		name := "encrypted response"
		if responseHeader == "" {
			name = "plaintext response"
		}
		t.Run(name, func(t *testing.T) {
			encryptedQuery := url.Values{}
			plainQuery := url.Values{}
			for _, field := range request.Query {
				encryptedQuery.Add(field.Key, field.Ciphertext)
				plainQuery.Add(field.Key, field.Plaintext)
			}
			version := "2"
			body := request.BodyCiphertext
			if responseHeader == "" {
				encryptedQuery.Set("empty", "")
				plainQuery.Set("empty", "")
				version = " 2 "
				body = " \n" + body + "\n "
			}
			router := wireProtocolRouter(cph, vectors.Secret, EncryptOptions{RequireEncrypted: true}, func(c *gin.Context) {
				checkDecryptedRequest(t, c, 2, request.RealPath, request.BodyPlaintext, plainQuery)
				c.Data(http.StatusOK, "application/json", []byte(vectors.V2Response.Plaintext))
			})
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, request.ObfuscatedPath+"?"+encryptedQuery.Encode(), strings.NewReader(body))
			req.Header.Set(HeaderCryptoVersion, version)
			if responseHeader != "" {
				req.Header.Set(HeaderSalt, "ignored-by-v2")
				req.Header.Set(HeaderEncryptResponse, responseHeader)
			}
			router.ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if responseHeader == "" {
				if rec.Header().Get(HeaderCryptoVersion) != "" || rec.Header().Get(HeaderEncryptResponse) != "" || rec.Body.String() != vectors.V2Response.Plaintext {
					t.Fatalf("plaintext response = %v %q", rec.Header(), rec.Body.String())
				}
				return
			}
			if rec.Header().Get(HeaderCryptoVersion) != "2" || rec.Header().Get(HeaderEncryptResponse) != "1" || rec.Header().Get("Content-Type") != "text/plain" {
				t.Fatalf("encrypted response headers = %v", rec.Header())
			}
			if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
				t.Fatalf("response Content-Length = %s, want %d", got, rec.Body.Len())
			}
			plaintext, err := cph.DecryptV2(rec.Body.String())
			if err != nil || string(plaintext) != vectors.V2Response.Plaintext {
				t.Fatalf("DecryptV2(response) = %q, %v, want %q", plaintext, err, vectors.V2Response.Plaintext)
			}
			raw, err := base64.StdEncoding.DecodeString(rec.Body.String())
			if err != nil || len(raw) < crypto.MinV2CiphertextBytes {
				t.Fatalf("invalid response envelope: length %d, error %v", len(raw), err)
			}
			if nonce := hex.EncodeToString(raw[:crypto.IVLength]); requestNonces[nonce] {
				t.Fatalf("response reused request nonce %s", nonce)
			}
		})
	}
}

func TestWireProtocolLegacyV1(t *testing.T) {
	vectors, cph := loadWireProtocolVectors(t)
	legacy := vectors.V1Legacy
	for _, tc := range []struct {
		name    string
		version string
		allowed bool
	}{
		{"implicit allowed", "", true},
		{"explicit allowed", "1", true},
		{"implicit disabled", "", false},
		{"explicit disabled", "1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			encryptedQuery := url.Values{"data": {legacy.RequestCiphertext}, "flag": {"plain"}}
			plainQuery := url.Values{"data": {legacy.RequestPlaintext}, "flag": {"plain"}}
			router := wireProtocolRouter(cph, vectors.Secret, EncryptOptions{RequireEncrypted: true, AllowLegacyV1: tc.allowed}, func(c *gin.Context) {
				if !tc.allowed {
					t.Fatal("disabled legacy request reached upstream")
				}
				checkDecryptedRequest(t, c, 1, vectors.V2Request.RealPath, legacy.RequestPlaintext, plainQuery)
				c.Data(http.StatusOK, "application/json", []byte(legacy.ResponsePlaintext))
			})

			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, vectors.V2Request.ObfuscatedPath+"?"+encryptedQuery.Encode(), strings.NewReader(legacy.RequestCiphertext))
			if tc.version != "" {
				req.Header.Set(HeaderCryptoVersion, tc.version)
			}
			req.Header.Set(HeaderSalt, legacy.Salt)
			req.Header.Set(HeaderEncryptResponse, "1")
			router.ServeHTTP(rec, req)

			if !tc.allowed {
				if rec.Code != http.StatusNotFound {
					t.Fatalf("status = %d, want 404", rec.Code)
				}
				return
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if rec.Header().Get(HeaderCryptoVersion) != "" || rec.Header().Get(HeaderEncryptResponse) != "1" || rec.Header().Get("Content-Type") != "text/plain" {
				t.Fatalf("legacy response headers = %v", rec.Header())
			}
			if got := rec.Body.String(); got != legacy.ResponseCiphertext {
				t.Fatalf("legacy response = %q, want %q", got, legacy.ResponseCiphertext)
			}
		})
	}
}

func TestWireProtocolRejectsInvalidRequests(t *testing.T) {
	vectors, cph := loadWireProtocolVectors(t)
	checkRejected := func(t *testing.T, path, version, salt, query, body string) {
		t.Helper()
		router := wireProtocolRouter(cph, vectors.Secret, EncryptOptions{AllowLegacyV1: true}, func(c *gin.Context) {
			t.Fatal("rejected request reached upstream")
		})
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.URL.RawQuery = query
		req.Header.Set(HeaderCryptoVersion, version)
		if salt != "" {
			req.Header.Set(HeaderSalt, salt)
		}
		req.Header.Set(HeaderEncryptResponse, "1")
		router.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound || rec.Body.String() != nginx404Body || rec.Header().Get(HeaderEncryptResponse) != "" {
			t.Fatalf("response = %d %v %q, want plain 404", rec.Code, rec.Header(), rec.Body.String())
		}
	}

	path := vectors.V2Request.RealPath
	for _, version := range vectors.Rejected.Versions {
		t.Run("unsupported version/"+version, func(t *testing.T) {
			checkRejected(t, path, version, vectors.V1Legacy.Salt, "", vectors.V1Legacy.RequestCiphertext)
		})
	}
	t.Run("explicit v1 without salt on support path", func(t *testing.T) {
		checkRejected(t, "/api/v1/support", "1", "", "", "")
	})
	t.Run("malformed v2 query", func(t *testing.T) {
		checkRejected(t, path, "2", "", "flag=%ZZ", "")
	})
	t.Run("plaintext v2 query value", func(t *testing.T) {
		checkRejected(t, path, "2", "", "flag=plain", vectors.V2Request.BodyCiphertext)
	})
	t.Run("truncated v2 query value", func(t *testing.T) {
		query := url.Values{"flag": {vectors.Rejected.Truncated}}
		checkRejected(t, path, "2", "", query.Encode(), vectors.V2Request.BodyCiphertext)
	})

	for name, payload := range map[string]string{
		"truncated":      vectors.Rejected.Truncated,
		"tampered":       vectors.Rejected.Tampered,
		"invalid base64": vectors.Rejected.Invalid,
		"legacy v1":      vectors.Rejected.Legacy,
		"plaintext":      "meta",
	} {
		t.Run("v2 body/"+name, func(t *testing.T) {
			checkRejected(t, path, "2", vectors.V1Legacy.Salt, "", payload)
		})
		t.Run("v2 query/"+name, func(t *testing.T) {
			query := url.Values{"flag": {vectors.V2Request.Query[0].Ciphertext, payload}}
			checkRejected(t, path, "2", vectors.V1Legacy.Salt, query.Encode(), "")
		})
	}
}
