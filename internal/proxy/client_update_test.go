package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"xboard-middleware/internal/config"
	"xboard-middleware/internal/crypto"
	"xboard-middleware/internal/httpmw"
	"xboard-middleware/internal/pathmap"
)

func TestClientUpdateResponse(t *testing.T) {
	const original = `{"data":{"windows_version":"5.1.9","windows_download_url":"https://example.test/win.exe","macos_version":"5.1.9","android_version":"5.1.9","notes":"keep these notes"}}`
	for _, status := range []int{http.StatusOK, http.StatusNotFound} {
		response := &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(original))}
		ClientUpdatePolicy{Enabled: true, DownloadPage: "https://example.test/downloads"}.apply(response)
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		var result struct {
			Data map[string]any `json:"data"`
		}
		if err := json.Unmarshal(body, &result); err != nil {
			t.Fatal(err)
		}
		if result.Data["force"] != float64(1) || result.Data["forced"] != true {
			t.Fatalf("legacy force flags missing: %s", body)
		}
		for _, key := range []string{"windows_version", "macos_version", "android_version"} {
			if result.Data[key] != "5.1.9" {
				t.Fatalf("release number was altered: %s", body)
			}
		}
		for _, key := range []string{"windows_download_url", "macos_download_url", "android_download_url", "url", "download_url", "link"} {
			if result.Data[key] != "https://example.test/downloads" {
				t.Fatalf("platform selection page missing for %s", key)
			}
		}
		if result.Data["notes"] != "keep these notes" || response.StatusCode != status || response.ContentLength != int64(len(body)) {
			t.Fatalf("reply metadata changed unexpectedly: %s", body)
		}
	}
}

func TestClientUpdatePassThrough(t *testing.T) {
	for _, test := range []struct {
		name, body, page string
		enabled          bool
		status           int
	}{
		{"disabled", `{"data":{"version":"5.1.9","force":1}}`, "https://example.test/download", false, 200},
		{"missing page", `{"data":{"version":"5.1.9"}}`, "", true, 200},
		{"unsafe page", `{"data":{"version":"5.1.9"}}`, "javascript:alert(1)", true, 200},
		{"invalid port", `{"data":{"version":"5.1.9"}}`, "https://example.test:99999", true, 200},
		{"malformed JSON", `{broken`, "https://example.test/download", true, 200},
		{"empty JSON", `{}`, "https://example.test/download", true, 200},
		{"array", `[]`, "https://example.test/download", true, 200},
		{"null", `null`, "https://example.test/download", true, 200},
		{"error status", `{"status":false,"data":{"version":"5.1.9"}}`, "https://example.test/download", true, 200},
		{"error object", `{"error":{"message":"bad token"},"data":{"version":"5.1.9"}}`, "https://example.test/download", true, 200},
		{"server failure", `{"data":{"version":"5.1.9"}}`, "https://example.test/download", true, 500},
		{"missing version", `{"data":{"url":"https://example.test"}}`, "https://example.test/download", true, 200},
		{"build code", `{"data":{"version":"5.1.8+54"}}`, "https://example.test/download", true, 200},
		{"four parts", `{"data":{"version":"5.1.8.54"}}`, "https://example.test/download", true, 200},
		{"oversized", strings.Repeat("x", maxClientVersionResponse+20), "https://example.test/download", true, 200},
	} {
		t.Run(test.name, func(t *testing.T) {
			response := &http.Response{StatusCode: test.status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(test.body))}
			ClientUpdatePolicy{Enabled: test.enabled, DownloadPage: test.page}.apply(response)
			body, err := io.ReadAll(response.Body)
			if err != nil || string(body) != test.body {
				t.Fatalf("pass-through body changed: %v (%d -> %d bytes)", err, len(test.body), len(body))
			}
		})
	}
}

func TestClientUpdateStringVersion(t *testing.T) {
	response := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(`{"data":"5.1.9"}`))}
	ClientUpdatePolicy{Enabled: true, DownloadPage: "https://example.test/download"}.apply(response)
	var result struct {
		Data struct {
			Version string `json:"version"`
			Force   int    `json:"force"`
		} `json:"data"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil || result.Data.Version != "5.1.9" || result.Data.Force != 1 {
		t.Fatalf("string version compatibility failed: %+v %v", result, err)
	}
}

func TestClientUpdateOnlyChangesVersionEndpoint(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const original = `{"data":{"windows_version":"5.1.9","note":"original"}}`
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "fixture-token" || r.URL.Query().Get("token") != "fixture-subscribe-token" {
			t.Error("version policy changed authentication or query")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, original)
	}))
	defer upstream.Close()
	balancer, err := NewBalancer(&config.Config{BackendURLs: []config.Backend{{URL: upstream.URL, Weight: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Any("/*path", Handler(balancer, time.Second, "", ClientUpdatePolicy{Enabled: true, DownloadPage: "https://example.test/download"}))
	gateway := httptest.NewServer(router)
	defer gateway.Close()
	for _, path := range []string{clientVersionPath, "/api/v1/user/info"} {
		request, err := http.NewRequest(http.MethodGet, gateway.URL+path+"?token=fixture-subscribe-token", nil)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "fixture-token")
		response, err := gateway.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if path == clientVersionPath {
			if !strings.Contains(string(body), `"force":1`) {
				t.Fatal("version reply did not carry the legacy force flag")
			}
		} else if string(body) != original {
			t.Fatal("policy modified an unrelated API response")
		}
	}
}

func TestClientUpdateEncryptedRoundTrip(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const password = "update-policy-test-password"
	cipher, err := crypto.NewCipher(password)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != clientVersionPath || r.URL.Query().Get("token") != "fixture-subscription" {
			t.Error("obfuscated path or encrypted query was not decoded")
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"data":{"windows_version":"5.1.9"}}`)
	}))
	defer upstream.Close()
	balancer, err := NewBalancer(&config.Config{BackendURLs: []config.Backend{{URL: upstream.URL, Weight: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	router := gin.New()
	router.Use(httpmw.InjectCipher(cipher), httpmw.Encrypt(cipher, pathmap.New(password), true),
		httpmw.ValidatePath(), httpmw.BufferAndMaybeEncrypt())
	router.Any("/*path", Handler(balancer, time.Second, "", ClientUpdatePolicy{Enabled: true, DownloadPage: "https://example.test/download"}))
	gateway := httptest.NewServer(router)
	defer gateway.Close()
	iv := bytes.Repeat([]byte{0x2a}, crypto.IVLength)
	token, err := cipher.Encrypt([]byte("fixture-subscription"), iv)
	if err != nil {
		t.Fatal(err)
	}
	request, err := http.NewRequest(http.MethodGet,
		gateway.URL+pathmap.HashFor(clientVersionPath, password)+"?token="+url.QueryEscape(token), nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set(httpmw.HeaderSalt, base64.StdEncoding.EncodeToString(iv))
	request.Header.Set(httpmw.HeaderEncryptResponse, "1")
	response, err := gateway.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), `"force"`) {
		t.Fatal("update response leaked as plaintext")
	}
	plain, err := cipher.Decrypt(strings.TrimSpace(string(body)), iv)
	if err != nil || !strings.Contains(string(plain), `"force":1`) || !strings.Contains(string(plain), `"windows_version":"5.1.9"`) {
		t.Fatalf("encrypted legacy update response failed: %v %s", err, plain)
	}
	if response.StatusCode != http.StatusNotFound {
		t.Fatal("Xboard success status was changed")
	}
}
