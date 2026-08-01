package httpmw

import (
	"net/http"
	"net/http/httptest"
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
