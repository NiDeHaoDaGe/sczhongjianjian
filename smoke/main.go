// Smoke test driver: launches a fake Xboard backend, starts the
// middleware as a subprocess, sends an encrypted request, and prints
// the decrypted response. Exits non-zero on any mismatch.
//
//   go run ./smoke
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"time"

	"xboard-middleware/internal/crypto"
	"xboard-middleware/internal/pathmap"
)

func main() {
	password := "smoke-test-password-1234567890"

	// Fake Xboard backend — just echoes the request body & path back.
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Printf("[backend] %s %s body=%q\n", r.Method, r.URL.Path, string(body))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"path":     r.URL.Path,
			"received": string(body),
		})
	}))
	defer backend.Close()

	// Start the middleware as a subprocess so we exercise the real binary.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Use the prebuilt binary so that kill() reaches the actual server,
	// not just the `go run` wrapper (which would orphan the child on Windows).
	exe := "./middleware.exe"
	if _, err := os.Stat(exe); err != nil {
		log.Fatalf("expected %s — run `go build -o middleware.exe ./cmd/server` first", exe)
	}
	cmd := exec.CommandContext(ctx, exe)
	cmd.Env = append(os.Environ(),
		"PORT=39001",
		"BACKEND_URLS="+backend.URL,
		"SEC_PASSWORD="+password,
		"ENCRYPTED_REQUEST_ONLY=false",
		"HEALTH_CHECK_ENABLED=false",
	)
	cmd.Stdout = prefixedWriter{prefix: "[mw] ", w: os.Stdout}
	cmd.Stderr = prefixedWriter{prefix: "[mw] ", w: os.Stderr}
	if err := cmd.Start(); err != nil {
		log.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	}()

	if err := waitForReady("http://127.0.0.1:39001/healthz", 10*time.Second); err != nil {
		log.Fatalf("middleware did not start: %v", err)
	}

	cph, err := crypto.NewCipher(password)
	if err != nil {
		log.Fatal(err)
	}

	iv := make([]byte, crypto.IVLength)
	_, _ = rand.Read(iv)

	plaintext := []byte(`{"email":"smoke@test","password":"hunter2"}`)
	ct, err := cph.Encrypt(plaintext, iv)
	if err != nil {
		log.Fatal(err)
	}

	req, _ := http.NewRequest(http.MethodPost,
		"http://127.0.0.1:39001/api/v1/passport/auth/login",
		bytes.NewReader([]byte(ct)))
	req.Header.Set("x-salt", base64.StdEncoding.EncodeToString(iv))
	req.Header.Set("x-encrypt-response", "1")
	req.Header.Set("Content-Type", "application/octet-stream")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("[client] status=%s\n", resp.Status)
	fmt.Printf("[client] x-encrypt-response=%q\n", resp.Header.Get("x-encrypt-response"))
	fmt.Printf("[client] body(b64) length=%d\n", len(body))

	plain, err := cph.Decrypt(string(body), iv)
	if err != nil {
		log.Fatalf("client decrypt failed: %v", err)
	}
	fmt.Printf("[client] decrypted=%s\n", string(plain))

	if !strings.Contains(string(plain), `"path":"/api/v1/passport/auth/login"`) {
		log.Fatal("decrypted response missing expected path")
	}
	if !strings.Contains(string(plain), `smoke@test`) {
		log.Fatal("decrypted response missing echoed payload")
	}
	fmt.Println("[OK] e2e encryption + proxy works")

	// Round 2: hit the obfuscated path instead of /api/v1/...
	hashedPath := pathmap.HashFor("/api/v1/user/info", password)
	fmt.Printf("[client] round2 obfuscated path: %s\n", hashedPath)
	iv2 := make([]byte, crypto.IVLength)
	_, _ = rand.Read(iv2)
	ct2, _ := cph.Encrypt([]byte(`{"hello":"world"}`), iv2)

	req2, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:39001"+hashedPath, bytes.NewReader([]byte(ct2)))
	req2.Header.Set("x-salt", base64.StdEncoding.EncodeToString(iv2))
	req2.Header.Set("x-encrypt-response", "1")
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		log.Fatal(err)
	}
	defer resp2.Body.Close()
	body2, _ := io.ReadAll(resp2.Body)
	plain2, err := cph.Decrypt(string(body2), iv2)
	if err != nil {
		log.Fatalf("round2 decrypt failed: %v", err)
	}
	fmt.Printf("[client] round2 decrypted=%s\n", string(plain2))
	if !strings.Contains(string(plain2), `"path":"/api/v1/user/info"`) {
		log.Fatal("round2: obfuscated path did not resolve to /api/v1/user/info")
	}
	fmt.Println("[OK] obfuscated path resolution works")
}

func waitForReady(url string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		resp, err := http.Get(url)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode < 500 {
				return nil
			}
		}
		time.Sleep(200 * time.Millisecond)
	}
	return fmt.Errorf("not ready after %s", timeout)
}

type prefixedWriter struct {
	prefix string
	w      io.Writer
}

func (p prefixedWriter) Write(b []byte) (int, error) {
	for _, line := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
		fmt.Fprintln(p.w, p.prefix+line)
	}
	return len(b), nil
}
