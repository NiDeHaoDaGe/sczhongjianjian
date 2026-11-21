package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

const clientVersionPath = "/api/v1/client/app/getVersion"
const maxClientVersionResponse = 1 << 20

var releaseNumber = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

// ClientUpdatePolicy augments the existing version endpoint, including clients
// already in circulation. Versions remain those configured on the Xboard panel.
// A common platform-selection page is required because legacy Win7/Linux/Win10
// clients all read windows_download_url and cannot be reliably distinguished.
type ClientUpdatePolicy struct {
	Enabled      bool
	DownloadPage string
}

func validReleaseNumber(value string) bool {
	if !releaseNumber.MatchString(strings.TrimSpace(value)) {
		return false
	}
	for _, part := range strings.Split(strings.TrimSpace(value), ".") {
		if _, err := strconv.ParseUint(part, 10, 63); err != nil {
			return false
		}
	}
	return true
}

func validUpdatePage(value string) bool {
	u, err := url.Parse(strings.TrimSpace(value))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" {
		return false
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	return true
}

type restoredUpdateBody struct {
	io.Reader
	io.Closer
}

func (policy ClientUpdatePolicy) apply(response *http.Response) {
	if !policy.Enabled || !validUpdatePage(policy.DownloadPage) || response.Body == nil {
		return
	}
	// This Xboard variant also uses 404 for successful, encrypted API replies.
	if (response.StatusCode < 200 || response.StatusCode >= 300) && response.StatusCode != 404 {
		return
	}
	source := response.Body
	prefix, err := io.ReadAll(io.LimitReader(source, maxClientVersionResponse+1))
	// Invalid, oversized and partial replies must still proxy byte-for-byte.
	response.Body = &restoredUpdateBody{
		Reader: io.MultiReader(bytes.NewReader(prefix), source), Closer: source,
	}
	if err != nil || len(prefix) > maxClientVersionResponse {
		return
	}
	var envelope map[string]any
	if json.Unmarshal(prefix, &envelope) != nil || envelope == nil {
		return
	}
	if status, ok := envelope["status"].(bool); ok && !status {
		return
	}
	if status, ok := envelope["status"].(string); ok {
		switch strings.ToLower(status) {
		case "error", "failed", "fail":
			return
		}
	}
	if problem := envelope["error"]; problem != nil && problem != false && problem != "" && problem != float64(0) {
		return
	}
	data, ok := envelope["data"].(map[string]any)
	if !ok {
		// Some panel forks return only a version string. Existing clients also
		// understand the map form, which can carry force and a download URL.
		version, ok := envelope["data"].(string)
		if !ok || !validReleaseNumber(version) {
			return
		}
		data = map[string]any{"version": version}
	}
	validVersion := false
	for _, key := range []string{"windows_version", "macos_version", "android_version", "version", "latest"} {
		if value, ok := data[key].(string); ok && validReleaseNumber(value) {
			validVersion = true
		}
	}
	if !validVersion {
		return
	}
	data["force"] = 1
	data["forced"] = true
	page := strings.TrimSpace(policy.DownloadPage)
	for _, key := range []string{"windows_download_url", "macos_download_url", "android_download_url", "url", "download_url", "link"} {
		data[key] = page
	}
	envelope["data"] = data
	encoded, err := json.Marshal(envelope)
	if err != nil {
		return
	}
	_ = source.Close()
	response.Body = io.NopCloser(bytes.NewReader(encoded))
	response.ContentLength = int64(len(encoded))
	response.Header.Set("Content-Length", strconv.Itoa(len(encoded)))
	response.Header.Set("Content-Type", "application/json; charset=utf-8")
}
