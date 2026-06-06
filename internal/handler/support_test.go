package handler

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xboard-middleware/internal/config"
	"xboard-middleware/internal/proxy"
)

// Real getSubscribe shape captured from a live CucuCloud backend (token
// redacted). The mock REQUIRES Bearer (raw → 403) to exercise the
// raw→Bearer retry in getJSON.
const realGetSubscribe = `{"status":"success","message":"操作成功","data":{"plan_id":3,"token":"x","expired_at":1797738032,"u":8541538645,"d":93084885406,"transfer_enable":10736344498176,"email":"8899174@qq.com","uuid":"u","device_limit":5,"plan":{"id":3,"name":"顶级套餐"},"subscribe_url":"https://cu.d.example/x"}}`

func TestFetchUserInfoBearerRetryAndRender(t *testing.T) {
	rawTries := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer TOK" {
			rawTries++
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"status":"fail","message":"未登录或登陆已过期","data":null,"error":null}`))
			return
		}
		switch r.URL.Path {
		case "/api/v1/user/getSubscribe":
			_, _ = w.Write([]byte(realGetSubscribe))
		case "/api/v1/user/info":
			_, _ = w.Write([]byte(`{"status":"success","data":{"email":"8899174@qq.com","balance":1234,"last_login_at":1780741391}}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cfg := &config.Config{
		BackendURLs:    []config.Backend{{URL: srv.URL, Weight: 1}},
		CrispWebsiteID: "WID",
	}
	bal, err := proxy.NewBalancer(cfg)
	if err != nil {
		t.Fatalf("balancer: %v", err)
	}

	info := fetchUserInfo(cfg, bal, "TOK")
	if info == nil {
		t.Fatal("fetchUserInfo returned nil — raw→Bearer retry failed")
	}
	if rawTries == 0 {
		t.Error("expected a raw-token attempt before the Bearer retry")
	}
	if info.Email != "8899174@qq.com" {
		t.Errorf("email = %q", info.Email)
	}
	if info.PlanName != "顶级套餐" {
		t.Errorf("plan = %q", info.PlanName)
	}
	if want := int64(8541538645 + 93084885406); info.Used != want {
		t.Errorf("used = %d, want %d", info.Used, want)
	}
	if info.TransferEnable != 10736344498176 {
		t.Errorf("transfer_enable = %d", info.TransferEnable)
	}
	if !info.Active {
		t.Error("expected Active (expired_at in the future)")
	}
	if info.Balance != 1234 {
		t.Errorf("balance = %d, want 1234 (from user/info)", info.Balance)
	}
	if info.LastLoginAt == nil || *info.LastLoginAt != 1780741391 {
		t.Errorf("last_login_at = %v, want 1780741391", info.LastLoginAt)
	}

	html := renderCrispHTML(cfg.CrispWebsiteID, "CucuCloud", info)
	for _, want := range []string{
		"8899174@qq.com", `"WID"`,
		`"set","session:data"`, `"do","chat:open"`,
		// session:data keys must be ASCII slugs (Crisp drops non-ASCII keys);
		// Chinese stays in the values.
		`["site","CucuCloud"]`,
		`["plan","顶级套餐"]`, `["traffic",`, `["status","已激活"]`,
		`["balance","¥12.34"]`, `["last_login",`, `["updated",`,
	} {
		if !strings.Contains(html, want) {
			t.Errorf("rendered HTML missing %q", want)
		}
	}
	if strings.Contains(html, `["套餐"`) {
		t.Error("session:data key should be ASCII 'plan', not Chinese '套餐'")
	}
}

func TestFetchUserInfoAnonymousOnFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"status":"fail","data":null}`))
	}))
	defer srv.Close()
	cfg := &config.Config{BackendURLs: []config.Backend{{URL: srv.URL, Weight: 1}}}
	bal, _ := proxy.NewBalancer(cfg)
	if info := fetchUserInfo(cfg, bal, "TOK"); info != nil {
		t.Fatalf("expected nil on auth failure, got %+v", info)
	}
	// Anonymous render: no user identity, but still pushes site + updated so
	// the agent knows which site, and auto-opens the chat.
	html := renderCrispHTML("WID", "CucuCloud", nil)
	if !strings.Contains(html, `["site","CucuCloud"]`) {
		t.Error("anonymous HTML should still push the site name")
	}
	if !strings.Contains(html, `["updated",`) {
		t.Error("anonymous HTML should push updated time")
	}
	if strings.Contains(html, "user:email") || strings.Contains(html, `["plan"`) {
		t.Error("anonymous HTML should not push user identity")
	}
	if !strings.Contains(html, `"do","chat:open"`) {
		t.Error("anonymous HTML should still auto-open chat")
	}
}
