package handler

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"xboard-middleware/internal/config"
	"xboard-middleware/internal/proxy"
)

// Support renders an HTML page that embeds the Crisp chatbox SDK and
// pre-fills the current user's identity + plan summary, so the support
// agent sees who they're talking to (email / 流量 / 套餐 / 到期 / 余额).
//
// The client's in-app webview loads it directly at
//
//	<middleware>/api/v1/support?token=<auth token>
//
// **Why server-side (here) instead of the client building the HTML**:
// Crisp's SDK only initialises under a real web origin. A desktop webview
// loading a raw HTML string has a `null` origin → the SDK refuses to
// hydrate and nothing is pushed (observed on Win webview_windows + macOS
// WKWebView, and even Android with a spoofed baseUrl). Served from the
// middleware's real https origin, the SDK works and the pushed session
// data shows up in the Crisp dashboard. The middleware fetches the user
// info from the Xboard backend server-side, keyed by the auth token.
func Support(cfg *config.Config, bal *proxy.Balancer) gin.HandlerFunc {
	return func(c *gin.Context) {
		wid := strings.TrimSpace(cfg.CrispWebsiteID)
		if wid == "" {
			c.Data(http.StatusOK, "text/html; charset=utf-8",
				[]byte("<!doctype html><meta charset=\"utf-8\"><p>客服未配置 (CRISP_WEBSITE_ID 未设置)。</p>"))
			return
		}
		// token 拿不到 / 拉用户信息失败 → 渲染匿名会话 (仍能聊天, 客服得问邮箱)。
		info := fetchUserInfo(cfg, bal, strings.TrimSpace(c.Query("token")))
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(renderCrispHTML(wid, info)))
	}
}

type userInfo struct {
	Email          string
	TransferEnable int64
	Used           int64
	ExpiredAt      *int64
	Balance        int64
	PlanName       string
	Active         bool
}

// fetchUserInfo calls the Xboard backend /api/v1/user/info with the user's
// auth token and parses the fields we surface to the agent. Returns nil on
// any failure (→ anonymous Crisp session). **Doesn't trust the HTTP status
// code** — some Xboard variants return 404 even on success (anti-scanner);
// we parse the body for `.data` regardless (same rule the clients use).
func fetchUserInfo(cfg *config.Config, bal *proxy.Balancer, token string) *userInfo {
	if token == "" || bal == nil {
		return nil
	}
	bk := bal.Pick()
	if bk == nil {
		return nil
	}
	endpoint := strings.TrimRight(bk.URL.String(), "/") + "/api/v1/user/info"
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return nil
	}
	req.Header.Set("Authorization", token)
	req.Header.Set("Accept", "application/json")
	if cfg.AgentToken != "" {
		req.Header.Set("X-Agent-Token", cfg.AgentToken)
	}
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil
	}

	var parsed struct {
		Data struct {
			Email          string `json:"email"`
			TransferEnable int64  `json:"transfer_enable"`
			U              int64  `json:"u"`
			D              int64  `json:"d"`
			ExpiredAt      *int64 `json:"expired_at"`
			Balance        int64  `json:"balance"`
			Plan           *struct {
				Name string `json:"name"`
			} `json:"plan"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil
	}
	if parsed.Data.Email == "" {
		return nil
	}
	info := &userInfo{
		Email:          parsed.Data.Email,
		TransferEnable: parsed.Data.TransferEnable,
		Used:           parsed.Data.U + parsed.Data.D,
		ExpiredAt:      parsed.Data.ExpiredAt,
		Balance:        parsed.Data.Balance,
		Active:         parsed.Data.ExpiredAt == nil || *parsed.Data.ExpiredAt > time.Now().Unix(),
	}
	if parsed.Data.Plan != nil {
		info.PlanName = parsed.Data.Plan.Name
	}
	return info
}

func renderCrispHTML(websiteID string, info *userInfo) string {
	var pre strings.Builder
	pre.WriteString("window.$crisp=[];window.CRISP_WEBSITE_ID=")
	pre.WriteString(jsStr(websiteID))
	pre.WriteString(`;window.CRISP_RUNTIME_CONFIG={locale:"zh-cn"};`)
	if info != nil {
		nick := info.Email
		if i := strings.IndexByte(nick, '@'); i > 0 {
			nick = nick[:i]
		}
		pre.WriteString(`$crisp.push(["set","user:email",[` + jsStr(info.Email) + `]]);`)
		pre.WriteString(`$crisp.push(["set","user:nickname",[` + jsStr(nick) + `]]);`)
		pre.WriteString(`$crisp.push(["set","session:data",[[` + sessionPairs(info) + `]]]);`)
		seg := "unpaid"
		if info.Active {
			seg = "paid"
		}
		pre.WriteString(`$crisp.push(["set","session:segments",[[` + jsStr(seg) + `]]]);`)
	}
	// **自动展开聊天窗口** —— 否则 Crisp 默认只在右下角挂一个浮动气泡, 用户还得
	// 点一下才打开。这个页面就是专门的"在线客服"页, 直接展开聊天。窄视口
	// (手机 / 窄窗口) 下 Crisp 会自动全屏; 宽桌面下是右下角面板 (Crisp l.js 的
	// 固有形态, 要桌面也铺满得改用 iframe embed —— 见 design 注释的取舍)。
	pre.WriteString(`$crisp.push(["do","chat:open"]);`)
	return crispHTMLHead + pre.String() + crispHTMLTail
}

// sessionPairs builds the `["键","值"],["键","值"]` list shown in the Crisp
// sidebar. Mirrors the desktop client's buildCrispHtml pairs.
func sessionPairs(info *userInfo) string {
	var pairs [][2]string
	if info.PlanName != "" {
		pairs = append(pairs, [2]string{"套餐", info.PlanName})
	}
	pairs = append(pairs, [2]string{
		"流量",
		fmt.Sprintf("剩 %s / 共 %s", fmtBytes(info.TransferEnable-info.Used), fmtBytes(info.TransferEnable)),
	})
	pairs = append(pairs, [2]string{"到期时间", fmtExpiry(info.ExpiredAt)})
	if info.Active {
		pairs = append(pairs, [2]string{"套餐状态", "已激活"})
	} else {
		pairs = append(pairs, [2]string{"套餐状态", "未订阅 / 已过期"})
	}
	if info.Balance > 0 {
		pairs = append(pairs, [2]string{"钱包余额", fmt.Sprintf("¥%.2f", float64(info.Balance)/100)})
	}
	parts := make([]string, 0, len(pairs))
	for _, p := range pairs {
		parts = append(parts, "["+jsStr(p[0])+","+jsStr(p[1])+"]")
	}
	return strings.Join(parts, ",")
}

// jsStr returns a safe JS/JSON string literal (handles quotes/backslashes/
// unicode in user email etc.).
func jsStr(s string) string {
	b, err := json.Marshal(s)
	if err != nil {
		return `""`
	}
	return string(b)
}

func fmtBytes(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	units := []string{"B", "KB", "MB", "GB", "TB"}
	v := float64(n)
	u := 0
	for v >= 1024 && u < len(units)-1 {
		v /= 1024
		u++
	}
	return fmt.Sprintf("%.2f %s", v, units[u])
}

func fmtExpiry(epoch *int64) string {
	if epoch == nil {
		return "永久"
	}
	t := time.Unix(*epoch, 0).Local()
	return t.Format("2006-01-02 15:04")
}

const crispHTMLHead = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>在线客服</title>
<style>
  html,body{margin:0;padding:0;height:100%;width:100%;background:#f5f7fa;
    font-family:-apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Helvetica Neue",Arial,sans-serif;overflow:hidden}
  .placeholder{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);color:#889;text-align:center;font-size:14px;line-height:1.7}
  .spinner{display:inline-block;width:22px;height:22px;border:2px solid #cbd5e1;border-top-color:#2566f0;border-radius:50%;animation:spin .9s linear infinite;margin-bottom:10px}
  @keyframes spin{to{transform:rotate(360deg)}}
</style>
</head>
<body>
  <div class="placeholder"><div class="spinner"></div><div>正在加载客服会话…</div></div>
  <script>
`

const crispHTMLTail = `
    (function(){var d=document,s=d.createElement("script");s.src="https://client.crisp.chat/l.js";s.async=1;d.getElementsByTagName("head")[0].appendChild(s);})();
  </script>
</body>
</html>`
