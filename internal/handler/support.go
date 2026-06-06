package handler

import (
	"bytes"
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
// agent sees who they're talking to (email / 流量 / 套餐 / 到期).
//
// The client's in-app webview loads it directly at
//
//	<middleware>/api/v1/support?token=<auth token>
//
// **Why server-side (here) instead of the client building the HTML**:
// Crisp's SDK only initialises under a real web origin. A desktop webview
// loading a raw HTML string has a `null` origin → the SDK refuses to
// hydrate and nothing is pushed. Served from the middleware's real https
// origin, the SDK works and the pushed session data shows up in the Crisp
// dashboard. The middleware fetches the user info from the Xboard backend
// server-side, keyed by the auth token.
func Support(cfg *config.Config, bal *proxy.Balancer) gin.HandlerFunc {
	return func(c *gin.Context) {
		wid := strings.TrimSpace(cfg.CrispWebsiteID)
		if wid == "" {
			c.Data(http.StatusOK, "text/html; charset=utf-8",
				[]byte("<!doctype html><meta charset=\"utf-8\"><p>客服未配置 (CRISP_WEBSITE_ID 未设置)。</p>"))
			return
		}
		// token 拿不到 / 拉用户信息失败 → 渲染匿名会话 (仍能聊, 客服得问邮箱)。
		info := fetchUserInfo(cfg, bal, strings.TrimSpace(c.Query("token")))
		c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(renderCrispHTML(wid, cfg.SiteName, info)))
	}
}

type userInfo struct {
	Email          string
	TransferEnable int64
	Used           int64
	ExpiredAt      *int64
	PlanName       string
	Active         bool
	Balance        int64  // 余额, 单位分 (来自 user/info)
	LastLoginAt    *int64 // 上次登录时间 (来自 user/info)
}

// fetchUserInfo 拿用户身份摘要给 Crisp。**用 /api/v1/user/getSubscribe** ——
// 实测 /api/v1/user/info 不含已用流量 u/d (算不出剩余流量), getSubscribe 才有
// u/d + transfer_enable + plan.name + email + expired_at, 一次拿全。失败返回 nil
// → 匿名会话兜底。
func fetchUserInfo(cfg *config.Config, bal *proxy.Balancer, token string) *userInfo {
	if token == "" || bal == nil {
		return nil
	}
	body := getJSON(cfg, bal, "/api/v1/user/getSubscribe", token)
	if body == nil {
		return nil
	}
	var parsed struct {
		Data struct {
			Email          string `json:"email"`
			U              int64  `json:"u"`
			D              int64  `json:"d"`
			TransferEnable int64  `json:"transfer_enable"`
			ExpiredAt      *int64 `json:"expired_at"`
			Plan           *struct {
				Name string `json:"name"`
			} `json:"plan"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &parsed) != nil || parsed.Data.Email == "" {
		return nil
	}
	info := &userInfo{
		Email:          parsed.Data.Email,
		TransferEnable: parsed.Data.TransferEnable,
		Used:           parsed.Data.U + parsed.Data.D,
		ExpiredAt:      parsed.Data.ExpiredAt,
		Active:         parsed.Data.ExpiredAt == nil || *parsed.Data.ExpiredAt > time.Now().Unix(),
	}
	if parsed.Data.Plan != nil {
		info.PlanName = parsed.Data.Plan.Name
	}
	// 再查 user/info 补 余额 + 上次登录时间 (getSubscribe 里没有这俩)。best-effort,
	// 查不到就这两项不显示, 不影响 getSubscribe 那部分。
	if ib := getJSON(cfg, bal, "/api/v1/user/info", token); ib != nil {
		var p2 struct {
			Data struct {
				Balance     int64  `json:"balance"`
				LastLoginAt *int64 `json:"last_login_at"`
			} `json:"data"`
		}
		if json.Unmarshal(ib, &p2) == nil {
			info.Balance = p2.Data.Balance
			info.LastLoginAt = p2.Data.LastLoginAt
		}
	}
	return info
}

// getJSON GETs an Xboard API path from a backend. **先裸 token, 失败再
// "Bearer "+token** —— 不同 Xboard 认证不同 (有的用 bearerToken() 必须带
// Bearer 前缀, 裸 token 实测 403; 有的接受裸 token)。两种都试, 兼容。
// **不信 HTTP 状态码** (Xboard 变种成功也可能 404, 反扫描), 用 body 里有没有
// "email" 判成败。
func getJSON(cfg *config.Config, bal *proxy.Balancer, path, token string) []byte {
	for _, auth := range []string{token, "Bearer " + token} {
		bk := bal.Pick()
		if bk == nil {
			return nil
		}
		req, err := http.NewRequest(http.MethodGet, strings.TrimRight(bk.URL.String(), "/")+path, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Authorization", auth)
		req.Header.Set("Accept", "application/json")
		if cfg.AgentToken != "" {
			req.Header.Set("X-Agent-Token", cfg.AgentToken)
		}
		resp, err := (&http.Client{Timeout: 8 * time.Second}).Do(req)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if bytes.Contains(body, []byte(`"email"`)) {
			return body
		}
	}
	return nil
}

func renderCrispHTML(websiteID, siteName string, info *userInfo) string {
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
		seg := "unpaid"
		if info.Active {
			seg = "paid"
		}
		pre.WriteString(`$crisp.push(["set","session:segments",[[` + jsStr(seg) + `]]]);`)
	}
	// session:data = 站点名 + (登录用户的) 套餐/流量/... + 页面更新时间。即使匿名
	// 也推 (至少 site + updated), 让客服知道是哪个站点的人。
	if pairs := sessionPairs(siteName, info); pairs != "" {
		pre.WriteString(`$crisp.push(["set","session:data",[[` + pairs + `]]]);`)
	}
	// **自动展开聊天窗口** —— 否则 Crisp 默认只在右下角挂浮动气泡。窄视口
	// (手机 / 窄窗口) 下 Crisp 自动全屏; 宽桌面下是右下角面板 (l.js 固有形态)。
	pre.WriteString(`$crisp.push(["do","chat:open"]);`)
	return crispHTMLHead + pre.String() + crispHTMLTail
}

// sessionPairs builds the session:data key-value list shown to the agent.
// **KEY 必须用 ASCII slug** (site / plan / traffic / ...) —— Crisp 后台对非
// ASCII 的 data key 会静默丢弃 (实测: 中文 key "套餐"/"流量" 推上去客服后台只显示
// 邮箱、其它都没有; 文档示例 key 也都是 user-id 这种 slug)。值保留中文, 客服看得懂。
// site 总是推 (即使匿名), 用户字段仅登录时有; updated 总是推。
func sessionPairs(siteName string, info *userInfo) string {
	var pairs [][2]string
	if siteName != "" {
		pairs = append(pairs, [2]string{"site", siteName})
	}
	if info != nil {
		if info.PlanName != "" {
			pairs = append(pairs, [2]string{"plan", info.PlanName})
		}
		pairs = append(pairs, [2]string{
			"traffic",
			fmt.Sprintf("剩 %s / 共 %s", fmtBytes(info.TransferEnable-info.Used), fmtBytes(info.TransferEnable)),
		})
		pairs = append(pairs, [2]string{"expire", fmtExpiry(info.ExpiredAt)})
		if info.Active {
			pairs = append(pairs, [2]string{"status", "已激活"})
		} else {
			pairs = append(pairs, [2]string{"status", "未订阅 / 已过期"})
		}
		pairs = append(pairs, [2]string{"balance", fmt.Sprintf("¥%.2f", float64(info.Balance)/100)})
		if info.LastLoginAt != nil {
			pairs = append(pairs, [2]string{"last_login", fmtTime(*info.LastLoginAt)})
		}
	}
	// 页面更新时间 = 本次渲染时刻 (客服可知数据新鲜度)。
	pairs = append(pairs, [2]string{"updated", fmtTime(time.Now().Unix())})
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

// 时间统一按北京时间 (UTC+8) 显示 —— 这些品牌用户都在国内, 不依赖中间件服务器
// 时区 (服务器可能是 UTC), FixedZone 不需要系统 tzdata。
var cst = time.FixedZone("CST", 8*3600)

func fmtTime(epoch int64) string {
	return time.Unix(epoch, 0).In(cst).Format("2006-01-02 15:04")
}

func fmtExpiry(epoch *int64) string {
	if epoch == nil {
		return "永久"
	}
	return fmtTime(*epoch)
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
