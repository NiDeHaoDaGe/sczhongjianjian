# xboard-middleware

Encrypted-forwarding middleware for [Xboard](https://github.com/cedar2025/Xboard).

The client speaks AES-128-GCM to this middleware. The middleware decrypts,
resolves obfuscated paths, then transparently proxies to one or more Xboard
instances. Responses can optionally be encrypted back to the client. Wire
format is byte-compatible with
[`dc8683/v2board-service-security`](https://github.com/dc8683/v2board-service-security)
so existing JS clients keep working.

The middleware is a pure forwarder: rate limiting, CAPTCHA, abuse logging
etc. are left to the Xboard panel itself.

## Features

- **AES-128-GCM** request/response encryption with PBKDF2-derived key
- **Path obfuscation** — clients may send `sha1(path#password)` instead of `/api/v1/...`
- **Full Xboard v1 coverage** — every Passport/Guest/User/Client route is forwarded
- **Multi-backend pool** with weighted round-robin and active health checks
- Single static binary, distroless Docker image, ~10 MB

## Quick start

```bash
cp .env.example .env
# edit BACKEND_URLS and SEC_PASSWORD, at minimum

go run ./cmd/server
# or
docker compose up -d
```

Visit `http://localhost:3000/` for the status page.

## Wire protocol (client side)

### Request

```
POST /api/v1/passport/auth/login
x-salt:              base64(12-byte random IV)
x-encrypt-response:  1                # optional — opt in to encrypted response
content-type:        application/json # not strictly required

<base64( AES-128-GCM(plaintextJSON, key, iv) )>
```

`key` is derived from the shared `SEC_PASSWORD`:

```
key = PBKDF2-HMAC-SHA256(password, salt=password, iter=10000, dkLen=16)
```

### Response

If `x-encrypt-response: 1` was sent, the body is base64 ciphertext encrypted
with the **same iv** the client supplied; decrypt with the same key.
Otherwise the body is plaintext JSON straight from Xboard.

### Path obfuscation

Instead of `POST /api/v1/passport/auth/login`, the client may send:

```
POST /<sha1_hex(`/api/v1/passport/auth/login#<SEC_PASSWORD>`)>
```

The middleware resolves the hash and forwards to the real path.

The full mapping table is exposed at `GET /admin/pathmap` (requires
`X-Admin-Token` header matching `ADMIN_TOKEN` env var) for development.

## Endpoints exposed by the middleware itself

For stealth, **the only public-visible response from any unrecognised path
is a generic `404 Not Found` page that is byte-identical to nginx's default**.
Probes can't tell whether a path doesn't exist, lacks `x-salt`, fails to
decrypt, or is admin-gated — they all look the same.

| Method | Path | Visibility | Purpose |
|--------|------|------------|---------|
| `*` | `/api/v1/*` | always (encrypted or plaintext per `ENCRYPTED_REQUEST_ONLY`) | reverse proxy to Xboard |
| `*` | `/<sha1_hex>` | encrypted only | obfuscated alias for `/api/v1/...` |
| `GET` | `/api/v1/guest/support/config` | encrypted only | closed-schema anonymous Crisp workspace config for native iOS |
| `GET` | `/api/v1/support` | browser plaintext exception | legacy WebView Crisp page; behaviour retained for existing clients |
| `*` | `/api/v1/scloud/display` | normal API chain | middleware-local client display config |
| `GET` | `/admin/status` | requires admin token | HTML status page |
| `GET` | `/admin/healthz` | requires admin token | JSON liveness |
| `GET` | `/admin/pathmap` | requires admin token | obfuscated → real path table |

When `ADMIN_TOKEN` is unset, the entire `/admin/*` prefix returns 404 too.

The token can be supplied either as the header `X-Admin-Token: <value>` or
as the query string `?token=<value>` — the latter for browser bookmarks
where adding a custom header isn't practical. Treat the URL form as a
secret: it appears in browser history and any reverse-proxy access log.

For maximum stealth, set `ENCRYPTED_REQUEST_ONLY=true` once your client is
confirmed to encrypt — apart from the compatibility-only legacy
`/api/v1/support` WebView page, the middleware will reject plaintext requests
with the same generic 404. Native iOS support configuration never inherits
that exception and always requires a valid `x-salt`.

### Native iOS anonymous Crisp config

`GET /api/v1/guest/support/config` is a middleware-local endpoint for native
iOS clients. It does not proxy to Xboard, read an account session, initialise
Crisp, or create a chat session. It reuses the request's existing AES-GCM
response negotiation and is encrypted-only even when
`ENCRYPTED_REQUEST_ONLY=false` for legacy clients.

The request is rejected with the middleware's generic 404 when it is not a
GET, was not successfully decrypted, or contains `Authorization`, Cookie,
query parameters, or a body. A valid response has exactly one of these shapes:

```json
{"data":{"schema_version":1,"enabled":true,"provider_id":"provider-stable-id","website_id":"00000000-0000-4000-8000-000000000000"}}
```

```json
{"data":{"schema_version":1,"enabled":false,"provider_id":"provider-stable-id"}}
```

Configure `CRISP_PROVIDER_ID` with a stable non-display identifier matching
`[A-Za-z0-9._-]{1,64}`. Every primary/failover endpoint for one provider must
use the same value. Native iOS support has a separate
`CRISP_IOS_SUPPORT_ENABLED` opt-in which defaults to `false`. While it is off,
the endpoint returns `enabled=false` and ignores `CRISP_WEBSITE_ID`, even when
that value already powers the legacy support page. When explicitly set to
`true`, the endpoint shares `CRISP_WEBSITE_ID` with the legacy page and requires
it to be a valid UUID; missing/invalid provider or Website IDs fail only this
new endpoint closed. The opt-in never changes `/api/v1/support`, middleware
startup, or the existing behaviour of other platform clients.

The response is `Cache-Control: no-store`, contains no remote HTML, JavaScript,
URL, copy, account identifier, Crisp Token ID, or capability flags. `enabled`
only describes whether this provider has configured its fixed one-to-one
support entry; it is not a general remote feature switch.

## Configuration

See [`.env.example`](.env.example) for every option. The two required values:

| Var | Required | Description |
|-----|----------|-------------|
| `BACKEND_URLS` | yes | Comma-separated list, optional `\|weight` per item |
| `SEC_PASSWORD` | yes | Shared secret with the client, ≥ 16 chars recommended |

## Build

```bash
# Local binary
go build -o middleware ./cmd/server

# Docker
docker build -t xboard-middleware .

# Cross-compile every supported platform into ./dist
./scripts/build-all.sh         # bash (Linux / macOS / WSL)
./scripts/build-all.ps1        # PowerShell (Windows)
```

Pre-built binaries (Linux amd64/arm64, macOS amd64/arm64, Windows amd64)
end up in `./dist/` with a matching `SHA256SUMS` file.

## Deploy on a Linux server (Baota panel)

It's a single static binary with one `.env` file beside it. Drop it on the
server and let any process supervisor — Baota's *进程守护管理器*,
supervisord, pm2, systemd — keep it alive.

### 1. Upload the binary

Pick the right file from `dist/` for the server's CPU and upload to a
folder of your choice. A common layout:

```
/www/server/xboard-middleware/
    middleware              # the binary (renamed from middleware-linux-amd64)
    .env                    # generated in step 2
```

```bash
chmod +x /www/server/xboard-middleware/middleware
```

### 2. Generate `.env`

Run the bundled `init` command once to write a `.env` next to the binary,
with a freshly randomised `SEC_PASSWORD`:

```bash
cd /www/server/xboard-middleware
./middleware init
```

Open `.env` and set `BACKEND_URLS` to your Xboard panel address. Save the
`SEC_PASSWORD` — your client must use the same one.

### 3. Hand it to a process supervisor

#### Baota 进程守护管理器 (recommended)

In the Baota panel install the *进程守护管理器* plugin, then *添加守护进程*:

| Field | Value |
|---|---|
| 名称 | `xboard-middleware` |
| 启动用户 | `www` (or `root`) |
| 运行目录 | `/www/server/xboard-middleware` |
| 启动命令 | `/www/server/xboard-middleware/middleware` |
| 进程数量 | `1` |

Save → start. The plugin auto-restarts on crash and gives you a web log
viewer.

#### systemd (alternative)

A reference unit lives at `scripts/xboard-middleware.service`. Adjust
`WorkingDirectory` / `ExecStart` / `User` to match your layout, then:

```bash
sudo cp scripts/xboard-middleware.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now xboard-middleware
```

### 4. Front it with HTTPS in Baota

Don't expose port 3000 directly. Add a site for your domain in Baota,
go to *设置 → 反向代理*, forward to `http://127.0.0.1:3000`, and apply
a free Let's Encrypt cert. Clients then hit
`https://your-domain/api/v1/...` (or the obfuscated hash path) and
Baota terminates TLS in front of the middleware.

### Updating

Replace the binary with the new build and tell the supervisor to restart
the process. `.env` stays untouched.

### CLI cheat sheet

```bash
./middleware             # start (auto-loads ./.env beside binary)
./middleware init        # write .env with a random SEC_PASSWORD
./middleware version     # print build version
./middleware help        # usage
```

## OSS endpoint manifest (rotation without a client release)

The SCloud client picks its API host from three sources, probed in
priority order:

1. **OSS-hosted manifest** — list of URLs in `AppConfig.ossManifestUrls`
   (client-side `lib/config.dart`). Each URL serves plain JSON.
   First manifest that parses cleanly wins.
2. **Hardcoded middleware** — `AppConfig.apiEndpoints`. Always-available
   fallback when every OSS bucket is unreachable but the build-time
   middleware is still up.
3. **Hardcoded direct panel** — `AppConfig.panelEndpoints`. Last-resort
   fallback if every OSS bucket *and* every middleware host is dead.
   The client auto-detects this case at probe time and switches
   itself into plain (un-encrypted) mode — traffic is "only" HTTPS,
   not double-wrapped. Backward-compatible with stock Xboard panels
   that don't run the middleware at all.

The manifest is plain JSON — no encryption pipeline. The endpoints
it advertises are transport hostnames that an observer learns
anyway from the very first TLS handshake; encrypting them would
obscure something already public. The traffic worth protecting —
subscription, node IPs, auth tokens — flows AES-128-GCM-encrypted
*over* those transport endpoints via `SEC_PASSWORD` (see "Wire
protocol" above).

### Manifest format

```json
[
  "https://m1.example.com",
  "https://m2.example.com"
]
```

That's it — a bare JSON array of URL strings. Each entry can be
either a middleware host (ideal) or a direct Xboard panel URL —
the client auto-detects which one the endpoint speaks at probe
time. Mix freely.

(The legacy `{"endpoints": [...]}` wrapper is still accepted for
manifests already in production, but new manifests should use the
bare-array shape.)

### Hosting

Drop the JSON file on any public-read static host:

- Aliyun OSS / Tencent COS / Cloudflare R2 — set the object ACL to
  public-read, copy the public URL.
- GitHub Pages / a plain Nginx site — same idea.
- Use HTTPS so the client trusts the response.

Put the resulting URL(s) in the client's `AppConfig.ossManifestUrls`
const. List two or three independent buckets / origins so a single-
provider outage doesn't break new installs.

### Auto-detect: encrypted vs plain

`XboardClient._pickEndpoint` probes each candidate twice:

1. **Encrypted probe** — POST `/<sha1(/api/v1/guest/comm/config#password)>`
   with an AES-128-GCM body. Only a host running the middleware will
   200 this — the path doesn't exist on a stock panel.
2. **Plain probe** — GET `/api/v1/guest/comm/config`. Stock Xboard
   responds; if the body shape matches `{data: ...}` we treat the
   host as a panel and run the entire client in plain mode (no path
   obfuscation, no body encryption).

First answer wins. This is what makes a manifest entry like
`"https://panel.example.com"` (a direct panel) work without the
client knowing in advance which mode to use.

### Rotation runbook

1. Stand up the new middleware host(s).
2. Update the JSON manifest with the new endpoint list.
3. Upload the new manifest to *every* OSS bucket the client knows
   about (overwrite the old object). The client tries them in order
   and uses the first one that parses — a stale earlier-listed
   bucket will mask later ones until refreshed.
4. Existing clients pick up the new list on their **next launch** (no
   server-push). For an emergency rotation, force users to relaunch
   via the panel's `/client/app/getVersion` "force" flag.
5. Decommission the old middleware host only after at least one
   client-launch cycle has passed (a few hours minimum, ideally a
   week so dormant installs catch up).

## Architecture

```
client                middleware                       xboard
  │   x-salt + AES        │                                │
  │ ───────────────────►  │ Encrypt        decrypt body    │
  │                       │ BufferResp     ──────────────► │
  │                       │ Proxy          forward         │
  │                       │ ◄────────────── plaintext JSON │
  │ ◄─────────────────── encrypt response (if requested)   │
```

## Status

Phase 1 (this repo) — middleware. Done.
Phase 2 — Flutter desktop client (Mihomo core). Up next.

## 客户端强制更新（正式版本号）

后台仍填写 `5.1.8`、`5.1.9` 这样的正式版本号，不填写构建号。中间件可在现有 `/api/v1/client/app/getVersion` 响应中补充旧客户端已识别的 `force=1`，同时保留后台原有的版本号。该功能默认关闭。

先发布并验证新安装包，再在各品牌中间件的 `.env` 设置：

```dotenv
CLIENT_FORCE_UPDATE=true
CLIENT_UPDATE_DOWNLOAD_PAGE=https://example.com/downloads
```

`CLIENT_UPDATE_DOWNLOAD_PAGE` 必须换成实际的下载选择页面，提供对应平台、架构和兼容分支的安装包。缺少页面或 URL 无效时，中间件保持原响应，不启用补充逻辑。

旧 Win7、Win10、Linux 客户端共用 `windows_version` 和 `windows_download_url`，且发送的浏览器 UA 相同。因此提高后台 Windows 版本号前，必须先提供这三个平台对应正式版本的包；不能把共享下载字段指向单独的 Win10 安装包。中间件启用后会将各平台下载入口统一指向选择页面。

然后在后台将对应平台版本从 `5.1.8` 改为 `5.1.9`：成功检查更新的现有 5.1.8 客户端可收到必要更新提示；新客户端还会在手动连接、自动连接、托盘及安卓磁贴入口执行版本限制。同版本、降级或构建号变化不触发正式版本强更。

关闭 `CLIENT_FORCE_UPDATE` 可停止本中间件补充强更标记；后台原本已有的强更字段保持原行为。新客户端仅在内存中保留已知更新策略，支持有效服务端响应撤销强更，临时查询失败不会制造新的限制或清除已知限制。断开和退出入口始终保留，已连接隧道不会仅因提示更新而自动断开。

此机制无法修复根本打不开的旧程序，也不能让从未检查版本的客户端立即退出。旧客户端的检查时机沿用已安装代码；更早不支持更新接口的版本仍需手动安装。iOS 继续使用 App Store 更新流程。

测试：`go test ./...` 覆盖原接口兼容、无效配置透传、混淆路径、AES 回包及认证/query 保留；各客户端的 `update_policy_regression.dart` 和 `client_update_test.dart` 覆盖正式版本比较、连接限制、账号隔离和弹窗操作。
