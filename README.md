# Team-RT · ChatGPT Team 席位管理 & AT/RT 登录导出面板

纯后台自用的 ChatGPT Team 席位与 Token 管理系统，统一管理 **Team 母号 (Owner)** 与 **自有子号 (Member)**，内置 **本地 10808 前置代理 + 链式动态代理转发器**。

> **批量导入母号/子号（邮箱 + 密码 + 2FA） → 经由本地 `127.0.0.1:10808 → 动态住宅代理` 链式登录拿 AT/RT → 同步 Team 席位 → 勾选自有子号拉入车队 / 安全踢人 / 撤回占坑邀请 → 登录自有子号获取 Team RT → 一键导出 RT / CPA (CLIProxyAPI)**

## 核心特性

1. **统一账号池（母号 + 自有子号）**
   - 支持批量粘贴导入 `邮箱----密码----2FA`、`邮箱:密码:2FA`、空格/逗号/Tab 分隔、单行独立代理，也支持直接粘贴 CPA / `/api/auth/session` JSON 或单独粘贴 `AT / RT / ST`。
   - 密码、2FA 密钥及全部 Token 均采用 `Fernet` 加密存入 SQLite；内置实时 **6 位 2FA 验证码**一键复制。
2. **本地基础代理 (`127.0.0.1:10808`) + 动态代理链式转发（核心特性）**
   - 内置纯 Python 异步 **2-Hop 多跳代理中继 (`LocalProxyChainRelay`)**，让 Playwright Chromium 与 `curl_cffi` 无缝走两跳链式隧道：
     `Team-RT → 本地 127.0.0.1:10808 (SOCKS5 / HTTP) → 动态代理 (HTTP / SOCKS5 带鉴权) → OpenAI`
   - 同时解决 Chromium 原生不支持 SOCKS5 账密认证的痛点。
   - **支持 3 种动态代理模式**：
     - **动态模板模式**：如 `http://user-session-{session}:pass@gate.provider.com:7777`（支持 `{session}`、`{rand8}`、`{rand16}`、`{account}`、`{ts}`，单次登录过程 IP 粘滞不变，换号自动切新 IP）。
     - **动态 API 提取模式**：填入供应商提取链接（自动识别 `ip:port`、`ip:port:user:pass`、URL 或 JSON，支持提取 API 本身也走本地 10808）。
     - **代理池轮询模式**：多行代理列表轮询使用，每条同样支持经本地 10808 链式出站。
   - 面板内置 **「测试当前代理链」** 按钮，一键实测出口 IP、延迟与实际经过的链式通道。
3. **Playwright 2FA 自动登录 + Docker noVNC 无缝接管**
   - 自动填入 `邮箱 → 密码 → 实时 2FA 码`，走标准 OpenAI OAuth PKCE 捕获 `RT + AT + id_token`，并在同会话顺带备份 `ST (Session Token)`。
   - 若遇到人机验证门禁、邮箱二次验证码或工作空间选择，任务自动置为「等待人工协助」，顶部弹出提示并在面板内嵌 **noVNC 实时浏览器画面**，手动点过后程序自动捕获 Token。
4. **后台静默刷新 AT（防 RT 竞态丢失）**
   - 优先 `RT -> AT` 滚动刷新（带单账号异步锁 + 原子落库防 `invalid_grant`），无 RT 时自动降级走 `ST -> AT`。
5. **纯手动可控的 Team 踢拉管理**
   - 一键同步全部或单个 Team 的席位配额、成员列表及待接受邀请（Pending Invites）。
   - **拉自己的账号**：拉人弹窗默认从「自有子号池」勾选（支持一键勾选剩余空位数量），也支持手动输入任意邮箱。
   - **安全踢人 & 撤回占坑**：前后端双重硬保护禁止误踢 `account-owner` 母号。
6. **RT / CPA 导出中心**
   - 按 `自有子号 / 母号 / 全部 / 指定 Team 成员` 筛选，导出 `email----rt`、纯 `RT`、完整 JSON 或 **CLIProxyAPI (CPA) `codex` auth.json / ZIP 打包**。

---

## 快速启动

### 方式一：Docker 一键部署（推荐）

> 如果本机运行了 v2rayN 等本地代理在 `127.0.0.1:10808`，请在代理软件设置里勾选 **「允许来自局域网的连接」**。容器内置了 `DOCKER_REWRITE_LOCALHOST=true`，你在面板里直接填写 `127.0.0.1:10808` 即可自动穿透到宿主机 `10808`！

```bash
docker compose up -d --build
```

启动后访问（使用非常用端口，避免 8000 / 6080 冲突）：
- **管理控制台**：`http://localhost:18765`
- **noVNC 实时浏览器画面**（面板内已自动内嵌，也可单独打开）：`http://localhost:18766/vnc.html?autoconnect=true&resize=scale`

### 方式二：Linux 生产服务器部署（单端口 HTTPS + 鉴权 noVNC）

支持两种 Linux 服务器形态：

#### 模式 A（推荐，2 核 2G+ 内存）：完整版（支持服务器自动登录 + 同源鉴权 noVNC）
* **单端口更安全**：`docker-compose.prod.yml` 只监听 `127.0.0.1:18765`，**绝不暴露 18766 VNC 端口**；实时浏览器画面通过 FastAPI 内置 `/novnc/` HTTP+WebSocket 代理转发，自动受 `ADMIN_PASSWORD` 保护，HTTPS 下无缝内嵌（无需 SSH 隧道）。
* **双登录方式互补**：日常批量勾选账号让服务器自动填 `邮箱+密码+2FA` 登录（支持按账号持久化独立 Profile `data/profiles/acc_*`）；遇到个别强风控号时，也可点 `🔗 OAuth` 生成授权链接，在你自己本地真实/指纹浏览器登完把回调 URL 粘回服务器立刻拿 `RT + AT`。

```bash
cp .env.example .env
# 编辑 .env：务必设置强密码 ADMIN_PASSWORD；海外 VPS 可把 GLOBAL_PROXY 留空，在面板直接配置动态住宅代理
vim .env

docker compose -f docker-compose.prod.yml up -d --build
```
然后参考 [deploy/Caddyfile.example](deploy/Caddyfile.example) 或 [deploy/nginx.conf.example](deploy/nginx.conf.example) 反向代理到 `127.0.0.1:18765` 即可。

#### 模式 B（512MB~1GB 便宜 VPS）：轻量无浏览器版（`Dockerfile.lite`，约 180MB）
不装 Chromium/Xvfb，服务器 7×24 低占用托管 `RT → AT` 静默刷新、Team 同步、踢拉和导出，首次拿 RT 通过面板 `🔗 OAuth` 链接回调粘贴完成：
```bash
docker build -f Dockerfile.lite -t team-rt:lite .
docker run -d --name team-rt --restart unless-stopped \
  -p 127.0.0.1:18765:18765 -v $(pwd)/data:/app/data \
  -e ADMIN_PASSWORD="你的强密码" -e GLOBAL_PROXY="" \
  team-rt:lite
```

### 方式三：本地 Python 直接运行（Windows / macOS / Linux）

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
playwright install chromium

copy .env.example .env
uvicorn backend.main:app --host 127.0.0.1 --port 18765
```

浏览器打开 `http://127.0.0.1:18765` 即可使用（本地直跑时代理直接连 `127.0.0.1:10808`，无需额外设置）。
