# Team-RT · ChatGPT Team 席位管理 & AT/RT 登录导出面板

纯后台自用的 ChatGPT Team 席位与 Token 管理系统，统一管理 **Team 母号 (Owner)** 与 **自有子号 (Member)**，内置 **本地 10808 前置代理 + 链式动态代理转发器**。

> **批量导入母号/子号（邮箱 + 密码 + 2FA） → 经由本地 `127.0.0.1:10808 → 动态住宅代理` 链式登录拿 AT/RT（可选自动更换 2FA / 强制重登接邀） → 同步 Team 席位与账单日期 → 空间日历盘点 / 多空间批量拉人与双所有者配对 / 子所有者筛选 / 安全踢人 → 一键按条件导出 `账号----密码----2FA` / RT / CPA (CLIProxyAPI)**

## 核心特性

1. **统一账号池（母号 + 自有子号）与 2FA 防覆盖保护**
   - 支持批量粘贴导入 `邮箱----密码----2FA`、`邮箱:密码:2FA`、空格/逗号/Tab 分隔、单行独立代理，也支持直接粘贴 CPA / `/api/auth/session` JSON 或单独粘贴 `AT / RT / ST`。
   - 密码、2FA 密钥及全部 Token 均采用 `Fernet` 加密存入 SQLite；内置实时 **6 位 2FA 验证码**与完整 `/api/auth/session` / 精简 7 字段凭证一键复制。
   - **线上自动更换 2FA & 永久防覆盖锁**：登录时可勾选「登录后自动更换 2FA」（同步加密存档 OpenAI 恢复码 Recovery Codes）；凡在线上更换或手动改过 2FA 的账号自动打上 `🔒 已换` 保护锁（`totp_rotated_at`），后续重复批量导入含旧 2FA 的表格时**永久禁止覆盖已换 2FA**，同时防止把已有车队的母号误降级为子号；单账号编辑修改受保护 2FA 需二次确认。
   - **30 天加密回收站 & 每日在线热备份**：单删/批量删除账号会自动将加密账密、2FA、恢复码与 Token 归档至 `deleted_accounts` 回收站保留 30 天，支持一键还原（即使误删后重导了旧表也能合并救回已换 2FA）或直接复制 2FA；内置每日 SQLite `Connection.backup()` 事务安全在线压缩热备份（保留 14 份并同步保留 `.secret_key`）与系统设置页手动一键备份。
   - **封禁识别 & 快捷巡检**：自动区分账号封禁与 Team 空间停用/封禁（`deactivated`），顶部巡检条支持一键直达已封禁账号、封禁空间、7 天内到期空间、无双所有者空间与无车队母号。
2. **本地基础代理 (`127.0.0.1:10808`) + 动态代理链式转发（核心特性）**
   - 内置纯 Python 异步 **2-Hop 多跳代理中继 (`LocalProxyChainRelay`)**，让 Playwright / Chrome 与 `curl_cffi` 无缝走两跳链式隧道：
     `Team-RT → 本地 127.0.0.1:10808 (SOCKS5 / HTTP) → 动态代理 (HTTP / SOCKS5 带鉴权) → OpenAI`
   - 同时解决 Chromium 原生不支持 SOCKS5 账密认证的痛点；Token 刷新与 Team 同步自动对齐独立浏览器环境的出口国家/地区。
   - **支持 3 种动态代理模式**：
     - **动态模板模式**：如 `http://user-session-{session}:pass@gate.provider.com:7777`（支持 `{session}`、`{acct_session8}`、`{rand8}`、`{rand16}`、`{account}`、`{ts}`，单次登录或单账号粘滞 IP 不变，换号自动切新 IP；内置 711Proxy 快捷解析器）。
     - **动态 API 提取模式**：填入供应商提取链接（自动识别 `ip:port`、`ip:port:user:pass`、URL 或 JSON，支持提取 API 本身也走本地 10808）。
     - **代理池轮询模式**：多行代理列表轮询使用，每条同样支持经本地 10808 链式出站。
   - 面板内置 **「测试当前代理链」**、独立环境 **「🔄 换IP（切 711 Session）」/「全员换 Session」** 与 **「测 IP 对齐时区」** 按钮，一键切换并实测出口 IP、延迟、归属地且自动对齐时区/语言；登录队列内置 **死 IP 自动切 711 Session 故障转移**（启动前探活失败、打开登录页触发 `ERR_TUNNEL_CONNECTION_FAILED` / `ERR_EMPTY_RESPONSE` / 超时，或登录中途跳 `chrome-error://` 网络错误页时，自动递增账号 `proxy_session_nonce` 换新 IP 并重试最多 3 次，同时自动持久化健康 Session 供后续刷新与同步复用；失败任务卡亦支持一键「🔄 换IP重试」）。
3. **Playwright 2FA 自动登录 + 强制重登接邀 + 高可用队列**
   - 自动填入 `邮箱 → 密码 → 实时 2FA 码`，按角色智能选择模式（母号默认 Web Session 拿 `AT + ST` 避开手机验证，子号默认 OAuth PKCE 捕获 `RT + AT + id_token` 并备份 `ST`）。
   - **子号强制重登接邀 (`force_relogin`) & 待接邀核验**：支持保留设备 Cookie（`oai-did` / `cf_clearance`）的同时清空旧登录态重新 Web 登录，循环自动接受全部待处理 Team 空间邀请并联动同步车队；支持直接点「核验接邀」实时查询远端待接受邀请列表。
   - 若遇到人机验证门禁、邮箱二次验证码或工作空间选择，任务自动置为「等待人工协助」，顶部弹出提示并在面板内嵌 **noVNC 实时浏览器画面**，手动完成后自动捕获凭证。
   - 队列底层采用文件型 SQLite `NullPool`（`WAL` + `busy_timeout`）、任务看门狗超时保护及后台 Worker 异常隔离与跨线程自动拉起机制，高并发同步与批量登录不卡死。
4. **后台静默刷新 AT（防 RT 竞态丢失）**
   - 优先 `RT -> AT` 滚动刷新（带单账号异步锁 + 原子落库防 `invalid_grant`），无 RT 时自动降级走 `ST -> AT`。
5. **Team 席位管理、双所有者运维与空间日历**
   - **多空间批量拉人**：支持「按空位自动分车」「**⚖ 均摊配对（1 号挂多车，如双所有者每号上限 10 空间）**」与「广播拉入多车」，支持预览分配方案、`👑 仅选无双所有者（含待邀排除）` 及并发发送。
   - **子所有者搜索与筛选（支持手填外部邮箱 & 本地子号）**：Team 卡片直接展示已加入（`👑`）与待接受邀请（`⏳`）的子所有者标签，支持搜索/联想下拉筛选、点标签秒筛该子所有者关联的全部空间，并可一键跳转导出对应空间母号。
   - **空间日历 & 精确账单**：按日历热力图直观查看每日空间数量，支持切换「到期 / 账单日期」「空间创建日期」「创建 + 到期对比」，点击日期展开当日空间清单并直达管理抽屉；支持只读查询精确续费账单时间与新增 1 席费用。
   - **安全踢人、角色切换与主控移交**：前后端双重硬保护禁止误踢 `account-owner`，支持直接调整成员角色及安全切换主控母号。
6. **凭证 / RT / CPA 导出中心**
   - **多格式输出**：支持 `账号----密码----2FA`（默认）、`邮箱----RT`、纯 `RT`、纯邮箱列表、完整标准 JSON（含所属空间明细）及 **CLIProxyAPI (CPA) `codex` auth.json / ZIP 打包**。
   - **多维度组合筛选**：支持按账号角色（母号/子号/全部）、双所有者空间、账号关联空间数（多空间/单空间/空闲）、空间角色、**子所有者邮箱（支持手填外部邮箱与本地子号）**、指定子号空间组、空间状态（活跃/过期/封禁）、到期时间、关键词及可视化空间多选列表精准导出，默认自动排除已封禁账号。

---

## CloakBrowser 指纹内核（可选）

服务器跑自动登录时，风控最容易抓的破绽是「UA 说是 Windows，但系统、字体、WebGL、时区却都是 Linux 容器」。可选用 [CloakBrowser](https://cloakbrowser.dev) 的补丁版 Chromium 作为指纹内核，把平台、UA-CH、WebGL、字体、时区、WebRTC 统一成一台真实的 Windows 设备。

- **可选开关，失败自动回退**：`CLOAKBROWSER_ENABLED=true` 时，自动登录与 noVNC「打开环境」优先使用 CloakBrowser；启动失败会记录原因并自动回退原生 Chrome，不阻断登录队列。
- **同一账号同一身份**：指纹 seed 持久化在 `<profile>/.cloakbrowser-seed`，同一个 Profile 反复登录始终是同一台「设备」，不会每次随机换脸。
- **时区 / 语言 / WebRTC 一致**：启动前按代理出口 IP 探测时区与语言，通过二进制参数写入；WebRTC 出口 IP 固定为代理 IP，避免泄露真实地址。
- **Windows 字体**：构建镜像时可从本机 `C:\Windows\Fonts` 复制常用字体到 `docker/fonts/windows/`，Dockerfile 会安装进系统；该目录已被 `.gitignore` 忽略，不随仓库分发（微软字体有授权限制）。

### 启用方式

在 `.env` 或 `docker-compose.prod.yml` 中设置：

```bash
# docker-compose.prod.yml 默认已开启；设为 false 可关闭并回退原生 Chrome
CLOAKBROWSER_ENABLED=true
# 二选一：直接给环境变量，或把 key 写到 ./data/cloakbrowser/license.key
CLOAKBROWSER_LICENSE_KEY=<你的 license key>
```

首次使用需要免费 license（[cloakbrowser.dev](https://cloakbrowser.dev)）。补丁二进制约 600MB，下载后缓存到 `./data/cloakbrowser/`，容器重建不会丢失（`docker-compose.prod.yml` 已预置挂载）：

```yaml
volumes:
  - ./data:/app/data
  - ./data/cloakbrowser:/root/.cloakbrowser
```

### 限制

- 免费版只允许 **1 个并发浏览器实例**。登录队列本身是串行的，够用；若登录任务正在运行，noVNC「打开环境」会被阻止，等当前任务结束再打开即可。
- 依赖与 Playwright 版本需匹配；本项目用 `pip install --no-deps cloakbrowser` 安装，保持 Playwright 1.49 不变。
- 未启用或启动失败时，行为与旧版完全一致（原生 Chrome / Chromium + 代理链）。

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
