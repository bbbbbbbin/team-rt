(() => {
  "use strict";

  const state = {
    view: "teams",
    teams: [],
    accounts: [],
    accountRoleFilter: "all",
    accountRtFilter: "all",
    accountSearch: "",
    selectedAccountIds: new Set(),
    profiles: [],
    profilesMeta: { chrome_installed: false, chrome_path: null, active_window: null },
    profileRoleFilter: "all",
    profileSearch: "",
    activeTeamId: null,
    activeTeamDetail: null,
    drawerSelectedMembers: new Set(),
    drawerSelectedInvites: new Set(),
    loginTasksData: { tasks: [], active_task: null, novnc_url: "", novnc_port: 18766 },
    lastTaskDoneSig: null,
    vncLoaded: false,
    inviteTab: "owned",
    pollTimer: null,
    authProtected: false,
    currentBuild: null,
    notifiedNewBuild: null,
  };

  // Default timezone / locale per exit country (mirrors backend REGION_PROFILES).
  const REGION_DEFAULTS = {
    US: { tz: "America/New_York", locale: "en-US" },
    GB: { tz: "Europe/London", locale: "en-GB" },
    UK: { tz: "Europe/London", locale: "en-GB" },
    CA: { tz: "America/Toronto", locale: "en-CA" },
    JP: { tz: "Asia/Tokyo", locale: "ja-JP" },
    SG: { tz: "Asia/Singapore", locale: "en-SG" },
    DE: { tz: "Europe/Berlin", locale: "de-DE" },
    FR: { tz: "Europe/Paris", locale: "fr-FR" },
    HK: { tz: "Asia/Hong_Kong", locale: "zh-HK" },
    TW: { tz: "Asia/Taipei", locale: "zh-TW" },
    AU: { tz: "Australia/Sydney", locale: "en-AU" },
  };

  // ---------- Helpers ----------
  function $(id) { return document.getElementById(id); }

  function escapeHtml(str) {
    if (str === null || str === undefined) return "";
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function extractWebmailUrl(notes) {
    if (!notes) return "";
    const m = String(notes).match(/https?:\/\/[^\s<>"']+/i);
    return m ? m[0] : "";
  }

  function formatTime(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return iso;
      return d.toLocaleString("zh-CN", { hour12: false });
    } catch {
      return iso;
    }
  }

  function formatDateShort(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return iso;
      return d.toLocaleDateString("zh-CN");
    } catch {
      return iso;
    }
  }

  function toast(message, type = "ok") {
    const el = document.createElement("div");
    el.className = `toast ${type === "error" ? "error" : type === "amber" ? "amber" : ""}`;
    el.textContent = message;
    $("toastContainer").appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function copyText(text, label = "内容") {
    if (!text) {
      toast(`没有可复制的${label}`, "amber");
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      toast(`已复制 ${label}`);
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(`已复制 ${label}`);
    }
  }

  async function api(path, options = {}) {
    const opts = {
      credentials: "same-origin",
      headers: { ...(options.headers || {}) },
      ...options,
    };
    if (opts.body && typeof opts.body !== "string" && !(opts.body instanceof FormData)) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(opts.body);
    }
    const resp = await fetch(path, opts);
    if (resp.status === 401 && !path.startsWith("/api/auth/")) {
      showAdminGate();
      throw new Error("需要管理员密码登录");
    }
    if (!resp.ok) {
      let detail = `HTTP ${resp.status}`;
      try {
        const j = await resp.json();
        detail = j.detail || j.message || detail;
      } catch {
        // ignore
      }
      throw new Error(detail);
    }
    const ct = resp.headers.get("content-type") || "";
    if (ct.includes("application/json")) {
      return resp.json();
    }
    return resp;
  }

  function resolveNoVncUrl() {
    const custom = (state.loginTasksData.novnc_url || "").trim();
    if (custom) return custom;
    // Same-origin admin-authenticated proxy: works seamlessly over HTTP & HTTPS single-port Linux server
    return "/novnc/vnc.html?autoconnect=true&resize=scale&path=novnc/websockify";
  }

  function openModal(id) { $(id).classList.remove("hidden"); }
  function closeModal(id) { $(id).classList.add("hidden"); }

  // ---------- Admin Gate ----------
  function showAdminGate() {
    $("adminGate").classList.remove("hidden");
    $("adminPasswordInput").focus();
  }

  function renderBuildInfo(info) {
    if (!info || !info.build) return;
    const pill = $("appVersionPill");
    const timeEl = $("appBuildTime");
    const startedText = info.started_at ? formatTime(info.started_at) : "";
    if (pill) {
      pill.textContent = info.label || `v${info.version || "1.0"} · #${info.build}`;
      pill.title = `构建指纹: #${info.build}${startedText ? ` · 服务启动于 ${startedText}` : ""}`;
    }
    if (timeEl && startedText) {
      timeEl.textContent = `部署 ${startedText}`;
    }
    if (state.currentBuild && state.currentBuild !== info.build && state.notifiedNewBuild !== info.build) {
      state.notifiedNewBuild = info.build;
      toast(`服务端已更新至新版本 #${info.build}，刷新页面即可加载最新前端`, "amber");
    }
    if (!state.currentBuild) {
      state.currentBuild = info.build;
    }
  }

  async function checkAuthAndBoot() {
    try {
      const st = await api("/api/auth/status");
      if (st.build_info) renderBuildInfo(st.build_info);
      state.authProtected = !!st.protected;
      $("logoutBtn").classList.toggle("hidden", !st.protected);
      if (st.protected && !st.authenticated) {
        showAdminGate();
        return;
      }
      $("adminGate").classList.add("hidden");
      await refreshAllData();
      startPolling();
    } catch (err) {
      toast(`初始化失败: ${err.message}`, "error");
    }
  }

  // ---------- Navigation ----------
  function switchView(viewName) {
    state.view = viewName;
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === viewName);
    });
    document.querySelectorAll(".view-section").forEach((sec) => {
      sec.classList.toggle("active", sec.id === `view-${viewName}`);
    });
    if (viewName === "settings") {
      loadSettings();
      loadLogs();
    } else if (viewName === "export") {
      populateExportTeams();
    } else if (viewName === "profiles") {
      loadProfiles();
    } else if (viewName === "login") {
      loadLoginTasks();
      loadProfiles().catch(() => {});
    }
  }

  // ---------- Data Loaders ----------
  async function loadOverview() {
    const data = await api("/api/overview");
    if (data.build_info) renderBuildInfo(data.build_info);
    $("kpiTeams").textContent = data.teams.total;
    $("kpiOwners").textContent = data.accounts.owners;
    $("kpiMembers").textContent = data.accounts.members;
    $("kpiSeatsUsed").textContent = data.teams.seats_in_use;
    $("kpiSeatsPending").textContent = data.teams.pending_invites;
    $("kpiSeatsTotal").textContent = data.teams.seats_entitled;
    $("kpiSeatsAvail").textContent = data.teams.seats_available;
    $("kpiWithRt").textContent = data.accounts.with_rt;
    $("kpiMemberRt").textContent = data.accounts.member_with_rt;
    $("kpiActiveAt").textContent = data.accounts.active_at;
    $("kpiActiveTasks").textContent = data.login_queue.active;

    $("navTeamCount").textContent = data.teams.total;
    $("navAccountCount").textContent = data.accounts.total;
    $("navRtCount").textContent = data.accounts.with_rt;
    $("sideFreeSeats").textContent = data.teams.seats_available;
    $("sideMemberRt").textContent = data.accounts.member_with_rt;
    $("sideActiveAt").textContent = data.accounts.active_at;

    const qBadge = $("navQueueBadge");
    if (data.login_queue.active > 0) {
      qBadge.textContent = data.login_queue.active;
      qBadge.classList.remove("hidden");
    } else {
      qBadge.classList.add("hidden");
    }
  }

  async function loadTeams() {
    state.teams = await api("/api/teams");
    renderTeams();
    populateExportTeams();
  }

  async function loadAccounts() {
    const params = new URLSearchParams();
    if (state.accountRoleFilter !== "all") params.set("role", state.accountRoleFilter);
    if (state.accountRtFilter === "yes") params.set("has_rt", "true");
    if (state.accountRtFilter === "no") params.set("has_rt", "false");
    if (state.accountSearch.trim()) params.set("search", state.accountSearch.trim());
    state.accounts = await api(`/api/accounts?${params.toString()}`);
    renderAccounts();
  }

  async function loadLoginTasks() {
    const prevRunning = state.loginTasksData.active_task ? state.loginTasksData.active_task.id : null;
    state.loginTasksData = await api("/api/login-tasks");
    const currRunning = state.loginTasksData.active_task ? state.loginTasksData.active_task.id : null;
    const tasks = state.loginTasksData.tasks || [];
    const doneSig = tasks
      .slice(0, 8)
      .filter((t) => ["succeeded", "failed", "cancelled"].includes(t.status))
      .map((t) => `${t.id}:${t.status}:${t.finished_at || ""}`)
      .join("|");
    const finishedChanged = state.lastTaskDoneSig !== null && state.lastTaskDoneSig !== doneSig;
    state.lastTaskDoneSig = doneSig;

    renderLoginTasks();
    renderHumanBanner();

    // Refresh accounts, teams, open drawer & logs whenever any task completes (including fast cached logins)
    if ((prevRunning && prevRunning !== currRunning) || finishedChanged) {
      loadOverview().catch(() => {});
      loadAccounts().catch(() => {});
      loadTeams().catch(() => {});
      if (state.activeTeamId) reloadTeamDrawer().catch(() => {});
      if (state.view === "settings") loadLogs().catch(() => {});
    }
  }

  async function loadProfiles() {
    const params = new URLSearchParams();
    if (state.profileRoleFilter !== "all") params.set("role", state.profileRoleFilter);
    if (state.profileSearch.trim()) params.set("search", state.profileSearch.trim());
    const data = await api(`/api/profiles?${params.toString()}`);
    state.profiles = data.profiles || [];
    state.profilesMeta = {
      chrome_installed: !!data.chrome_installed,
      chrome_path: data.chrome_path || null,
      total_cache_mb: data.total_cache_mb,
      active_window: data.active_window || null,
    };
    if ($("navProfileCount")) {
      $("navProfileCount").textContent = state.profiles.length;
    }
    renderProfiles();
    renderActiveProfileWindowControls();
  }

  async function refreshAllData() {
    await Promise.all([loadOverview(), loadTeams(), loadAccounts(), loadLoginTasks(), loadProfiles()]);
  }

  function startPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = setInterval(() => {
      if (!$("adminGate").classList.contains("hidden")) return;
      loadLoginTasks().catch(() => {});
      loadOverview().catch(() => {});
      if (state.view === "profiles" || state.profilesMeta.active_window) {
        loadProfiles().catch(() => {});
      }
    }, 2500);
  }

  // ---------- Renderers ----------
  function renderHumanBanner() {
    const active = state.loginTasksData.active_task;
    const bar = $("humanAlertBar");
    const mailBtn = $("openWebmailFromBanner");
    if (active && active.status === "needs_human") {
      $("humanAlertTitle").textContent = `账号 ${active.email} 等待人工协助`;
      $("humanAlertMsg").textContent = active.message || "请在实时浏览器画面中完成验证或确认操作";
      if (mailBtn) {
        if (active.webmail_url) {
          mailBtn.href = active.webmail_url;
          mailBtn.classList.remove("hidden");
        } else {
          mailBtn.classList.add("hidden");
        }
      }
      bar.classList.remove("hidden");
    } else {
      bar.classList.add("hidden");
    }
  }

  function renderTeams() {
    const grid = $("teamsGrid");
    if (!state.teams.length) {
      grid.innerHTML = `
        <div class="empty-state">
          <h3>尚未同步任何 ChatGPT Team 车队</h3>
          <p>请先在「账号池」批量导入 <strong>母号 (Owner)</strong>，完成登录拿到 AT/RT 后点击「一键同步全部母号」。</p>
        </div>
      `;
      return;
    }

    grid.innerHTML = state.teams.map((t) => {
      const total = Math.max(t.seats_entitled || 0, (t.seats_in_use || 0) + (t.pending_invites_count || 0), 1);
      const usedPct = Math.min(100, Math.round(((t.seats_in_use || 0) / total) * 100));
      const pendingPct = Math.min(100 - usedPct, Math.round(((t.pending_invites_count || 0) / total) * 100));
      const statusPill = t.subscription_status === "active"
        ? `<span class="pill pill-emerald">active</span>`
        : `<span class="pill pill-crimson">${escapeHtml(t.subscription_status)}</span>`;

      return `
        <article class="team-card" data-team-id="${t.id}">
          <div class="team-card-head">
            <div>
              <div class="team-card-title">${escapeHtml(t.name)}</div>
              <div class="muted text-xs mono">${escapeHtml(t.owner_email)}</div>
            </div>
            ${statusPill}
          </div>

          <div class="seat-bar-wrap">
            <div class="seat-bar-labels">
              <span class="muted">已用 <strong class="mono">${t.seats_in_use}</strong> · 待接受 <strong class="mono text-amber">${t.pending_invites_count}</strong> / ${t.seats_entitled || "?"}</span>
              <span class="mono ${t.seats_available > 0 ? "text-emerald" : "muted"}">空位 ${t.seats_available}</span>
            </div>
            <div class="seat-bar">
              <div class="seat-bar-used" style="width:${usedPct}%"></div>
              <div class="seat-bar-pending" style="width:${pendingPct}%"></div>
            </div>
          </div>

          ${t.sync_error ? `<div class="text-xs text-crimson">${escapeHtml(t.sync_error)}</div>` : ""}

          <div class="team-card-foot">
            <span class="muted text-xs">到期 ${formatDateShort(t.active_until)}</span>
            <div class="row-actions">
              <button class="btn btn-secondary btn-xs" data-sync-team="${t.id}">↻ 同步</button>
              <button class="btn btn-primary btn-xs" data-invite-team="${t.id}">+ 拉人</button>
            </div>
          </div>
        </article>
      `;
    }).join("");
  }

  function renderAuthStatusPill(status, err) {
    const map = {
      active: ["pill-emerald", "有效"],
      logging_in: ["pill-cyan", "登录中"],
      needs_human: ["pill-amber", "待人工验证"],
      expired: ["pill-amber", "已过期"],
      error: ["pill-crimson", "异常"],
      unverified: ["pill-muted", "未登录"],
    };
    const [cls, text] = map[status] || ["pill-muted", status];
    const titleAttr = err ? ` title="${escapeHtml(err)}"` : "";
    return `<span class="pill ${cls}"${titleAttr}>${text}</span>`;
  }

  function renderAccounts() {
    const body = $("accountsTableBody");
    updateBatchBar();

    if (!state.accounts.length) {
      body.innerHTML = `<tr><td colspan="7"><div class="empty-state">暂无账号，请点击右上角「批量导入账号」导入母号或自有子号（邮箱----密码----2FA）。</div></td></tr>`;
      return;
    }

    body.innerHTML = state.accounts.map((a) => {
      const checked = state.selectedAccountIds.has(a.id) ? "checked" : "";
      const rolePill = a.role === "owner"
        ? `<span class="pill pill-emerald">母号 Owner</span>`
        : `<span class="pill pill-cyan">自有子号</span>`;

      const teamBadges = [
        ...(a.member_of_teams || []).map((t) => `<span class="pill pill-muted">车队: ${escapeHtml(t.team_name)}</span>`),
        ...(a.pending_in_teams || []).map((t) => `<span class="pill pill-amber">待接受: ${escapeHtml(t.team_name)}</span>`),
      ].join("");

      const credBadges = `
        <div class="badge-row">
          ${a.has_password ? `<span class="pill pill-muted">密码</span>` : `<span class="pill pill-crimson">无密码</span>`}
          ${a.has_totp
            ? `<button class="btn btn-secondary btn-xs" data-totp-id="${a.id}" title="点击生成并复制当前 6 位 2FA 验证码">🔑 2FA</button>`
            : `<span class="pill pill-muted">无2FA</span>`}
        </div>
      `;

      const webmailUrl = extractWebmailUrl(a.notes);
      const tokenBadges = `
        <div class="badge-row">
          ${a.has_rt ? `<span class="pill pill-cyan">RT ✓</span>` : (a.role === "owner" && a.has_st ? "" : `<span class="pill pill-muted">RT —</span>`)}
          ${a.has_at
            ? (a.at_is_expired ? `<span class="pill pill-amber">AT 过期</span>` : `<span class="pill pill-emerald">AT ✓</span>`)
            : `<span class="pill pill-muted">AT —</span>`}
          ${a.has_st ? `<span class="pill ${a.role === "owner" ? "pill-cyan" : "pill-muted"}">ST ✓</span>` : ""}
        </div>
        ${a.at_expires_at ? `<div class="muted text-xs mono" style="margin-top:3px">AT 截止 ${formatTime(a.at_expires_at)}</div>` : ""}
      `;

      const proxyText = a.proxy_url
        ? `<span class="mono text-xs" title="${escapeHtml(a.effective_proxy || a.proxy_url)}">独立代理</span>`
        : (a.effective_proxy
          ? `<span class="muted text-xs" title="${escapeHtml(a.effective_proxy)}">${a.effective_proxy.includes("->") ? "动态链式" : "本地代理"}</span>`
          : `<span class="muted text-xs">直连</span>`);

      return `
        <tr>
          <td><input type="checkbox" class="acc-checkbox" data-acc-id="${a.id}" ${checked} /></td>
          <td>
            <div class="mono" style="font-weight:600">${escapeHtml(a.email)}</div>
            <div class="badge-row">
              ${rolePill}
              ${a.label ? `<span class="pill pill-muted">#${escapeHtml(a.label)}</span>` : ""}
              ${teamBadges}
            </div>
          </td>
          <td>${credBadges}</td>
          <td>${tokenBadges}</td>
          <td>${proxyText}</td>
          <td>
            ${renderAuthStatusPill(a.auth_status, a.last_error)}
            ${a.last_error ? `<div class="text-xs text-crimson" style="max-width:170px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(a.last_error)}">${escapeHtml(a.last_error)}</div>` : ""}
          </td>
          <td>
            <div class="row-actions">
              <button class="btn btn-primary btn-xs" data-login-acc="${a.id}" title="启动服务器浏览器自动填邮箱+密码+2FA登录拿 RT/AT">▶ 登录</button>
              ${webmailUrl ? `<a class="btn btn-secondary btn-xs" href="${escapeHtml(webmailUrl)}" target="_blank" rel="noopener noreferrer" title="打开该账号关联的接码邮箱">✉ 查邮件</a>` : ""}
              <button class="btn btn-secondary btn-xs" data-oauth-acc="${a.id}" title="生成 OAuth 链接，在本地真实/指纹浏览器登完粘贴回调拿 RT/AT">🔗 OAuth</button>
              ${(a.has_rt || a.has_st) ? `<button class="btn btn-secondary btn-xs" data-refresh-acc="${a.id}" title="使用 RT/ST 静默刷新 AT">↻ 刷AT</button>` : ""}
              ${(a.has_rt || a.has_at) ? `<button class="btn btn-secondary btn-xs" data-secrets-acc="${a.id}" title="查看/复制 RT、AT 与 CPA JSON">📋 凭证</button>` : ""}
              ${a.role === "owner" && (a.has_at || a.has_rt || a.has_st) ? `<button class="btn btn-secondary btn-xs" data-sync-owner="${a.id}" title="同步该母号名下的 Team 席位">◫ 同步车</button>` : ""}
              <button class="btn btn-ghost btn-xs" data-paste-token="${a.id}" title="手动粘贴导入 AT/RT/ST">粘贴Token</button>
              <button class="btn btn-ghost btn-xs" data-edit-acc="${a.id}">编辑</button>
              <button class="btn btn-danger btn-xs" data-delete-acc="${a.id}">删</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }

  function updateBatchBar() {
    const count = state.selectedAccountIds.size;
    $("selectedAccCount").textContent = count;
    $("accountBatchBar").classList.toggle("hidden", count === 0);
  }

  function renderActiveProfileWindowControls() {
    const win = state.profilesMeta.active_window;
    const bar = $("activeProfileWindowBar");
    const vncCap = $("btnVncCaptureProfile");
    const vncClose = $("btnVncCloseProfile");
    if (win) {
      if ($("activeWinLabel")) {
        $("activeWinLabel").textContent = `${win.profile_name} (${win.email}) · ${win.engine}`;
      }
      if (bar) bar.classList.remove("hidden");
      if (vncCap) vncCap.classList.remove("hidden");
      if (vncClose) vncClose.classList.remove("hidden");
    } else {
      if (bar) bar.classList.add("hidden");
      if (vncCap) vncCap.classList.add("hidden");
      if (vncClose) vncClose.classList.add("hidden");
    }
  }

  function renderProfiles() {
    const badge = $("profilesChromeBadge");
    const pathEl = $("profilesChromePath");
    if (badge) {
      if (state.profilesMeta.chrome_installed) {
        badge.className = "pill pill-emerald";
        badge.textContent = "官方 Google Chrome 已就绪";
      } else {
        badge.className = "pill pill-cyan";
        badge.textContent = "Chromium 引擎（未检测到官方 Chrome）";
      }
    }
    if (pathEl) {
      pathEl.textContent = state.profilesMeta.chrome_path || "";
    }
    const totalCacheEl = $("profilesTotalCacheBadge");
    if (totalCacheEl) {
      const totalMb = Number(state.profilesMeta.total_cache_mb ?? state.profiles.reduce((s, x) => s + (x.cache_size_mb || 0), 0));
      totalCacheEl.textContent = `总缓存 ${totalMb.toFixed(1)} MB`;
      totalCacheEl.classList.remove("hidden");
    }

    const body = $("profilesTableBody");
    if (!body) return;
    if (!state.profiles.length) {
      body.innerHTML = `<tr><td colspan="5"><div class="empty-state">暂无浏览器环境。先在「账号池」导入账号，系统会自动为每个账号创建独立隔离的浏览器环境。</div></td></tr>`;
      return;
    }

    body.innerHTML = state.profiles.map((p) => {
      const rolePill = p.account_role === "owner"
        ? `<span class="pill pill-emerald">母号</span>`
        : `<span class="pill pill-cyan">子号</span>`;
      const engMap = {
        chrome: ["pill-emerald", "Chrome"],
        chromium: ["pill-cyan", "Chromium"],
        cdp: ["pill-amber", "外部 CDP"],
      };
      const [eCls, eTxt] = engMap[p.engine] || ["pill-muted", p.engine];
      const tzAligned = p.last_exit_timezone && p.last_exit_timezone === p.timezone_id;
      const proxyLabel = p.proxy_override
        ? `<span class="pill pill-cyan" title="${escapeHtml(p.proxy_override)}">独立代理</span>`
        : (p.effective_proxy
          ? `<span class="muted text-xs" title="${escapeHtml(p.effective_proxy)}">${p.effective_proxy.includes("->") ? "动态链式" : "继承全局/711粘性"}</span>`
          : `<span class="muted text-xs">直连</span>`);

      const ipLine = p.last_exit_ip
        ? `<div class="mono text-xs" style="margin-top:4px">${escapeHtml(p.last_exit_ip)}${p.last_exit_location ? ` <span class="muted">(${escapeHtml(p.last_exit_location)})</span>` : ""}</div>`
        : `<div class="muted text-xs" style="margin-top:4px">尚未探测 IP</div>`;

      const cacheLine = p.cache_exists
        ? `<span class="mono text-xs">${p.cache_size_mb.toFixed(1)} MB</span>`
        : `<span class="muted text-xs">未初始化</span>`;

      return `
        <tr>
          <td>
            <div class="mono" style="font-weight:600">${escapeHtml(p.email)}</div>
            <div class="badge-row">
              ${rolePill}
              <span class="pill pill-muted">${escapeHtml(p.profile_name)}</span>
              ${p.is_open ? `<span class="pill pill-emerald">● noVNC 运行中</span>` : ""}
              ${p.has_rt ? `<span class="pill pill-cyan">RT ✓</span>` : (p.has_at ? `<span class="pill pill-emerald">AT ✓</span>` : "")}
            </div>
          </td>
          <td>
            <div class="badge-row" style="margin-top:0">
              <span class="pill ${eCls}">${eTxt}</span>
              <span class="pill pill-muted mono">${p.viewport_width}×${p.viewport_height}${p.device_scale_factor > 1 ? ` @${p.device_scale_factor}x` : ""}</span>
              <span class="pill ${tzAligned ? "pill-emerald" : "pill-muted"} mono" title="环境系统时区">${escapeHtml(p.timezone_id)}</span>
              <span class="pill pill-muted mono">${escapeHtml(p.locale)}</span>
              ${p.exit_region ? `<span class="pill pill-cyan mono" title="出口国家 / 地区（代理 region-XX）">🌐 ${escapeHtml(p.exit_region)}</span>` : ""}
              <span class="pill pill-muted">${p.color_scheme === "dark" ? "深色" : "浅色"}</span>
            </div>
            ${p.engine === "cdp" && p.cdp_url ? `<div class="muted text-xs mono" style="margin-top:4px">CDP: ${escapeHtml(p.cdp_url)}</div>` : ""}
            ${p.user_agent ? `<div class="muted text-xs" style="margin-top:3px;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${escapeHtml(p.user_agent)}">自定义 UA（已忽略）</div>` : ""}
          </td>
          <td>
            ${proxyLabel}
            ${ipLine}
          </td>
          <td>
            <div>${cacheLine}</div>
            <div class="muted text-xs mono" style="margin-top:3px">${p.last_used_at ? formatTime(p.last_used_at) : "未使用"}</div>
          </td>
          <td>
            <div class="row-actions">
              ${p.is_open
                ? `<button class="btn btn-danger btn-xs" data-close-profile="${p.account_id}">✕ 关闭窗口</button>`
                : `<button class="btn btn-primary btn-xs" data-open-profile="${p.account_id}" title="在服务器 noVNC 桌面打开该账号的原生独立 Chrome 窗口">🖥 打开环境</button>`}
              <button class="btn btn-secondary btn-xs" data-login-profile="${p.account_id}" title="使用该独立环境参数发起自动登录">▶ 自动登录</button>
              <button class="btn btn-secondary btn-xs" data-probe-profile="${p.account_id}" title="实测该账号粘性代理出口 IP 并自动对齐时区与语言">⚡ 测IP对齐时区</button>
              <button class="btn btn-ghost btn-xs" data-edit-profile="${p.account_id}">⚙ 配置</button>
              <button class="btn btn-ghost btn-xs" data-prune-profile-cache="${p.account_id}" title="仅清理静态/模型/GPU缓存，保留 Cookie 与登录态">✂ 精简</button>
              <button class="btn btn-ghost btn-xs" data-clear-profile-cache="${p.account_id}" title="彻底删除该账号缓存目录 acc_${p.account_id}（会清除登录态）">🧹 清空</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }

  function syncProfileModalFields() {
    const eng = $("pfEngine").value;
    $("pfCdpField").classList.toggle("hidden", eng !== "cdp");
  }

  function openProfileModal(accountId) {
    const p = state.profiles.find((x) => x.account_id === accountId);
    if (!p) return;
    $("pfAccountId").value = p.account_id;
    $("profileModalEmail").textContent = p.email;
    $("pfName").value = p.profile_name || "";
    $("pfEngine").value = p.engine || "chrome";
    $("pfCdpUrl").value = p.cdp_url || "";
    $("pfWidth").value = p.viewport_width || 1280;
    $("pfHeight").value = p.viewport_height || 820;
    $("pfDpr").value = String(p.device_scale_factor || 1);
    const vpKey = `${p.viewport_width}x${p.viewport_height}`;
    const presetOpt = Array.from($("pfViewportPreset").options).some((o) => o.value === vpKey);
    $("pfViewportPreset").value = presetOpt ? vpKey : "custom";
    $("pfTimezone").value = p.timezone_id || "America/New_York";
    $("pfLocale").value = p.locale || "en-US";
    $("pfColorScheme").value = p.color_scheme || "light";
    $("pfUserAgent").value = p.user_agent || "";
    $("pfProxyOverride").value = p.proxy_override || "";
    $("pfRegion").value = p.exit_region || "";
    $("pfNotes").value = p.notes || "";
    syncProfileModalFields();
    openModal("profileModal");
  }

  async function closeActiveProfileWindow() {
    try {
      await api("/api/profiles/close", { method: "POST" });
      toast("独立浏览器窗口已关闭");
      await loadProfiles();
    } catch (err) {
      toast(err.message, "error");
    }
  }

  async function captureActiveWindowSession() {
    const win = state.profilesMeta.active_window;
    if (!win) {
      toast("当前没有运行中的独立环境窗口", "amber");
      return;
    }
    try {
      await api("/api/profiles/close", { method: "POST" });
      await loadProfiles();
      toast(`已关闭 ${win.profile_name}，正在读取该环境持久化目录中的登录 Session...`);
      await enqueueLogin([win.account_id], null, "session_only");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function renderLoginTasks() {
    const url = resolveNoVncUrl();
    const vncLabel = $("vncUrlLabel");
    if (vncLabel) {
      vncLabel.title = url;
      vncLabel.textContent = url.startsWith("/novnc/") ? "内置 noVNC · 1440×900 同源加密通道" : url;
    }

    const list = $("loginTasksList");
    const tasks = state.loginTasksData.tasks || [];
    if (!tasks.length) {
      list.innerHTML = `<div class="empty-state">暂无登录任务。在「账号池」点击任意母号或自有子号的「▶ 登录」即可加入队列。</div>`;
      return;
    }

    list.innerHTML = tasks.map((t) => {
      const statusCls = `status-${escapeHtml(t.status || "queued")}`;
      const cls = t.status === "needs_human" ? `needs-human ${statusCls}` : statusCls;
      const pillMap = {
        queued: ["pill-muted", "排队中"],
        running: ["pill-cyan", "自动登录中"],
        needs_human: ["pill-amber", "等待人工协助"],
        succeeded: ["pill-emerald", "成功"],
        failed: ["pill-crimson", "失败"],
        cancelled: ["pill-muted", "已取消"],
      };
      const [pCls, pTxt] = pillMap[t.status] || ["pill-muted", t.status];
      const canCancel = ["queued", "running", "needs_human"].includes(t.status);
      const rawMsg = t.message || t.error || t.step || "";

      return `
        <div class="task-item ${cls}">
          <div class="task-item-top">
            <div class="task-email mono" title="${escapeHtml(t.email)}">${escapeHtml(t.email)}</div>
            <div class="task-badges">
              ${t.webmail_url ? `<a class="btn btn-secondary btn-xs" href="${escapeHtml(t.webmail_url)}" target="_blank" rel="noopener noreferrer" title="打开该账号接码邮箱">✉ 查邮件</a>` : ""}
              <span class="pill ${pCls}">${pTxt}</span>
              ${canCancel ? `<button class="btn btn-danger btn-xs" data-cancel-task="${t.id}">取消</button>` : ""}
            </div>
          </div>
          <div class="task-msg ${t.status === "failed" ? "is-error" : "muted"}" title="${escapeHtml(rawMsg)}">
            ${escapeHtml(rawMsg)}
          </div>
          <div class="task-meta text-xs muted mono">
            #${t.id} · ${t.account_role === "owner" ? "母号" : "子号"} · ${escapeHtml(t.mode)} · ${formatTime(t.created_at)}
          </div>
        </div>
      `;
    }).join("");
  }

  // ---------- Team Drawer ----------
  async function openTeamDrawer(teamId) {
    state.activeTeamId = teamId;
    state.drawerSelectedMembers.clear();
    state.drawerSelectedInvites.clear();
    $("teamDrawerBackdrop").classList.remove("hidden");
    $("teamDrawer").classList.remove("hidden");
    await reloadTeamDrawer();
  }

  function closeTeamDrawer() {
    $("teamDrawerBackdrop").classList.add("hidden");
    $("teamDrawer").classList.add("hidden");
    state.activeTeamId = null;
    state.activeTeamDetail = null;
  }

  async function reloadTeamDrawer() {
    if (!state.activeTeamId) return;
    const detail = await api(`/api/teams/${state.activeTeamId}`);
    state.activeTeamDetail = detail;

    $("drawerTeamName").textContent = detail.name;
    $("drawerTeamStatus").textContent = detail.subscription_status;
    $("drawerTeamMeta").textContent = `母号: ${detail.owner_email} · Account ID: ${detail.account_id} · 到期: ${formatDateShort(detail.active_until)}`;
    $("drawerSeatsTotal").textContent = detail.seats_entitled || 0;
    $("drawerSeatsUsed").textContent = detail.seats_in_use || 0;
    $("drawerSeatsPending").textContent = detail.pending_invites_count || 0;
    $("drawerSeatsAvail").textContent = detail.seats_available || 0;
    $("drawerMemberCount").textContent = detail.members.length;
    $("drawerInviteCount").textContent = detail.invites.length;

    renderDrawerMembers();
    renderDrawerInvites();
  }

  function renderDrawerMembers() {
    const d = state.activeTeamDetail;
    const body = $("drawerMembersBody");
    $("drawerBatchKickBtn").classList.toggle("hidden", state.drawerSelectedMembers.size === 0);

    if (!d.members.length) {
      body.innerHTML = `<tr><td colspan="5" class="muted" style="text-align:center;padding:20px">暂无成员数据，可点击右上角「同步最新」</td></tr>`;
      return;
    }

    body.innerHTML = d.members.map((m) => {
      const checked = state.drawerSelectedMembers.has(m.remote_user_id) ? "checked" : "";
      const roleBadge = m.is_owner
        ? `<span class="pill pill-emerald">Owner (受保护)</span>`
        : `<span class="pill pill-muted">${escapeHtml(m.role)}</span>`;
      const ownBadge = m.local_account_id
        ? `<span class="pill pill-cyan">${m.local_account_role === "owner" ? "自有母号" : "自有子号"}</span>`
        : `<span class="pill pill-muted">外部成员</span>`;
      const isLocalOwner = m.is_owner || m.local_account_role === "owner";
      const rtCol = m.local_account_id
        ? (m.local_has_rt
          ? `<span class="pill pill-emerald">已拿 RT</span>`
          : (isLocalOwner && m.local_has_at
            ? `<span class="pill pill-emerald">Web AT ✓</span>`
            : `<span class="pill pill-amber">${isLocalOwner ? "未登录" : "未拿 RT"}</span>`))
        : `<span class="muted text-xs">—</span>`;

      return `
        <tr>
          <td>
            ${m.is_owner ? "" : `<input type="checkbox" class="drawer-member-cb" data-uid="${escapeHtml(m.remote_user_id)}" ${checked} />`}
          </td>
          <td>
            <div class="mono text-xs" style="font-weight:600">${escapeHtml(m.email)}</div>
            <div class="badge-row">${ownBadge}</div>
          </td>
          <td>${roleBadge}</td>
          <td>${rtCol}</td>
          <td>
            <div class="row-actions">
              ${m.local_account_id ? `<button class="btn btn-primary btn-xs" data-login-acc="${m.local_account_id}" title="${isLocalOwner ? "Web 登录刷新母号 AT+ST" : "为该自有子号执行浏览器登录拿 Team RT"}">${isLocalOwner ? "▶ Web登录" : "▶ 登录拿RT"}</button>` : ""}
              ${m.local_account_id && (m.local_has_rt || m.local_has_at) ? `<button class="btn btn-secondary btn-xs" data-secrets-acc="${m.local_account_id}">${m.local_has_rt ? "复制RT" : "查看凭证"}</button>` : ""}
              ${m.is_owner
                ? `<span class="muted text-xs">不可踢</span>`
                : `<button class="btn btn-danger btn-xs" data-kick-uid="${escapeHtml(m.remote_user_id)}" data-kick-email="${escapeHtml(m.email)}">踢出</button>`}
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }

  function renderDrawerInvites() {
    const d = state.activeTeamDetail;
    const body = $("drawerInvitesBody");
    $("drawerBatchRevokeBtn").classList.toggle("hidden", state.drawerSelectedInvites.size === 0);

    if (!d.invites.length) {
      body.innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;padding:18px">当前无待接受的占坑邀请</td></tr>`;
      return;
    }

    body.innerHTML = d.invites.map((inv) => {
      const checked = state.drawerSelectedInvites.has(inv.email) ? "checked" : "";
      const ownBadge = inv.local_account_id
        ? `<span class="pill pill-cyan">自有子号</span>`
        : `<span class="pill pill-muted">外部</span>`;
      return `
        <tr>
          <td><input type="checkbox" class="drawer-invite-cb" data-inv-email="${escapeHtml(inv.email)}" ${checked} /></td>
          <td>
            <div class="mono text-xs" style="font-weight:600">${escapeHtml(inv.email)}</div>
            <div class="badge-row">${ownBadge}</div>
          </td>
          <td><span class="pill pill-amber">${escapeHtml(inv.role)}</span></td>
          <td>
            <div class="row-actions">
              ${inv.local_account_id ? `<button class="btn btn-primary btn-xs" data-login-acc="${inv.local_account_id}" title="登录子号以接受邀请并获取 RT">▶ 登录接邀</button>` : ""}
              <button class="btn btn-amber btn-xs" data-revoke-email="${escapeHtml(inv.email)}">撤回</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");
  }

  // ---------- Invite Modal ----------
  let inviteTargetTeamId = null;
  let inviteTargetDetail = null;
  let allSubAccountsCache = [];

  async function openInviteModal(teamId) {
    inviteTargetTeamId = teamId;
    const [detail, subs] = await Promise.all([
      api(`/api/teams/${teamId}`),
      api("/api/accounts?role=member"),
    ]);
    inviteTargetDetail = detail;
    allSubAccountsCache = subs;

    $("inviteModalTeamName").textContent = detail.name;
    $("inviteModalAvail").textContent = detail.seats_available;
    $("inviteManualEmails").value = "";
    $("inviteSubSearch").value = "";
    renderInviteSubPicker();
    openModal("inviteModal");
  }

  function renderInviteSubPicker() {
    const list = $("inviteSubList");
    const q = ($("inviteSubSearch").value || "").trim().toLowerCase();
    const inTeamEmails = new Set([
      ...(inviteTargetDetail?.members || []).map((m) => m.email.toLowerCase()),
      ...(inviteTargetDetail?.invites || []).map((i) => i.email.toLowerCase()),
    ]);

    const filtered = allSubAccountsCache.filter((a) => {
      if (!q) return true;
      return a.email.toLowerCase().includes(q) || (a.label || "").toLowerCase().includes(q);
    });

    if (!filtered.length) {
      list.innerHTML = `<div style="padding:18px;text-align:center" class="muted text-xs">暂无可选的自有子号，请先在账号池批量导入「自有子号 (Member)」。</div>`;
      return;
    }

    list.innerHTML = filtered.map((a) => {
      const alreadyIn = inTeamEmails.has(a.email.toLowerCase());
      const otherTeams = (a.member_of_teams || []).map((t) => t.team_name).join(", ");
      return `
        <label class="sub-picker-item ${alreadyIn ? "disabled" : ""}">
          <div class="sub-picker-left">
            <input type="checkbox" class="invite-sub-cb" value="${a.id}" ${alreadyIn ? "disabled" : ""} />
            <div>
              <div class="mono text-xs" style="font-weight:600">${escapeHtml(a.email)}</div>
              <div class="text-xs muted">
                ${a.label ? `#${escapeHtml(a.label)} · ` : ""}
                ${otherTeams ? `已在车队: ${escapeHtml(otherTeams)}` : "未入车队"}
              </div>
            </div>
          </div>
          <div>
            ${alreadyIn ? `<span class="pill pill-amber">已在本车/已邀</span>` : (a.has_rt ? `<span class="pill pill-cyan">已有RT</span>` : `<span class="pill pill-muted">未拿RT</span>`)}
          </div>
        </label>
      `;
    }).join("");
  }

  // ---------- Export & Settings ----------
  function populateExportTeams() {
    const sel = $("exportTeamId");
    const current = sel.value;
    sel.innerHTML = `<option value="">不限 Team</option>` +
      state.teams.map((t) => `<option value="${t.id}">${escapeHtml(t.name)} (${escapeHtml(t.owner_email)})</option>`).join("");
    sel.value = current;
  }

  function getExportPayload() {
    const teamVal = $("exportTeamId").value;
    return {
      role: $("exportRole").value,
      team_id: teamVal ? Number(teamVal) : null,
      format: $("exportFormat").value,
      only_with_rt: $("exportOnlyWithRt").checked,
    };
  }

  function build711TemplateFromFields() {
    const host = ($("p711Host").value || "").trim() || "global.711proxy.com";
    const port = ($("p711Port").value || "").trim() || "10000";
    const scheme = ($("p711Scheme").value || "http").trim();
    const baseUser = ($("p711User").value || "").trim();
    const pass = ($("p711Pass").value || "").trim();
    const region = ($("p711Region").value || "").trim().toUpperCase();
    const stickyVal = ($("p711Sticky").value || "acct_180").trim();

    if (!host) return "";
    // IP Whitelist mode (no username)
    if (!baseUser) {
      return `${scheme}://${host}:${port}`;
    }

    // Strip any previously appended -zone- / -session- / -sessTime- suffixes
    const cleanUser = baseUser
      .replace(/-session-[^-]+/gi, "")
      .replace(/-sessTime-\d+/gi, "")
      .replace(/-zone-[^-]+(?:-region-[A-Za-z0-9_]+)?/gi, "")
      .trim();

    let fullUser = cleanUser;
    if (region) {
      fullUser += `-zone-custom-region-${region}`;
    } else if (stickyVal !== "rotate") {
      fullUser += `-zone-custom`;
    }

    if (stickyVal.startsWith("acct_")) {
      const mins = stickyVal.split("_")[1] || "180";
      fullUser += `-session-{acct_session8}-sessTime-${mins}`;
    } else if (stickyVal.startsWith("task_")) {
      const mins = stickyVal.split("_")[1] || "15";
      fullUser += `-session-{session8}-sessTime-${mins}`;
    }

    const auth = pass ? `${fullUser}:${pass}` : fullUser;
    return `${scheme}://${auth}@${host}:${port}`;
  }

  function apply711FieldsToTemplate() {
    const tpl = build711TemplateFromFields();
    if (tpl) {
      $("setDynTemplate").value = tpl;
    }
  }

  function parse711RawString(rawText, silent = false) {
    const raw = (rawText || "").trim();
    if (!raw) return false;

    // 1) Detect API extraction URL (e.g. https://api.711proxy.com/get?... or URL with query params and no @)
    if (/^https?:\/\/[^@\s]+\/[^\s]*(\?|\bapi\b|\bget\b|\bproxy\b)/i.test(raw) && !raw.includes("curl ")) {
      if (!silent) {
        $("setDynEnabled").checked = true;
        $("setDynMode").value = "api";
        $("setDynApiUrl").value = raw.split(/\s+/)[0];
        if (!($("setGlobalProxy").value || "").trim()) {
          $("setDynChain").checked = false;
        }
        syncDynamicProxyVisibility();
        toast("识别为动态代理 API 提取链接，已自动切换到「动态 API 提取」模式并填入！");
      }
      return true;
    }

    let scheme = "http";
    let host = "";
    let port = "";
    let user = "";
    let pass = "";

    // 2) Detect cURL command (e.g. curl -x "http://u:p@host:port" ... or curl -x host:port -U u:p ...)
    if (/\bcurl\b/i.test(raw)) {
      const proxyMatch = raw.match(/(?:-x|--proxy)\s+['"]?([^\s'"]+)['"]?/i);
      const authMatch = raw.match(/(?:-U|--proxy-user)\s+['"]?([^\s'"]+)['"]?/i);
      if (proxyMatch) {
        let pStr = proxyMatch[1];
        if (authMatch && !pStr.includes("@")) {
          const schM = pStr.match(/^(https?|socks5h?):\/\//i);
          const pSch = schM ? schM[1] : "http";
          const pRest = schM ? pStr.slice(schM[0].length) : pStr;
          pStr = `${pSch}://${authMatch[1]}@${pRest}`;
        }
        return parse711RawString(pStr, silent);
      }
    }

    // 3) Detect multi-line Key: Value block copied from dashboard (Host/Port/Username/Password or Chinese labels)
    if (raw.includes("\n") && /(?:host|server|ip|代理|主机|地址|port|端口|user|用户|账号|pass|密码)\s*[:：=]/i.test(raw)) {
      const getField = (re) => {
        const m = raw.match(re);
        return m ? m[1].trim() : "";
      };
      const kvHost = getField(/(?:proxy\s*host|host|server|主机|代理地址|服务器|ip)\s*[:：=]\s*([^\s\r\n]+)/i);
      const kvPort = getField(/(?:proxy\s*port|port|端口)\s*[:：=]\s*(\d+)/i);
      const kvUser = getField(/(?:username|user|用户名|账号|子账号)\s*[:：=]\s*([^\s\r\n]+)/i);
      const kvPass = getField(/(?:password|pass|pwd|密码)\s*[:：=]\s*([^\s\r\n]+)/i);
      const kvProto = getField(/(?:protocol|scheme|type|协议)\s*[:：=]\s*(https?|socks5h?)/i);
      if (kvHost) {
        host = kvHost.replace(/^(?:https?|socks5h?):\/\//i, "");
        if (host.includes(":") && !kvPort) {
          const hp = host.split(":");
          host = hp[0];
          port = hp[1];
        } else {
          port = kvPort || "10000";
        }
        user = kvUser;
        pass = kvPass;
        if (kvProto && kvProto.toLowerCase().startsWith("socks")) scheme = "socks5";
      }
    }

    // 4) Single-line formats (take first non-empty line if multiple proxy lines pasted)
    if (!host) {
      const firstLine = raw.split(/\r?\n/).map((s) => s.trim()).find((s) => s && !s.startsWith("#")) || "";
      let text = firstLine.replace(/^['"]|['"]$/g, "");
      const schMatch = text.match(/^(https?|socks5h?|socks4):\/\//i);
      if (schMatch) {
        scheme = schMatch[1].toLowerCase().startsWith("socks") ? "socks5" : "http";
        text = text.slice(schMatch[0].length);
      }

      if (text.includes("@")) {
        const atIdx = text.lastIndexOf("@");
        const left = text.slice(0, atIdx);
        const right = text.slice(atIdx + 1).replace(/\/.*$/, "");

        // Detect reverse format: host:port@user:pass vs standard user:pass@host:port
        const lParts = left.split(":");
        const rParts = right.split(":");
        const leftIsHostPort = lParts.length === 2 && /^\d+$/.test(lParts[1]) && (lParts[0].includes(".") || lParts[0] === "localhost");
        const rightIsHostPort = rParts.length === 2 && /^\d+$/.test(rParts[1]) && (rParts[0].includes(".") || rParts[0] === "localhost");

        const authStr = leftIsHostPort && !rightIsHostPort ? right : left;
        const hostStr = leftIsHostPort && !rightIsHostPort ? left : right;

        const cAuth = authStr.indexOf(":");
        if (cAuth >= 0) {
          user = decodeURIComponent(authStr.slice(0, cAuth));
          pass = decodeURIComponent(authStr.slice(cAuth + 1));
        } else {
          user = decodeURIComponent(authStr);
        }
        const cHost = hostStr.lastIndexOf(":");
        if (cHost >= 0) {
          host = hostStr.slice(0, cHost);
          port = hostStr.slice(cHost + 1);
        } else {
          host = hostStr;
        }
      } else {
        // Colon / Pipe / Whitespace / Tab separated formats:
        // host:port:user:pass  OR  user:pass:host:port  OR  host:port (IP whitelist)
        const parts = text.includes("|")
          ? text.split("|").map((s) => s.trim())
          : text.includes("\t")
          ? text.split("\t").map((s) => s.trim())
          : text.includes(" ") && !text.includes(":")
          ? text.split(/\s+/)
          : text.split(":");

        if (parts.length >= 4 && /^\d+$/.test(parts[1])) {
          // host:port:user:pass
          host = parts[0];
          port = parts[1];
          user = parts[2];
          pass = parts.slice(3).join(":");
        } else if (parts.length >= 4 && /^\d+$/.test(parts[3])) {
          // user:pass:host:port
          user = parts[0];
          pass = parts[1];
          host = parts[2];
          port = parts[3];
        } else if (parts.length === 2 && /^\d+$/.test(parts[1])) {
          // host:port (IP whitelist mode)
          host = parts[0];
          port = parts[1];
        } else {
          if (!silent) {
            toast("未能识别粘贴格式，请确认包含网关地址和端口（或直接把去掉密码的示例发我适配）", "amber");
          }
          return false;
        }
      }
    }

    if (!host) {
      if (!silent) toast("未能识别代理网关地址 (Host)", "amber");
      return false;
    }

    const regionMatch = user.match(/-region-([A-Za-z]{2,8})/i);
    const sessTimeMatch = user.match(/-sessTime-(\d+)/i);
    const isAcctSession = /\{acct_session8\}/i.test(user);
    const isTaskSession = /\{session8\}|\{session\}/i.test(user);
    const hasLiteralSession = /-session-/i.test(user);
    const cleanUser = user
      .replace(/-session-[^-]+/gi, "")
      .replace(/-sessTime-\d+/gi, "")
      .replace(/-zone-[^-]+(?:-region-[A-Za-z0-9_]+)?/gi, "")
      .trim();

    $("p711Scheme").value = scheme;
    $("p711Host").value = host;
    $("p711Port").value = port || "10000";
    $("p711User").value = cleanUser;
    $("p711Pass").value = pass;
    $("p711Region").value = regionMatch ? regionMatch[1].toUpperCase() : "";

    if (isAcctSession) {
      const m = sessTimeMatch ? sessTimeMatch[1] : "180";
      $("p711Sticky").value = m === "60" ? "acct_60" : "acct_180";
    } else if (isTaskSession) {
      const m = sessTimeMatch ? sessTimeMatch[1] : "15";
      $("p711Sticky").value = ["15", "30", "180"].includes(m) ? `task_${m}` : "task_15";
    } else if (hasLiteralSession) {
      $("p711Sticky").value = "acct_180";
    } else {
      $("p711Sticky").value = user ? "acct_180" : "rotate";
    }

    apply711FieldsToTemplate();
    if (!silent) {
      $("setDynEnabled").checked = true;
      $("setDynMode").value = "template";
      if (!($("setGlobalProxy").value || "").trim()) {
        $("setDynChain").checked = false;
      }
      syncDynamicProxyVisibility();
      toast(`已解析 711Proxy（${scheme.toUpperCase()} · ${host}:${port || "10000"}），请点「测试当前代理链连通性」验证！`);
    }
    return true;
  }

  function syncDynamicProxyVisibility() {
    const enabled = $("setDynEnabled").checked;
    $("dynProxyFields").classList.toggle("hidden", !enabled);
    const mode = $("setDynMode").value;
    $("dynModeTemplate").classList.toggle("hidden", mode !== "template");
    $("dynModeApi").classList.toggle("hidden", mode !== "api");
    $("dynModePool").classList.toggle("hidden", mode !== "pool");
  }

  function readSettingsFormPayload() {
    return {
      global_proxy: $("setGlobalProxy").value.trim(),
      dynamic_proxy_enabled: $("setDynEnabled").checked,
      dynamic_proxy_mode: $("setDynMode").value,
      dynamic_proxy_template: $("setDynTemplate").value.trim(),
      dynamic_proxy_api_url: $("setDynApiUrl").value.trim(),
      dynamic_proxy_api_scheme: $("setDynApiScheme").value,
      dynamic_proxy_api_user: $("setDynApiUser").value.trim(),
      dynamic_proxy_api_pass: $("setDynApiPass").value.trim(),
      dynamic_proxy_api_via_base: $("setDynApiViaBase").checked,
      dynamic_proxy_pool: $("setDynPool").value.trim(),
      dynamic_proxy_chain_via_base: $("setDynChain").checked,
      chain_account_proxy_via_base: $("setChainAccountProxy").checked,
      docker_rewrite_localhost: $("setDockerRewrite").checked,
      playwright_persist_profile: $("setPersistProfile").checked,
      auto_refresh_enabled: $("setAutoRefresh").checked,
      refresh_interval_minutes: Number($("setRefreshInterval").value) || 15,
      refresh_ahead_minutes: Number($("setRefreshAhead").value) || 20,
      oauth_client_id: $("setOauthClientId").value.trim(),
      default_impersonate: $("setImpersonate").value.trim(),
      novnc_url: $("setNovncUrl").value.trim(),
    };
  }

  async function loadSettings() {
    const s = await api("/api/settings");
    $("setGlobalProxy").value = s.global_proxy || "";
    $("setDynEnabled").checked = !!s.dynamic_proxy_enabled;
    $("setDynMode").value = s.dynamic_proxy_mode || "template";
    $("setDynTemplate").value = s.dynamic_proxy_template || "";
    $("setDynApiUrl").value = s.dynamic_proxy_api_url || "";
    $("setDynApiScheme").value = s.dynamic_proxy_api_scheme || "http";
    $("setDynApiUser").value = s.dynamic_proxy_api_user || "";
    $("setDynApiPass").value = s.dynamic_proxy_api_pass || "";
    $("setDynApiViaBase").checked = s.dynamic_proxy_api_via_base !== false;
    $("setDynPool").value = s.dynamic_proxy_pool || "";
    $("setDynChain").checked = s.dynamic_proxy_chain_via_base !== false;
    $("setChainAccountProxy").checked = !!s.chain_account_proxy_via_base;
    $("setDockerRewrite").checked = s.docker_rewrite_localhost !== false;
    $("setPersistProfile").checked = s.playwright_persist_profile !== false;
    $("setAutoRefresh").checked = !!s.auto_refresh_enabled;
    $("setRefreshInterval").value = s.refresh_interval_minutes || 15;
    $("setRefreshAhead").value = s.refresh_ahead_minutes || 20;
    $("setOauthClientId").value = s.oauth_client_id || "";
    $("setImpersonate").value = s.default_impersonate || "chrome152";
    $("setNovncUrl").value = s.novnc_url || "";
    if (s.dynamic_proxy_template) {
      parse711RawString(s.dynamic_proxy_template, true);
      $("setDynTemplate").value = s.dynamic_proxy_template;
    }
    syncDynamicProxyVisibility();
  }

  async function loadLogs() {
    const cat = $("logCategoryFilter").value || "all";
    const logs = await api(`/api/logs?category=${encodeURIComponent(cat)}&limit=120`);
    const wrap = $("logsList");
    if (!logs.length) {
      wrap.innerHTML = `<div class="muted text-xs" style="padding:18px;text-align:center">暂无操作日志</div>`;
      return;
    }
    wrap.innerHTML = logs.map((l) => {
      const pillCls = l.level === "error" ? "pill-crimson" : l.level === "warning" ? "pill-amber" : "pill-muted";
      return `
        <div class="log-row">
          <div class="log-row-head">
            <div style="display:flex;gap:6px;align-items:center">
              <span class="pill ${pillCls}">${escapeHtml(l.category)}</span>
              ${l.target ? `<span class="mono text-xs">${escapeHtml(l.target)}</span>` : ""}
            </div>
            <span class="muted text-xs mono">${formatTime(l.created_at)}</span>
          </div>
          <div>${escapeHtml(l.message)}</div>
        </div>
      `;
    }).join("");
  }

  // ---------- Actions ----------
  async function enqueueLogin(accountIds, targetWorkspaceId = null, modeOverride = null) {
    if (!accountIds.length) return false;
    const mode = modeOverride || ($("loginModeSelect") ? $("loginModeSelect").value : "auto") || "auto";
    try {
      const body = { account_ids: accountIds, mode };
      if (targetWorkspaceId) body.target_workspace_id = targetWorkspaceId;
      const tasks = await api("/api/login-tasks", {
        method: "POST",
        body,
      });
      toast(`已加入登录队列（${tasks.length} 个账号），可前往「登录队列」查看进度与实时画面`);
      await loadLoginTasks();
      await loadOverview();
      return true;
    } catch (err) {
      toast(err.message, "error");
      return false;
    }
  }

  async function openManualOAuthModal(accountId) {
    try {
      const data = await api(`/api/accounts/${accountId}/oauth/start`, { method: "POST" });
      $("oauthAccountId").value = data.account_id;
      $("oauthSessionId").value = data.session_id;
      $("oauthModalEmail").textContent = data.email;
      $("oauthAuthorizeUrl").value = data.authorize_url;
      $("oauthCallbackInput").value = "";
      openModal("oauthModal");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  let secretsModalAccountId = 0;

  async function openSecretsModal(accountId) {
    try {
      const data = await api(`/api/accounts/${accountId}/secrets`);
      secretsModalAccountId = accountId;
      $("secretsModalEmail").textContent = data.email;
      $("secretRtVal").value = data.refresh_token || "";
      $("secretAtVal").value = data.access_token || "";
      $("secretAtExp").textContent = data.at_expires_at ? `（截止 ${formatTime(data.at_expires_at)}）` : "";
      $("secretCpaVal").value = JSON.stringify(data.cpa_json, null, 2);
      $("secretSessionVal").value = "";
      $("secretCoreVal").value = "";
      $("secretSessionStatus").textContent = "获取中...";
      openModal("secretsModal");
      fetchFullSession(accountId);
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function buildCoreSession(session) {
    if (!session || typeof session !== "object") return null;
    const account = session.account || {};
    const user = session.user || {};
    const statsig = session.statsigContext || {};
    const core = {
      accessToken: session.accessToken || "",
      sessionToken: session.sessionToken || "",
      account: { id: account.id || "" },
      user: { id: user.id || "", email: user.email || "" },
      statsigContext: { deviceId: statsig.deviceId || "" },
    };
    if (account.planType) core.account.planType = account.planType;
    if (session.expires) core.expires = session.expires;
    return core;
  }

  async function fetchFullSession(accountId) {
    try {
      const session = await api(`/api/accounts/${accountId}/session`);
      if (secretsModalAccountId !== accountId) return;
      $("secretSessionVal").value = JSON.stringify(session, null, 2);
      const core = buildCoreSession(session);
      $("secretCoreVal").value = core ? JSON.stringify(core, null, 2) : "";
      $("secretSessionStatus").textContent = "";
    } catch (err) {
      if (secretsModalAccountId !== accountId) return;
      $("secretSessionVal").value = "";
      $("secretCoreVal").value = "";
      $("secretSessionStatus").textContent = `获取失败：${err.message}`;
    }
  }

  function connectNoVncEmbed() {
    const url = resolveNoVncUrl();
    $("vncPlaceholder").classList.add("hidden");
    const iframe = $("vncIframe");
    iframe.src = url;
    iframe.classList.remove("hidden");
    state.vncLoaded = true;
  }

  // ---------- Event Bindings ----------
  function bindEvents() {
    // Admin login
    $("adminLoginForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      $("adminLoginError").classList.add("hidden");
      try {
        await api("/api/auth/login", {
          method: "POST",
          body: { password: $("adminPasswordInput").value },
        });
        $("adminPasswordInput").value = "";
        $("adminGate").classList.add("hidden");
        await refreshAllData();
        startPolling();
      } catch (err) {
        $("adminLoginError").textContent = err.message;
        $("adminLoginError").classList.remove("hidden");
      }
    });

    $("logoutBtn").addEventListener("click", async () => {
      await api("/api/auth/logout", { method: "POST" });
      showAdminGate();
    });

    // Sidebar nav
    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    // Close modals
    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.addEventListener("click", () => closeModal(btn.dataset.closeModal));
    });

    // Human banner -> jump to login & load noVNC
    $("openLiveVncFromBanner").addEventListener("click", () => {
      switchView("login");
      connectNoVncEmbed();
    });

    // Teams view actions
    $("btnSyncAllTeams").addEventListener("click", async () => {
      const btn = $("btnSyncAllTeams");
      btn.disabled = true;
      btn.textContent = "同步中...";
      try {
        const res = await api("/api/teams/sync-all", { method: "POST" });
        toast(`母号同步完成：成功 ${res.succeeded} / 失败 ${res.failed}`, res.failed ? "amber" : "ok");
        await refreshAllData();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "↻ 一键同步全部母号";
      }
    });

    $("btnQuickImportOwner").addEventListener("click", () => {
      $("biRole").value = "owner";
      $("biRawText").value = "";
      openModal("batchImportModal");
    });

    $("teamsGrid").addEventListener("click", async (e) => {
      const syncBtn = e.target.closest("[data-sync-team]");
      if (syncBtn) {
        e.stopPropagation();
        const tid = Number(syncBtn.dataset.syncTeam);
        syncBtn.disabled = true;
        try {
          await api(`/api/teams/${tid}/sync`, { method: "POST" });
          toast("Team 席位已同步");
          await Promise.all([loadTeams(), loadOverview()]);
        } catch (err) {
          toast(err.message, "error");
        } finally {
          syncBtn.disabled = false;
        }
        return;
      }

      const invBtn = e.target.closest("[data-invite-team]");
      if (invBtn) {
        e.stopPropagation();
        await openInviteModal(Number(invBtn.dataset.inviteTeam));
        return;
      }

      const card = e.target.closest(".team-card");
      if (card) {
        await openTeamDrawer(Number(card.dataset.teamId));
      }
    });

    // Accounts filters & batch buttons
    $("accountRoleFilter").addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn) return;
      state.accountRoleFilter = btn.dataset.role;
      $("accountRoleFilter").querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
      loadAccounts();
    });

    $("accountRtFilter").addEventListener("change", (e) => {
      state.accountRtFilter = e.target.value;
      loadAccounts();
    });

    let searchTimer = null;
    $("accountSearch").addEventListener("input", (e) => {
      state.accountSearch = e.target.value;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => loadAccounts(), 220);
    });

    $("selectAllAccounts").addEventListener("change", (e) => {
      if (e.target.checked) {
        state.accounts.forEach((a) => state.selectedAccountIds.add(a.id));
      } else {
        state.selectedAccountIds.clear();
      }
      renderAccounts();
    });

    $("btnBatchImport").addEventListener("click", () => {
      $("biRole").value = state.accountRoleFilter === "owner" ? "owner" : "member";
      $("biRawText").value = "";
      openModal("batchImportModal");
    });

    $("btnAddAccount").addEventListener("click", () => {
      $("accountModalTitle").textContent = "新增账号";
      $("accFormId").value = "";
      $("accFormEmail").value = "";
      $("accFormEmail").disabled = false;
      $("accFormRole").value = state.accountRoleFilter === "owner" ? "owner" : "member";
      $("accFormPassword").value = "";
      $("accFormTotp").value = "";
      $("accFormProxy").value = "";
      $("accFormLabel").value = "";
      $("accFormNotes").value = "";
      $("btnClearAccProfile").classList.add("hidden");
      openModal("accountModal");
    });

    $("btnRefreshAllTokens").addEventListener("click", async () => {
      const btn = $("btnRefreshAllTokens");
      btn.disabled = true;
      btn.textContent = "刷新中...";
      try {
        const res = await api("/api/accounts/refresh-all", { method: "POST" });
        toast(`批量刷新完成：成功 ${res.succeeded} / 失败 ${res.failed}`, res.failed ? "amber" : "ok");
        await Promise.all([loadAccounts(), loadOverview()]);
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "↻ 静默刷新全部 AT";
      }
    });

    $("btnBatchLogin").addEventListener("click", async () => {
      const ids = Array.from(state.selectedAccountIds);
      await enqueueLogin(ids);
      state.selectedAccountIds.clear();
      $("selectAllAccounts").checked = false;
      renderAccounts();
    });

    $("btnBatchExportSelected").addEventListener("click", async () => {
      const ids = Array.from(state.selectedAccountIds);
      if (!ids.length) return;
      try {
        const res = await api("/api/exports/preview", {
          method: "POST",
          body: { format: "email_rt", role: "all", account_ids: ids, only_with_rt: true },
        });
        switchView("export");
        $("exportMeta").textContent = `已选中导出 ${res.count} 条 (${res.filename})`;
        $("exportPreviewText").value = res.preview;
        toast(`已生成选中账号的 RT 预览（${res.count} 条）`);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btnBatchDelete").addEventListener("click", async () => {
      const ids = Array.from(state.selectedAccountIds);
      if (!ids.length) return;
      if (!confirm(`确定删除选中的 ${ids.length} 个账号及其关联缓存吗？`)) return;
      try {
        await api("/api/accounts/batch-delete", { method: "POST", body: ids });
        state.selectedAccountIds.clear();
        $("selectAllAccounts").checked = false;
        toast(`已删除 ${ids.length} 个账号`);
        await refreshAllData();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Accounts table delegated actions
    $("accountsTableBody").addEventListener("click", async (e) => {
      const cb = e.target.closest(".acc-checkbox");
      if (cb) {
        const id = Number(cb.dataset.accId);
        if (cb.checked) state.selectedAccountIds.add(id);
        else state.selectedAccountIds.delete(id);
        updateBatchBar();
        return;
      }

      const totpBtn = e.target.closest("[data-totp-id]");
      if (totpBtn) {
        const id = Number(totpBtn.dataset.totpId);
        try {
          const info = await api(`/api/accounts/${id}/totp`);
          await copyText(info.code, `2FA 验证码 ${info.code}（剩余 ${info.remaining}s）`);
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const loginBtn = e.target.closest("[data-login-acc]");
      if (loginBtn) {
        await enqueueLogin([Number(loginBtn.dataset.loginAcc)], state.activeTeamDetail?.account_id || null);
        return;
      }

      const oauthBtn = e.target.closest("[data-oauth-acc]");
      if (oauthBtn) {
        await openManualOAuthModal(Number(oauthBtn.dataset.oauthAcc));
        return;
      }

      const refBtn = e.target.closest("[data-refresh-acc]");
      if (refBtn) {
        const id = Number(refBtn.dataset.refreshAcc);
        refBtn.disabled = true;
        try {
          const res = await api(`/api/accounts/${id}/refresh`, { method: "POST" });
          toast(
            res.rotated === false
              ? `AT 未轮换（方式: ${res.method}，当前 Token 仍有效）`
              : `AT 已刷新（方式: ${res.method}）`
          );
          await Promise.all([loadAccounts(), loadOverview()]);
        } catch (err) {
          toast(err.message, "error");
        } finally {
          refBtn.disabled = false;
        }
        return;
      }

      const secBtn = e.target.closest("[data-secrets-acc]");
      if (secBtn) {
        await openSecretsModal(Number(secBtn.dataset.secretsAcc));
        return;
      }

      const syncOwnerBtn = e.target.closest("[data-sync-owner]");
      if (syncOwnerBtn) {
        const id = Number(syncOwnerBtn.dataset.syncOwner);
        syncOwnerBtn.disabled = true;
        try {
          const res = await api(`/api/accounts/${id}/sync-teams`, { method: "POST" });
          toast(`母号同步完成：发现 ${res.synced_team_ids.length} 个 Team`);
          await Promise.all([loadTeams(), loadAccounts(), loadOverview()]);
        } catch (err) {
          toast(err.message, "error");
        } finally {
          syncOwnerBtn.disabled = false;
        }
        return;
      }

      const pasteBtn = e.target.closest("[data-paste-token]");
      if (pasteBtn) {
        const id = Number(pasteBtn.dataset.pasteToken);
        const acc = state.accounts.find((x) => x.id === id);
        $("tokenFormAccountId").value = id;
        $("tokenModalEmail").textContent = acc ? acc.email : `#${id}`;
        $("tokenFormRt").value = "";
        $("tokenFormAt").value = "";
        $("tokenFormSt").value = "";
        $("tokenFormJson").value = "";
        openModal("tokenModal");
        return;
      }

      const editBtn = e.target.closest("[data-edit-acc]");
      if (editBtn) {
        const id = Number(editBtn.dataset.editAcc);
        const acc = state.accounts.find((x) => x.id === id);
        if (!acc) return;
        $("accountModalTitle").textContent = `编辑账号 · ${acc.email}`;
        $("accFormId").value = acc.id;
        $("accFormEmail").value = acc.email;
        $("accFormEmail").disabled = true;
        $("accFormRole").value = acc.role;
        $("accFormPassword").value = "";
        $("accFormTotp").value = "";
        $("accFormProxy").value = acc.proxy_url || "";
        $("accFormLabel").value = acc.label || "";
        $("accFormNotes").value = acc.notes || "";
        $("btnClearAccProfile").classList.remove("hidden");
        openModal("accountModal");
        return;
      }

      const delBtn = e.target.closest("[data-delete-acc]");
      if (delBtn) {
        const id = Number(delBtn.dataset.deleteAcc);
        const acc = state.accounts.find((x) => x.id === id);
        if (!confirm(`确定删除账号 ${acc ? acc.email : id} 吗？`)) return;
        try {
          await api(`/api/accounts/${id}`, { method: "DELETE" });
          toast("账号已删除");
          await refreshAllData();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    // Forms: Batch Import, Account, Token
    $("batchImportForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        const res = await api("/api/accounts/batch-import", {
          method: "POST",
          body: {
            raw_text: $("biRawText").value,
            role: $("biRole").value,
            label: $("biLabel").value || null,
            default_proxy_url: $("biProxy").value || null,
            overwrite_existing: $("biOverwrite").checked,
          },
        });
        closeModal("batchImportModal");
        toast(`导入完成：新增 ${res.created}，更新 ${res.updated}，跳过 ${res.skipped}${res.errors.length ? `，异常 ${res.errors.length} 行` : ""}`, res.errors.length ? "amber" : "ok");
        await refreshAllData();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("accountForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const id = $("accFormId").value;
      try {
        if (!id) {
          await api("/api/accounts", {
            method: "POST",
            body: {
              email: $("accFormEmail").value,
              role: $("accFormRole").value,
              password: $("accFormPassword").value || null,
              totp_secret: $("accFormTotp").value || null,
              proxy_url: $("accFormProxy").value || null,
              label: $("accFormLabel").value || null,
              notes: $("accFormNotes").value || null,
            },
          });
          toast("账号已新增");
        } else {
          const body = {
            role: $("accFormRole").value,
            proxy_url: $("accFormProxy").value,
            label: $("accFormLabel").value,
            notes: $("accFormNotes").value,
          };
          if ($("accFormPassword").value.trim()) body.password = $("accFormPassword").value;
          if ($("accFormTotp").value.trim()) body.totp_secret = $("accFormTotp").value;
          await api(`/api/accounts/${id}`, { method: "PATCH", body });
          toast("账号已更新");
        }
        closeModal("accountModal");
        await refreshAllData();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("tokenForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const id = Number($("tokenFormAccountId").value);
      try {
        const saved = await api(`/api/accounts/${id}/tokens`, {
          method: "POST",
          body: {
            refresh_token: $("tokenFormRt").value || null,
            access_token: $("tokenFormAt").value || null,
            session_token: $("tokenFormSt").value || null,
            raw_json: $("tokenFormJson").value || null,
          },
        });
        closeModal("tokenModal");
        if (saved && saved.role === "owner" && (saved.has_at || saved.has_rt || saved.has_st)) {
          toast("Token 已保存，正在自动同步该母号名下 Team 席位...");
          try {
            const syncRes = await api(`/api/accounts/${id}/sync-teams`, { method: "POST" });
            toast(`母号同步完成：发现 ${syncRes.synced_team_ids.length} 个 Team`);
          } catch (syncErr) {
            toast(`Token 已保存，但自动同步 Team 失败: ${syncErr.message}`, "amber");
          }
          await Promise.all([loadTeams(), loadAccounts(), loadOverview()]);
        } else {
          toast("Token 已导入保存");
          await Promise.all([loadAccounts(), loadOverview()]);
        }
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Secrets copy buttons
    $("copySecretRt").addEventListener("click", () => copyText($("secretRtVal").value, "RT"));
    $("copySecretAt").addEventListener("click", () => copyText($("secretAtVal").value, "AT"));
    $("copySecretCpa").addEventListener("click", () => copyText($("secretCpaVal").value, "CPA JSON"));
    $("copySecretSession").addEventListener("click", () => copyText($("secretSessionVal").value, "完整 Session"));
    $("copySecretCore").addEventListener("click", () => copyText($("secretCoreVal").value, "精简凭证"));

    // Clear per-account browser profile cache
    $("btnClearAccProfile").addEventListener("click", async () => {
      const id = $("accFormId").value;
      if (!id) return;
      if (!confirm("确定清理该账号的独立浏览器 Profile 缓存（Cookie/LocalStorage）吗？")) return;
      try {
        await api(`/api/accounts/${id}/browser-profile`, { method: "DELETE" });
        toast("独立浏览器缓存已清理");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Manual OAuth modal controls
    $("btnOauthCopyEmail").addEventListener("click", () => copyText($("oauthModalEmail").textContent, "邮箱"));
    $("btnOauthCopyUrl").addEventListener("click", () => copyText($("oauthAuthorizeUrl").value, "OAuth 链接"));
    $("btnOauthOpenUrl").addEventListener("click", () => {
      const url = $("oauthAuthorizeUrl").value;
      if (url) window.open(url, "_blank", "noopener");
    });
    $("btnOauthCopy2fa").addEventListener("click", async () => {
      const id = $("oauthAccountId").value;
      if (!id) return;
      try {
        const info = await api(`/api/accounts/${id}/totp`);
        await copyText(info.code, `2FA 验证码 ${info.code}（剩余 ${info.remaining}s）`);
      } catch (err) {
        toast(err.message, "error");
      }
    });
    $("oauthCompleteForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const id = $("oauthAccountId").value;
      const btn = $("btnOauthSubmit");
      btn.disabled = true;
      btn.textContent = "换取 Token 中...";
      try {
        await api(`/api/accounts/${id}/oauth/complete`, {
          method: "POST",
          body: {
            session_id: $("oauthSessionId").value,
            callback_url: $("oauthCallbackInput").value.trim(),
          },
        });
        closeModal("oauthModal");
        toast("OAuth 授权成功，RT & AT 已保存！");
        await refreshAllData();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "解析回调并保存 RT / AT";
      }
    });

    // Team Drawer controls
    $("drawerCloseBtn").addEventListener("click", closeTeamDrawer);
    $("teamDrawerBackdrop").addEventListener("click", closeTeamDrawer);

    $("drawerSyncBtn").addEventListener("click", async () => {
      if (!state.activeTeamId) return;
      const btn = $("drawerSyncBtn");
      btn.disabled = true;
      try {
        await api(`/api/teams/${state.activeTeamId}/sync`, { method: "POST" });
        toast("Team 席位已同步最新");
        await Promise.all([reloadTeamDrawer(), loadTeams(), loadOverview()]);
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    $("drawerInviteBtn").addEventListener("click", () => {
      if (state.activeTeamId) openInviteModal(state.activeTeamId);
    });

    $("drawerLoginMissingSubsBtn").addEventListener("click", async () => {
      if (!state.activeTeamDetail) return;
      const ids = new Set();
      (state.activeTeamDetail.members || []).forEach((m) => {
        if (m.local_account_id && m.local_account_role === "member" && !m.local_has_rt) {
          ids.add(m.local_account_id);
        }
      });
      (state.activeTeamDetail.invites || []).forEach((inv) => {
        if (inv.local_account_id && inv.local_account_role === "member" && !inv.local_has_rt) {
          ids.add(inv.local_account_id);
        }
      });
      const list = Array.from(ids);
      if (!list.length) {
        toast("本车所有自有子号都已拿到 RT（或尚未拉入自有子号）", "amber");
        return;
      }
      await enqueueLogin(list, state.activeTeamDetail.account_id, "oauth_and_session");
    });

    $("drawerExportTeamRtBtn").addEventListener("click", () => {
      if (!state.activeTeamId) return;
      const tid = state.activeTeamId;
      closeTeamDrawer();
      switchView("export");
      $("exportRole").value = "all";
      $("exportTeamId").value = String(tid);
      $("btnPreviewExport").click();
    });

    $("drawerSelectAllMembers").addEventListener("change", (e) => {
      state.drawerSelectedMembers.clear();
      if (e.target.checked && state.activeTeamDetail) {
        state.activeTeamDetail.members.filter((m) => !m.is_owner).forEach((m) => state.drawerSelectedMembers.add(m.remote_user_id));
      }
      renderDrawerMembers();
    });

    $("drawerSelectAllInvites").addEventListener("change", (e) => {
      state.drawerSelectedInvites.clear();
      if (e.target.checked && state.activeTeamDetail) {
        state.activeTeamDetail.invites.forEach((inv) => state.drawerSelectedInvites.add(inv.email));
      }
      renderDrawerInvites();
    });

    $("drawerMembersBody").addEventListener("click", async (e) => {
      const cb = e.target.closest(".drawer-member-cb");
      if (cb) {
        if (cb.checked) state.drawerSelectedMembers.add(cb.dataset.uid);
        else state.drawerSelectedMembers.delete(cb.dataset.uid);
        $("drawerBatchKickBtn").classList.toggle("hidden", state.drawerSelectedMembers.size === 0);
        return;
      }
      const loginBtn = e.target.closest("[data-login-acc]");
      if (loginBtn) {
        await enqueueLogin([Number(loginBtn.dataset.loginAcc)], state.activeTeamDetail?.account_id || null);
        return;
      }

      const oauthBtn = e.target.closest("[data-oauth-acc]");
      if (oauthBtn) {
        await openManualOAuthModal(Number(oauthBtn.dataset.oauthAcc));
        return;
      }
      const secBtn = e.target.closest("[data-secrets-acc]");
      if (secBtn) {
        await openSecretsModal(Number(secBtn.dataset.secretsAcc));
        return;
      }
      const kickBtn = e.target.closest("[data-kick-uid]");
      if (kickBtn) {
        const uid = kickBtn.dataset.kickUid;
        const email = kickBtn.dataset.kickEmail;
        if (!confirm(`确定将成员 ${email} 移出当前 Team 吗？`)) return;
        kickBtn.disabled = true;
        try {
          const res = await api(`/api/teams/${state.activeTeamId}/kick`, {
            method: "POST",
            body: { remote_user_ids: [uid] },
          });
          toast(res.succeeded ? `已移出 ${email}` : (res.results[0]?.detail || "移出失败"), res.succeeded ? "ok" : "error");
          await Promise.all([reloadTeamDrawer(), loadTeams(), loadAccounts(), loadOverview()]);
        } catch (err) {
          toast(err.message, "error");
        } finally {
          kickBtn.disabled = false;
        }
      }
    });

    $("drawerBatchKickBtn").addEventListener("click", async () => {
      const uids = Array.from(state.drawerSelectedMembers);
      if (!uids.length) return;
      if (!confirm(`确定批量移出选中的 ${uids.length} 位成员吗？`)) return;
      try {
        const res = await api(`/api/teams/${state.activeTeamId}/kick`, {
          method: "POST",
          body: { remote_user_ids: uids },
        });
        state.drawerSelectedMembers.clear();
        toast(`踢出完成：成功 ${res.succeeded} / 失败 ${res.failed}`, res.failed ? "amber" : "ok");
        await Promise.all([reloadTeamDrawer(), loadTeams(), loadAccounts(), loadOverview()]);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("drawerInvitesBody").addEventListener("click", async (e) => {
      const cb = e.target.closest(".drawer-invite-cb");
      if (cb) {
        if (cb.checked) state.drawerSelectedInvites.add(cb.dataset.invEmail);
        else state.drawerSelectedInvites.delete(cb.dataset.invEmail);
        $("drawerBatchRevokeBtn").classList.toggle("hidden", state.drawerSelectedInvites.size === 0);
        return;
      }
      const loginBtn = e.target.closest("[data-login-acc]");
      if (loginBtn) {
        await enqueueLogin([Number(loginBtn.dataset.loginAcc)], state.activeTeamDetail?.account_id || null);
        return;
      }

      const oauthBtn = e.target.closest("[data-oauth-acc]");
      if (oauthBtn) {
        await openManualOAuthModal(Number(oauthBtn.dataset.oauthAcc));
        return;
      }
      const revBtn = e.target.closest("[data-revoke-email]");
      if (revBtn) {
        const email = revBtn.dataset.revokeEmail;
        if (!confirm(`确定撤回发往 ${email} 的待接受邀请吗？`)) return;
        revBtn.disabled = true;
        try {
          const res = await api(`/api/teams/${state.activeTeamId}/revoke-invites`, {
            method: "POST",
            body: { emails: [email] },
          });
          toast(res.succeeded ? `已撤回 ${email} 的邀请` : (res.results[0]?.detail || "撤回失败"), res.succeeded ? "ok" : "error");
          await Promise.all([reloadTeamDrawer(), loadTeams(), loadAccounts(), loadOverview()]);
        } catch (err) {
          toast(err.message, "error");
        } finally {
          revBtn.disabled = false;
        }
      }
    });

    $("drawerBatchRevokeBtn").addEventListener("click", async () => {
      const emails = Array.from(state.drawerSelectedInvites);
      if (!emails.length) return;
      if (!confirm(`确定批量撤回选中的 ${emails.length} 条邀请吗？`)) return;
      try {
        const res = await api(`/api/teams/${state.activeTeamId}/revoke-invites`, {
          method: "POST",
          body: { emails },
        });
        state.drawerSelectedInvites.clear();
        toast(`撤回完成：成功 ${res.succeeded} / 失败 ${res.failed}`, res.failed ? "amber" : "ok");
        await Promise.all([reloadTeamDrawer(), loadTeams(), loadAccounts(), loadOverview()]);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Invite Modal events
    document.querySelectorAll("[data-invite-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.inviteTab = btn.dataset.inviteTab;
        document.querySelectorAll("[data-invite-tab]").forEach((b) => b.classList.toggle("active", b === btn));
        $("inviteTabOwned").classList.toggle("hidden", state.inviteTab !== "owned");
        $("inviteTabManual").classList.toggle("hidden", state.inviteTab !== "manual");
      });
    });

    $("inviteSubSearch").addEventListener("input", renderInviteSubPicker);

    $("btnAutoPickSeats").addEventListener("click", () => {
      const avail = Math.max(1, inviteTargetDetail?.seats_available || 0);
      const boxes = Array.from(document.querySelectorAll(".invite-sub-cb:not(:disabled)"));
      boxes.forEach((b, i) => { b.checked = i < avail; });
    });

    $("btnSubmitInvite").addEventListener("click", async () => {
      if (!inviteTargetTeamId) return;
      const btn = $("btnSubmitInvite");
      const accountIds = Array.from(document.querySelectorAll(".invite-sub-cb:checked")).map((b) => Number(b.value));
      const manualEmails = ($("inviteManualEmails").value || "")
        .split(/[\n,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      if (!accountIds.length && !manualEmails.length) {
        toast("请至少勾选一个自有子号或输入一个邮箱", "amber");
        return;
      }

      btn.disabled = true;
      btn.textContent = "发送中...";
      try {
        const res = await api(`/api/teams/${inviteTargetTeamId}/invite`, {
          method: "POST",
          body: { account_ids: accountIds, emails: manualEmails },
        });
        closeModal("inviteModal");
        toast(`邀请完成：成功 ${res.succeeded} / 失败 ${res.failed}`, res.failed ? "amber" : "ok");
        await Promise.all([loadTeams(), loadAccounts(), loadOverview()]);
        if (state.activeTeamId === inviteTargetTeamId) await reloadTeamDrawer();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "发送 Team 邀请";
      }
    });

    // Login Queue & noVNC events
    $("btnConnectVncNow").addEventListener("click", connectNoVncEmbed);
    $("btnToggleVncEmbed").addEventListener("click", connectNoVncEmbed);
    $("btnOpenVncTab").addEventListener("click", () => window.open(resolveNoVncUrl(), "_blank", "noopener"));

    $("btnClearFinishedTasks").addEventListener("click", async () => {
      try {
        await api("/api/login-tasks/clear", { method: "DELETE" });
        toast("已清理历史登录任务");
        await loadLoginTasks();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("loginTasksList").addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-cancel-task]");
      if (!btn) return;
      try {
        await api(`/api/login-tasks/${btn.dataset.cancelTask}/cancel`, { method: "POST" });
        toast("已发送取消指令");
        await loadLoginTasks();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Export Studio events
    $("btnPreviewExport").addEventListener("click", async () => {
      try {
        const res = await api("/api/exports/preview", { method: "POST", body: getExportPayload() });
        $("exportMeta").textContent = `命中 ${res.count} 条 · ${res.filename}`;
        $("exportPreviewText").value = res.preview;
        if (res.count === 0) toast("当前筛选条件下暂无可导出记录", "amber");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btnCopyExportPreview").addEventListener("click", () => copyText($("exportPreviewText").value, "导出内容"));

    $("btnDownloadExport").addEventListener("click", async () => {
      try {
        const resp = await api("/api/exports/download", { method: "POST", body: getExportPayload() });
        const blob = await resp.blob();
        const cd = resp.headers.get("content-disposition") || "";
        const m = cd.match(/filename="([^"]+)"/);
        const filename = m ? m[1] : "team-rt-export.txt";
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        toast(`已开始下载 ${filename}`);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Settings & Logs
    $("setDynEnabled").addEventListener("change", syncDynamicProxyVisibility);
    $("setDynMode").addEventListener("change", syncDynamicProxyVisibility);

    // 711Proxy foolproof builder listeners
    $("btnP711Parse").addEventListener("click", () => parse711RawString($("p711RawPaste").value, false));
    $("p711RawPaste").addEventListener("paste", () => {
      setTimeout(() => parse711RawString($("p711RawPaste").value, false), 30);
    });
    ["p711Host", "p711Port", "p711Scheme", "p711User", "p711Pass", "p711Region", "p711Sticky"].forEach((id) => {
      const el = $(id);
      el.addEventListener("input", apply711FieldsToTemplate);
      el.addEventListener("change", apply711FieldsToTemplate);
    });

    $("btnTestProxyChain").addEventListener("click", async () => {
      const btn = $("btnTestProxyChain");
      const box = $("proxyTestResult");
      btn.disabled = true;
      btn.textContent = "测试中...";
      box.className = "proxy-test-result";
      box.textContent = "正在通过当前代理链探测出口 IP 与归属地...";
      try {
        const res = await api("/api/settings/test-proxy", {
          method: "POST",
          body: { settings_override: readSettingsFormPayload() },
        });
        if (res.ok) {
          const geo = [res.location, res.org].filter(Boolean).join(" · ");
          box.className = "proxy-test-result ok";
          box.textContent = `✓ 连通成功 (${res.latency_ms}ms) | 出口 IP: ${res.exit_ip || "未知"}${geo ? ` (${geo})` : ""} | 通道: ${res.chain}`;
          toast(`代理测试成功：${res.exit_ip}${res.location ? ` (${res.location})` : ""}`);
        } else {
          box.className = "proxy-test-result err";
          box.textContent = `✕ 连通失败 (${res.latency_ms}ms) | 通道: ${res.chain} | 错误: ${res.detail || res.raw || res.status_code}`;
          toast("代理链测试失败", "error");
        }
      } catch (err) {
        box.className = "proxy-test-result err";
        box.textContent = `✕ 测试异常: ${err.message}`;
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = "⚡ 测试当前代理链连通性";
      }
    });

    $("settingsForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      try {
        await api("/api/settings", {
          method: "PUT",
          body: readSettingsFormPayload(),
        });
        toast("系统代理与刷新设置已保存并生效");
        await Promise.all([loadLoginTasks(), loadAccounts()]);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("logCategoryFilter").addEventListener("change", loadLogs);
    $("btnRefreshLogs").addEventListener("click", loadLogs);
    $("btnClearLogs").addEventListener("click", async () => {
      if (!confirm("确定清空所有操作日志吗？")) return;
      try {
        await api("/api/logs", { method: "DELETE" });
        toast("日志已清空");
        await loadLogs();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Browser Profiles Management events
    $("profileRoleFilter").addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn) return;
      state.profileRoleFilter = btn.dataset.role;
      $("profileRoleFilter").querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
      loadProfiles();
    });

    let pfSearchTimer = null;
    $("profileSearch").addEventListener("input", (e) => {
      state.profileSearch = e.target.value;
      clearTimeout(pfSearchTimer);
      pfSearchTimer = setTimeout(() => loadProfiles(), 220);
    });

    $("btnRefreshProfiles").addEventListener("click", () => loadProfiles());

    $("btnBatchGenerateProfiles").addEventListener("click", async () => {
      const region = $("batchProfileRegion").value || "US";
      const btn = $("btnBatchGenerateProfiles");
      btn.disabled = true;
      try {
        const res = await api("/api/profiles/batch-generate", {
          method: "POST",
          body: { region, engine: "chrome" },
        });
        toast(`已为 ${res.updated} 个账号分配独立浏览器环境（引擎: ${res.engine}，区域: ${region}）`);
        await loadProfiles();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    $("btnPruneAllProfiles").addEventListener("click", async () => {
      const btn = $("btnPruneAllProfiles");
      btn.disabled = true;
      const origTxt = btn.textContent;
      btn.textContent = "精简中...";
      try {
        const res = await api("/api/profiles/prune-all", { method: "POST" });
        const skipNote = res.skipped_count ? `（跳过 ${res.skipped_count} 个运行中环境）` : "";
        toast(`精简完成：释放 ${res.freed_mb.toFixed(1)} MB（${res.before_mb.toFixed(1)} → ${res.after_mb.toFixed(1)} MB）${skipNote}`);
        await loadProfiles();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = origTxt;
      }
    });

    $("btnViewActiveWinVnc").addEventListener("click", () => {
      switchView("login");
      connectNoVncEmbed();
    });
    $("btnCloseActiveWin").addEventListener("click", closeActiveProfileWindow);
    $("btnVncCloseProfile").addEventListener("click", closeActiveProfileWindow);
    $("btnCaptureActiveWinSession").addEventListener("click", captureActiveWindowSession);
    $("btnVncCaptureProfile").addEventListener("click", captureActiveWindowSession);

    $("profilesTableBody").addEventListener("click", async (e) => {
      const openBtn = e.target.closest("[data-open-profile]");
      if (openBtn) {
        const aid = Number(openBtn.dataset.openProfile);
        openBtn.disabled = true;
        try {
          await api(`/api/profiles/${aid}/open`, {
            method: "POST",
            body: { url: "https://chatgpt.com/" },
          });
          toast("独立 Chrome 环境已在 noVNC 启动，正在切入实时画面...");
          await loadProfiles();
          switchView("login");
          connectNoVncEmbed();
        } catch (err) {
          toast(err.message, "error");
        } finally {
          openBtn.disabled = false;
        }
        return;
      }

      const closeBtn = e.target.closest("[data-close-profile]");
      if (closeBtn) {
        await closeActiveProfileWindow();
        return;
      }

      const loginBtn = e.target.closest("[data-login-profile]");
      if (loginBtn) {
        await enqueueLogin([Number(loginBtn.dataset.loginProfile)]);
        return;
      }

      const probeBtn = e.target.closest("[data-probe-profile]");
      if (probeBtn) {
        const aid = Number(probeBtn.dataset.probeProfile);
        probeBtn.disabled = true;
        const origTxt = probeBtn.textContent;
        probeBtn.textContent = "探测中...";
        try {
          const res = await api(`/api/profiles/${aid}/probe-proxy`, {
            method: "POST",
            body: { align_timezone: true },
          });
          if (res.ok) {
            toast(`出口 IP: ${res.exit_ip || "未知"}${res.location ? ` (${res.location})` : ""}${res.aligned_timezone ? ` · 已自动对齐时区 ${res.timezone}` : ""}`);
            await loadProfiles();
          } else {
            toast(`代理探测失败: ${res.detail || "连接异常"}`, "error");
          }
        } catch (err) {
          toast(err.message, "error");
        } finally {
          probeBtn.disabled = false;
          probeBtn.textContent = origTxt;
        }
        return;
      }

      const editBtn = e.target.closest("[data-edit-profile]");
      if (editBtn) {
        openProfileModal(Number(editBtn.dataset.editProfile));
        return;
      }

      const pruneBtn = e.target.closest("[data-prune-profile-cache]");
      if (pruneBtn) {
        const aid = Number(pruneBtn.dataset.pruneProfileCache);
        pruneBtn.disabled = true;
        try {
          const res = await api(`/api/profiles/${aid}/prune-cache`, { method: "POST" });
          toast(`已精简冗余缓存：释放 ${res.freed_mb.toFixed(1)} MB（保留登录态，现 ${res.after_mb.toFixed(1)} MB）`);
          await loadProfiles();
        } catch (err) {
          toast(err.message, "error");
        } finally {
          pruneBtn.disabled = false;
        }
        return;
      }

      const clearBtn = e.target.closest("[data-clear-profile-cache]");
      if (clearBtn) {
        const aid = Number(clearBtn.dataset.clearProfileCache);
        if (!confirm("确定彻底清空该环境的 Cookie、LocalStorage 与登录态目录吗？（仅需省空间请点「✂ 精简」）")) return;
        try {
          await api(`/api/profiles/${aid}/cache`, { method: "DELETE" });
          toast("环境缓存已彻底清空");
          await loadProfiles();
        } catch (err) {
          toast(err.message, "error");
        }
      }
    });

    // Profile Edit Modal listeners
    $("pfEngine").addEventListener("change", syncProfileModalFields);
    $("pfRegion").addEventListener("change", () => {
      const d = REGION_DEFAULTS[$("pfRegion").value];
      if (d) {
        $("pfTimezone").value = d.tz;
        $("pfLocale").value = d.locale;
      }
    });
    $("pfViewportPreset").addEventListener("change", () => {
      const val = $("pfViewportPreset").value;
      if (val && val !== "custom" && val.includes("x")) {
        const [w, h] = val.split("x");
        $("pfWidth").value = Number(w);
        $("pfHeight").value = Number(h);
      }
    });

    $("btnPfRandomize").addEventListener("click", async () => {
      const aid = Number($("pfAccountId").value);
      if (!aid) return;
      try {
        const updated = await api(`/api/profiles/${aid}/randomize`, {
          method: "POST",
          body: { region: $("batchProfileRegion").value || "US" },
        });
        await loadProfiles();
        openProfileModal(updated.account_id);
        toast("已生成新的桌面环境参数（分辨率 / 时区 / 语言）");
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("profileForm").addEventListener("submit", async (e) => {
      e.preventDefault();
      const aid = Number($("pfAccountId").value);
      try {
        await api(`/api/profiles/${aid}`, {
          method: "PATCH",
          body: {
            profile_name: $("pfName").value.trim(),
            engine: $("pfEngine").value,
            cdp_url: $("pfCdpUrl").value.trim(),
            viewport_width: Number($("pfWidth").value) || 1280,
            viewport_height: Number($("pfHeight").value) || 820,
            device_scale_factor: Number($("pfDpr").value) || 1,
            timezone_id: $("pfTimezone").value.trim(),
            locale: $("pfLocale").value.trim(),
            color_scheme: $("pfColorScheme").value,
            user_agent: $("pfUserAgent").value.trim(),
            proxy_override: $("pfProxyOverride").value.trim(),
            exit_region: $("pfRegion").value,
            notes: $("pfNotes").value.trim(),
          },
        });
        closeModal("profileModal");
        toast("浏览器环境配置已保存");
        await loadProfiles();
      } catch (err) {
        toast(err.message, "error");
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindEvents();
    checkAuthAndBoot();
  });
})();
