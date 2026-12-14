(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    overview: null,
    accounts: [],
    keys: [],
    logs: [],
    eligible: [],
    manualSessionId: null,
    jobPollTimer: null,
  };

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtTime(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function fmtNum(n) {
    const v = Number(n || 0);
    if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(2)}M`;
    if (v >= 10_000) return `${(v / 1_000).toFixed(1)}k`;
    return String(v);
  }

  function toast(msg, type = "ok") {
    const host = $("poolToastHost");
    if (!host) return;
    const el = document.createElement("div");
    el.className = `pool-toast ${type}`;
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => el.remove(), 3800);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    if (res.status === 401) {
      $("poolAdminGate").classList.remove("hidden");
      throw new Error("需要管理员密码登录");
    }
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { detail: text };
    }
    if (!res.ok) {
      const msg = (data && (data.detail || (data.error && data.error.message))) || `HTTP ${res.status}`;
      throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    }
    return data;
  }

  function copyText(text, label = "内容") {
    navigator.clipboard
      .writeText(text)
      .then(() => toast(`已复制${label}`))
      .catch(() => toast("复制失败，请手动选中复制", "err"));
  }

  function switchTab(tabName) {
    document.querySelectorAll(".pool-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.tab === tabName);
    });
    document.querySelectorAll(".pool-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${tabName}`);
    });
    if (tabName === "onboard" && state.eligible.length === 0) {
      loadEligibleAccounts();
    }
    if (tabName === "playground") {
      loadLogs();
    }
  }

  function renderSnippets() {
    const base = `${window.location.origin}/v1`;
    $("poolBaseUrlText").textContent = base;
    const sampleModel =
      (state.overview && state.overview.models && state.overview.models[0] && state.overview.models[0].id) ||
      "gpt-6.2-sol";

    $("snippetChatCurl").textContent = [
      `curl ${base}/chat/completions \\`,
      `  -H "Authorization: Bearer YOUR_API_KEY" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -d '{`,
      `    "model": "${sampleModel}",`,
      `    "stream": true,`,
      `    "messages": [{"role": "user", "content": "Hello"}]`,
      `  }'`,
    ].join("\n");

    $("snippetRespCurl").textContent = [
      `curl ${base}/responses \\`,
      `  -H "Authorization: Bearer YOUR_API_KEY" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -d '{`,
      `    "model": "${sampleModel}",`,
      `    "stream": true,`,
      `    "store": false,`,
      `    "input": [{"role": "user", "content": "Reply OK"}]`,
      `  }'`,
    ].join("\n");
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;
    const c = ov.counts || {};
    $("kpiReadyCount").textContent = `${c.ready || 0} / ${c.total || 0}`;
    $("kpiInflightSub").textContent = `当前实时并发 ${ov.inflight_total || 0}`;
    $("kpiHealthBreakdown").textContent = `${c.cooling || 0} / ${c.ineligible || 0} / ${c.reauth_required || 0}`;
    $("kpiModelCount").textContent = String(ov.models_count || 0);
    const listed = (ov.models || []).filter((m) => m.visibility === "list").map((m) => m.id);
    $("kpiModelSample").textContent = listed.length ? listed.slice(0, 3).join(", ") : "尚未同步模型";
    $("kpiKeyCount").textContent = `${ov.keys_enabled || 0} / ${ov.keys_total || 0}`;

    const s = ov.stats_24h || {};
    $("kpiReq24h").textContent = `${s.requests || 0} · ${s.success_rate ?? 100}%`;
    $("kpiTok24h").textContent = `${fmtNum(s.input_tokens)} in · ${fmtNum(s.output_tokens)} out · ${s.avg_latency_ms || 0}ms`;

    // Populate group filter
    const gSel = $("accGroupFilter");
    const curG = gSel.value;
    const groups = ov.groups || ["default"];
    gSel.innerHTML =
      `<option value="">全部分组</option>` +
      groups.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join("");
    if (groups.includes(curG)) gSel.value = curG;

    // Populate playground model datalist & default model
    const dl = $("pgModelList");
    dl.innerHTML = (ov.models || []).map((m) => `<option value="${esc(m.id)}">${esc(m.display_name || m.id)}</option>`).join("");
    if (!$("pgModelInput").value && listed.length) {
      $("pgModelInput").value = listed[0];
    }

    renderSnippets();
    renderBrowserJob(ov.browser_job);
  }

  function statusBadgeHtml(st) {
    const labels = {
      ready: "就绪 ready",
      cooling: "冷却 cooling",
      ineligible: "无资格 ineligible",
      reauth_required: "待重登 reauth",
      disabled: "已停用 disabled",
    };
    return `<span class="pool-badge pool-badge-${esc(st)}">${esc(labels[st] || st)}</span>`;
  }

  function renderAccounts() {
    const tbody = $("poolAccountsTbody");
    const pgSel = $("pgAccountSelect");
    const curPg = pgSel.value;
    pgSel.innerHTML =
      `<option value="">自动路由调度</option>` +
      state.accounts
        .map((a) => `<option value="${a.id}">#${a.id} ${esc(a.label || a.siwc_email)} [${esc(a.status)}]</option>`)
        .join("");
    pgSel.value = curPg;

    if (!state.accounts.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="pool-empty">号池为空。请切换到「SIWC 授权 & OSS 开关」页接入首个账号。</td></tr>`;
      return;
    }

    tbody.innerHTML = state.accounts
      .map((a) => {
        const modelsTip = (a.listed_models || []).join(", ");
        const errBlock = a.last_error
          ? `<div class="pool-err-hint" title="${esc(a.last_error)}">${esc(a.last_error_code ? `[${a.last_error_code}] ` : "")}${esc(a.last_error.slice(0, 90))}</div>`
          : "";
        const coolLine = a.cooldown_until ? `<div class="muted mono" style="font-size:11px">冷却至 ${fmtTime(a.cooldown_until)}</div>` : "";
        return `<tr>
          <td>
            <div style="font-weight:600">${esc(a.label || a.siwc_email || `#${a.id}`)}</div>
            <div class="muted mono" style="font-size:11.5px">${esc(a.siwc_email || "-")}${a.workspace_name ? ` · ${esc(a.workspace_name)}` : ""}${a.account_id ? ` · 主库#${a.account_id}` : ""}</div>
            <div class="muted mono" style="font-size:11px">cid: ${esc((a.client_id || "").slice(0, 18))}...</div>
          </td>
          <td>${statusBadgeHtml(a.status)}${coolLine}${errBlock}</td>
          <td>
            <div><span class="pool-badge pool-badge-cyan">${esc(a.group_name)}</span></div>
            <div class="muted mono" style="font-size:11.5px;margin-top:4px">权${a.weight} · 优${a.priority} · 并发 ${a.inflight}/${a.max_concurrency}</div>
            <div class="muted" style="font-size:11px">${a.use_proxy ? "代理隔离 ON" : "直连 OFF"}</div>
          </td>
          <td>
            <div class="mono" title="${esc(modelsTip)}">${a.models_count} 个模型 (${(a.listed_models || []).length} list)</div>
            <div class="muted mono" style="font-size:11.5px;margin-top:3px">${a.last_probe_model ? `${esc(a.last_probe_model)} · ${a.last_probe_latency_ms || 0}ms` : "未探活"}</div>
            <div class="muted" style="font-size:11px">${fmtTime(a.last_probe_at)}</div>
          </td>
          <td class="mono">
            <div>${a.total_requests} 次 <span class="muted">(错 ${a.total_errors})</span></div>
            <div class="muted" style="font-size:11.5px">${fmtNum(a.total_input_tokens)} in / ${fmtNum(a.total_output_tokens)} out</div>
          </td>
          <td class="mono" style="font-size:12px">
            <div>${fmtTime(a.at_expires_at)}</div>
            <div class="muted" style="font-size:11px">${a.has_refresh_token ? "含 RT" : "无 RT"}</div>
          </td>
          <td class="text-right">
            <div class="pool-row-actions">
              <button type="button" class="btn btn-xs btn-secondary" data-acc-act="probe" data-id="${a.id}">探活</button>
              <button type="button" class="btn btn-xs btn-ghost" data-acc-act="refresh" data-id="${a.id}">刷AT</button>
              ${a.status === "cooling" || a.status === "ineligible" ? `<button type="button" class="btn btn-xs btn-ghost" data-acc-act="reset" data-id="${a.id}">清状态</button>` : ""}
              <button type="button" class="btn btn-xs btn-ghost" data-acc-act="edit" data-id="${a.id}">编辑</button>
              <button type="button" class="btn btn-xs btn-danger" data-acc-act="delete" data-id="${a.id}">删除</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  function renderBrowserJob(statusObj) {
    const card = $("browserJobCard");
    if (!statusObj || !statusObj.job) {
      card.classList.add("hidden");
      stopJobPolling();
      return;
    }
    const job = statusObj.job;
    card.classList.remove("hidden");
    card.classList.toggle("needs-human", job.status === "needs_human");

    const kindLabel = job.kind === "oss_enable" ? "自动开启 OSS 开关" : "原生 CloakBrowser SIWC 授权";
    $("browserJobTitle").textContent = `${kindLabel} · ${job.email || `#${job.account_id}`}${job.workspace_name ? ` (${job.workspace_name})` : ""}`;

    const badge = $("browserJobStatusBadge");
    badge.className = `pool-badge pool-badge-${job.status === "succeeded" ? "ready" : job.status}`;
    badge.textContent = job.status;

    const banner = $("browserJobHumanBanner");
    if (job.status === "needs_human" && job.needs_human_reason) {
      banner.classList.remove("hidden");
      banner.textContent = `⚠ 需要人工接管：${job.needs_human_reason}`;
    } else if (job.status === "failed" && job.error) {
      banner.classList.remove("hidden");
      banner.textContent = `✕ 任务失败：${job.error}`;
    } else {
      banner.classList.add("hidden");
    }

    $("browserJobLogs").textContent = (job.logs || []).join("\n");
    $("browserJobLogs").scrollTop = $("browserJobLogs").scrollHeight;
    $("btnCancelBrowserJob").disabled = !statusObj.active;

    if (statusObj.active) {
      startJobPolling();
    } else {
      stopJobPolling();
    }
  }

  function startJobPolling() {
    if (state.jobPollTimer) return;
    state.jobPollTimer = setInterval(async () => {
      try {
        const res = await api("/api/pool/browser-job");
        renderBrowserJob(res);
        if (!res.active) {
          stopJobPolling();
          await Promise.all([loadOverview(), loadAccounts()]);
          if (res.job && res.job.status === "succeeded") {
            toast("原生 CloakBrowser 任务已完成 ✅");
          }
        }
      } catch {
        stopJobPolling();
      }
    }, 2500);
  }

  function stopJobPolling() {
    if (state.jobPollTimer) {
      clearInterval(state.jobPollTimer);
      state.jobPollTimer = null;
    }
  }

  function renderEligibleAccounts() {
    const host = $("eligibleAccountsList");
    if (!state.eligible.length) {
      host.innerHTML = `<div class="pool-empty">未匹配到 Team-RT 账号</div>`;
      return;
    }
    host.innerHTML = state.eligible
      .map((a) => {
        const wsList = [...(a.owned_teams || []), ...(a.member_teams || [])];
        const firstTeam = (a.owned_teams && a.owned_teams[0]) || null;
        const wsChips = wsList
          .slice(0, 3)
          .map((t) => `<span class="pool-badge pool-badge-disabled">${esc(t.name)}</span>`)
          .join("");
        const inPoolBadge = a.in_pool ? `<span class="pool-badge pool-badge-ready">已在池</span>` : "";
        return `<div class="pool-eligible-row">
          <div class="pool-eligible-meta">
            <div class="pool-eligible-email">#${a.id} ${esc(a.email)} ${inPoolBadge}</div>
            <div class="pool-eligible-sub">
              <span>${a.role === "owner" ? "母号" : "子号"}</span>
              <span>${a.has_password ? "有密码" : "无密码"}</span>
              <span>${a.has_totp ? "有2FA" : "无2FA"}</span>
              ${wsChips}
            </div>
          </div>
          <div class="pool-eligible-actions">
            ${
              a.role === "owner"
                ? `<button type="button" class="btn btn-xs btn-secondary" data-el-act="oss" data-acc-id="${a.id}" data-team-id="${firstTeam ? firstTeam.team_id : ""}">⚡ 开OSS</button>`
                : ""
            }
            <button type="button" class="btn btn-xs btn-primary" data-el-act="siwc" data-acc-id="${a.id}" data-ws="${esc(a.default_workspace || "")}">🔑 自动入池</button>
          </div>
        </div>`;
      })
      .join("");
  }

  function renderKeys() {
    const tbody = $("gatewayKeysTbody");
    if (!state.keys.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="pool-empty">暂未创建网关 API Key，可在上方快速生成。</td></tr>`;
      return;
    }
    tbody.innerHTML = state.keys
      .map((k) => {
        const aliasEntries = Object.entries(k.model_aliases || {});
        const aliasText = aliasEntries.length ? aliasEntries.map(([a, b]) => `${a}→${b}`).join(", ") : "-";
        return `<tr>
          <td>
            <div style="font-weight:600">${esc(k.name)}</div>
            <div class="muted mono" style="font-size:11.5px">${esc(k.key_prefix)}</div>
          </td>
          <td>${k.enabled ? `<span class="pool-badge pool-badge-ready">启用</span>` : `<span class="pool-badge pool-badge-disabled">停用</span>`}</td>
          <td class="mono" style="font-size:12px">
            <div>组: ${esc(k.group_name || "全部")} · ${esc(k.strategy)}</div>
            <div class="muted" style="font-size:11px">粘性 TTL ${k.sticky_ttl_seconds}s</div>
          </td>
          <td style="font-size:12px">
            <div>${k.use_account_proxy ? "账号代理隔离" : "直连"}</div>
            <div class="muted mono">RPM: ${k.rpm_limit || "不限"}</div>
          </td>
          <td class="mono" style="font-size:11.5px;max-width:220px;word-break:break-all">${esc(aliasText)}</td>
          <td class="mono" style="font-size:12px">
            <div>${k.total_requests} 次</div>
            <div class="muted">${fmtNum(k.total_input_tokens)} in / ${fmtNum(k.total_output_tokens)} out</div>
          </td>
          <td class="text-right">
            <div class="pool-row-actions">
              <button type="button" class="btn btn-xs btn-secondary" data-key-act="toggle" data-id="${k.id}" data-enabled="${k.enabled ? "1" : "0"}">${k.enabled ? "停用" : "启用"}</button>
              <button type="button" class="btn btn-xs btn-danger" data-key-act="delete" data-id="${k.id}">删除</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  function renderLogs() {
    const tbody = $("gatewayLogsTbody");
    if (!state.logs.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="pool-empty">暂无网关调用日志</td></tr>`;
      return;
    }
    tbody.innerHTML = state.logs
      .map((l) => {
        const ok = l.status_code >= 200 && l.status_code < 300;
        return `<tr>
          <td class="mono" style="font-size:12px">${fmtTime(l.created_at)}</td>
          <td>${esc(l.api_key_name)}</td>
          <td>${esc(l.pool_label)}</td>
          <td class="mono" style="font-size:12px">${esc(l.endpoint)} · ${esc(l.requested_model || "-")}${l.upstream_model && l.upstream_model !== l.requested_model ? ` → ${esc(l.upstream_model)}` : ""}${l.stream ? " (SSE)" : ""}</td>
          <td><span class="pool-badge ${ok ? "pool-badge-ready" : "pool-badge-failed"}">${l.status_code}</span>${l.failover_attempts > 1 ? ` <span class="muted mono">×${l.failover_attempts}</span>` : ""}</td>
          <td class="mono">${l.latency_ms}ms</td>
          <td class="mono">${l.input_tokens}/${l.output_tokens}</td>
          <td class="muted" style="font-size:12px;max-width:240px;word-break:break-word">${esc(l.error_code ? `[${l.error_code}] ${l.error_message || ""}` : "OK")}</td>
        </tr>`;
      })
      .join("");
  }

  async function loadOverview() {
    state.overview = await api("/api/pool/overview");
    renderOverview();
  }

  async function loadAccounts() {
    const params = new URLSearchParams();
    if ($("accSearchInput").value.trim()) params.set("search", $("accSearchInput").value.trim());
    if ($("accGroupFilter").value) params.set("group_name", $("accGroupFilter").value);
    if ($("accStatusFilter").value) params.set("status", $("accStatusFilter").value);
    state.accounts = await api(`/api/pool/accounts?${params.toString()}`);
    renderAccounts();
  }

  async function loadKeys() {
    state.keys = await api("/api/pool/keys");
    renderKeys();
  }

  async function loadLogs() {
    const params = new URLSearchParams({ limit: "80" });
    if ($("logStatusFilter").value) params.set("status_filter", $("logStatusFilter").value);
    state.logs = await api(`/api/pool/logs?${params.toString()}`);
    renderLogs();
  }

  async function loadEligibleAccounts() {
    const params = new URLSearchParams({ limit: "60" });
    if ($("eligibleSearchInput").value.trim()) params.set("search", $("eligibleSearchInput").value.trim());
    if ($("eligibleRoleFilter").value) params.set("role", $("eligibleRoleFilter").value);
    const res = await api(`/api/pool/eligible-team-accounts?${params.toString()}`);
    state.eligible = res.items || [];
    renderEligibleAccounts();
  }

  async function refreshAll() {
    await Promise.all([loadOverview(), loadAccounts(), loadKeys(), loadLogs()]);
  }

  function openEditModal(poolId) {
    const a = state.accounts.find((x) => x.id === Number(poolId));
    if (!a) return;
    $("editPoolId").value = String(a.id);
    $("editPoolModalTitle").textContent = `编辑号池账号 #${a.id}`;
    $("editPoolLabel").value = a.label || "";
    $("editPoolGroup").value = a.group_name || "default";
    $("editPoolWeight").value = String(a.weight || 1);
    $("editPoolPriority").value = String(a.priority || 100);
    $("editPoolMaxConc").value = String(a.max_concurrency || 3);
    $("editPoolStatus").value = a.status === "disabled" ? "disabled" : "ready";
    $("editPoolUseProxy").checked = Boolean(a.use_proxy);
    $("editPoolProxyUrl").value = a.proxy_url || "";
    $("editPoolModal").classList.remove("hidden");
  }

  function bindEvents() {
    document.querySelectorAll(".pool-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("btnJumpOnboard").addEventListener("click", () => switchTab("onboard"));
    $("btnRefreshPoolAll").addEventListener("click", () => refreshAll().then(() => toast("已刷新")).catch((e) => toast(e.message, "err")));
    $("btnCopyBaseUrl").addEventListener("click", () => copyText(`${window.location.origin}/v1`, "网关 Base URL"));

    // Account filters
    let searchTimer = null;
    $("accSearchInput").addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => loadAccounts().catch(() => {}), 220);
    });
    $("accGroupFilter").addEventListener("change", () => loadAccounts().catch(() => {}));
    $("accStatusFilter").addEventListener("change", () => loadAccounts().catch(() => {}));

    $("btnProbeAllPool").addEventListener("click", async () => {
      const btn = $("btnProbeAllPool");
      btn.disabled = true;
      btn.textContent = "探活中...";
      try {
        const r = await api("/api/pool/accounts/probe-all", { method: "POST", body: JSON.stringify({}) });
        toast(`批量探活完成：成功 ${r.succeeded} / 总计 ${r.total}`);
        await Promise.all([loadOverview(), loadAccounts()]);
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "🩺 批量真实探活";
      }
    });

    // Pool account row actions
    $("poolAccountsTbody").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-acc-act]");
      if (!btn) return;
      const act = btn.dataset.accAct;
      const id = Number(btn.dataset.id);
      if (act === "edit") {
        openEditModal(id);
        return;
      }
      if (act === "delete") {
        if (!confirm(`确定从 SIWC 号池移除 #${id} 并吊销其 Refresh Token？`)) return;
        try {
          await api(`/api/pool/accounts/${id}?revoke=true`, { method: "DELETE" });
          toast(`已吊销并移除 #${id}`);
          await Promise.all([loadOverview(), loadAccounts()]);
        } catch (e) {
          toast(e.message, "err");
        }
        return;
      }
      btn.disabled = true;
      try {
        if (act === "probe") {
          const r = await api(`/api/pool/accounts/${id}/probe`, { method: "POST", body: JSON.stringify({}) });
          if (r.ok) {
            toast(`#${id} 探活通过 ✅ (${r.probe_model}, ${r.latency_ms}ms)`);
          } else {
            toast(`#${id} 探活未通过：${r.status} (${r.error_code || r.error})`, "err");
          }
        } else if (act === "refresh") {
          await api(`/api/pool/accounts/${id}/refresh`, { method: "POST" });
          toast(`#${id} SIWC AT 已刷新`);
        } else if (act === "reset") {
          await api(`/api/pool/accounts/${id}/reset-cooldown`, { method: "POST" });
          toast(`#${id} 状态已重置为 ready`);
        }
        await Promise.all([loadOverview(), loadAccounts()]);
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
      }
    });

    // Edit modal
    const closeEdit = () => $("editPoolModal").classList.add("hidden");
    $("btnCloseEditModal").addEventListener("click", closeEdit);
    $("btnCancelEditModal").addEventListener("click", closeEdit);
    $("editPoolForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const id = Number($("editPoolId").value);
      try {
        await api(`/api/pool/accounts/${id}`, {
          method: "PATCH",
          body: JSON.stringify({
            label: $("editPoolLabel").value.trim(),
            group_name: $("editPoolGroup").value.trim() || "default",
            weight: Number($("editPoolWeight").value || 1),
            priority: Number($("editPoolPriority").value || 100),
            max_concurrency: Number($("editPoolMaxConc").value || 3),
            status: $("editPoolStatus").value,
            use_proxy: $("editPoolUseProxy").checked,
            proxy_url: $("editPoolProxyUrl").value.trim(),
          }),
        });
        closeEdit();
        toast("号池账号配置已保存");
        await Promise.all([loadOverview(), loadAccounts()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Eligible Team-RT accounts
    $("btnSearchEligible").addEventListener("click", () => loadEligibleAccounts().catch((e) => toast(e.message, "err")));
    $("eligibleSearchInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") loadEligibleAccounts().catch(() => {});
    });
    $("eligibleRoleFilter").addEventListener("change", () => loadEligibleAccounts().catch(() => {}));

    $("eligibleAccountsList").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-el-act]");
      if (!btn) return;
      const act = btn.dataset.elAct;
      const accId = Number(btn.dataset.accId);
      btn.disabled = true;
      try {
        if (act === "oss") {
          const teamId = btn.dataset.teamId ? Number(btn.dataset.teamId) : null;
          const res = await api("/api/pool/oss/enable", {
            method: "POST",
            body: JSON.stringify({ account_id: accId, team_id: teamId }),
          });
          renderBrowserJob(res);
          toast("已启动原生 CloakBrowser 自动开启 OSS 开关");
        } else if (act === "siwc") {
          const ws = btn.dataset.ws || null;
          const group = $("autoDefaultGroup").value.trim() || "default";
          const res = await api("/api/pool/oauth/auto/start", {
            method: "POST",
            body: JSON.stringify({ account_id: accId, workspace_name: ws, group_name: group }),
          });
          renderBrowserJob(res);
          toast("已启动原生 CloakBrowser 自动 SIWC 授权");
        }
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
      }
    });

    $("btnCancelBrowserJob").addEventListener("click", async () => {
      try {
        const res = await api("/api/pool/browser-job/cancel", { method: "POST" });
        renderBrowserJob(res);
        toast("已取消浏览器任务");
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Manual SIWC OAuth flow
    $("btnManualStart").addEventListener("click", async () => {
      try {
        const res = await api("/api/pool/oauth/manual/start", {
          method: "POST",
          body: JSON.stringify({
            label: $("manualLabel").value.trim() || null,
            group_name: $("manualGroup").value.trim() || "default",
            workspace_name: $("manualWorkspace").value.trim() || null,
            agent_name_hint: $("manualAgentHint").value.trim() || "Team-RT Pool",
            redirect_port: Number($("manualPort").value || 1455),
          }),
        });
        state.manualSessionId = res.session_id;
        $("manualAuthUrlInput").value = res.authorize_url;
        $("btnOpenManualUrl").href = res.authorize_url;
        $("manualCallbackInput").value = "";
        $("manualStatusText").textContent = "";
        $("manualStep2Box").classList.remove("hidden");
        toast("官方 SIWC 授权链接已生成");
      } catch (e) {
        toast(e.message, "err");
      }
    });

    $("btnCopyManualUrl").addEventListener("click", () => copyText($("manualAuthUrlInput").value, "授权链接"));

    $("btnManualComplete").addEventListener("click", async () => {
      if (!state.manualSessionId) {
        toast("请先点击①生成授权链接", "err");
        return;
      }
      const cb = $("manualCallbackInput").value.trim();
      if (!cb) {
        toast("请粘贴授权后的完整回调 URL", "err");
        return;
      }
      const btn = $("btnManualComplete");
      btn.disabled = true;
      $("manualStatusText").textContent = "正在换取 Token 并执行真实 /v1/responses 探活...";
      try {
        const res = await api("/api/pool/oauth/manual/complete", {
          method: "POST",
          body: JSON.stringify({ session_id: state.manualSessionId, callback_url: cb, auto_probe: true }),
        });
        state.manualSessionId = null;
        $("manualStep2Box").classList.add("hidden");
        const p = res.probe || {};
        if (p.ok) {
          toast(`入池成功且探活通过 ✅ (${p.probe_model}, ${p.latency_ms}ms)`);
        } else {
          toast(`已入池，但探活状态=${(res.account && res.account.status) || p.status}: ${p.error || ""}`, "err");
        }
        await Promise.all([loadOverview(), loadAccounts()]);
      } catch (e) {
        $("manualStatusText").textContent = "";
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
      }
    });

    // API Keys
    $("createKeyForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      let aliases = {};
      const rawAliases = $("keyAliasesInput").value.trim();
      if (rawAliases) {
        try {
          aliases = JSON.parse(rawAliases);
        } catch {
          toast("模型别名映射必须是合法的 JSON 对象", "err");
          return;
        }
      }
      try {
        const res = await api("/api/pool/keys", {
          method: "POST",
          body: JSON.stringify({
            name: $("keyNameInput").value.trim(),
            group_name: $("keyGroupInput").value.trim(),
            strategy: $("keyStrategySelect").value,
            sticky_ttl_seconds: Number($("keyStickyInput").value || 600),
            rpm_limit: Number($("keyRpmInput").value || 0),
            use_account_proxy: $("keyUseProxyCheck").checked,
            model_aliases: aliases,
          }),
        });
        $("newKeyPlaintext").textContent = res.api_key;
        $("newKeyBanner").classList.remove("hidden");
        $("keyNameInput").value = "";
        toast("网关 API Key 已创建");
        await Promise.all([loadOverview(), loadKeys()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    $("btnCopyNewKey").addEventListener("click", () => copyText($("newKeyPlaintext").textContent, "API Key"));

    document.querySelectorAll("button[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const el = $(btn.dataset.copyTarget);
        if (el) copyText(el.textContent, "代码示例");
      });
    });

    $("gatewayKeysTbody").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-key-act]");
      if (!btn) return;
      const act = btn.dataset.keyAct;
      const id = Number(btn.dataset.id);
      try {
        if (act === "toggle") {
          const curEnabled = btn.dataset.enabled === "1";
          await api(`/api/pool/keys/${id}`, { method: "PATCH", body: JSON.stringify({ enabled: !curEnabled }) });
          toast(curEnabled ? "Key 已停用" : "Key 已启用");
        } else if (act === "delete") {
          if (!confirm(`确定删除 API Key #${id}？`)) return;
          await api(`/api/pool/keys/${id}`, { method: "DELETE" });
          toast("Key 已删除");
        }
        await Promise.all([loadOverview(), loadKeys()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Playground & logs
    $("btnRunPlayground").addEventListener("click", async () => {
      const model = $("pgModelInput").value.trim();
      const prompt = $("pgPromptInput").value.trim();
      if (!model || !prompt) {
        toast("请填写模型与测试提示词", "err");
        return;
      }
      const btn = $("btnRunPlayground");
      btn.disabled = true;
      btn.textContent = "请求中...";
      $("pgMetaLine").textContent = "正在通过 SIWC 号池请求 OpenAI /v1/responses...";
      try {
        const res = await api("/api/pool/playground", {
          method: "POST",
          body: JSON.stringify({
            model,
            prompt,
            system_prompt: $("pgSystemInput").value.trim() || null,
            reasoning_effort: $("pgEffortSelect").value || null,
            group_name: $("pgGroupInput").value.trim(),
            pool_account_id: $("pgAccountSelect").value ? Number($("pgAccountSelect").value) : null,
          }),
        });
        $("pgMetaLine").textContent = `命中: #${res.pool_account_id} ${res.pool_label} | ${res.latency_ms}ms | ${res.input_tokens} in / ${res.output_tokens} out | 重试 ${res.failover_attempts} 次`;
        $("pgOutputBox").textContent = res.reply || "(空响应)";
        $("pgOutputBox").classList.remove("hidden");
        await Promise.all([loadOverview(), loadLogs(), loadAccounts()]);
      } catch (e) {
        $("pgMetaLine").textContent = `失败: ${e.message}`;
        $("pgOutputBox").textContent = e.message;
        $("pgOutputBox").classList.remove("hidden");
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "▶ 发送测试请求";
      }
    });

    $("logStatusFilter").addEventListener("change", () => loadLogs().catch(() => {}));
    $("btnRefreshLogs").addEventListener("click", () => loadLogs().then(() => toast("日志已刷新")).catch(() => {}));

    // Admin login gate
    $("poolAdminLoginForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      $("poolAdminLoginError").classList.add("hidden");
      try {
        await fetch("/api/auth/login", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ password: $("poolAdminPasswordInput").value }),
        }).then(async (r) => {
          if (!r.ok) {
            const j = await r.json().catch(() => ({}));
            throw new Error(j.detail || "密码错误");
          }
        });
        $("poolAdminGate").classList.add("hidden");
        $("poolAdminPasswordInput").value = "";
        await refreshAll();
      } catch (e) {
        $("poolAdminLoginError").textContent = e.message;
        $("poolAdminLoginError").classList.remove("hidden");
      }
    });
  }

  async function init() {
    bindEvents();
    renderSnippets();
    try {
      const auth = await fetch("/api/auth/status", { credentials: "same-origin" }).then((r) => r.json());
      if (auth.build_info && auth.build_info.label) {
        $("poolVersionPill").textContent = auth.build_info.label;
      }
      if (auth.protected && !auth.authenticated) {
        $("poolAdminGate").classList.remove("hidden");
        return;
      }
      await refreshAll();
    } catch (e) {
      toast(`初始化失败: ${e.message}`, "err");
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
