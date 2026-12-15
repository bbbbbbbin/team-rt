(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    data: null,
    logs: [],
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

  function fmtCountdown(iso) {
    if (!iso) return "";
    const ts = new Date(iso).getTime();
    if (Number.isNaN(ts)) return "";
    const diffSec = Math.floor((ts - Date.now()) / 1000);
    if (diffSec <= 0) return "已重置";
    const d = Math.floor(diffSec / 86400);
    const h = Math.floor((diffSec % 86400) / 3600);
    const m = Math.floor((diffSec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    return `${Math.max(1, m)}m`;
  }

  function fmtNum(n) {
    const v = Number(n || 0);
    if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(2)}M`;
    if (v >= 10_000) return `${(v / 1_000).toFixed(1)}k`;
    return String(v);
  }

  function fmtUsd(val, digits = 2) {
    if (val == null || Number.isNaN(Number(val))) return "--";
    return `$${Number(val).toFixed(digits)}`;
  }

  function toast(msg, type = "ok") {
    const host = $("shareToastHost");
    if (!host) return;
    const el = document.createElement("div");
    el.className = `pool-toast ${type}`;
    el.textContent = msg;
    host.appendChild(el);
    setTimeout(() => el.remove(), 3800);
  }

  function copyText(text, label = "内容") {
    navigator.clipboard
      .writeText(text)
      .then(() => toast(`已复制${label}`))
      .catch(() => toast("复制失败，请手动复制", "err"));
  }

  function showGate(errMsg = "") {
    $("shareShell").classList.add("hidden");
    $("shareLoginGate").classList.remove("hidden");
    const errEl = $("shareLoginError");
    if (errMsg) {
      errEl.textContent = errMsg;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
  }

  function showPortal() {
    $("shareLoginGate").classList.add("hidden");
    $("shareShell").classList.remove("hidden");
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...(opts.headers || {}) },
      ...opts,
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { detail: text };
    }
    if (res.status === 401 || res.status === 403) {
      const msg = (data && data.detail) || "分发令牌无效或已停用";
      showGate(msg);
      throw new Error(msg);
    }
    if (!res.ok) {
      const msg = (data && (data.detail || (data.error && data.error.message))) || `HTTP ${res.status}`;
      throw new Error(typeof msg === "string" ? msg : JSON.stringify(msg));
    }
    return data;
  }

  function statusBadgeHtml(st) {
    const labels = {
      ready: "就绪 ready",
      cooling: "冷却 cooling",
      ineligible: "无资格",
      reauth_required: "待重登",
      disabled: "已停用",
    };
    return `<span class="pool-badge pool-badge-${esc(st)}">${esc(labels[st] || st)}</span>`;
  }

  function quotaBarRowHtml(label, usedPct, resetIso, usdSpent = 0, usdInferredTotal = null) {
    if (usedPct == null) return "";
    const pct = Math.max(0, Math.min(100, Number(usedPct)));
    const rem = Math.max(0, 100 - pct);
    const cls = pct >= 90 ? "crit" : pct >= 70 ? "warn" : "ok";
    const cd = fmtCountdown(resetIso);
    const spentNum = Number(usdSpent || 0);
    const infTxt = usdInferredTotal != null ? ` · 估满 ~${fmtUsd(usdInferredTotal, 1)}` : "";
    const usdHtml = `<span class="quota-usd-tag ${spentNum <= 0 ? "zero" : ""}">已耗 ${fmtUsd(spentNum, 2)}${infTxt}</span>`;
    return `<div class="pool-quota-row">
      <div class="pool-quota-head mono">
        <span>${label} 剩 <strong>${rem}%</strong>${usdHtml}</span>
        <span class="muted">${cd ? `重置 ${cd}` : `已用 ${pct}%`}</span>
      </div>
      <div class="pool-quota-track"><div class="pool-quota-fill ${cls}" style="width:${pct}%"></div></div>
    </div>`;
  }

  function renderSnippets(models, lockedPolicy) {
    const base = `${window.location.origin}/v1`;
    $("shareBaseUrlText").textContent = base;
    const listedNonFast = (models || []).filter((m) => m.visibility === "list" && !m.is_fast);
    const sampleModel = (listedNonFast[0] && listedNonFast[0].id) || "gpt-6.2-sol";
    const fastAllowed = lockedPolicy && lockedPolicy.expose_fast_models && lockedPolicy.service_tier !== "default";
    const chatModel = fastAllowed ? `${sampleModel}-fast` : sampleModel;

    $("shareSnippetChat").textContent = [
      `curl ${base}/chat/completions \\`,
      `  -H "Authorization: Bearer YOUR_PERSONAL_API_KEY" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -d '{`,
      `    "model": "${chatModel}",`,
      `    "stream": true,`,
      `    "messages": [{"role": "user", "content": "Hello"}]`,
      `  }'`,
    ].join("\n");

    $("shareSnippetResp").textContent = [
      `curl ${base}/responses \\`,
      `  -H "Authorization: Bearer YOUR_PERSONAL_API_KEY" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -d '{`,
      `    "model": "${sampleModel}",`,
      `    "stream": true,`,
      `    "store": false,`,
      `    "input": [{"role": "user", "content": "Reply OK"}]`,
      `  }'`,
    ].join("\n");

    $("shareSnippetAnthropic").textContent = [
      `export ANTHROPIC_BASE_URL="${window.location.origin}"`,
      `export ANTHROPIC_AUTH_TOKEN="YOUR_PERSONAL_API_KEY"`,
      `export ANTHROPIC_MODEL="${sampleModel}"`,
      ``,
      `curl ${base}/messages \\`,
      `  -H "x-api-key: YOUR_PERSONAL_API_KEY" \\`,
      `  -H "anthropic-version: 2023-06-01" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -d '{`,
      `    "model": "${sampleModel}",`,
      `    "max_tokens": 512,`,
      `    "messages": [{"role": "user", "content": "Reply OK"}]`,
      `  }'`,
    ].join("\n");

    $("shareSnippetPython").textContent = [
      `from openai import OpenAI`,
      ``,
      `client = OpenAI(base_url="${base}", api_key="YOUR_PERSONAL_API_KEY")`,
      `resp = client.chat.completions.create(`,
      `    model="${sampleModel}",`,
      `    messages=[{"role": "user", "content": "Hello"}],`,
      `)`,
      `print(resp.choices[0].message.content)`,
    ].join("\n");
  }

  function renderOverviewAndAccounts() {
    const d = state.data;
    if (!d) return;
    const g = d.grant || {};
    const h = d.health || {};
    const hr = h.headroom || {};
    const p24 = h.performance_24h || {};
    const accs = d.accounts || [];
    const keys = d.keys || [];
    const lp = g.locked_policy || {};

    $("shareGrantTitle").textContent = g.name || "专属 SIWC 号池";

    const readyCnt = accs.filter((a) => a.status === "ready").length;
    $("shareKpiReady").textContent = `${readyCnt} / ${accs.length}`;
    $("shareKpiReadySub").textContent = `可用模型 ${(d.models || []).length} 个 · 健康度 ${h.score ?? "--"}`;

    const pAvg = hr.avg_5h_remaining_pct != null ? `${hr.avg_5h_remaining_pct}%` : "--";
    const sAvg = hr.avg_7d_remaining_pct != null ? `${hr.avg_7d_remaining_pct}%` : "--";
    $("shareKpiUsd").textContent = `5h ${fmtUsd(hr.usd_5h_spent_total || 0, 2)} / 7d ${fmtUsd(hr.usd_7d_spent_total || 0, 2)}`;
    const capPart = hr.usd_5h_inferred_capacity_total != null ? ` · 推算5h容量 ~${fmtUsd(hr.usd_5h_inferred_capacity_total, 1)}` : "";
    $("shareKpiUsdSub").textContent = `均剩 ${pAvg}/${sAvg} · 累计已耗 ${fmtUsd(hr.total_spent_usd || 0, 2)}${capPart}`;

    $("shareKpiReq").textContent = `${p24.requests || 0} · ${p24.success_rate ?? 100}%`;
    $("shareKpiReqSub").textContent = `Cache ${p24.cache_hit_rate_pct || 0}% · 24h ${fmtUsd(p24.est_cost_usd_24h || 0, 3)} · TTFT ${p24.avg_ttft_ms || 0}ms`;

    $("shareKpiKeys").textContent = `${keys.length} / ${g.max_api_keys || 3}`;
    $("shareKpiKeysSub").textContent = g.expires_at ? `到期时间：${fmtTime(g.expires_at)}` : "长期有效";

    // Admin-locked pills
    $("shareGrantNotesText").textContent = g.notes ? `管理员备注：${g.notes}` : "";
    const tierLabel = { auto: "自动 (-fast)", priority: "⚡ 强制 Fast", default: "仅标准速度" };
    const pills = [
      `路由策略: ${lp.strategy || "quota_aware"}`,
      `Fast 档位: ${tierLabel[lp.service_tier] || lp.service_tier || "auto"}`,
      lp.expose_fast_models ? "暴露 -fast 模型: 允许" : "暴露 -fast 模型: 关闭",
      lp.use_account_proxy ? "出口代理隔离: 启用" : "出口代理: 直连",
      lp.rpm_limit ? `RPM 上限: ${lp.rpm_limit}` : "RPM: 不限",
      lp.tpm_limit ? `TPM 上限: ${fmtNum(lp.tpm_limit)}` : "TPM: 不限",
      lp.daily_token_limit ? `每日 Token 上限: ${fmtNum(lp.daily_token_limit)}` : "",
      lp.total_token_limit ? `累计总 Token 上限: ${fmtNum(lp.total_token_limit)}` : "",
      (lp.allowed_models || []).length ? `允许模型: ${lp.allowed_models.join(", ")}` : "允许模型: 全部可用",
    ].filter(Boolean);
    $("shareLockedPills").innerHTML = pills.map((p) => `<span class="grant-policy-pill">${esc(p)}</span>`).join("");

    // Accounts Cards (Read-Only Redacted)
    $("shareAccountsCountText").textContent = `共 ${accs.length} 个专属账号`;
    const host = $("shareAccountsCards");
    if (!accs.length) {
      host.innerHTML = `<div class="pool-empty-card">管理员暂未向你的令牌分配专属账号，请联系管理员分配。</div>`;
    } else {
      host.innerHTML = accs
        .map((a) => {
          const est = a.quota_estimate || {};
          const rec = a.recent_24h || {};
          const hasWham = a.quota_primary_used_pct != null || a.quota_secondary_used_pct != null;
          const barsHtml = hasWham
            ? `<div class="acc-quota-bars">
                ${quotaBarRowHtml("5h", a.quota_primary_used_pct, a.quota_primary_reset_at, est.usd_5h_spent, est.usd_5h_inferred_total)}
                ${quotaBarRowHtml("7d", a.quota_secondary_used_pct, a.quota_secondary_reset_at, est.usd_7d_spent, est.usd_7d_inferred_total)}
              </div>`
            : `<div class="muted mono" style="font-size:12px">5h已耗 ${fmtUsd(est.usd_5h_spent || 0, 2)} / 7d已耗 ${fmtUsd(est.usd_7d_spent || 0, 2)}</div>`;
          const risk = est.risk_level || "unknown";
          const icon = risk === "exhausted" || risk === "critical" ? "🔴" : risk === "warning" ? "🟡" : risk === "healthy" ? "🟢" : "⚪";
          const savedPart = `累计 ${fmtUsd(est.actual_spent_usd || 0, 2)}`;
          const lat = rec.avg_latency_ms || a.last_probe_latency_ms || 0;
          return `<article class="acc-card share-acc-card status-${esc(a.status)}">
            <div class="acc-card-head">
              <div class="acc-card-head-left">
                ${statusBadgeHtml(a.status)}
                <span class="muted mono" style="font-size:11px">#${a.id}</span>
              </div>
              <div class="acc-card-head-right">
                <span class="pool-badge ${a.allow_fast_mode ? "pool-badge-fast" : "pool-badge-disabled"}">⚡ Fast ${a.allow_fast_mode ? "ON" : "OFF"}</span>
              </div>
            </div>
            <div class="acc-card-identity">
              <div class="acc-card-title">
                <span>${esc(a.label)}</span>
                <span class="muted mono" style="font-size:11px;font-weight:500">并发 ${a.inflight}/${a.max_concurrency}</span>
              </div>
              <div class="acc-card-sub mono">${esc(a.masked_email || "-")}${a.workspace_name ? ` · ${esc(a.workspace_name)}` : ""}</div>
            </div>
            <div class="acc-quota-box">
              ${barsHtml}
              <div class="acc-est-strip ${esc(risk)}">
                <span>${icon} ${esc(est.summary_text || "额度预估待同步")}</span>
                ${savedPart ? `<span class="mono">${esc(savedPart)}</span>` : ""}
              </div>
            </div>
            <div class="acc-stats-grid">
              <div class="acc-stat-tile">
                <div class="acc-stat-k">24h / 总请求</div>
                <div class="acc-stat-v mono">${rec.requests || 0} / ${a.total_requests || 0}</div>
              </div>
              <div class="acc-stat-tile">
                <div class="acc-stat-k">Cache 命中</div>
                <div class="acc-stat-v mono">${a.cache_hit_rate_total || 0}%</div>
              </div>
              <div class="acc-stat-tile">
                <div class="acc-stat-k">平均延迟</div>
                <div class="acc-stat-v mono">${lat ? `${lat}ms` : "-"}</div>
              </div>
              <div class="acc-stat-tile">
                <div class="acc-stat-k">可用模型</div>
                <div class="acc-stat-v mono">${a.models_count || 0} 模</div>
              </div>
            </div>
          </article>`;
        })
        .join("");
    }

    // Key creation quota hint
    const maxK = g.max_api_keys || 3;
    const reached = keys.length >= maxK;
    $("shareKeyQuotaHint").textContent = `已创建 ${keys.length} / 上限 ${maxK} 个个人 API Key；路由、Fast 与限流规则自动继承管理员锁定配置。`;
    $("btnShareCreateKey").disabled = reached;
    $("btnShareCreateKey").textContent = reached ? `已达 Key 数量上限 (${maxK})` : "+ 生成我的 API Key";

    renderKeys(keys);
    renderSnippets(d.models || [], lp);
  }

  function renderKeys(keys) {
    const tbody = $("shareKeysTbody");
    if (!keys.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="pool-empty">暂未创建个人 API Key，可在左侧自助生成。</td></tr>`;
      return;
    }
    tbody.innerHTML = keys
      .map((k) => {
        const aliasEntries = Object.entries(k.model_aliases || {});
        const aliasText = aliasEntries.length ? aliasEntries.map(([a, b]) => `${a}→${b}`).join(", ") : "-";
        return `<tr>
          <td>
            <div style="font-weight:600">${esc(k.name)}</div>
            <div class="muted mono" style="font-size:11.5px">${esc(k.key_prefix)}</div>
          </td>
          <td>${k.enabled ? `<span class="pool-badge pool-badge-ready">启用</span>` : `<span class="pool-badge pool-badge-disabled">停用</span>`}</td>
          <td class="mono">${k.sticky_ttl_seconds}s</td>
          <td class="mono" style="font-size:11.5px;max-width:210px;word-break:break-all">${esc(aliasText)}</td>
          <td class="mono" style="font-size:12px">
            <div>${k.total_requests} 次 · ${fmtUsd(k.total_cost_usd || 0, 3)}</div>
            <div class="muted">${fmtNum(k.total_input_tokens)}in (${k.cache_hit_rate || 0}%C) / ${fmtNum(k.total_output_tokens)}out</div>
          </td>
          <td class="mono muted" style="font-size:12px">${fmtTime(k.last_used_at)}</td>
          <td class="text-right">
            <div class="pool-row-actions">
              <button type="button" class="btn btn-xs btn-ghost" data-skey-act="edit" data-id="${k.id}">编辑</button>
              <button type="button" class="btn btn-xs btn-secondary" data-skey-act="toggle" data-id="${k.id}" data-enabled="${k.enabled ? "1" : "0"}">${k.enabled ? "停用" : "启用"}</button>
              <button type="button" class="btn btn-xs btn-danger" data-skey-act="delete" data-id="${k.id}">删除</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  function renderLogs() {
    const tbody = $("shareLogsTbody");
    if (!state.logs.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="pool-empty">暂无调用记录</td></tr>`;
      return;
    }
    tbody.innerHTML = state.logs
      .map((l) => {
        const ok = l.status_code >= 200 && l.status_code < 300;
        const fastBadge = l.service_tier === "priority" ? ` <span class="pool-badge pool-badge-fast">⚡Fast</span>` : "";
        const ttftTxt = l.ttft_ms ? `${l.ttft_ms}ms / ` : "";
        return `<tr>
          <td class="mono" style="font-size:12px">${fmtTime(l.created_at)}</td>
          <td>${esc(l.api_key_name)}</td>
          <td>${esc(l.pool_label)}</td>
          <td class="mono" style="font-size:12px">${esc(l.endpoint)} · ${esc(l.requested_model || "-")}${fastBadge}</td>
          <td><span class="pool-badge ${ok ? "pool-badge-ready" : "pool-badge-failed"}">${l.status_code}</span></td>
          <td class="mono">${ttftTxt}${l.latency_ms}ms</td>
          <td class="mono" style="font-size:12px">${l.input_tokens} / <span class="text-cyan">${l.cached_tokens || 0}</span> / ${l.output_tokens}</td>
          <td class="mono" style="font-size:12px">${fmtUsd(l.est_cost_usd || 0, 4)}</td>
        </tr>`;
      })
      .join("");
  }

  async function loadAll() {
    const [me, logs] = await Promise.all([api("/api/share/me"), api("/api/share/logs?limit=60")]);
    state.data = me;
    state.logs = logs || [];
    showPortal();
    renderOverviewAndAccounts();
    renderLogs();
  }

  async function loginWithToken(rawToken) {
    const res = await fetch("/api/share/auth", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: rawToken.trim() }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.detail || "分发令牌无效");
    }
    return data;
  }

  function openEditKeyModal(keyId) {
    const keys = (state.data && state.data.keys) || [];
    const k = keys.find((x) => x.id === Number(keyId));
    if (!k) return;
    $("shareEditKeyId").value = String(k.id);
    $("shareEditKeyTitle").textContent = `编辑个人 Key (${k.key_prefix})`;
    $("shareEditKeyName").value = k.name || "";
    $("shareEditKeyEnabled").checked = Boolean(k.enabled);
    const aliases = k.model_aliases && Object.keys(k.model_aliases).length ? JSON.stringify(k.model_aliases, null, 2) : "";
    $("shareEditKeyAliases").value = aliases;
    $("shareEditKeyModal").classList.remove("hidden");
  }

  function bindEvents() {
    $("shareLoginForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      $("shareLoginError").classList.add("hidden");
      const raw = $("shareTokenInput").value.trim();
      if (!raw) return;
      try {
        await loginWithToken(raw);
        $("shareTokenInput").value = "";
        await loadAll();
      } catch (e) {
        $("shareLoginError").textContent = e.message;
        $("shareLoginError").classList.remove("hidden");
      }
    });

    $("btnShareCopyBaseUrl").addEventListener("click", () => copyText(`${window.location.origin}/v1`, "网关 Base URL"));
    $("btnShareRefresh").addEventListener("click", () => loadAll().then(() => toast("已刷新")).catch((e) => toast(e.message, "err")));
    $("btnShareRefreshLogs").addEventListener("click", async () => {
      try {
        state.logs = await api("/api/share/logs?limit=60");
        renderLogs();
        toast("日志已刷新");
      } catch (e) {
        toast(e.message, "err");
      }
    });

    $("btnShareLogout").addEventListener("click", async () => {
      try {
        await fetch("/api/share/logout", { method: "POST", credentials: "same-origin" });
      } catch {}
      showGate();
    });

    $("btnShareCopyNewKey").addEventListener("click", () => copyText($("shareNewKeyPlaintext").textContent, "个人 API Key"));

    document.querySelectorAll(".pool-snip-tab[data-share-snip]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.shareSnip;
        document.querySelectorAll(".pool-snip-tab[data-share-snip]").forEach((b) => b.classList.toggle("active", b === btn));
        ["chat", "responses", "anthropic", "python"].forEach((k) => {
          const pane = $(`shareSnipPane-${k}`);
          if (pane) pane.classList.toggle("hidden", k !== target);
        });
      });
    });

    document.querySelectorAll("button[data-share-copy]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const el = $(btn.dataset.shareCopy);
        if (el) copyText(el.textContent, "接入代码");
      });
    });

    $("shareCreateKeyForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      let aliases = {};
      const rawA = $("shareKeyAliasesInput").value.trim();
      if (rawA) {
        try {
          aliases = JSON.parse(rawA);
        } catch {
          toast("模型别名必须是合法的 JSON 对象", "err");
          return;
        }
      }
      try {
        const res = await api("/api/share/keys", {
          method: "POST",
          body: JSON.stringify({
            name: $("shareKeyNameInput").value.trim(),
            sticky_ttl_seconds: Number($("shareKeyStickyInput").value || 600),
            model_aliases: aliases,
          }),
        });
        $("shareNewKeyPlaintext").textContent = res.api_key;
        $("shareNewKeyBanner").classList.remove("hidden");
        $("shareKeyNameInput").value = "";
        toast("个人 API Key 已生成 ✅");
        await loadAll();
      } catch (e) {
        toast(e.message, "err");
      }
    });

    $("shareKeysTbody").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-skey-act]");
      if (!btn) return;
      const act = btn.dataset.skeyAct;
      const id = Number(btn.dataset.id);
      if (act === "edit") {
        openEditKeyModal(id);
        return;
      }
      try {
        if (act === "toggle") {
          const cur = btn.dataset.enabled === "1";
          await api(`/api/share/keys/${id}`, { method: "PATCH", body: JSON.stringify({ enabled: !cur }) });
          toast(cur ? "已停用 Key" : "已启用 Key");
        } else if (act === "delete") {
          if (!confirm("确定删除此个人 API Key？")) return;
          await api(`/api/share/keys/${id}`, { method: "DELETE" });
          toast("已删除个人 API Key");
        }
        await loadAll();
      } catch (e) {
        toast(e.message, "err");
      }
    });

    const closeEdit = () => $("shareEditKeyModal").classList.add("hidden");
    $("btnCloseShareEditKey").addEventListener("click", closeEdit);
    $("btnCancelShareEditKey").addEventListener("click", closeEdit);
    $("shareEditKeyForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const id = Number($("shareEditKeyId").value);
      let aliases = {};
      const rawA = $("shareEditKeyAliases").value.trim();
      if (rawA) {
        try {
          aliases = JSON.parse(rawA);
        } catch {
          toast("模型别名必须是合法 JSON 对象", "err");
          return;
        }
      }
      try {
        await api(`/api/share/keys/${id}`, {
          method: "PATCH",
          body: JSON.stringify({
            name: $("shareEditKeyName").value.trim(),
            enabled: $("shareEditKeyEnabled").checked,
            model_aliases: aliases,
          }),
        });
        closeEdit();
        toast("个人 API Key 已更新");
        await loadAll();
      } catch (e) {
        toast(e.message, "err");
      }
    });
  }

  async function init() {
    bindEvents();
    const params = new URLSearchParams(window.location.search);
    const urlToken = (params.get("token") || "").trim();
    if (urlToken) {
      try {
        window.history.replaceState({}, "", "/share");
        await loginWithToken(urlToken);
        await loadAll();
        return;
      } catch (e) {
        showGate(e.message || "链接中的分发令牌无效");
        return;
      }
    }
    try {
      await loadAll();
    } catch {
      // showGate already triggered on 401/403
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
