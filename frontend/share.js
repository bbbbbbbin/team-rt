(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    data: null,
    logs: [],
    pgAbortController: null,
    pgLastSvg: "",
    pgLastHtml: "",
    pgLastRenderKey: "",
  };

  const PELICAN_PROMPT =
    'Generate an SVG of a pelican riding a bicycle. Output clean, complete, valid <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 600" width="800" height="600">...</svg> markup (or a self-contained HTML page containing the SVG) with rich detail, proper proportions, and vibrant colors.';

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

  function switchShareTab(tabName) {
    document.querySelectorAll("#shareTabs .pool-tab").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.shareTab === tabName);
    });
    document.querySelectorAll(".pool-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `shareTab-${tabName}`);
    });
    if (tabName === "logs") {
      api("/api/share/logs?limit=60")
        .then((rows) => {
          state.logs = rows || [];
          renderLogs();
        })
        .catch(() => {});
    }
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

  function extractPreviewBundle(text) {
    const raw = String(text || "");
    const svgMatch = raw.match(/<svg[\s\S]*?<\/svg>/i);
    let svg = svgMatch ? svgMatch[0] : "";
    if (svg && !/xmlns\s*=/i.test(svg)) {
      svg = svg.replace(/<svg/i, '<svg xmlns="http://www.w3.org/2000/svg"');
    }
    let htmlDoc = "";
    const htmlDocMatch = raw.match(/(?:<!doctype\s+html[^>]*>\s*)?<html[\s\S]*?<\/html>/i);
    if (htmlDocMatch) {
      htmlDoc = htmlDocMatch[0];
    } else {
      const fencedHtml = raw.match(/```html\s*([\s\S]*?)```/i);
      if (fencedHtml && fencedHtml[1] && /<(?:svg|canvas|div|body|style|html)/i.test(fencedHtml[1])) {
        const inner = fencedHtml[1].trim();
        htmlDoc = /<html[\s>]/i.test(inner)
          ? inner
          : `<!doctype html><html><head><meta charset="utf-8"><style>html,body{margin:0;width:100%;height:100%;display:flex;align-items:center;justify-content:center;background:transparent;}svg{max-width:100%;max-height:100%;height:auto;}</style></head><body>${inner}</body></html>`;
      }
    }
    if (!htmlDoc && svg) {
      htmlDoc = `<!doctype html><html><head><meta charset="utf-8"><style>html,body{margin:0;width:100%;height:100%;display:flex;align-items:center;justify-content:center;overflow:hidden;background:transparent;}svg{max-width:100%;max-height:100%;width:auto;height:auto;display:block;}</style></head><body>${svg}</body></html>`;
    }
    return { svg, htmlDoc, kind: htmlDocMatch ? "HTML" : svg ? "SVG" : htmlDoc ? "HTML" : "" };
  }

  function updateShareSvgPreview(text) {
    const wrap = $("shPgSvgWrap");
    const frame = $("shPgSvgFrame");
    if (!wrap || !frame) return;
    const bundle = extractPreviewBundle(text);
    if (!bundle.htmlDoc) {
      wrap.classList.add("hidden");
      state.pgLastSvg = "";
      state.pgLastHtml = "";
      state.pgLastRenderKey = "";
      frame.srcdoc = "";
      return;
    }
    const key = `${bundle.kind}:${bundle.htmlDoc.length}:${bundle.htmlDoc.slice(-64)}`;
    if (key === state.pgLastRenderKey) return;
    state.pgLastRenderKey = key;
    state.pgLastSvg = bundle.svg;
    state.pgLastHtml = bundle.htmlDoc;
    $("shPgSvgTitle").textContent = `🦩 ${bundle.kind || "SVG / HTML"} 实时渲染预览`;
    $("btnShPgSvgDownload").classList.toggle("hidden", !bundle.svg);
    frame.srcdoc = bundle.htmlDoc;
    wrap.classList.remove("hidden");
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
    const models = d.models || [];

    $("shareGrantTitle").textContent = g.name || "专属 SIWC 号池";
    $("shareTabAccBadge").textContent = String(accs.length);
    $("shareTabKeysBadge").textContent = String(keys.length);

    const readyCnt = accs.filter((a) => a.status === "ready").length;
    $("shareKpiReady").textContent = `${readyCnt} / ${accs.length}`;
    $("shareKpiReadySub").textContent = `可用模型 ${models.length} 个 · 健康度 ${h.score ?? "--"}`;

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
    $("shareGrantNotesText").textContent = g.notes ? `· ${g.notes}` : "";
    const tierLabel = { auto: "自动(-fast)", priority: "⚡强制Fast", default: "禁Fast" };
    const pills = [
      `策略: ${lp.strategy || "quota_aware"}`,
      `Fast: ${tierLabel[lp.service_tier] || lp.service_tier || "auto"}`,
      lp.rpm_limit ? `RPM ${lp.rpm_limit}` : "RPM不限",
      lp.tpm_limit ? `TPM ${fmtNum(lp.tpm_limit)}` : "",
      lp.daily_token_limit ? `日限 ${fmtNum(lp.daily_token_limit)}` : "",
      lp.total_token_limit ? `总限 ${fmtNum(lp.total_token_limit)}` : "",
      (lp.allowed_models || []).length ? `白名单: ${lp.allowed_models.join(",")}` : "全模型",
    ].filter(Boolean);
    $("shareLockedPills").innerHTML = pills.map((p) => `<span class="grant-policy-pill">${esc(p)}</span>`).join("");

    // Playground model <select>, account selector & Fast lock state
    populateShareModelSelect(models);
    const accSel = $("shPgAccountSelect");
    const curAcc = accSel.value;
    accSel.innerHTML =
      `<option value="">自动路由（按管理员锁定策略）</option>` +
      accs.map((a) => `<option value="${a.id}">#${a.id} ${esc(a.label)} [${esc(a.status)}]</option>`).join("");
    accSel.value = curAcc;

    const fastBox = $("shPgFastCheck");
    const fastLbl = $("shPgFastLabel");
    if (lp.service_tier === "default") {
      fastBox.checked = false;
      fastBox.disabled = true;
      fastLbl.textContent = "⚡ Fast 模式（管理员已锁定关闭）";
    } else if (lp.service_tier === "priority") {
      fastBox.checked = true;
      fastBox.disabled = true;
      fastLbl.textContent = "⚡ Fast 模式（管理员已默认强制开启）";
    } else {
      fastBox.disabled = false;
      fastLbl.textContent = "⚡ Fast 模式 (priority)";
    }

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
                <span>${icon} ${esc(est.summary_text || "等待调用统计")}</span>
                <span class="mono">${esc(savedPart)}</span>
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
    $("shareKeyQuotaHint").textContent = `已建 ${keys.length} / 上限 ${maxK} 个个人 API Key；路由、Fast 权限与限流参数自动继承管理员锁定配置。`;
    $("btnShareOpenCreateKey").disabled = reached;
    $("btnShareOpenCreateKey").textContent = reached ? `已达 Key 上限 (${maxK})` : "+ 生成我的 API Key";

    renderKeys(keys);
    renderSnippets(models, lp);
  }

  function renderKeys(keys) {
    const tbody = $("shareKeysTbody");
    if (!keys.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="pool-empty">暂未创建个人 API Key，点击右上角「+ 生成我的 API Key」即可自助生成。</td></tr>`;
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

  function fmtDurationMs(ms) {
    const n = Number(ms || 0);
    if (n >= 1000) return `${(n / 1000).toFixed(2)}s`;
    return `${n}ms`;
  }

  function renderShareLogTimingCell(l) {
    const ttftPart = l.ttft_ms != null ? `TTFT ${fmtDurationMs(l.ttft_ms)} · ` : "";
    const topLine = `<div>${ttftPart}总 ${fmtDurationMs(l.latency_ms)}</div>`;
    const tps = l.tokens_per_sec;
    let speedLine = "";
    if (l.stream) {
      if (tps != null && tps > 0) {
        const cls = tps >= 60 ? "fast" : tps >= 25 ? "mid" : "slow";
        speedLine = `<div class="log-speed-row"><span class="speed-pill ${cls}" title="流式生成速度（扣除首字延迟 TTFT 后）">⚡ ${tps} tok/s</span><span class="stream-tag">SSE</span></div>`;
      } else {
        speedLine = `<div class="log-speed-row"><span class="stream-tag">SSE</span><span class="muted" style="font-size:11px">-</span></div>`;
      }
    } else {
      speedLine = `<div class="muted" style="font-size:11px">非流式${tps != null && tps > 0 ? ` · ${tps} tok/s` : ""}</div>`;
    }
    return `${topLine}${speedLine}`;
  }

  function fmtCtx(n) {
    if (!n) return "";
    const k = Math.round(Number(n) / 1000);
    return k >= 1000 ? `${(k / 1000).toFixed(1)}M` : `${k}K`;
  }

  function sortShareModelsNewestFirst(models) {
    const score = (m) => {
      const id = String(m.id || "").toLowerCase();
      const ver = id.match(/(\d+(?:\.\d+)?)/);
      const vNum = ver ? parseFloat(ver[1]) : 0;
      const visBoost = m.visibility === "list" ? 1000 : 0;
      const fastPenalty = m.is_fast ? -100 : 0;
      return visBoost + fastPenalty + vNum * 10;
    };
    return [...models].sort((a, b) => {
      const diff = score(b) - score(a);
      if (Math.abs(diff) > 0.001) return diff;
      return String(a.id || "").localeCompare(String(b.id || ""));
    });
  }

  function getSelectedShareModel() {
    return ($("shPgModelInput").value || "").trim();
  }

  function updateShareModelTriggerUI() {
    const val = getSelectedShareModel();
    const m = (state.shModels || []).find((x) => x.id === val);
    $("shPgModelTriggerVal").textContent = val || "选择或输入允许的模型...";
    const badges = [];
    if ((m && m.is_fast) || val.toLowerCase().endsWith("-fast")) {
      badges.push(`<span class="mp-pill mp-pill-fast">⚡ Fast</span>`);
    }
    if (m && m.context_window) {
      badges.push(`<span class="mp-pill mp-pill-ctx mono">${esc(fmtCtx(m.context_window))}</span>`);
    }
    $("shPgModelTriggerBadges").innerHTML = badges.join("");
  }

  function setSelectedShareModel(modelId, syncFast = false) {
    const target = (modelId || "").trim();
    $("shPgModelInput").value = target;
    updateShareModelTriggerUI();
    if (syncFast && target && !$("shPgFastCheck").disabled) {
      const m = (state.shModels || []).find((x) => x.id === target);
      $("shPgFastCheck").checked = Boolean((m && m.is_fast) || target.toLowerCase().endsWith("-fast"));
    }
  }

  function closeShareModelPicker() {
    $("shPgModelPicker").classList.remove("open");
    $("shPgModelMenu").classList.add("hidden");
    $("shPgModelTrigger").setAttribute("aria-expanded", "false");
  }

  function openShareModelPicker() {
    $("shPgModelPicker").classList.add("open");
    $("shPgModelMenu").classList.remove("hidden");
    $("shPgModelTrigger").setAttribute("aria-expanded", "true");
    $("shPgModelSearch").value = "";
    renderShareModelPickerList();
    setTimeout(() => $("shPgModelSearch").focus(), 20);
  }

  function renderShareModelPickerList() {
    const host = $("shPgModelListBox");
    if (!host) return;
    const all = state.shModels || [];
    const curVal = getSelectedShareModel();
    const filter = state.shModelFilter || "all";
    const kw = ($("shPgModelSearch").value || "").trim();
    const kwL = kw.toLowerCase();

    const filtered = all.filter((m) => {
      if (filter === "std" && m.is_fast) return false;
      if (filter === "fast" && !m.is_fast) return false;
      if (kwL) {
        const hay = `${m.id} ${m.display_name || ""}`.toLowerCase();
        if (!hay.includes(kwL)) return false;
      }
      return true;
    });

    const mkItem = (m) => {
      const active = m.id === curVal;
      const pills = [];
      if (m.is_fast) pills.push(`<span class="mp-pill mp-pill-fast">⚡ Fast</span>`);
      if (m.visibility !== "list") pills.push(`<span class="mp-pill mp-pill-hide">隐藏</span>`);
      if (m.context_window) pills.push(`<span class="mp-pill mp-pill-ctx mono">${esc(fmtCtx(m.context_window))}</span>`);
      if (active) pills.push(`<span class="mp-check">✓</span>`);
      return `<button type="button" class="mp-item ${active ? "active" : ""}" data-sh-mp-pick="${esc(m.id)}" role="option" aria-selected="${active ? "true" : "false"}">
        <span class="mp-item-slug mono">${esc(m.id)}</span>
        <span class="mp-item-meta">${pills.join("")}</span>
      </button>`;
    };

    const htmlParts = [];
    if (filter === "all" && !kwL) {
      const std = filtered.filter((m) => !m.is_fast);
      const fast = filtered.filter((m) => m.is_fast);
      if (std.length) {
        htmlParts.push(`<div class="mp-group-label">标准模型 (${std.length})</div>`);
        htmlParts.push(std.map(mkItem).join(""));
      }
      if (fast.length) {
        htmlParts.push(`<div class="mp-group-label">⚡ Fast 加速模型 (${fast.length})</div>`);
        htmlParts.push(fast.map(mkItem).join(""));
      }
    } else if (filtered.length) {
      htmlParts.push(filtered.map(mkItem).join(""));
    }

    if (kw && !all.some((m) => m.id.toLowerCase() === kwL)) {
      htmlParts.push(`<button type="button" class="mp-item mp-custom-item" data-sh-mp-pick="${esc(kw)}">
        <span class="mp-item-slug mono">+ 使用自定义模型：${esc(kw)}</span>
        <span class="mp-item-meta"><span class="mp-pill mp-pill-ctx">Enter</span></span>
      </button>`);
    }

    host.innerHTML = htmlParts.length ? htmlParts.join("") : `<div class="mp-empty">暂无匹配模型，可直接输入允许的模型 ID</div>`;
  }

  function populateShareModelSelect(models) {
    state.shModels = sortShareModelsNewestFirst(models || []);
    const cur = getSelectedShareModel();
    if (!cur && state.shModels.length) {
      const firstStd = state.shModels.find((m) => m.visibility === "list" && !m.is_fast) || state.shModels[0];
      if (firstStd) $("shPgModelInput").value = firstStd.id;
    }
    updateShareModelTriggerUI();
    if (!$("shPgModelMenu").classList.contains("hidden")) {
      renderShareModelPickerList();
    }
  }

  function renderLogs() {
    $("shareTabLogsBadge").textContent = String(state.logs.length);
    const tbody = $("shareLogsTbody");
    if (!state.logs.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="pool-empty">暂无调用记录</td></tr>`;
      return;
    }
    tbody.innerHTML = state.logs
      .map((l) => {
        const ok = l.status_code >= 200 && l.status_code < 300;
        const fastBadge = l.service_tier === "priority" ? ` <span class="pool-badge pool-badge-fast">⚡Fast</span>` : "";
        return `<tr>
          <td class="mono" style="font-size:12px">${fmtTime(l.created_at)}</td>
          <td>${esc(l.api_key_name)}</td>
          <td>${esc(l.pool_label)}</td>
          <td class="mono" style="font-size:12px">${esc(l.endpoint)} · ${esc(l.requested_model || "-")}${fastBadge}</td>
          <td><span class="pool-badge ${ok ? "pool-badge-ready" : "pool-badge-failed"}">${l.status_code}</span></td>
          <td class="mono log-timing-cell" style="font-size:12px">${renderShareLogTimingCell(l)}</td>
          <td class="mono" style="font-size:12px">${l.input_tokens} / <span class="text-cyan">${l.cached_tokens || 0}</span> / ${l.output_tokens}</td>
          <td class="mono" style="font-size:12px">${fmtUsd(l.est_cost_usd || 0, 4)}</td>
        </tr>`;
      })
      .join("");
  }

  async function runSharePlayground() {
    const model = getSelectedShareModel();
    const prompt = $("shPgPromptInput").value.trim();
    if (!model || !prompt) {
      toast("请选择或输入模型与提示词", "err");
      return;
    }
    const bodyObj = {
      model,
      prompt,
      system_prompt: $("shPgSystemInput").value.trim() || null,
      reasoning_effort: $("shPgEffortSelect").value || null,
      pool_account_id: $("shPgAccountSelect").value ? Number($("shPgAccountSelect").value) : null,
      fast_mode: $("shPgFastCheck").checked,
    };

    const btn = $("btnShPgRun");
    const stopBtn = $("btnShPgStop");
    const outBox = $("shPgOutputBox");
    const rDetails = $("shPgReasoningDetails");
    const rBox = $("shPgReasoningBox");

    const ac = new AbortController();
    state.pgAbortController = ac;
    btn.disabled = true;
    btn.textContent = "生成中...";
    stopBtn.classList.remove("hidden");
    outBox.textContent = "";
    rDetails.classList.add("hidden");
    rBox.textContent = "";
    updateShareSvgPreview("");
    $("shPgMetaLine").textContent = "正在连接专属号池流式通道...";

    try {
      const res = await fetch("/api/share/playground/stream", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj),
        signal: ac.signal,
      });
      if (res.status === 401 || res.status === 403) {
        const j = await res.json().catch(() => ({}));
        throw new Error(j.detail || `HTTP ${res.status}`);
      }
      if (!res.ok) {
        const t = await res.text();
        let detail = t;
        try {
          detail = JSON.parse(t).detail || t;
        } catch {}
        throw new Error(detail || `HTTP ${res.status}`);
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buf = "";
      let curEvent = "message";
      const streamT0 = performance.now();
      let firstTokMs = null;
      let streamChars = 0;
      let lastSpeedUiTs = 0;
      let metaPrefix = `模型 ${model}`;

      const tickLiveSpeed = (force = false) => {
        const nowTs = performance.now();
        if (!force && nowTs - lastSpeedUiTs < 180) return;
        lastSpeedUiTs = nowTs;
        const elapsedSec = (nowTs - streamT0) / 1000;
        const decodeSec = Math.max(0.1, (nowTs - streamT0 - (firstTokMs || 0)) / 1000);
        const estTps = (streamChars / 3.5 / decodeSec).toFixed(1);
        const ttftTxt = firstTokMs != null ? `TTFT ${fmtDurationMs(firstTokMs)} · ` : "";
        $("shPgMetaLine").textContent = `${metaPrefix} | ${ttftTxt}${elapsedSec.toFixed(1)}s · 实时 ~${estTps} tok/s`;
      };

      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() || "";
        for (const rawLine of lines) {
          const line = rawLine.replace(/\r$/, "");
          if (!line) {
            curEvent = "message";
            continue;
          }
          if (line.startsWith("event:")) {
            curEvent = line.slice(6).trim();
            continue;
          }
          if (!line.startsWith("data:")) continue;
          const payloadStr = line.slice(5).trim();
          if (!payloadStr) continue;
          let ev = null;
          try {
            ev = JSON.parse(payloadStr);
          } catch {
            continue;
          }
          if (curEvent === "meta") {
            const tierStr = ev.service_tier === "priority" ? "⚡Fast" : "Standard";
            metaPrefix = `命中: #${ev.pool_account_id} ${ev.pool_label} | ${ev.model} (${tierStr})`;
            $("shPgMetaLine").textContent = `${metaPrefix} | 等待首字响应...`;
          } else if (curEvent === "delta") {
            const chunk = ev.text || "";
            if (chunk) {
              const isFirst = firstTokMs === null;
              if (isFirst) firstTokMs = Math.round(performance.now() - streamT0);
              streamChars += chunk.length;
              outBox.textContent += chunk;
              outBox.scrollTop = outBox.scrollHeight;
              tickLiveSpeed(isFirst);
              if (outBox.textContent.includes("</svg>") || outBox.textContent.includes("</html>")) {
                updateShareSvgPreview(outBox.textContent);
              }
            }
          } else if (curEvent === "reasoning") {
            const chunk = ev.text || "";
            if (chunk) {
              const isFirst = firstTokMs === null;
              if (isFirst) firstTokMs = Math.round(performance.now() - streamT0);
              streamChars += chunk.length;
              rDetails.classList.remove("hidden");
              rBox.textContent += chunk;
              tickLiveSpeed(isFirst);
            }
          } else if (curEvent === "done") {
            const tierStr = ev.service_tier === "priority" ? "⚡Fast" : "Standard";
            const ttftStr = ev.ttft_ms ? `TTFT ${fmtDurationMs(ev.ttft_ms)} · ` : "";
            const tpsStr = ev.tokens_per_sec ? ` · ⚡ ${ev.tokens_per_sec} tok/s` : "";
            $("shPgMetaLine").textContent = `命中: #${ev.pool_account_id} ${ev.pool_label} | ${tierStr} | ${ttftStr}总 ${fmtDurationMs(ev.latency_ms)}${tpsStr} | ${ev.input_tokens}/${ev.output_tokens} tok`;
            updateShareSvgPreview(outBox.textContent);
          } else if (curEvent === "error") {
            $("shPgMetaLine").textContent = `错误: [${ev.code}] ${ev.message}`;
            toast(ev.message || "调用失败", "err");
          }
        }
      }
      if (!outBox.textContent) outBox.textContent = "(流结束，无文本内容)";
      await loadAll();
    } catch (e) {
      if (e.name === "AbortError") {
        $("shPgMetaLine").textContent = "已手动停止流式输出";
      } else {
        $("shPgMetaLine").textContent = `失败: ${e.message}`;
        outBox.textContent = e.message;
        toast(e.message, "err");
      }
    } finally {
      state.pgAbortController = null;
      stopBtn.classList.add("hidden");
      btn.disabled = false;
      btn.textContent = "▶ 发送测试请求";
    }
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

  function openShareKeyModal(keyId = null) {
    const isEdit = keyId !== null && keyId !== undefined && keyId !== "";
    const keys = (state.data && state.data.keys) || [];
    const k = isEdit ? keys.find((x) => x.id === Number(keyId)) : null;
    if (isEdit && !k) return;

    $("shareKeyModalId").value = k ? String(k.id) : "";
    $("shareKeyModalTitle").textContent = k ? `编辑个人 Key (${k.key_prefix})` : "生成个人 API Key";
    $("btnSubmitShareKeyModal").textContent = k ? "保存修改" : "+ 生成我的 API Key";
    $("shareKeyStickyField").classList.toggle("hidden", Boolean(k));
    $("shareKeyEnabledRow").classList.toggle("hidden", !k);

    $("shareKeyNameInput").value = k ? k.name || "" : "";
    $("shareKeyStickyInput").value = String(k ? k.sticky_ttl_seconds ?? 600 : 600);
    $("shareKeyEnabledCheck").checked = k ? Boolean(k.enabled) : true;
    const aliases = k && k.model_aliases && Object.keys(k.model_aliases).length ? JSON.stringify(k.model_aliases, null, 2) : "";
    $("shareKeyAliasesInput").value = aliases;

    $("shareKeyModal").classList.remove("hidden");
    setTimeout(() => $("shareKeyNameInput").focus(), 40);
  }

  function bindEvents() {
    // Primary Tabs
    $("shareTabs").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-share-tab]");
      if (!btn) return;
      switchShareTab(btn.dataset.shareTab);
    });

    $("btnShareJumpPelican").addEventListener("click", () => {
      switchShareTab("playground");
      $("shPgSystemInput").value = "You are an expert SVG & HTML illustrator. Return clean, complete, valid standalone SVG or HTML code.";
      $("shPgPromptInput").value = PELICAN_PROMPT;
      toast("已切换到测试台并填入鹈鹕测试提示词，确认模型后点击「▶ 发送测试请求」");
    });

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

    // Keys & Snippets Modals
    $("btnShareCopyNewKey").addEventListener("click", () => copyText($("shareNewKeyPlaintext").textContent, "个人 API Key"));
    $("btnShareDismissKeyBanner").addEventListener("click", () => $("shareNewKeyBanner").classList.add("hidden"));
    $("btnShareOpenCreateKey").addEventListener("click", () => openShareKeyModal(null));

    const openSnip = () => $("shareSnippetsModal").classList.remove("hidden");
    const closeSnip = () => $("shareSnippetsModal").classList.add("hidden");
    $("btnShareOpenSnippets").addEventListener("click", openSnip);
    $("btnShareSnipFromBanner").addEventListener("click", openSnip);
    $("btnCloseShareSnippets").addEventListener("click", closeSnip);
    $("btnCloseShareSnippetsFooter").addEventListener("click", closeSnip);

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

    const closeKeyModal = () => $("shareKeyModal").classList.add("hidden");
    $("btnCloseShareKeyModal").addEventListener("click", closeKeyModal);
    $("btnCancelShareKeyModal").addEventListener("click", closeKeyModal);
    $("shareKeyModalForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const editId = $("shareKeyModalId").value.trim();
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
        if (editId) {
          await api(`/api/share/keys/${Number(editId)}`, {
            method: "PATCH",
            body: JSON.stringify({
              name: $("shareKeyNameInput").value.trim(),
              enabled: $("shareKeyEnabledCheck").checked,
              model_aliases: aliases,
            }),
          });
          closeKeyModal();
          toast("个人 API Key 已更新 ✅");
        } else {
          const res = await api("/api/share/keys", {
            method: "POST",
            body: JSON.stringify({
              name: $("shareKeyNameInput").value.trim(),
              sticky_ttl_seconds: Number($("shareKeyStickyInput").value || 600),
              model_aliases: aliases,
            }),
          });
          closeKeyModal();
          $("shareNewKeyPlaintext").textContent = res.api_key;
          $("shareNewKeyBanner").classList.remove("hidden");
          toast("个人 API Key 已生成 ✅");
        }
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
        openShareKeyModal(id);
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

    // Personal Playground & Pelican SVG / HTML Benchmark (manual trigger — never auto-sends!)
    $("btnShPgPelican").addEventListener("click", () => {
      $("shPgSystemInput").value = "You are an expert SVG & HTML illustrator. Return clean, complete, valid standalone SVG or HTML code.";
      $("shPgPromptInput").value = PELICAN_PROMPT;
      toast("已填入「🦩 鹈鹕骑车测试」提示词，确认模型后点击「▶ 发送测试请求」");
    });

    $("btnShPgPing").addEventListener("click", () => {
      $("shPgSystemInput").value = "";
      $("shPgPromptInput").value = "Reply with OK and briefly state your model capabilities in one sentence.";
      toast("已填入快速连通提示词，点击「▶ 发送测试请求」运行");
    });

    $("btnShPgCode").addEventListener("click", () => {
      $("shPgSystemInput").value = "";
      $("shPgPromptInput").value = "Write a concise Python LRU cache implementation using OrderedDict with O(1) get and put.";
      toast("已填入代码推理提示词，点击「▶ 发送测试请求」运行");
    });

    $("btnShPgRun").addEventListener("click", () => runSharePlayground());
    $("btnShPgStop").addEventListener("click", () => {
      if (state.pgAbortController) state.pgAbortController.abort();
    });

    $("btnShPgCopy").addEventListener("click", () => {
      const txt = $("shPgOutputBox").textContent || "";
      if (!txt.trim()) return;
      copyText(txt, "测试台输出");
    });

    $("btnShPgSvgBg").addEventListener("click", () => {
      const c = $("shPgSvgCanvas");
      if (!c) return;
      c.classList.toggle("dark");
      c.classList.toggle("light");
    });

    $("btnShPgHtmlOpen").addEventListener("click", () => {
      if (!state.pgLastHtml) return;
      const blob = new Blob([state.pgLastHtml], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      window.open(url, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    });

    // Custom dark searchable Model Picker
    $("shPgModelTrigger").addEventListener("click", (ev) => {
      ev.stopPropagation();
      if ($("shPgModelMenu").classList.contains("hidden")) openShareModelPicker();
      else closeShareModelPicker();
    });
    $("shPgModelSearch").addEventListener("input", () => renderShareModelPickerList());
    $("shPgModelSearch").addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        closeShareModelPicker();
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        const first = $("shPgModelListBox").querySelector("button[data-sh-mp-pick]");
        if (first) {
          setSelectedShareModel(first.dataset.shMpPick, true);
          closeShareModelPicker();
        }
      }
    });
    $("shPgModelTabs").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-mp-filter]");
      if (!btn) return;
      state.shModelFilter = btn.dataset.mpFilter || "all";
      $("shPgModelTabs").querySelectorAll(".mp-tab").forEach((b) => b.classList.toggle("active", b === btn));
      renderShareModelPickerList();
    });
    $("shPgModelListBox").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-sh-mp-pick]");
      if (!btn) return;
      setSelectedShareModel(btn.dataset.shMpPick, true);
      closeShareModelPicker();
    });
    document.addEventListener("click", (ev) => {
      if (!$("shPgModelMenu").classList.contains("hidden") && !$("shPgModelPicker").contains(ev.target)) {
        closeShareModelPicker();
      }
    });

    $("btnShPgHtmlDownload").addEventListener("click", () => {
      if (!state.pgLastHtml) return;
      const blob = new Blob([state.pgLastHtml], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `pelican-${(getSelectedShareModel() || "share").replace(/[^a-zA-Z0-9._-]/g, "_")}.html`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });

    $("btnShPgSvgDownload").addEventListener("click", () => {
      if (!state.pgLastSvg) return;
      const blob = new Blob([state.pgLastSvg], { type: "image/svg+xml;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `pelican-${(getSelectedShareModel() || "share").replace(/[^a-zA-Z0-9._-]/g, "_")}.svg`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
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
