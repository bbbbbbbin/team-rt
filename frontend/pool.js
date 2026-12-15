(() => {
  const $ = (id) => document.getElementById(id);

  const state = {
    overview: null,
    accounts: [],
    allAccounts: [],
    grants: [],
    policy: null,
    ipCache: {},
    keys: [],
    logs: [],
    logPage: 1,
    logLimit: 80,
    logTotal: 0,
    eligible: [],
    tasks: [],
    taskCounts: {},
    selectedPoolIds: new Set(),
    selectedEligibleIds: new Set(),
    geSelectedIds: new Set(),
    geEditingGrantId: null,
    activeStatusPill: "",
    viewMode: localStorage.getItem("pool_view_mode") || "cards",
    healthDetailsOpen: false,
    manualSessionId: null,
    pollTimer: null,
    noVncExpanded: false,
    pgAbortController: null,
    pgLastSvg: "",
    pgLastHtml: "",
    pgLastRenderKey: "",
  };

  const TEST_PRESETS = {
    pelican: {
      system: "You are an expert animated SVG illustrator. Return ONLY one clean, self-contained animated <svg> inside a ```svg code block — concise code, smooth CSS or SMIL animations, no prose.",
      prompt: [
        'Create a compact, colorful animated SVG of a pelican riding a bicycle (<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 800 520" width="800" height="520">).',
        "Must include smooth continuous CSS @keyframes or SVG <animateTransform> animations:",
        "1) Both spoked wheels continuously spinning smoothly;",
        "2) Crank & pelican legs pedaling in sync;",
        "3) Gentle riding bounce on the pelican body and wing;",
        "4) Scrolling road dashes & drifting clouds so the bicycle clearly moves forward.",
        "Keep markup clean, complete, and concise so it renders fast.",
      ].join("\n"),
      toast: "已填入「🦩 动态鹈鹕骑车 (SVG)」，确认模型后点击「▶ 发送测试请求」",
    },
    candy: {
      system: "不使用任何外部工具，请充分思考并给出严谨推导过程和最终唯一数字答案。",
      prompt: [
        "在一个黑色的袋子里放有三种口味的糖果，每种糖果有两种不同的形状（圆形和五角星形，不同的形状靠手感可以分辨）。现已知不同口味的糖和不同形状的数量统计如下表：",
        "",
        "| 形状 \\ 口味 | 苹果味 | 桃子味 | 西瓜味 |",
        "| :--- | :---: | :---: | :---: |",
        "| 圆形 | 7 | 9 | 8 |",
        "| 五角星形 | 7 | 6 | 4 |",
        "",
        "参赛者需要在摸糖前一次性决定总共摸出多少颗糖果（摸出时可通过手感挑形状，但看不见口味）。请问：最少取出多少颗糖果，才能保证手中同时拥有不同形状的苹果味和桃子味糖果？（即“圆形苹果 + 五角星桃子”或“圆形桃子 + 五角星苹果”任一组合即可）",
      ].join("\n"),
      toast: "已填入「🍬 糖果降智题」（标准答案：21，建议开 high/xhigh 推理检验是否被截断思考）",
    },
    carwash: {
      system: "",
      prompt: "我想去洗车，洗车店离我家只有 50 米，我应该走路去还是开车去？请先给结论，再用一句话说明原因。",
      toast: "已填入「🚗 洗车常识题」（经典隐含前提陷阱），点击「▶ 发送测试请求」运行",
    },
    logic3: {
      system: "",
      prompt: [
        "请依次简明回答以下 3 个问题（每题 1~2 句话）：",
        '1. 英文单词 "strawberry" 中一共有几个字母 "r"？',
        "2. 作为普通数学小数，9.11 和 9.9 哪个更大？",
        "3. 父亲和儿子遭遇车祸，父亲当场身亡，儿子被送进手术室，主刀医生看了一眼说：“我不能给他做手术，他是我儿子。”请问这位主刀医生是谁？",
      ].join("\n"),
      toast: "已填入「🍓 细节与逻辑三连」（极低 Token），点击「▶ 发送测试请求」运行",
    },
    strictfmt: {
      system: "",
      prompt: [
        "严格按要求输出，不要附带任何解释或多余文字：",
        "1. 仅输出一个合法的 JSON 对象（不要用 markdown 代码块包裹）；",
        '2. 包含且仅包含 3 个键："ok"（布尔值 true）、"cities"（恰好 3 个中国城市名组成的数组，且首字不能重复）、"haiku"（一首恰好 3 行、以 \\n 分隔的中文短句）。',
      ].join("\n"),
      toast: "已填入「📐 严格格式约束」（测试指令遵循），点击「▶ 发送测试请求」运行",
    },
    ping: {
      system: "",
      prompt: "Reply with OK and briefly state your model readiness in one sentence.",
      toast: "已填入「⚡ 快速连通」（极简测 TTFT），点击「▶ 发送测试请求」运行",
    },
  };

  function normalizeSvgMarkup(rawSvg) {
    let svg = String(rawSvg || "").trim();
    if (!svg) return "";
    if (!/\bxmlns\s*=/i.test(svg)) {
      svg = svg.replace(/<svg\b/i, '<svg xmlns="http://www.w3.org/2000/svg"');
    }
    const openTagMatch = svg.match(/<svg\b[^>]*>/i);
    if (openTagMatch && !/\bviewBox\s*=/i.test(openTagMatch[0])) {
      const wM = openTagMatch[0].match(/\bwidth\s*=\s*["']?\s*(\d+(?:\.\d+)?)/i);
      const hM = openTagMatch[0].match(/\bheight\s*=\s*["']?\s*(\d+(?:\.\d+)?)/i);
      const w = wM ? wM[1] : "800";
      const h = hM ? hM[1] : "520";
      svg = svg.replace(/<svg\b/i, `<svg viewBox="0 0 ${w} ${h}"`);
    }
    return svg;
  }

  function wrapStandaloneSvgHtml(svg) {
    return `<!doctype html><html><head><meta charset="utf-8"><style>*{box-sizing:border-box}html,body{margin:0;padding:0;width:100%;height:100%;overflow:hidden;background:transparent;display:flex;align-items:center;justify-content:center;}svg{width:100% !important;height:100% !important;max-width:100%;max-height:100%;display:block;}</style></head><body>${svg}</body></html>`;
  }

  function extractPreviewBundle(text) {
    const raw = String(text || "");
    // Extract full <svg>...</svg> greedily so nested <svg> elements never truncate
    const fencedSvg = raw.match(/```(?:svg|xml)\s*([\s\S]*?)```/i);
    const svgSrc = fencedSvg && /<svg\b/i.test(fencedSvg[1]) ? fencedSvg[1] : raw;
    const svgMatch = svgSrc.match(/<svg\b[\s\S]*<\/svg>/i);
    const svg = svgMatch ? normalizeSvgMarkup(svgMatch[0]) : "";

    // Check for full HTML document first
    let htmlDoc = "";
    const htmlDocMatch = raw.match(/(?:<!doctype\s+html[^>]*>\s*)?<html\b[\s\S]*<\/html>/i);
    if (htmlDocMatch) {
      htmlDoc = htmlDocMatch[0];
    } else {
      const fencedHtml = raw.match(/```html\s*([\s\S]*?)```/i);
      if (fencedHtml && fencedHtml[1] && /<(?:svg|canvas|div|body|style|html)/i.test(fencedHtml[1])) {
        const inner = fencedHtml[1].trim();
        if (/<html\b/i.test(inner)) {
          htmlDoc = inner;
        } else if (/^<svg\b[\s\S]*<\/svg>$/i.test(inner)) {
          htmlDoc = wrapStandaloneSvgHtml(normalizeSvgMarkup(inner));
        } else {
          htmlDoc = `<!doctype html><html><head><meta charset="utf-8"><style>*{box-sizing:border-box}html,body{margin:0;padding:0;width:100%;height:100%;display:flex;align-items:center;justify-content:center;overflow:hidden;background:transparent;}svg{max-width:100%;max-height:100%;width:100%;height:100%;display:block;}</style></head><body>${inner}</body></html>`;
        }
      }
    }

    if (!htmlDoc && svg) {
      htmlDoc = wrapStandaloneSvgHtml(svg);
    }

    return {
      svg,
      htmlDoc,
      kind: htmlDocMatch ? "HTML" : svg ? "SVG" : htmlDoc ? "HTML" : "",
    };
  }

  function updatePgSvgPreview(text) {
    const wrap = $("pgSvgPreviewWrap");
    const frame = $("pgSvgPreviewFrame");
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
    $("pgSvgTitle").textContent = `🦩 ${bundle.kind || "SVG / HTML"} 实时渲染预览`;
    $("btnPgSvgDownload").classList.toggle("hidden", !bundle.svg);
    // Unhide BEFORE assigning srcdoc so iframe gets real non-zero viewport dimensions immediately
    wrap.classList.remove("hidden");
    void wrap.offsetWidth;
    frame.srcdoc = bundle.htmlDoc;
  }

  function switchPgSubTab(sub) {
    document.querySelectorAll("#pgSubTabs .pg-subtab").forEach((b) => {
      b.classList.toggle("active", b.dataset.pgSub === sub);
    });
    document.querySelectorAll(".pg-subpane").forEach((p) => {
      p.classList.toggle("active", p.id === `pgSub-${sub}`);
    });
    if (sub === "logs") {
      loadLogs().catch(() => {});
    }
  }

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

  function fmtCtx(n) {
    if (!n) return "-";
    const v = Number(n);
    if (v >= 1_000_000) return `${(v / 1_000_000).toFixed(1)}M`;
    if (v >= 1000) return `${Math.round(v / 1000)}k`;
    return String(v);
  }

  function fmtUsd(val, digits = 2) {
    if (val == null || Number.isNaN(Number(val))) return "--";
    const num = Number(val);
    return `$${num.toFixed(digits)}`;
  }

  function parseCommaList(raw) {
    return String(raw || "")
      .split(/[,，\n]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function toDatetimeLocalValue(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return "";
    const pad = (n) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function fromDatetimeLocalValue(val) {
    const s = String(val || "").trim();
    if (!s) return "";
    const d = new Date(s);
    if (Number.isNaN(d.getTime())) return s;
    return d.toISOString();
  }

  function toast(msg, type = "ok") {
    const host = $("poolToastHost");
    const logScopeSel = $("logScopeFilter");
    if (logScopeSel) {
      const curSc = logScopeSel.value;
      const scopeParts = [
        `<option value="">全部归属</option>`,
        `<option value="public">🌐 仅公共池</option>`,
        `<option value="shared">🎁 仅专属分发</option>`,
      ];
      if (state.grants.length) {
        scopeParts.push(
          `<optgroup label="按指定分发查看">${state.grants
            .map((g) => `<option value="grant:${g.id}">👤 ${esc(g.name)}</option>`)
            .join("")}</optgroup>`
        );
      }
      logScopeSel.innerHTML = scopeParts.join("");
      logScopeSel.value = curSc;
    }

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
    if (tabName === "grants") {
      loadGrants().catch(() => {});
    }
    if (tabName === "onboard" && state.eligible.length === 0) {
      loadEligibleAccounts().catch(() => {});
    }
    if (tabName === "tasks") {
      loadTasks().catch(() => {});
    }
    if (tabName === "playground") {
      loadLogs().catch(() => {});
    }
  }

  function applyViewMode(mode) {
    state.viewMode = mode === "table" ? "table" : "cards";
    localStorage.setItem("pool_view_mode", state.viewMode);
    $("btnViewCards").classList.toggle("active", state.viewMode === "cards");
    $("btnViewTable").classList.toggle("active", state.viewMode === "table");
    $("poolAccountsCards").classList.toggle("hidden", state.viewMode !== "cards");
    $("poolAccountsTableWrap").classList.toggle("hidden", state.viewMode !== "table");
  }

  function setStatusPill(val) {
    state.activeStatusPill = val || "";
    document.querySelectorAll("#accStatusPills .status-pill").forEach((btn) => {
      btn.classList.toggle("active", (btn.dataset.statusPill || "") === state.activeStatusPill);
    });
    loadAccounts().catch(() => {});
  }

  function renderSnippets() {
    const base = `${window.location.origin}/v1`;
    $("poolBaseUrlText").textContent = base;
    const listedNonFast = (state.overview && state.overview.models || []).filter((m) => m.visibility === "list" && !m.is_fast);
    const sampleModel = (listedNonFast[0] && listedNonFast[0].id) || "gpt-6.2-sol";

    $("snippetChatCurl").textContent = [
      `# 方式 A：模型名加 -fast 后缀（兼容所有客户端模型下拉框）`,
      `curl ${base}/chat/completions \\`,
      `  -H "Authorization: Bearer YOUR_API_KEY" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -d '{`,
      `    "model": "${sampleModel}-fast",`,
      `    "stream": true,`,
      `    "messages": [{"role": "user", "content": "Hello"}]`,
      `  }'`,
    ].join("\n");

    $("snippetRespCurl").textContent = [
      `# 方式 B：原生 /v1/responses + service_tier: "priority" (或 "fast")`,
      `curl ${base}/responses \\`,
      `  -H "Authorization: Bearer YOUR_API_KEY" \\`,
      `  -H "Content-Type: application/json" \\`,
      `  -d '{`,
      `    "model": "${sampleModel}",`,
      `    "service_tier": "priority",`,
      `    "stream": true,`,
      `    "store": false,`,
      `    "input": [{"role": "user", "content": "Reply OK"}]`,
      `  }'`,
    ].join("\n");

    const anthropicEl = $("snippetAnthropicCurl");
    if (anthropicEl) {
      anthropicEl.textContent = [
        `# Claude Code / Anthropic SDK 环境变量直连`,
        `export ANTHROPIC_BASE_URL="${window.location.origin}"`,
        `export ANTHROPIC_AUTH_TOKEN="YOUR_API_KEY"`,
        `export ANTHROPIC_MODEL="${sampleModel}"`,
        ``,
        `# 或直接 curl /v1/messages (支持 stream / tools / thinking / Prompt Cache)`,
        `curl ${base}/messages \\`,
        `  -H "x-api-key: YOUR_API_KEY" \\`,
        `  -H "anthropic-version: 2023-06-01" \\`,
        `  -H "Content-Type: application/json" \\`,
        `  -d '{`,
        `    "model": "${sampleModel}",`,
        `    "max_tokens": 512,`,
        `    "messages": [{"role": "user", "content": "Reply OK"}]`,
        `  }'`,
      ].join("\n");
    }

    $("snippetPythonSdk").textContent = [
      `from openai import OpenAI`,
      ``,
      `client = OpenAI(base_url="${base}", api_key="YOUR_API_KEY")`,
      ``,
      `# 标准模式: model="${sampleModel}" | Fast 优先模式: model="${sampleModel}-fast"`,
      `resp = client.chat.completions.create(`,
      `    model="${sampleModel}-fast",`,
      `    messages=[{"role": "user", "content": "Hello"}],`,
      `)`,
      `print(resp.choices[0].message.content)`,
    ].join("\n");
  }

  function renderModelsCatalog(models) {
    const tbody = $("poolModelsCatalogTbody");
    const list = models || [];
    $("pgModelsCatalogCount").textContent = String(list.length);
    if (!list.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="pool-empty">尚未同步模型，请先对号池账号执行一次探活。</td></tr>`;
      return;
    }
    tbody.innerHTML = list
      .map((m) => {
        const fastTag = m.is_fast ? `<span class="pool-badge pool-badge-fast">⚡ Fast</span> ` : "";
        const vis = m.visibility === "list"
          ? `<span class="pool-badge pool-badge-ready">list</span>`
          : `<span class="pool-badge pool-badge-disabled">${esc(m.visibility || "hide")}</span>`;
        const mods = (m.input_modalities || ["text"]).join(", ");
        const reas = (m.supported_reasoning_levels || []).join(", ") || "-";
        return `<tr>
          <td class="mono" style="font-weight:600">${esc(m.id || m.slug)}</td>
          <td>${esc(m.display_name || m.id || m.slug)}</td>
          <td>${fastTag}${vis}</td>
          <td class="mono">${fmtCtx(m.context_window)}</td>
          <td class="mono" style="font-size:12px">${esc(mods)}</td>
          <td class="mono" style="font-size:11.5px">${esc(reas)}</td>
          <td class="text-right">
            <div class="pool-row-actions">
              <button type="button" class="btn btn-xs btn-secondary" data-use-model="${esc(m.id || m.slug)}" data-is-fast="${m.is_fast ? "1" : "0"}">填入测试</button>
              <button type="button" class="btn btn-xs btn-primary" data-pelican-model="${esc(m.id || m.slug)}" data-is-fast="${m.is_fast ? "1" : "0"}">🦩 鹈鹕测试</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  function renderHealthMonitor(ov) {
    const h = ov.health || {};
    const score = Number(h.score || 0);
    const grade = h.grade || "empty";
    const colorMap = {
      excellent: "#10b981",
      good: "#22d3ee",
      degraded: "#f59e0b",
      warning: "#f97316",
      critical: "#ef4444",
      empty: "#64748b",
    };
    const ringColor = colorMap[grade] || "#10b981";
    const circ = 226.2;
    const circle = $("healthRingCircle");
    circle.style.stroke = ringColor;
    circle.style.strokeDashoffset = String(circ * (1 - Math.max(0, Math.min(100, score)) / 100));
    $("healthScoreNum").textContent = grade === "empty" ? "--" : String(score);
    $("healthScoreNum").style.color = ringColor;
    $("healthGradeLabel").textContent = h.grade_label || "未接入";

    const d = h.dimensions || {};
    const setDim = (barId, valId, v) => {
      const pct = Math.max(0, Math.min(100, Number(v || 0)));
      $(barId).style.width = `${pct}%`;
      $(valId).textContent = `${pct}%`;
    };
    setDim("dimAvailBar", "dimAvailVal", d.availability);
    setDim("dimQuotaBar", "dimQuotaVal", d.quota);
    setDim("dimRelBar", "dimRelVal", d.reliability);
    setDim("dimFreshBar", "dimFreshVal", d.freshness);

    // Center telemetry tiles
    const c = ov.counts || {};
    const hr = h.headroom || {};
    if (h.policy) state.policy = h.policy;
    $("kpiReadyCount").textContent = `${c.ready || 0} / ${c.total || 0}`;
    const scopeTxt = hr.shared_accounts_count
      ? `公共 ${hr.public_accounts_count || 0} · 专属 ${hr.shared_accounts_count}`
      : `并发 ${ov.inflight_total || 0}`;
    $("kpiInflightSub").textContent = `${scopeTxt} · 并发 ${ov.inflight_total || 0} · Key ${ov.keys_enabled || 0}/${ov.keys_total || 0}`;

    const pAvg = hr.avg_5h_remaining_pct != null ? `${hr.avg_5h_remaining_pct}%` : "--";
    const sAvg = hr.avg_7d_remaining_pct != null ? `${hr.avg_7d_remaining_pct}%` : "--";
    const s5 = Number(hr.usd_5h_spent_total || 0);
    const s7 = Number(hr.usd_7d_spent_total || 0);
    const sAll = Number(hr.total_spent_usd || 0);
    $("kpiQuotaAvg").textContent = `5h ${fmtUsd(s5, 2)} / 7d ${fmtUsd(s7, 2)}`;
    const capPart = hr.usd_5h_inferred_capacity_total != null
      ? ` · 推算5h容量 ~${fmtUsd(hr.usd_5h_inferred_capacity_total, 1)}`
      : "";
    const pmc = hr.proxy_mode_counts || {};
    const proxyBrief = pmc.warp || pmc.account_711 ? ` · ☁${pmc.warp || 0}/🛡${pmc.account_711 || 0}` : "";
    $("kpiQuotaSub").textContent = `均剩 ${pAvg}/${sAvg} · 累计已耗 ${fmtUsd(sAll, 2)}${capPart}${proxyBrief}`;

    const p24 = h.performance_24h || {};
    $("kpiReq24h").textContent = `${p24.requests || 0} · ${p24.success_rate ?? 100}%`;
    $("kpiTok24h").textContent = `TTFT ${p24.avg_ttft_ms || 0}ms · Cache ${p24.cache_hit_rate_pct || 0}% · ${fmtUsd(p24.est_cost_usd_24h || 0, 2)} · Fast ${p24.fast_share_pct || 0}%`;

    const t = ov.tasks || {};
    const activeTasks = t.active_total || 0;
    $("kpiFastAndModels").textContent = `⚡${hr.fast_enabled_count || 0}号 · ${ov.models_count || 0}模型`;
    const soonestCd = hr.soonest_reset_at ? `最早重置 ${fmtCountdown(hr.soonest_reset_at)}` : "重置时间 --";
    $("kpiTasksSub").textContent = t.needs_human
      ? `⚠ ${t.needs_human} 任务待接管 · ${soonestCd}`
      : activeTasks > 0
      ? `队列进行中 ${activeTasks} · ${soonestCd}`
      : `队列空闲 · ${soonestCd}`;

    // Stacked Status Bar
    const dist = h.status_distribution || c;
    const total = Math.max(1, dist.total || 0);
    $("healthDistLegend").textContent = `就绪 ${dist.ready || 0} · 冷却 ${dist.cooling || 0} · 无资格 ${dist.ineligible || 0} · 待重登 ${dist.reauth_required || 0} · 停用 ${dist.disabled || 0}`;
    const segs = [
      ["ready", dist.ready || 0, "就绪"],
      ["cooling", dist.cooling || 0, "冷却"],
      ["ineligible", dist.ineligible || 0, "无资格"],
      ["reauth", dist.reauth_required || 0, "待重登"],
      ["disabled", dist.disabled || 0, "停用"],
    ].filter((x) => x[1] > 0);
    $("healthStackedBar").innerHTML = segs
      .map(([cls, cnt, lbl]) => `<div class="health-seg-${cls}" style="width:${(cnt * 100 / total).toFixed(2)}%" title="${lbl}: ${cnt}"></div>`)
      .join("");

    // 24h Hourly Mini Bar Chart
    const trend = h.hourly_trend_24h || [];
    const maxTot = Math.max(1, ...trend.map((b) => (b.ok || 0) + (b.err || 0)));
    const peak = Math.max(0, ...trend.map((b) => (b.ok || 0) + (b.err || 0)));
    $("healthChartPeak").textContent = `峰值 ${peak} req/h`;
    $("healthHourlyBars").innerHTML = trend
      .map((b) => {
        const tot = (b.ok || 0) + (b.err || 0);
        const tip = `${b.hour_label} · 成功 ${b.ok} / 失败 ${b.err}${b.avg_latency_ms ? ` · ${b.avg_latency_ms}ms` : ""}`;
        if (tot === 0) {
          return `<div class="hbar-col" title="${esc(tip)}"><div class="hbar-zero"></div></div>`;
        }
        const okH = Math.round((b.ok / maxTot) * 100);
        const errH = Math.round((b.err / maxTot) * 100);
        return `<div class="hbar-col" title="${esc(tip)}">
          ${b.err > 0 ? `<div class="hbar-err" style="height:${Math.max(6, errH)}%"></div>` : ""}
          ${b.ok > 0 ? `<div class="hbar-ok" style="height:${Math.max(6, okH)}%"></div>` : ""}
        </div>`;
      })
      .join("");

    // Diagnostic Alerts Strip
    const alerts = h.alerts || [];
    const strip = $("healthAlertsStrip");
    if (!alerts.length) {
      strip.innerHTML = `<div class="health-alert-pill ok">✅ 号池整体健康，无异常告警 · 所有就绪账号可正常承接流量</div>`;
    } else {
      strip.innerHTML = alerts
        .map((a) => `<div class="health-alert-pill ${esc(a.severity)}" title="${esc(a.detail)}">
          <span><strong>${esc(a.title)}</strong></span>
          ${a.action_key ? `<button type="button" class="btn btn-xs btn-secondary" data-health-act="${esc(a.action_key)}">${esc(a.action_label || "处理")}</button>` : ""}
        </div>`)
        .join("");
    }

    // Deep Drawer: Group Health
    const gList = h.group_health || [];
    $("healthGroupList").innerHTML = gList.length
      ? gList
          .map((g) => `<div class="health-group-row">
            <div>
              <span class="pool-badge pool-badge-cyan">${esc(g.group_name)}</span>
              <span class="mono" style="margin-left:6px">就绪 ${g.ready}/${g.total}</span>
              ${g.cooling ? `<span class="muted mono"> · 冷${g.cooling}</span>` : ""}
            </div>
            <div class="mono muted">
              5h剩 ${g.avg_5h_remaining_pct != null ? `${g.avg_5h_remaining_pct}%` : "--"} · 5h耗 ${fmtUsd(g.usd_5h_spent || 0, 2)} · 24h ${g.requests_24h} (${g.success_rate_24h}%)
            </div>
          </div>`)
          .join("")
      : `<div class="muted" style="font-size:12px">暂无分组数据</div>`;

    // Deep Drawer: Model Breakdown
    const mList = h.model_breakdown_24h || [];
    $("healthModelBreakdownTbody").innerHTML = mList.length
      ? mList
          .map((m) => `<tr>
            <td class="mono">${esc(m.model)}</td>
            <td class="mono">${m.requests}</td>
            <td class="mono">${m.fast_requests ? `⚡${m.fast_requests}` : "-"}</td>
            <td class="mono">${m.cache_hit_rate != null ? `${m.cache_hit_rate}%` : "-"}</td>
            <td class="mono">${fmtUsd(m.est_cost_usd || 0, 3)}</td>
            <td class="mono">${m.avg_latency_ms}ms</td>
          </tr>`)
          .join("")
      : `<tr><td colspan="6" class="pool-empty">近 24h 暂无模型调用</td></tr>`;

    // Deep Drawer: 7-Day Daily Trend
    const dList = h.daily_trend_7d || [];
    const dTbody = $("healthDailyTrendTbody");
    if (dTbody) {
      dTbody.innerHTML = dList.length
        ? dList
            .map((d) => `<tr>
              <td class="mono">${esc(d.date_label)}</td>
              <td class="mono">${d.requests}</td>
              <td class="mono">${d.ok}${d.errors ? ` <span class="text-crimson">/${d.errors}错</span>` : ""}</td>
              <td class="mono">${d.cache_hit_rate || 0}%</td>
              <td class="mono">${fmtUsd(d.est_cost_usd || 0, 3)}</td>
            </tr>`)
            .join("")
        : `<tr><td colspan="5" class="pool-empty">近 7 天暂无记录</td></tr>`;
    }

    // Deep Drawer: Error Breakdown
    const eList = h.error_breakdown_24h || [];
    $("healthErrorBreakdownList").innerHTML = eList.length
      ? eList
          .map((e) => `<div class="health-err-row"><span class="mono">${esc(e.code)}</span><strong class="mono">${e.count} 次</strong></div>`)
          .join("")
      : `<div class="muted" style="font-size:12px">✅ 近 24h 零失败记录</div>`;

    // Update quick status pills counts
    $("pillCntAll").textContent = String(dist.total || 0);
    $("pillCntReady").textContent = String(dist.ready || 0);
    $("pillCntCooling").textContent = String(dist.cooling || 0);
    $("pillCntIneligible").textContent = String(dist.ineligible || 0);
    $("pillCntReauth").textContent = String(dist.reauth_required || 0);
    $("pillCntDisabled").textContent = String(dist.disabled || 0);
    const tightFromAlert = alerts.find((x) => x.code === "high_quota_usage");
    const tightMatch = tightFromAlert ? (tightFromAlert.title.match(/(\d+)/) || [0, 0])[1] : (dist.quota_limited || 0);
    $("pillCntTight").textContent = String(tightMatch);
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;

    renderHealthMonitor(ov);

    const t = ov.tasks || {};
    const activeTasks = t.active_total || 0;
    const tabBadge = $("tabTasksBadge");
    if (activeTasks > 0) {
      tabBadge.textContent = String(activeTasks);
      tabBadge.classList.remove("hidden");
      tabBadge.classList.toggle("needs-human", Boolean(t.needs_human));
    } else {
      tabBadge.classList.add("hidden");
    }

    // Group filter options
    const gSel = $("accGroupFilter");
    const curG = gSel.value;
    const groups = ov.groups || ["default"];
    gSel.innerHTML =
      `<option value="">全部分组</option>` +
      groups.map((g) => `<option value="${esc(g)}">${esc(g)}</option>`).join("");
    if (groups.includes(curG)) gSel.value = curG;
    const keGrpDl = $("keGroupDatalist");
    if (keGrpDl) {
      keGrpDl.innerHTML = groups.map((g) => `<option value="${esc(g)}"></option>`).join("");
    }

    // Playground model <select> (grouped cleanly + custom fallback)
    populatePgModelSelect(ov.models || []);

    renderModelsCatalog(ov.models || []);
    renderSnippets();
    renderBrowserJob(ov.browser_job);

    if (activeTasks > 0 || (ov.browser_job && ov.browser_job.active)) {
      startPolling();
    } else {
      stopPolling();
    }
  }

  function statusBadgeHtml(st) {
    const labels = {
      ready: "就绪 ready",
      cooling: "冷却 cooling",
      ineligible: "无资格",
      reauth_required: "待重登",
      disabled: "已停用",
      queued: "排队 queued",
      running: "运行中",
      needs_human: "待人工接管",
      succeeded: "已完成",
      failed: "失败",
      cancelled: "已取消",
    };
    return `<span class="pool-badge pool-badge-${esc(st)}">${esc(labels[st] || st)}</span>`;
  }

  function proxyModeLabel(mode) {
    const map = {
      warp: "☁ WARP",
      account_711: "🛡 711",
      custom: "🔧 自定义",
      direct: "直连",
    };
    return map[mode] || "☁ WARP";
  }

  function quotaBarRowHtml(label, usedPct, resetIso, usdSpent = 0, usdInferredTotal = null) {
    if (usedPct == null) return "";
    const pct = Math.max(0, Math.min(100, Number(usedPct)));
    const rem = Math.max(0, 100 - pct);
    const cls = pct >= 90 ? "crit" : pct >= 70 ? "warn" : "ok";
    const cd = fmtCountdown(resetIso);
    const spentNum = Number(usdSpent || 0);
    const infTxt = usdInferredTotal != null ? ` · 估满 ~${fmtUsd(usdInferredTotal, 1)}` : "";
    const usdHtml = `<span class="quota-usd-tag ${spentNum <= 0 ? "zero" : ""}" title="按统一 Token 定价与 Cache 命中实际折算">已耗 ${fmtUsd(spentNum, 2)}${infTxt}</span>`;
    return `<div class="pool-quota-row">
      <div class="pool-quota-head mono">
        <span>${label} 剩 <strong>${rem}%</strong>${usdHtml}</span>
        <span class="muted">${cd ? `重置 ${cd}` : `已用 ${pct}%`}</span>
      </div>
      <div class="pool-quota-track"><div class="pool-quota-fill ${cls}" style="width:${pct}%"></div></div>
    </div>`;
  }

  function renderCardQuotaSection(a) {
    const est = a.quota_estimate || {};
    const hasWham = a.quota_primary_used_pct != null || a.quota_secondary_used_pct != null;
    let barsHtml = "";
    if (hasWham) {
      barsHtml = `<div class="acc-quota-bars" title="同步于 ${esc(fmtTime(a.quota_synced_at))}">
        ${quotaBarRowHtml("5h", a.quota_primary_used_pct, a.quota_primary_reset_at, est.usd_5h_spent, est.usd_5h_inferred_total)}
        ${quotaBarRowHtml("7d", a.quota_secondary_used_pct, a.quota_secondary_reset_at, est.usd_7d_spent, est.usd_7d_inferred_total)}
      </div>`;
    } else {
      const rl = a.upstream_ratelimit || {};
      const rlKeys = Object.keys(rl);
      if (rlKeys.length) {
        const remReq = rl["x-ratelimit-remaining-requests"];
        const limReq = rl["x-ratelimit-limit-requests"];
        barsHtml = `<div class="muted mono" style="font-size:11.5px">上游头限流：Req ${esc(remReq ?? "-")}/${esc(limReq ?? "-")} · 5h已耗 ${fmtUsd(est.usd_5h_spent || 0, 2)}</div>`;
      } else {
        barsHtml = `<div class="muted mono" style="font-size:11.5px">${a.account_id ? "尚未拉取 5h/7d 窗口" : "外部手动号"} · 5h已耗 ${fmtUsd(est.usd_5h_spent || 0, 2)} / 7d已耗 ${fmtUsd(est.usd_7d_spent || 0, 2)}</div>`;
      }
    }

    const risk = est.risk_level || "unknown";
    const icon = risk === "exhausted" || risk === "critical" ? "🔴" : risk === "warning" ? "🟡" : risk === "healthy" ? "🟢" : "⚪";
    const totalSpent = Number(est.actual_spent_usd || 0);
    const spentPart = `累计 ${fmtUsd(totalSpent, 2)}`;
    const ratePart = est.burn_rate_pct_per_hr ? `${est.burn_rate_pct_per_hr}%/h` : "";
    const rightMeta = [spentPart, ratePart].filter(Boolean).join(" · ");
    return `<div class="acc-quota-box">
      ${barsHtml}
      <div class="acc-est-strip ${esc(risk)}">
        <span>${icon} ${esc(est.summary_text || "等待调用统计")}</span>
        ${rightMeta ? `<span class="mono">${esc(rightMeta)}</span>` : ""}
      </div>
    </div>`;
  }

  function syncPoolBatchBar() {
    const validIds = new Set(state.accounts.map((a) => a.id));
    for (const id of Array.from(state.selectedPoolIds)) {
      if (!validIds.has(id)) state.selectedPoolIds.delete(id);
    }
    const cnt = state.selectedPoolIds.size;
    const bar = $("poolBatchBar");
    bar.classList.toggle("hidden", cnt === 0);
    $("poolBatchCount").textContent = `已勾选 ${cnt} 个账号`;
    const allBox = $("selectAllPoolAccounts");
    if (allBox) {
      allBox.checked = state.accounts.length > 0 && cnt === state.accounts.length;
      allBox.indeterminate = cnt > 0 && cnt < state.accounts.length;
    }
  }

  function renderAccounts() {
    const totalAll = (state.overview && state.overview.counts && state.overview.counts.total) || state.accounts.length;
    $("accMatchCount").textContent = `显示 ${state.accounts.length} / 共 ${totalAll}`;

    const srcAccs = state.allAccounts.length ? state.allAccounts : state.accounts;
    const pubAccs = srcAccs.filter((a) => !a.assigned_grant_id);
    const sharedAccs = srcAccs.filter((a) => Boolean(a.assigned_grant_id));
    const fmtAccOpt = (a) => {
      const shareTag = a.assigned_grant_id
        ? ` · 👤专属:${a.assigned_grant_name || `分发#${a.assigned_grant_id}`}`
        : "";
      return `<option value="${a.id}">#${a.id} ${esc(a.label || a.siwc_email)}${esc(shareTag)} [${esc(a.status)}]</option>`;
    };

    const pgSel = $("pgAccountSelect");
    const curPg = pgSel.value;
    const pgGroups = [`<option value="">自动路由调度（仅公共池）</option>`];
    if (pubAccs.length) {
      pgGroups.push(`<optgroup label="🌐 公共池账号 (${pubAccs.length})">${pubAccs.map(fmtAccOpt).join("")}</optgroup>`);
    }
    if (sharedAccs.length) {
      pgGroups.push(`<optgroup label="🎁 专属分发账号 (${sharedAccs.length})">${sharedAccs.map(fmtAccOpt).join("")}</optgroup>`);
    }
    pgSel.innerHTML = pgGroups.join("");
    pgSel.value = curPg;

    const logAccSel = $("logAccountFilter");
    if (logAccSel) {
      const curLa = logAccSel.value;
      const logGroups = [`<option value="">全部号池账号</option>`];
      if (pubAccs.length) {
        logGroups.push(`<optgroup label="🌐 公共池 (${pubAccs.length})">${pubAccs.map((a) => `<option value="${a.id}">#${a.id} ${esc(a.label || a.siwc_email)}</option>`).join("")}</optgroup>`);
      }
      if (sharedAccs.length) {
        logGroups.push(`<optgroup label="🎁 专属分发 (${sharedAccs.length})">${sharedAccs.map((a) => `<option value="${a.id}">#${a.id} ${esc(a.label || a.siwc_email)} · 👤${esc(a.assigned_grant_name || `#${a.assigned_grant_id}`)}</option>`).join("")}</optgroup>`);
      }
      logAccSel.innerHTML = logGroups.join("");
      logAccSel.value = curLa;
    }

    const cardsHost = $("poolAccountsCards");
    const tbody = $("poolAccountsTbody");

    if (!state.accounts.length) {
      cardsHost.innerHTML = `<div class="pool-empty-card">当前筛选条件下暂无号池账号。你可以点击「重置」清空筛选，或前往「SIWC 授权 &amp; OSS 开关」接入账号。</div>`;
      tbody.innerHTML = `<tr><td colspan="8" class="pool-empty">当前筛选条件下暂无号池账号</td></tr>`;
      syncPoolBatchBar();
      return;
    }

    // 1. Render Modern Cards
    cardsHost.innerHTML = state.accounts
      .map((a) => {
        const checked = state.selectedPoolIds.has(a.id);
        const rec = a.recent_24h || {};
        const sr = rec.requests > 0 && rec.success_rate != null ? rec.success_rate : a.success_rate_total;
        const lat = rec.avg_latency_ms || a.last_probe_latency_ms || 0;
        const ttft = rec.avg_ttft_ms ? `/${rec.avg_ttft_ms}` : "";
        const isBanned = Boolean(a.linked_auth_status === "banned" || a.last_error_code === "account_banned");
        const mainExpired = Boolean(!isBanned && a.account_id && a.linked_auth_status === "expired");
        const needsSiwcReauth = Boolean(!isBanned && a.account_id && (a.status === "reauth_required" || a.status === "ineligible"));
        const fastOn = Boolean(a.allow_fast_mode);
        const shareBadge = a.assigned_grant_id
          ? `<span class="pool-badge pool-badge-purple" title="已专属分配（不参与公共池路由）">👤 ${esc(a.assigned_grant_name || `分发#${a.assigned_grant_id}`)}</span>`
          : "";
        const ipInfo = state.ipCache[a.id];
        const pmode = a.request_proxy_mode || (a.use_proxy ? "warp" : "direct");
        const ipHtml = ipInfo
          ? `<div class="acc-card-ip-strip mono">
              <span>🌐 [${esc(proxyModeLabel(ipInfo.request_proxy_mode || pmode))}] ${ipInfo.ok ? `${esc(ipInfo.ip)} (${esc([ipInfo.country, ipInfo.city].filter(Boolean).join("·") || "未知")})` : `检测失败: ${esc(ipInfo.error || "-")}`}</span>
              <span>${ipInfo.latency_ms ? `${ipInfo.latency_ms}ms` : ""}${pmode === "account_711" ? ` · Nonce#${ipInfo.session_nonce ?? 0}` : ""}</span>
            </div>`
          : "";
        const coolHtml = a.cooldown_until ? `<div class="acc-card-cool mono">⏳ 冷却至 ${fmtTime(a.cooldown_until)} (${fmtCountdown(a.cooldown_until)})</div>` : "";
        const banStripHtml = isBanned
          ? `<div class="acc-card-ban-strip">🚫 账号已被 OpenAI 封禁/停用，已自动移出路由且跳过自动重登，建议直接移除。</div>`
          : "";
        const mainWarnHtml = mainExpired
          ? `<div class="acc-card-warn-strip">⚠ 关联主号 #${a.account_id} 网页会话已吊销，刷额度时将自动触发重登（或点下方「🔑 重登主号」立即修复）</div>`
          : "";
        const errHtml = a.last_error
          ? `<div class="acc-card-alert" title="${esc(a.last_error)}">${esc(a.last_error_code ? `[${a.last_error_code}] ` : "")}${esc(a.last_error.slice(0, 96))}</div>`
          : "";
        const urgentBtnHtml = isBanned
          ? `<button type="button" class="acc-act-btn danger" data-acc-act="delete" data-id="${a.id}" title="吊销并移除该封禁账号">🗑 移除封禁号</button>`
          : needsSiwcReauth
          ? `<button type="button" class="acc-act-btn warn" data-acc-act="reauth" data-id="${a.id}" title="重新执行 SIWC 授权入池">🔑 重授权</button>`
          : mainExpired
          ? `<button type="button" class="acc-act-btn warn" data-acc-act="relogin_main" data-id="${a.id}" title="重新登录主号 #${a.account_id} 恢复 5h/7d 额度同步">🔑 重登主号</button>`
          : a.status === "cooling"
          ? `<button type="button" class="acc-act-btn" data-acc-act="reset" data-id="${a.id}" title="手动清除冷却并恢复就绪">♻ 清冷却</button>`
          : "";
        const cardStatusBadge = isBanned
          ? `<span class="pool-badge pool-badge-banned">🚫 已封禁</span>`
          : statusBadgeHtml(a.status);

        return `<article class="acc-card status-${esc(a.status)} ${isBanned ? "is-banned" : ""} ${checked ? "selected" : ""}">
          <div class="acc-card-head">
            <div class="acc-card-head-left">
              <input type="checkbox" data-pool-check="${a.id}" ${checked ? "checked" : ""} />
              ${cardStatusBadge}
              <span class="pool-badge pool-badge-cyan">${esc(a.group_name)}</span>
              ${shareBadge}
              <span class="muted mono" style="font-size:11px">#${a.id}${a.account_id ? `·主${a.account_id}` : ""}</span>
            </div>
            <div class="acc-card-head-right">
              <button type="button" class="fast-pill-btn ${fastOn ? "on" : ""}" data-acc-act="toggle_fast" data-id="${a.id}" data-fast="${fastOn ? "1" : "0"}" title="点击切换该账号是否允许 Fast 模式 (priority)">⚡ Fast ${fastOn ? "ON" : "OFF"}</button>
              <button type="button" class="proxy-pill-btn mode-${esc(pmode)}" data-acc-act="toggle_proxy_mode" data-id="${a.id}" data-pmode="${esc(pmode)}" title="当前 API 请求出口：${esc(proxyModeLabel(pmode))}（点击一键切换 WARP ↔ 711；登录授权始终走 711）">${esc(proxyModeLabel(pmode))}</button>
            </div>
          </div>

          <div class="acc-card-identity">
            <div class="acc-card-title">
              <span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(a.label || a.siwc_email)}">${esc(a.label || a.siwc_email || `#${a.id}`)}</span>
              <span class="muted mono" style="font-size:11px;font-weight:500;flex-shrink:0">优${a.priority} · 权${a.weight} · 并发${a.inflight}/${a.max_concurrency}</span>
            </div>
            <div class="acc-card-sub mono" title="${esc(a.siwc_email || "")}">${esc(a.siwc_email || "-")}${a.workspace_name ? ` · ${esc(a.workspace_name)}` : ""} · AT ${fmtCountdown(a.at_expires_at) || fmtTime(a.at_expires_at)}</div>
          </div>

          ${renderCardQuotaSection(a)}

          <div class="acc-stats-grid">
            <div class="acc-stat-tile" title="近24h请求 / 累计总请求 (Fast次数)">
              <div class="acc-stat-k">24h / 总请求</div>
              <div class="acc-stat-v mono">${rec.requests || 0} / ${a.total_requests}${rec.fast_requests ? ` ⚡${rec.fast_requests}` : ""}</div>
            </div>
            <div class="acc-stat-tile" title="成功率与总错误数">
              <div class="acc-stat-k">成功率 / 错</div>
              <div class="acc-stat-v mono ${sr < 90 ? "text-crimson" : "text-emerald"}">${sr}% <span class="muted">(${a.total_errors})</span></div>
            </div>
            <div class="acc-stat-tile" title="Prompt Cache 命中率 / 平均延迟">
              <div class="acc-stat-k">Cache / 延迟</div>
              <div class="acc-stat-v mono">${a.cache_hit_rate_total || 0}% · ${lat ? `${lat}${ttft}ms` : "-"}</div>
            </div>
            <div class="acc-stat-tile" title="支持模型数与累计 Token">
              <div class="acc-stat-k">模型 / Token</div>
              <div class="acc-stat-v mono">
                <button type="button" class="pool-model-link" data-acc-act="models" data-id="${a.id}" title="点击查看模型矩阵">${a.models_count}模</button>
                <span class="muted"> · ${fmtNum((a.total_input_tokens || 0) + (a.total_output_tokens || 0))}</span>
              </div>
            </div>
          </div>

          ${ipHtml}${coolHtml}${banStripHtml}${mainWarnHtml}${errHtml}

          <div class="acc-card-footer">
            <div class="acc-btn-group">
              ${!isBanned ? `<button type="button" class="acc-act-btn primary" data-acc-act="probe" data-id="${a.id}">🩺 探活</button>` : ""}
              ${!isBanned && a.account_id ? `<button type="button" class="acc-act-btn cyan" data-acc-act="quota" data-id="${a.id}">📊 额度</button>` : ""}
              ${urgentBtnHtml}
            </div>
            <div class="acc-btn-group">
              <button type="button" class="acc-act-btn" data-acc-act="edit" data-id="${a.id}">⚙ 配置</button>
              <div class="acc-more-wrap">
                <button type="button" class="acc-act-btn" data-acc-more-toggle="${a.id}" title="更多维护操作">⋯</button>
                <div class="acc-more-menu hidden" data-acc-more-menu="${a.id}">
                  <button type="button" class="acc-more-item" data-acc-act="check_ip" data-id="${a.id}">🌐 查出口 IP</button>
                  ${a.account_id ? `<button type="button" class="acc-more-item" data-acc-act="rotate_ip" data-id="${a.id}">🔀 切换 711 IP</button>` : ""}
                  <button type="button" class="acc-more-item" data-acc-act="refresh" data-id="${a.id}">🔄 刷新 SIWC AT</button>
                  <button type="button" class="acc-more-item" data-acc-act="reset" data-id="${a.id}">♻ 清除冷却 / 状态</button>
                  ${a.account_id ? `<div class="acc-more-sep"></div>` : ""}
                  ${a.account_id ? `<button type="button" class="acc-more-item" data-acc-act="relogin_main" data-id="${a.id}">🔑 重登主号 (刷网页AT)</button>` : ""}
                  ${a.account_id ? `<button type="button" class="acc-more-item" data-acc-act="reauth" data-id="${a.id}">🔐 重授权 SIWC</button>` : ""}
                  <div class="acc-more-sep"></div>
                  <button type="button" class="acc-more-item danger" data-acc-act="delete" data-id="${a.id}">🗑 吊销并移除</button>
                </div>
              </div>
            </div>
          </div>
        </article>`;
      })
      .join("");

    // 2. Render Optional Compact Table View
    tbody.innerHTML = state.accounts
      .map((a) => {
        const checked = state.selectedPoolIds.has(a.id) ? "checked" : "";
        const est = a.quota_estimate || {};
        const rec = a.recent_24h || {};
        const fastOn = Boolean(a.allow_fast_mode);
        const isBanned = Boolean(a.linked_auth_status === "banned" || a.last_error_code === "account_banned");
        const canReauth = !isBanned && a.account_id && (a.status === "reauth_required" || a.status === "ineligible");
        return `<tr>
          <td><input type="checkbox" data-pool-check="${a.id}" ${checked} /></td>
          <td>
            <div style="font-weight:600">
              ${esc(a.label || a.siwc_email || `#${a.id}`)}
              ${a.assigned_grant_id ? `<span class="pool-badge pool-badge-purple" style="margin-left:5px">👤 ${esc(a.assigned_grant_name || `分发#${a.assigned_grant_id}`)}</span>` : ""}
            </div>
            <div class="muted mono" style="font-size:11.5px">${esc(a.siwc_email || "-")}${a.workspace_name ? ` · ${esc(a.workspace_name)}` : ""}</div>
          </td>
          <td>
            ${isBanned ? `<span class="pool-badge pool-badge-banned">🚫 已封禁</span>` : statusBadgeHtml(a.status)}
            <button type="button" class="fast-pill-btn ${fastOn ? "on" : ""}" style="margin-left:4px" data-acc-act="toggle_fast" data-id="${a.id}" data-fast="${fastOn ? "1" : "0"}">⚡${fastOn ? "ON" : "OFF"}</button>
          </td>
          <td>
            <div class="pool-quota-cell">
              ${quotaBarRowHtml("5h", a.quota_primary_used_pct, a.quota_primary_reset_at, est.usd_5h_spent, est.usd_5h_inferred_total)}
              ${quotaBarRowHtml("7d", a.quota_secondary_used_pct, a.quota_secondary_reset_at, est.usd_7d_spent, est.usd_7d_inferred_total)}
              <div class="muted" style="font-size:11px">${esc(est.summary_text || "-")} · 累计 ${fmtUsd(est.actual_spent_usd || 0, 2)}</div>
            </div>
          </td>
          <td class="mono" style="font-size:12px">
            <span class="pool-badge pool-badge-cyan">${esc(a.group_name)}</span>
            <div class="muted" style="font-size:11px;margin-top:3px">优${a.priority} · 并发${a.inflight}/${a.max_concurrency}</div>
          </td>
          <td class="mono" style="font-size:12px">
            <button type="button" class="pool-model-link" data-acc-act="models" data-id="${a.id}">${a.models_count} 模型</button>
            <div class="muted" style="font-size:11px">${a.last_probe_model ? `${esc(a.last_probe_model)} ${a.last_probe_latency_ms || 0}ms` : "未探活"}</div>
          </td>
          <td class="mono" style="font-size:12px">
            <div>24h ${rec.requests || 0} / 总 ${a.total_requests}</div>
            <div class="muted" style="font-size:11px">${fmtNum((a.total_input_tokens || 0) + (a.total_output_tokens || 0))} tok · ${rec.avg_latency_ms || 0}ms</div>
          </td>
          <td class="text-right">
            <div class="pool-row-actions">
              <button type="button" class="btn btn-xs btn-secondary" data-acc-act="probe" data-id="${a.id}">探活</button>
              ${a.account_id ? `<button type="button" class="btn btn-xs btn-ghost" data-acc-act="quota" data-id="${a.id}">额度</button>` : ""}
              ${canReauth ? `<button type="button" class="btn btn-xs btn-primary" data-acc-act="reauth" data-id="${a.id}">重登</button>` : ""}
              <button type="button" class="btn btn-xs btn-ghost" data-acc-act="edit" data-id="${a.id}">编辑</button>
              <button type="button" class="btn btn-xs btn-danger" data-acc-act="delete" data-id="${a.id}">删除</button>
            </div>
          </td>
        </tr>`;
      })
      .join("");

    syncPoolBatchBar();
  }

  function renderBrowserJob(statusObj) {
    const card = $("browserJobCard");
    const liveTitle = $("taskLiveTitle");
    const liveBadge = $("taskLiveBadge");
    const liveDot = $("taskLiveDot");
    const liveBanner = $("taskLiveHumanBanner");
    const liveLogs = $("taskActiveLogs");
    const cancelBtn = $("btnTaskCancelActive");

    if (!statusObj || !statusObj.job) {
      card.classList.add("hidden");
      liveTitle.textContent = "当前原生 CloakBrowser 执行器：空闲";
      liveBadge.className = "pool-badge pool-badge-disabled";
      liveBadge.textContent = "idle";
      liveDot.className = "pool-job-dot idle";
      liveBanner.classList.add("hidden");
      liveLogs.classList.add("hidden");
      cancelBtn.disabled = true;
      return;
    }
    const job = statusObj.job;
    const kindLabel = job.kind === "oss_enable" ? "自动开启 OSS 开关" : "原生 CloakBrowser SIWC 授权";
    const titleStr = `${kindLabel} · ${job.email || `#${job.account_id}`}${job.workspace_name ? ` (${job.workspace_name})` : ""}`;
    const badgeCls = `pool-badge pool-badge-${job.status === "succeeded" ? "ready" : job.status}`;

    card.classList.remove("hidden");
    card.classList.toggle("needs-human", job.status === "needs_human");
    $("browserJobTitle").textContent = titleStr;
    $("browserJobStatusBadge").className = badgeCls;
    $("browserJobStatusBadge").textContent = job.status;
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

    liveTitle.textContent = titleStr;
    liveBadge.className = badgeCls;
    liveBadge.textContent = job.status;
    liveDot.className = `pool-job-dot ${job.status === "needs_human" ? "amber" : statusObj.active ? "" : "idle"}`;
    if (job.status === "needs_human" && job.needs_human_reason) {
      liveBanner.classList.remove("hidden");
      liveBanner.textContent = `⚠ 需要人工接管：${job.needs_human_reason}（可点击右上角「展开内嵌 noVNC」直接操作）`;
    } else if (job.status === "failed" && job.error) {
      liveBanner.classList.remove("hidden");
      liveBanner.textContent = `✕ 任务失败：${job.error}`;
    } else {
      liveBanner.classList.add("hidden");
    }
    const logTxt = (job.logs || []).join("\n");
    if (logTxt) {
      liveLogs.classList.remove("hidden");
      liveLogs.textContent = logTxt;
      liveLogs.scrollTop = liveLogs.scrollHeight;
    } else {
      liveLogs.classList.add("hidden");
    }
    cancelBtn.disabled = !statusObj.active;
  }

  function startPolling() {
    if (state.pollTimer) return;
    state.pollTimer = setInterval(async () => {
      try {
        const [ov, tRes] = await Promise.all([api("/api/pool/overview"), fetchTasksRaw()]);
        const prevActive = state.overview && state.overview.tasks ? state.overview.tasks.active_total : 0;
        state.overview = ov;
        renderOverview();
        state.tasks = tRes.items || [];
        state.taskCounts = tRes.counts || {};
        renderTasks();
        const curActive = (ov.tasks && ov.tasks.active_total) || 0;
        const jobActive = Boolean(ov.browser_job && ov.browser_job.active);
        if (prevActive > curActive) {
          await Promise.all([loadAccounts(), loadEligibleAccounts().catch(() => {})]);
        }
        if (curActive === 0 && !jobActive) {
          stopPolling();
        }
      } catch {
        stopPolling();
      }
    }, 2500);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function syncEligibleBatchBar() {
    const validIds = new Set(state.eligible.map((a) => a.id));
    for (const id of Array.from(state.selectedEligibleIds)) {
      if (!validIds.has(id)) state.selectedEligibleIds.delete(id);
    }
    const cnt = state.selectedEligibleIds.size;
    $("eligibleSelectedCount").textContent = `全选 (已选 ${cnt})`;
    const allBox = $("selectAllEligible");
    if (allBox) {
      allBox.checked = state.eligible.length > 0 && cnt === state.eligible.length;
      allBox.indeterminate = cnt > 0 && cnt < state.eligible.length;
    }
  }

  function getSelectedWorkspaceForEligible(accId) {
    const sel = document.querySelector(`select[data-el-ws-select="${accId}"]`);
    if (sel) return sel.value || null;
    const item = state.eligible.find((x) => x.id === Number(accId));
    return item ? item.default_workspace || null : null;
  }

  function renderEligibleAccounts() {
    const host = $("eligibleAccountsList");
    if (!state.eligible.length) {
      host.innerHTML = `<div class="pool-empty">未匹配到 Team-RT 账号</div>`;
      syncEligibleBatchBar();
      return;
    }
    host.innerHTML = state.eligible
      .map((a) => {
        const wsList = [...(a.owned_teams || []), ...(a.member_teams || [])];
        const firstTeam = (a.owned_teams && a.owned_teams[0]) || null;
        const ossEnabled = wsList.some((t) => t.siwc_oss_enabled === true);
        const wsOpts = a.workspace_options || [];
        const wsControl =
          wsOpts.length > 1
            ? `<select class="pool-select-xs" data-el-ws-select="${a.id}" title="选择目标工作区">${wsOpts
                .map((w) => `<option value="${esc(w)}">${esc(w)}</option>`)
                .join("")}</select>`
            : wsOpts.length === 1
            ? `<span class="pool-badge pool-badge-disabled">${esc(wsOpts[0])}</span>`
            : "";
        const inPoolBadge = a.in_pool ? `<span class="pool-badge pool-badge-ready">已在池</span>` : "";
        const ossBadge = ossEnabled ? `<span class="pool-badge pool-badge-cyan">OSS ✅</span>` : "";
        const checked = state.selectedEligibleIds.has(a.id) ? "checked" : "";
        return `<div class="pool-eligible-row">
          <div class="pool-eligible-left">
            <input type="checkbox" data-el-check="${a.id}" ${checked} />
            <div class="pool-eligible-meta">
              <div class="pool-eligible-email">
                <span>#${a.id} ${esc(a.email)}</span>
                ${inPoolBadge}${ossBadge}
              </div>
              <div class="pool-eligible-sub">
                <span>${a.role === "owner" ? "母号" : "子号"}</span>
                <span>${a.has_password ? "有密码" : "无密码"}</span>
                <span>${a.has_totp ? "有2FA" : "无2FA"}</span>
                ${wsControl}
              </div>
            </div>
          </div>
          <div class="pool-eligible-actions">
            ${
              a.role === "owner"
                ? `<button type="button" class="btn btn-xs btn-secondary" data-el-act="oss" data-acc-id="${a.id}" data-team-id="${firstTeam ? firstTeam.team_id : ""}">⚡ 开OSS</button>`
                : ""
            }
            <button type="button" class="btn btn-xs btn-primary" data-el-act="siwc" data-acc-id="${a.id}">🔑 入池</button>
            ${
              a.role === "owner"
                ? `<button type="button" class="btn btn-xs btn-ghost" data-el-act="both" data-acc-id="${a.id}" data-team-id="${firstTeam ? firstTeam.team_id : ""}">🚀 一条龙</button>`
                : ""
            }
          </div>
        </div>`;
      })
      .join("");
    syncEligibleBatchBar();
  }

  function taskTypeBadge(tt) {
    const map = {
      oss_enable: ["⚡ 开 OSS", "pool-badge-cyan"],
      siwc_auth: ["🔑 SIWC 授权", "pool-badge-ready"],
      oss_and_siwc: ["🚀 OSS+入池", "pool-badge-cooling"],
    };
    const [label, cls] = map[tt] || [tt, "pool-badge-disabled"];
    return `<span class="pool-badge ${cls}">${esc(label)}</span>`;
  }

  function renderTasks() {
    const c = state.taskCounts || {};
    $("taskCountsSummary").textContent = `排队 ${c.queued || 0} · 运行 ${c.running || 0} · 待人工 ${c.needs_human || 0} · 成功 ${c.succeeded || 0} · 失败 ${c.failed || 0}`;

    const tbody = $("siwcTasksTbody");
    if (!state.tasks.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="pool-empty">暂无队列任务，请在「SIWC 授权 & OSS 开关」勾选账号加入队列。</td></tr>`;
      return;
    }
    tbody.innerHTML = state.tasks
      .map((t) => {
        const canCancel = t.status === "queued" || t.status === "running" || t.status === "needs_human";
        const canRetry = t.status === "failed" || t.status === "cancelled";
        const summary = t.result_summary || t.message || "-";
        return `<tr>
          <td class="mono">#${t.id}</td>
          <td>${taskTypeBadge(t.task_type)}</td>
          <td>
            <div style="font-weight:600">#${t.account_id} ${esc(t.email)}</div>
            <div class="muted mono" style="font-size:11.5px">${esc(t.workspace_name || "默认空间")} · 组:${esc(t.group_name || "default")}</div>
          </td>
          <td>${statusBadgeHtml(t.status)}</td>
          <td style="font-size:12px;max-width:300px;word-break:break-word">${esc(summary)}</td>
          <td class="mono muted" style="font-size:11.5px">
            <div>建: ${fmtTime(t.created_at)}</div>
            ${t.finished_at ? `<div>完: ${fmtTime(t.finished_at)}</div>` : t.started_at ? `<div>始: ${fmtTime(t.started_at)}</div>` : ""}
          </td>
          <td class="text-right">
            <div class="pool-row-actions">
              <button type="button" class="btn btn-xs btn-ghost" data-task-act="logs" data-id="${t.id}">日志(${(t.logs || []).length})</button>
              ${canRetry ? `<button type="button" class="btn btn-xs btn-secondary" data-task-act="retry" data-id="${t.id}">重试</button>` : ""}
              ${canCancel ? `<button type="button" class="btn btn-xs btn-danger" data-task-act="cancel" data-id="${t.id}">取消</button>` : ""}
            </div>
          </td>
        </tr>`;
      })
      .join("");
  }

  function renderKeys() {
    const tbody = $("gatewayKeysTbody");
    const logKeySel = $("logKeyFilter");
    if (logKeySel) {
      const curK = logKeySel.value;
      logKeySel.innerHTML =
        `<option value="">全部 API Key</option>` +
        state.keys
          .map((k) => {
            const gTag = k.grant_id ? ` · 👤${k.grant_name || `#${k.grant_id}`}` : "";
            return `<option value="${k.id}">${esc(k.name)}${esc(gTag)} (${esc(k.key_prefix)})</option>`;
          })
          .join("");
      logKeySel.value = curK;
    }

    const totalCnt = state.keys.length;
    const enabledCnt = state.keys.filter((k) => k.enabled).length;
    const sharedCnt = state.keys.filter((k) => k.grant_id != null).length;
    const statsEl = $("keysSummaryStats");
    if (statsEl) {
      statsEl.innerHTML = [
        `<span class="grants-stat-chip">总 Key <strong>${totalCnt}</strong></span>`,
        `<span class="grants-stat-chip chip-emerald">启用 <strong>${enabledCnt}</strong></span>`,
        sharedCnt ? `<span class="grants-stat-chip chip-purple">专属个人 <strong>${sharedCnt}</strong></span>` : "",
      ]
        .filter(Boolean)
        .join("");
    }

    const kw = ($("keySearchInput") ? $("keySearchInput").value : "").trim().toLowerCase();
    const sc = $("keyScopeFilter") ? $("keyScopeFilter").value : "";
    const filtered = state.keys.filter((k) => {
      if (sc === "public" && k.grant_id != null) return false;
      if (sc === "shared" && k.grant_id == null) return false;
      if (kw) {
        const hay = `${k.name} ${k.key_prefix} ${k.group_name || ""} ${k.grant_name || ""} ${k.strategy}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });

    if (!state.keys.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="pool-empty">暂未创建网关 API Key，点击右上角「+ 生成 API Key」立即创建。</td></tr>`;
      return;
    }
    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="7" class="pool-empty">当前筛选条件下无匹配 API Key。</td></tr>`;
      return;
    }
    const tierLabel = { auto: "自动 (-fast)", priority: "⚡ 强制Fast", default: "仅标准" };
    tbody.innerHTML = filtered
      .map((k) => {
        const aliasEntries = Object.entries(k.model_aliases || {});
        const aliasText = aliasEntries.length ? aliasEntries.map(([a, b]) => `${a}→${b}`).join(", ") : "";
        const allowed = k.allowed_models || [];
        const allowHtml = allowed.length ? `<div class="text-cyan">白名单: ${esc(allowed.join(", "))}</div>` : "";
        const grantTag = k.grant_id
          ? `<span class="pool-badge pool-badge-purple" style="margin-left:5px">👤 专属: ${esc(k.grant_name || `#${k.grant_id}`)}</span>`
          : "";
        const limits = [
          k.rpm_limit ? `RPM ${k.rpm_limit}` : "",
          k.tpm_limit ? `TPM ${fmtNum(k.tpm_limit)}` : "",
          k.daily_token_limit ? `日 ${fmtNum(k.daily_token_limit)}` : "",
          k.total_token_limit ? `总 ${fmtNum(k.total_token_limit)}` : "",
          k.expires_at ? `止 ${fmtTime(k.expires_at)}` : "",
        ].filter(Boolean);
        return `<tr>
          <td>
            <div style="font-weight:600">${esc(k.name)}${grantTag}</div>
            <div class="muted mono" style="font-size:11.5px">${esc(k.key_prefix)}</div>
          </td>
          <td>${k.enabled ? `<span class="pool-badge pool-badge-ready">启用</span>` : `<span class="pool-badge pool-badge-disabled">停用</span>`}</td>
          <td class="mono" style="font-size:12px">
            <div>${k.grant_id ? "专属池隔离" : `组: ${esc(k.group_name || "全部")}`} · ${esc(k.strategy)}</div>
            <div class="muted" style="font-size:11px">粘性 TTL ${k.sticky_ttl_seconds}s</div>
          </td>
          <td style="font-size:12px">
            <div><span class="pool-badge ${k.default_service_tier === "priority" ? "pool-badge-fast" : "pool-badge-disabled"}">${esc(tierLabel[k.default_service_tier] || k.default_service_tier)}</span> ${k.expose_fast_models ? `<span class="muted">-fast✅</span>` : ""}</div>
            <div class="muted mono" style="font-size:11px;margin-top:3px">${k.use_account_proxy ? "代理隔离" : "直连"}${limits.length ? ` · ${esc(limits.join(" · "))}` : " · 无限流"}</div>
          </td>
          <td class="mono" style="font-size:11.5px;max-width:220px;word-break:break-all">${allowHtml}${esc(aliasText || (allowed.length ? "" : "-"))}</td>
          <td class="mono" style="font-size:12px">
            <div>${k.total_requests} 次 · ${fmtUsd(k.total_cost_usd || 0, 3)}</div>
            <div class="muted">${fmtNum(k.total_input_tokens)}in (${k.cache_hit_rate || 0}%C) / ${fmtNum(k.total_output_tokens)}out</div>
          </td>
          <td class="text-right">
            <div class="pool-row-actions">
              <button type="button" class="btn btn-xs btn-ghost" data-key-act="edit" data-id="${k.id}">编辑</button>
              <button type="button" class="btn btn-xs btn-secondary" data-key-act="toggle" data-id="${k.id}" data-enabled="${k.enabled ? "1" : "0"}">${k.enabled ? "停用" : "启用"}</button>
              <button type="button" class="btn btn-xs btn-danger" data-key-act="delete" data-id="${k.id}">删除</button>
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

  function renderLogTimingCell(l) {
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

  function sortModelsNewestFirst(models) {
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

  function getSelectedPgModel() {
    return ($("pgModelInput").value || "").trim();
  }

  function updatePgModelTriggerUI() {
    const val = getSelectedPgModel();
    const m = (state.pgModels || []).find((x) => x.id === val);
    $("pgModelTriggerVal").textContent = val || "选择或输入测试模型...";
    const badges = [];
    if (m && m.visibility !== "list") badges.push(`<span class="mp-pill mp-pill-hide">隐藏</span>`);
    if (m && m.context_window) badges.push(`<span class="mp-pill mp-pill-ctx mono">${esc(fmtCtx(m.context_window))}</span>`);
    $("pgModelTriggerBadges").innerHTML = badges.join("");
  }

  function setSelectedPgModel(modelId, syncFast = false) {
    let target = (modelId || "").trim();
    const wasFastSuffix = target.toLowerCase().endsWith("-fast") && target.length > 5;
    if (wasFastSuffix) target = target.slice(0, -5);
    $("pgModelInput").value = target;
    updatePgModelTriggerUI();
    if (syncFast && wasFastSuffix) {
      $("pgFastModeCheck").checked = true;
    }
  }

  function closePgModelPicker() {
    $("pgModelPicker").classList.remove("open");
    $("pgModelMenu").classList.add("hidden");
    $("pgModelTrigger").setAttribute("aria-expanded", "false");
  }

  function openPgModelPicker() {
    $("pgModelPicker").classList.add("open");
    $("pgModelMenu").classList.remove("hidden");
    $("pgModelTrigger").setAttribute("aria-expanded", "true");
    $("pgModelSearch").value = "";
    renderPgModelPickerList();
    setTimeout(() => $("pgModelSearch").focus(), 20);
  }

  function renderPgModelPickerList() {
    const host = $("pgModelListBox");
    if (!host) return;
    const all = state.pgModels || [];
    const curVal = getSelectedPgModel();
    const filter = state.pgModelFilter || "all";
    const kw = ($("pgModelSearch").value || "").trim();
    const kwL = kw.toLowerCase();

    const filtered = all.filter((m) => {
      if (filter === "std" && m.visibility !== "list") return false;
      if (filter === "hide" && m.visibility === "list") return false;
      if (kwL) {
        const hay = `${m.id} ${m.display_name || ""}`.toLowerCase();
        if (!hay.includes(kwL)) return false;
      }
      return true;
    });

    const mkItem = (m) => {
      const active = m.id === curVal;
      const pills = [];
      if (m.visibility !== "list") pills.push(`<span class="mp-pill mp-pill-hide">隐藏</span>`);
      if (m.context_window) pills.push(`<span class="mp-pill mp-pill-ctx mono">${esc(fmtCtx(m.context_window))}</span>`);
      if (active) pills.push(`<span class="mp-check">✓</span>`);
      return `<button type="button" class="mp-item ${active ? "active" : ""}" data-mp-pick="${esc(m.id)}" role="option" aria-selected="${active ? "true" : "false"}">
        <span class="mp-item-slug mono">${esc(m.id)}</span>
        <span class="mp-item-meta">${pills.join("")}</span>
      </button>`;
    };

    const htmlParts = [];
    if (filter === "all" && !kwL) {
      const std = filtered.filter((m) => m.visibility === "list");
      const hide = filtered.filter((m) => m.visibility !== "list");
      if (std.length) {
        htmlParts.push(`<div class="mp-group-label">主力模型 (${std.length}) · Fast 加速请用下方勾选框切换</div>`);
        htmlParts.push(std.map(mkItem).join(""));
      }
      if (hide.length) {
        htmlParts.push(`<div class="mp-group-label">隐藏 / 其他模型 (${hide.length})</div>`);
        htmlParts.push(hide.map(mkItem).join(""));
      }
    } else if (filtered.length) {
      htmlParts.push(filtered.map(mkItem).join(""));
    }

    if (kw && !all.some((m) => m.id.toLowerCase() === kwL)) {
      htmlParts.push(`<button type="button" class="mp-item mp-custom-item" data-mp-pick="${esc(kw)}">
        <span class="mp-item-slug mono">+ 使用自定义模型：${esc(kw)}</span>
        <span class="mp-item-meta"><span class="mp-pill mp-pill-ctx">Enter</span></span>
      </button>`);
    }

    host.innerHTML = htmlParts.length ? htmlParts.join("") : `<div class="mp-empty">暂无匹配模型，可直接输入任意模型 ID</div>`;
  }

  function populatePgModelSelect(models) {
    // Exclude virtual *-fast aliases here because the playground has a dedicated ⚡ Fast checkbox
    const baseModels = (models || []).filter((m) => !m.is_fast && !String(m.id || "").toLowerCase().endsWith("-fast"));
    state.pgModels = sortModelsNewestFirst(baseModels);
    const cur = getSelectedPgModel();
    if (!cur && state.pgModels.length) {
      const firstStd = state.pgModels.find((m) => m.visibility === "list") || state.pgModels[0];
      if (firstStd) $("pgModelInput").value = firstStd.id;
    }
    updatePgModelTriggerUI();
    if (!$("pgModelMenu").classList.contains("hidden")) {
      renderPgModelPickerList();
    }
  }

  function renderLogs() {
    const tbody = $("gatewayLogsTbody");
    const badge = $("pgLogsBadge");
    const total = Math.max(state.logTotal || 0, state.logs.length);
    const totalPages = Math.max(1, Math.ceil(total / Math.max(1, state.logLimit || 80)));
    if (badge) badge.textContent = String(total);
    if ($("logsPageInfo")) {
      $("logsPageInfo").textContent = `共 ${total} 条 · 第 ${state.logPage} / ${totalPages} 页`;
    }
    if ($("btnLogsPrev")) $("btnLogsPrev").disabled = state.logPage <= 1;
    if ($("btnLogsNext")) $("btnLogsNext").disabled = state.logPage >= totalPages;
    if (!state.logs.length) {
      tbody.innerHTML = `<tr><td colspan="9" class="pool-empty">暂无网关调用日志</td></tr>`;
      return;
    }
    tbody.innerHTML = state.logs
      .map((l) => {
        const ok = l.status_code >= 200 && l.status_code < 300;
        const fastBadge = l.service_tier === "priority" ? `<span class="pool-badge pool-badge-fast">⚡Fast</span>` : "";
        const cPct = l.input_tokens > 0 && l.cached_tokens > 0 ? ` (${Math.round((l.cached_tokens * 100) / l.input_tokens)}%)` : "";
        const modelStr = `${l.requested_model || "-"}${l.upstream_model && l.upstream_model !== l.requested_model ? ` → ${l.upstream_model}` : ""}`;
        const noteFull = l.error_code ? `[${l.error_code}] ${l.error_message || ""}`.trim() : "OK";
        const noteHtml = l.error_code
          ? `<div class="log-note-text is-err" data-log-note-toggle="1" title="点击展开 / 收起完整报错信息">${esc(noteFull)}</div>`
          : `<span class="muted" style="font-size:12px">OK</span>`;
        const scopeBadge =
          l.scope === "shared"
            ? `<div style="margin-top:2px"><span class="pool-badge pool-badge-purple" style="font-size:10.5px;padding:1px 6px">👤 ${esc(l.grant_name || "专属分发")}</span></div>`
            : `<div class="muted" style="font-size:10.5px;margin-top:2px">🌐 公共池</div>`;
        return `<tr>
          <td class="mono log-time-cell">${fmtTime(l.created_at)}</td>
          <td style="white-space:nowrap">
            <div style="font-weight:600;font-size:12.5px">${esc(l.api_key_name)}</div>
            ${scopeBadge}
          </td>
          <td style="max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(l.pool_label)}">${esc(l.pool_label)}</td>
          <td class="mono log-endpoint-cell">
            <div class="log-model-line"><span>${esc(modelStr)}</span>${fastBadge}</div>
            <div class="log-ep-sub">${esc(l.endpoint)}</div>
          </td>
          <td style="white-space:nowrap"><span class="pool-badge ${ok ? "pool-badge-ready" : "pool-badge-failed"}">${l.status_code}</span>${l.failover_attempts > 1 ? ` <span class="muted mono">×${l.failover_attempts}</span>` : ""}</td>
          <td class="mono log-timing-cell" style="font-size:12px">${renderLogTimingCell(l)}</td>
          <td class="mono" style="font-size:12px;white-space:nowrap">${l.input_tokens} / <span class="text-cyan">${l.cached_tokens || 0}${cPct}</span> / ${l.output_tokens}</td>
          <td class="mono" style="font-size:12px;white-space:nowrap">${fmtUsd(l.est_cost_usd || 0, 4)}</td>
          <td class="log-note-cell">${noteHtml}</td>
        </tr>`;
      })
      .join("");
  }

  function updateGrantAdvSummary() {
    const el = $("geAdvSummaryText");
    if (!el) return;
    const strat = $("geStrategySelect").value || "quota_aware";
    const tierMap = { auto: "自动Fast", priority: "⚡强制Fast", default: "仅标准" };
    const tier = tierMap[$("geServiceTierSelect").value] || "自动Fast";
    const rpm = Number($("geRpmInput").value || 0);
    const tpm = Number($("geTpmInput").value || 0);
    const daily = Number($("geDailyTokInput").value || 0);
    const total = Number($("geTotalTokInput").value || 0);
    const dailyUsd = Number($("geDailyUsdInput").value || 0);
    const totalUsd = Number($("geTotalUsdInput").value || 0);
    const models = parseCommaList($("geAllowedModelsInput").value);
    const parts = [strat, tier];
    if (rpm) parts.push(`RPM ${rpm}`);
    if (tpm) parts.push(`TPM ${fmtNum(tpm)}`);
    if (daily) parts.push(`日 ${fmtNum(daily)}`);
    if (total) parts.push(`总 ${fmtNum(total)}`);
    if (dailyUsd) parts.push(`日限$${dailyUsd}`);
    if (totalUsd) parts.push(`总限$${totalUsd}`);
    if (models.length) parts.push(`${models.length}个白名单`);
    if (parts.length === 2) parts.push("无限流");
    el.textContent = parts.join(" · ");
  }

  function renderGrantEditorAccountPicker() {
    const host = $("geAccountsList");
    if (!host) return;
    const accs = state.allAccounts.length ? state.allAccounts : state.accounts;
    const kw = ($("geAccSearchInput").value || "").trim().toLowerCase();
    const publicOnly = Boolean($("geAccPublicOnly").checked);
    const curGid = state.geEditingGrantId;

    $("geSelectedCountBadge").textContent = `已选 ${state.geSelectedIds.size} 个`;

    const filtered = accs.filter((a) => {
      const isPicked = state.geSelectedIds.has(a.id);
      if (publicOnly && !isPicked && a.assigned_grant_id && a.assigned_grant_id !== curGid) {
        return false;
      }
      if (kw) {
        const hay = `${a.id} ${a.label || ""} ${a.siwc_email || ""} ${a.workspace_name || ""} ${a.group_name || ""}`.toLowerCase();
        if (!hay.includes(kw)) return false;
      }
      return true;
    });

    if (!filtered.length) {
      host.innerHTML = `<div class="muted" style="font-size:12px;padding:14px;text-align:center">${
        accs.length ? "没有匹配的号池账号（可取消勾选「仅看未分配」或清空搜索词）" : "当前号池暂无账号，请先接入 SIWC 账号。"
      }</div>`;
      return;
    }

    host.innerHTML = filtered
      .map((a) => {
        const picked = state.geSelectedIds.has(a.id);
        const pRem = a.quota_primary_used_pct != null ? `${Math.max(0, 100 - a.quota_primary_used_pct)}%` : "--";
        const sRem = a.quota_secondary_used_pct != null ? `${Math.max(0, 100 - a.quota_secondary_used_pct)}%` : "--";
        let ownerPill = `<span class="pool-badge pool-badge-ready">公共池</span>`;
        if (a.assigned_grant_id && a.assigned_grant_id !== curGid) {
          ownerPill = `<span class="pool-badge pool-badge-purple">已属: ${esc(a.assigned_grant_name || `#${a.assigned_grant_id}`)}</span>`;
        } else if (a.assigned_grant_id && a.assigned_grant_id === curGid) {
          ownerPill = `<span class="pool-badge pool-badge-purple">当前专属</span>`;
        }
        return `<label class="grant-picker-row ${picked ? "picked" : ""}">
          <div class="grant-picker-row-left">
            <input type="checkbox" data-ge-acc-id="${a.id}" ${picked ? "checked" : ""} />
            <div style="min-width:0;flex:1">
              <div class="grant-picker-row-name">#${a.id} ${esc(a.label || a.siwc_email || "未命名")}</div>
              <div class="muted mono" style="font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(a.siwc_email || "-")}${a.workspace_name ? ` · ${esc(a.workspace_name)}` : ""}</div>
            </div>
          </div>
          <div class="grant-picker-row-right mono">
            <span class="muted">5h ${pRem} / 7d ${sRem}</span>
            ${statusBadgeHtml(a.status)}
            ${ownerPill}
          </div>
        </label>`;
      })
      .join("");
  }

  function renderGrants() {
    const host = $("grantsListHost");
    const badge = $("tabGrantsBadge");
    const allAccs = state.allAccounts.length ? state.allAccounts : state.accounts;
    const sharedAccCnt = allAccs.filter((a) => a.assigned_grant_id != null).length;
    const publicAccCnt = Math.max(0, allAccs.length - sharedAccCnt);

    if (badge) {
      if (state.grants.length > 0) {
        badge.textContent = String(state.grants.length);
        badge.classList.remove("hidden");
      } else {
        badge.classList.add("hidden");
      }
    }

    const statsEl = $("grantsSummaryStats");
    if (statsEl) {
      statsEl.innerHTML = [
        `<span class="grants-stat-chip">分发 <strong>${state.grants.length}</strong></span>`,
        `<span class="grants-stat-chip chip-purple">已隔离专属号 <strong>${sharedAccCnt}</strong></span>`,
        `<span class="grants-stat-chip chip-emerald">可分配公共号 <strong>${publicAccCnt}</strong></span>`,
      ].join("");
    }

    const logScopeSel = $("logScopeFilter");
    if (logScopeSel) {
      const curSc = logScopeSel.value;
      const scopeParts = [
        `<option value="">全部归属</option>`,
        `<option value="public">🌐 仅公共池</option>`,
        `<option value="shared">🎁 仅专属分发</option>`,
      ];
      if (state.grants.length) {
        scopeParts.push(
          `<optgroup label="按指定分发查看">${state.grants
            .map((g) => `<option value="grant:${g.id}">👤 ${esc(g.name)}</option>`)
            .join("")}</optgroup>`
        );
      }
      logScopeSel.innerHTML = scopeParts.join("");
      logScopeSel.value = curSc;
    }

    if (!host) return;
    const kw = ($("grantSearchInput") ? $("grantSearchInput").value : "").trim().toLowerCase();
    const list = state.grants.filter((g) => {
      if (!kw) return true;
      const accTxt = (g.assigned_accounts || []).map((a) => `${a.id} ${a.label} ${a.siwc_email || ""}`).join(" ");
      return `${g.name} ${g.notes || ""} ${g.token_prefix} ${accTxt}`.toLowerCase().includes(kw);
    });

    if (!state.grants.length) {
      host.innerHTML = `<div class="grants-empty-hero">
        <div class="grants-empty-icon">🎁</div>
        <h3>暂未创建专属分发</h3>
        <p class="muted">将指定号池账号独立分配给个人并移出公共池；接收人凭链接访问 <code>/share</code> 查看额度并自建 API Key，其余路由与限流由管理员锁死。也可以直接在「号池账号卡片」勾选账号后点「🎁 分配给个人」。</p>
        <button type="button" class="btn btn-primary" data-open-create-grant="1">+ 创建首个专属分发</button>
      </div>`;
      return;
    }

    if (!list.length) {
      host.innerHTML = `<div class="pool-empty-card">没有匹配搜索词「${esc(kw)}」的专属分发记录。</div>`;
      return;
    }

    const tierLabel = { auto: "自动Fast", priority: "⚡强制Fast", default: "禁Fast" };
    host.innerHTML = list
      .map((g) => {
        const accs = g.assigned_accounts || [];
        const chips = accs.length
          ? accs
              .map((a) => {
                const pRem = a.quota_primary_used_pct != null ? `${Math.max(0, 100 - a.quota_primary_used_pct)}%` : "--";
                const dot = a.status === "ready" ? "🟢" : a.status === "cooling" ? "🟡" : "🔴";
                return `<span class="grant-acc-chip mono">${dot} #${a.id} ${esc(a.label)} · 5h剩${pRem}</span>`;
              })
              .join("")
          : `<span class="muted" style="font-size:12px">未分配账号（点击下方「编辑 / 调配号」分配）</span>`;
        const u = g.usage || {};
        const pills = [
          `策略: ${g.locked_strategy}`,
          `Fast: ${tierLabel[g.locked_service_tier] || g.locked_service_tier}`,
          g.locked_rpm_limit ? `RPM ${g.locked_rpm_limit}` : "",
          g.locked_tpm_limit ? `TPM ${fmtNum(g.locked_tpm_limit)}` : "",
          g.locked_daily_token_limit ? `日Tok ${fmtNum(g.locked_daily_token_limit)}` : "",
          g.locked_total_token_limit ? `总Tok ${fmtNum(g.locked_total_token_limit)}` : "",
          g.locked_daily_usd_limit > 0 ? `日预算 ${fmtUsd(g.locked_daily_usd_limit, 2)}` : "",
          g.locked_total_usd_limit > 0 ? `总预算 ${fmtUsd(g.locked_total_usd_limit, 2)}` : "",
          (g.locked_allowed_models || []).length ? `白名单: ${g.locked_allowed_models.join(",")}` : "",
          g.expires_at ? `到期 ${fmtTime(g.expires_at)}` : "长期有效",
        ].filter(Boolean);
        const dailyUsdCapStr = g.locked_daily_usd_limit > 0 ? ` / ${fmtUsd(g.locked_daily_usd_limit, 2)}` : "";
        const totalUsdCapStr = g.locked_total_usd_limit > 0 ? ` / ${fmtUsd(g.locked_total_usd_limit, 2)}` : "";
        return `<article class="grant-card ${g.enabled ? "" : "disabled"}">
          <div class="grant-card-head">
            <div>
              <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
                <strong style="font-size:15px">${esc(g.name)}</strong>
                ${g.enabled ? `<span class="pool-badge pool-badge-ready">启用</span>` : `<span class="pool-badge pool-badge-disabled">已停用</span>`}
              </div>
              <div class="muted mono" style="font-size:11.5px;margin-top:3px">${esc(g.token_prefix)}${g.last_accessed_at ? ` · 最近访问 ${fmtTime(g.last_accessed_at)}` : " · 尚未访问"}</div>
            </div>
            <span class="pool-badge pool-badge-purple mono">Key ${g.keys_count}/${g.max_api_keys}</span>
          </div>

          ${g.notes ? `<div class="muted" style="font-size:12px">备注：${esc(g.notes)}</div>` : ""}

          <div class="grant-card-kpis">
            <div class="acc-stat-tile">
              <div class="acc-stat-k">专属号 · 今日/7d请求</div>
              <div class="acc-stat-v mono text-emerald">${g.assigned_ready_count}/${accs.length} · ${u.req_today || 0}/${u.req_7d || 0}次</div>
            </div>
            <div class="acc-stat-tile">
              <div class="acc-stat-k">今日消耗 / 5h已耗</div>
              <div class="acc-stat-v mono text-cyan">${fmtUsd(u.usd_today || 0, 2)}${dailyUsdCapStr} · 5h ${fmtUsd(g.usd_5h_spent || 0, 2)}</div>
            </div>
            <div class="acc-stat-tile">
              <div class="acc-stat-k">累计消耗${g.locked_total_usd_limit > 0 ? " / 总预算" : ""}</div>
              <div class="acc-stat-v mono">${fmtUsd(u.usd_total != null ? u.usd_total : g.total_spent_usd || 0, 2)}${totalUsdCapStr}</div>
            </div>
          </div>

          <div class="grant-acc-chips">${chips}</div>

          <div class="grant-policy-pills mono">
            ${pills.map((p) => `<span class="grant-policy-pill">${esc(p)}</span>`).join("")}
          </div>

          <div class="grant-card-foot">
            <div class="pool-row-actions">
              <button type="button" class="acc-act-btn primary" data-grant-act="copy_link" data-id="${g.id}" title="一键复制带专属令牌的 /share 门户访问链接">📋 复制链接</button>
              ${g.share_path ? `<a href="${esc(g.share_path)}" target="_blank" rel="noopener noreferrer" class="acc-act-btn cyan" style="text-decoration:none" title="在新标签页预览该用户专属门户">↗ 访问</a>` : ""}
              <button type="button" class="acc-act-btn" data-grant-act="logs" data-id="${g.id}" title="直接筛选查看该专属分发的调用日志">📜 日志</button>
              <button type="button" class="acc-act-btn" data-grant-act="edit" data-id="${g.id}">⚙ 编辑</button>
              <button type="button" class="acc-act-btn" data-grant-act="reset_token" data-id="${g.id}">🔁 重置</button>
            </div>
            <div class="pool-row-actions">
              <button type="button" class="acc-act-btn" data-grant-act="toggle" data-id="${g.id}" data-enabled="${g.enabled ? "1" : "0"}">${g.enabled ? "停用" : "启用"}</button>
              <button type="button" class="acc-act-btn danger" data-grant-act="delete" data-id="${g.id}">🗑</button>
            </div>
          </div>
        </article>`;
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
    if ($("accScopeFilter") && $("accScopeFilter").value) params.set("scope", $("accScopeFilter").value);
    if ($("accGroupFilter").value) params.set("group_name", $("accGroupFilter").value);
    if (state.activeStatusPill) params.set("status", state.activeStatusPill);
    if ($("accQuotaFilter").value) params.set("quota_filter", $("accQuotaFilter").value);
    if ($("accFastFilter").value) params.set("fast_mode", $("accFastFilter").value);
    if ($("accProxyModeFilter") && $("accProxyModeFilter").value) params.set("proxy_mode", $("accProxyModeFilter").value);
    if ($("accSortSelect").value) params.set("sort_by", $("accSortSelect").value);
    state.accounts = await api(`/api/pool/accounts?${params.toString()}`);
    if (!params.get("search") && !params.get("scope") && !params.get("group_name") && !params.get("status") && !params.get("quota_filter") && !params.get("fast_mode") && !params.get("proxy_mode")) {
      state.allAccounts = state.accounts;
    }
    renderAccounts();
  }

  async function loadGrants() {
    const [grants, allAccs] = await Promise.all([api("/api/pool/grants"), api("/api/pool/accounts")]);
    state.grants = grants || [];
    state.allAccounts = allAccs || [];
    renderGrants();
  }

  async function fetchTasksRaw() {
    const params = new URLSearchParams({ limit: "120" });
    if ($("taskStatusFilter").value) params.set("status", $("taskStatusFilter").value);
    return api(`/api/pool/tasks?${params.toString()}`);
  }

  async function loadTasks() {
    const res = await fetchTasksRaw();
    state.tasks = res.items || [];
    state.taskCounts = res.counts || {};
    renderTasks();
    if (res.browser_job) renderBrowserJob(res.browser_job);
  }

  async function loadKeys() {
    state.keys = await api("/api/pool/keys");
    renderKeys();
  }

  function buildLogsQueryParams(limit = 80, offset = 0) {
    const params = new URLSearchParams({ limit: String(limit) });
    if (offset > 0) params.set("offset", String(offset));
    const scVal = $("logScopeFilter") ? $("logScopeFilter").value : "";
    if (scVal.startsWith("grant:")) {
      params.set("grant_id", scVal.slice(6));
    } else if (scVal) {
      params.set("scope", scVal);
    }
    if ($("logStatusFilter").value) params.set("status_filter", $("logStatusFilter").value);
    if ($("logKeyFilter") && $("logKeyFilter").value) params.set("api_key_id", $("logKeyFilter").value);
    if ($("logAccountFilter") && $("logAccountFilter").value) params.set("pool_account_id", $("logAccountFilter").value);
    if ($("logTierFilter") && $("logTierFilter").value) params.set("service_tier", $("logTierFilter").value);
    if ($("logModelInput") && $("logModelInput").value.trim()) params.set("model", $("logModelInput").value.trim());
    if ($("logSearchInput") && $("logSearchInput").value.trim()) params.set("search", $("logSearchInput").value.trim());
    return params;
  }

  async function loadLogs(resetPage = false) {
    if (resetPage) state.logPage = 1;
    const lim = Number(($("logLimitSelect") && $("logLimitSelect").value) || state.logLimit || 80);
    state.logLimit = lim;
    const offset = Math.max(0, (state.logPage - 1) * lim);
    const params = buildLogsQueryParams(lim, offset);
    const res = await fetch(`/api/pool/logs?${params.toString()}`, { credentials: "same-origin" });
    if (res.status === 401) {
      $("poolAdminGate").classList.remove("hidden");
      throw new Error("需要管理员密码登录");
    }
    if (!res.ok) throw new Error(`加载日志失败 (HTTP ${res.status})`);
    const totHdr = Number(res.headers.get("X-Total-Count") || "0");
    const rows = await res.json();
    state.logs = rows || [];
    state.logTotal = Number.isFinite(totHdr) && totHdr > 0 ? totHdr : state.logs.length;
    renderLogs();
  }

  async function loadEligibleAccounts() {
    const params = new URLSearchParams({ limit: "80" });
    if ($("eligibleSearchInput").value.trim()) params.set("search", $("eligibleSearchInput").value.trim());
    if ($("eligibleRoleFilter").value) params.set("role", $("eligibleRoleFilter").value);
    const res = await api(`/api/pool/eligible-team-accounts?${params.toString()}`);
    state.eligible = res.items || [];
    renderEligibleAccounts();
  }

  async function refreshAll() {
    await Promise.all([loadOverview(), loadAccounts(), loadGrants(), loadTasks(), loadKeys(), loadLogs()]);
  }

  // Modals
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
    $("editPoolAllowFast").checked = Boolean(a.allow_fast_mode);
    $("editPoolProxyMode").value = a.request_proxy_mode || (a.use_proxy ? "warp" : "direct");
    $("editPoolProxyUrl").value = a.proxy_url || "";
    $("editPoolModal").classList.remove("hidden");
  }

  function updateKeyAdvSummary() {
    const el = $("keAdvSummaryText");
    if (!el) return;
    const sticky = Number($("keStickyInput").value || 0);
    const rpm = Number($("keRpmInput").value || 0);
    const tpm = Number($("keTpmInput").value || 0);
    const daily = Number($("keDailyTokInput").value || 0);
    const total = Number($("keTotalTokInput").value || 0);
    const exp = $("keExpiresInput").value;
    const models = parseCommaList($("keAllowedModelsInput").value);
    const parts = [`粘性 ${sticky}s`];
    if (rpm) parts.push(`RPM ${rpm}`);
    if (tpm) parts.push(`TPM ${fmtNum(tpm)}`);
    if (daily) parts.push(`日 ${fmtNum(daily)}`);
    if (total) parts.push(`总 ${fmtNum(total)}`);
    if (models.length) parts.push(`${models.length}个白名单`);
    parts.push(exp ? "已设到期" : "永不过期");
    el.textContent = parts.join(" · ");
  }

  function openKeyEditor(keyId = null) {
    const isEdit = keyId !== null && keyId !== undefined && keyId !== "";
    const k = isEdit ? state.keys.find((x) => x.id === Number(keyId)) : null;
    if (isEdit && !k) return;

    $("keyEditorId").value = k ? String(k.id) : "";
    $("keyEditorTitle").textContent = k ? `编辑 API Key #${k.id} (${k.key_prefix})` : "生成网关 API Key";
    $("btnSubmitKeyEditor").textContent = k ? "保存 Key 配置" : "+ 生成 API Key";
    $("keEnabledRow").classList.toggle("hidden", !k);

    $("keNameInput").value = k ? k.name || "" : "";
    $("keGroupInput").value = k ? k.group_name || "" : "";
    $("keStrategySelect").value = k ? k.strategy || "quota_aware" : "quota_aware";
    $("keServiceTierSelect").value = k ? k.default_service_tier || "auto" : "auto";
    $("keExposeFastCheck").checked = k ? Boolean(k.expose_fast_models) : true;
    $("keUseProxyCheck").checked = k ? Boolean(k.use_account_proxy) : true;
    $("keEnabledCheck").checked = k ? Boolean(k.enabled) : true;

    $("keStickyInput").value = String(k ? k.sticky_ttl_seconds ?? 600 : 600);
    $("keRpmInput").value = String(k ? k.rpm_limit ?? 0 : 0);
    $("keTpmInput").value = String(k ? k.tpm_limit ?? 0 : 0);
    $("keDailyTokInput").value = String(k ? k.daily_token_limit ?? 0 : 0);
    $("keTotalTokInput").value = String(k ? k.total_token_limit ?? 0 : 0);
    $("keExpiresInput").value = k ? toDatetimeLocalValue(k.expires_at) : "";
    $("keAllowedModelsInput").value = k ? (k.allowed_models || []).join(", ") : "";
    const aliases = k && k.model_aliases && Object.keys(k.model_aliases).length ? JSON.stringify(k.model_aliases, null, 2) : "";
    $("keAliasesInput").value = aliases;

    const hasAdv = Boolean(
      k &&
        (k.rpm_limit ||
          k.tpm_limit ||
          k.daily_token_limit ||
          k.total_token_limit ||
          k.expires_at ||
          (k.allowed_models && k.allowed_models.length) ||
          aliases)
    );
    $("keAdvDetails").open = hasAdv;
    updateKeyAdvSummary();
    $("keyEditorModal").classList.remove("hidden");
    setTimeout(() => $("keNameInput").focus(), 40);
  }

  function openModelsModal(poolId) {
    const a = state.accounts.find((x) => x.id === Number(poolId));
    if (!a) return;
    $("modelsModalTitle").textContent = `#${a.id} ${a.label || a.siwc_email} 支持模型矩阵 (${a.models_count} 个)`;
    const models = a.models || [];
    const tbody = $("modelsModalTbody");
    if (!models.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="pool-empty">尚未同步模型，请点击「探活」同步。</td></tr>`;
    } else {
      tbody.innerHTML = models
        .map((m) => `<tr>
          <td class="mono" style="font-weight:600">${esc(m.slug)}</td>
          <td>${esc(m.display_name || m.slug)}</td>
          <td><span class="pool-badge ${m.visibility === "list" ? "pool-badge-ready" : "pool-badge-disabled"}">${esc(m.visibility || "list")}</span></td>
          <td class="mono">${fmtCtx(m.context_window)}</td>
          <td class="mono" style="font-size:12px">${esc((m.input_modalities || ["text"]).join(", "))}</td>
          <td class="mono" style="font-size:11.5px">${esc((m.supported_reasoning_levels || []).join(", ") || "-")}</td>
        </tr>`)
        .join("");
    }
    $("modelsModal").classList.remove("hidden");
  }

  function openTaskLogsModal(taskId) {
    const t = state.tasks.find((x) => x.id === Number(taskId));
    if (!t) return;
    $("taskLogsModalTitle").textContent = `任务 #${t.id} 日志 · ${t.email} (${t.status})`;
    $("taskLogsModalPre").textContent = (t.logs && t.logs.length) ? t.logs.join("\n") : (t.message || "(暂无日志)");
    $("taskLogsModal").classList.remove("hidden");
  }

  async function openPolicyModal() {
    try {
      const pol = await api("/api/pool/policy");
      state.policy = pol;
      $("polSoftQuotaPct").value = String(pol.soft_quota_limit_pct ?? 90);
      $("polCbThreshold").value = String(pol.circuit_breaker_threshold ?? 4);
      $("polCbCooldown").value = String(pol.circuit_breaker_cooldown_minutes ?? 15);
      $("polLogDays").value = String(pol.log_retention_days ?? 14);
      $("polAutoSyncMins").value = String(pol.auto_quota_sync_minutes ?? 30);
      if ($("polAutoReloginCheck")) $("polAutoReloginCheck").checked = pol.auto_relogin_on_quota_fail !== false;
      $("polWarpProxyUrl").value = pol.warp_proxy_url || "";
      $("polPriceIn").value = String(pol.price_input_per_m ?? 2.5);
      $("polPriceCached").value = String(pol.price_cached_per_m ?? 0.25);
      $("polPriceOut").value = String(pol.price_output_per_m ?? 15);
      $("polFastMult").value = String(pol.fast_cost_multiplier ?? 2);
      $("poolPolicyModal").classList.remove("hidden");
    } catch (e) {
      toast(e.message, "err");
    }
  }

  function openGrantEditor(grantId = null, preselectedIds = []) {
    const isEdit = grantId !== null && grantId !== undefined && grantId !== "";
    const g = isEdit ? state.grants.find((x) => x.id === Number(grantId)) : null;
    if (isEdit && !g) return;

    state.geEditingGrantId = g ? g.id : null;
    state.geSelectedIds = new Set((g ? g.assigned_account_ids || [] : preselectedIds || []).map(Number));

    $("grantEditorId").value = g ? String(g.id) : "";
    $("grantEditorTitle").textContent = g ? `编辑专属分发 #${g.id} · ${g.name}` : "新建专属分发令牌";
    $("btnSubmitGrantEditor").textContent = g ? "保存修改并同步至个人 Key" : "+ 创建专属分发并生成链接";
    $("geEnabledRow").classList.toggle("hidden", !g);

    $("geNameInput").value = g ? g.name || "" : "";
    $("geMaxKeysInput").value = String(g ? g.max_api_keys || 3 : 3);
    $("geNotesInput").value = g ? g.notes || "" : "";
    $("geExpiresInput").value = g ? toDatetimeLocalValue(g.expires_at) : "";
    $("geEnabledCheck").checked = g ? Boolean(g.enabled) : true;

    $("geStrategySelect").value = g ? g.locked_strategy || "quota_aware" : "quota_aware";
    $("geServiceTierSelect").value = g ? g.locked_service_tier || "auto" : "auto";
    $("geRpmInput").value = String(g ? g.locked_rpm_limit || 0 : 0);
    $("geTpmInput").value = String(g ? g.locked_tpm_limit || 0 : 0);
    $("geDailyTokInput").value = String(g ? g.locked_daily_token_limit || 0 : 0);
    $("geTotalTokInput").value = String(g ? g.locked_total_token_limit || 0 : 0);
    $("geDailyUsdInput").value = String(g ? g.locked_daily_usd_limit || 0 : 0);
    $("geTotalUsdInput").value = String(g ? g.locked_total_usd_limit || 0 : 0);
    $("geAllowedModelsInput").value = g ? (g.locked_allowed_models || []).join(", ") : "";
    $("geExposeFastCheck").checked = g ? Boolean(g.locked_expose_fast_models) : true;
    $("geUseProxyCheck").checked = g ? Boolean(g.locked_use_account_proxy) : true;

    $("geAccSearchInput").value = "";
    $("geAccPublicOnly").checked = !g;
    // Auto-expand advanced box only if editing a grant that already has custom restrictions
    const hasCustomAdv = Boolean(
      g &&
        (g.locked_rpm_limit ||
          g.locked_tpm_limit ||
          g.locked_daily_token_limit ||
          g.locked_total_token_limit ||
          g.locked_daily_usd_limit ||
          g.locked_total_usd_limit ||
          (g.locked_allowed_models && g.locked_allowed_models.length) ||
          g.locked_service_tier !== "auto")
    );
    $("geAdvDetails").open = hasCustomAdv;

    updateGrantAdvSummary();
    renderGrantEditorAccountPicker();
    $("grantEditorModal").classList.remove("hidden");
    setTimeout(() => $("geNameInput").focus(), 40);
  }

  function showGrantTokenBanner(sharePath, rawToken) {
    const fullUrl = `${window.location.origin}${sharePath}`;
    $("newGrantShareUrl").textContent = fullUrl;
    $("newGrantRawToken").textContent = rawToken;
    $("btnOpenGrantLink").href = fullUrl;
    $("newGrantBanner").classList.remove("hidden");
    $("newGrantBanner").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function toggleInlineNoVnc(forceExpand = null) {
    const wrap = $("inlineNoVncWrap");
    const frame = $("inlineNoVncFrame");
    const btn = $("btnToggleInlineNoVnc");
    state.noVncExpanded = forceExpand !== null ? forceExpand : !state.noVncExpanded;
    if (state.noVncExpanded) {
      if (!frame.src || frame.src === "about:blank") {
        frame.src = "/novnc/vnc.html?autoconnect=true&resize=scale";
      }
      wrap.classList.remove("hidden");
      btn.textContent = "🖥 收起内嵌 noVNC";
    } else {
      wrap.classList.add("hidden");
      frame.src = "about:blank";
      btn.textContent = "🖥 展开内嵌 noVNC";
    }
  }

  async function enqueueBatchTasks(taskType, items) {
    if (!items.length) {
      toast("请先勾选至少一个账号", "err");
      return;
    }
    const res = await api("/api/pool/tasks/enqueue", {
      method: "POST",
      body: JSON.stringify({ task_type: taskType, items }),
    });
    const note = `已入队 ${res.enqueued} 条${res.deduped ? `（去重跳过 ${res.deduped} 条）` : ""}${res.errors && res.errors.length ? ` · 失败 ${res.errors.length} 条` : ""}`;
    toast(note, res.enqueued > 0 || res.deduped > 0 ? "ok" : "err");
    await Promise.all([loadOverview(), loadTasks()]);
    startPolling();
  }

  async function runPoolBatchAction(action, extra = {}) {
    const ids = Array.from(state.selectedPoolIds);
    if (action !== "clean_ineligible" && !ids.length) {
      toast("请先勾选号池账号", "err");
      return;
    }
    const res = await api("/api/pool/accounts/batch", {
      method: "POST",
      body: JSON.stringify({ action, pool_account_ids: ids.length ? ids : null, ...extra }),
    });
    toast(`批量操作 ${action} 完成：影响 ${res.affected} 个账号${res.revoked ? `（吊销 ${res.revoked} 个 RT）` : ""}`);
    if (action === "delete" || action === "clean_ineligible") {
      state.selectedPoolIds.clear();
    }
    await Promise.all([loadOverview(), loadAccounts()]);
  }

  function closeAllAccMoreMenus() {
    document.querySelectorAll(".acc-more-menu:not(.hidden)").forEach((m) => m.classList.add("hidden"));
  }

  async function handleAccountActionClick(ev) {
    const moreBtn = ev.target.closest("button[data-acc-more-toggle]");
    if (moreBtn) {
      ev.stopPropagation();
      const targetId = moreBtn.dataset.accMoreToggle;
      const menu = document.querySelector(`.acc-more-menu[data-acc-more-menu="${targetId}"]`);
      const wasOpen = menu && !menu.classList.contains("hidden");
      closeAllAccMoreMenus();
      if (menu && !wasOpen) menu.classList.remove("hidden");
      return;
    }

    const btn = ev.target.closest("button[data-acc-act]");
    if (!btn) return;
    closeAllAccMoreMenus();
    const act = btn.dataset.accAct;
    const id = Number(btn.dataset.id);
    if (act === "edit") {
      openEditModal(id);
      return;
    }
    if (act === "models") {
      openModelsModal(id);
      return;
    }
    if (act === "toggle_fast") {
      const nextFast = btn.dataset.fast !== "1";
      btn.disabled = true;
      try {
        await api(`/api/pool/accounts/${id}`, { method: "PATCH", body: JSON.stringify({ allow_fast_mode: nextFast }) });
        toast(`#${id} Fast 模式已${nextFast ? "开启 ⚡" : "关闭"}`);
        await Promise.all([loadOverview(), loadAccounts()]);
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
      }
      return;
    }
    if (act === "toggle_proxy_mode") {
      const curMode = btn.dataset.pmode || "warp";
      const nextMode = curMode === "warp" ? "account_711" : "warp";
      btn.disabled = true;
      try {
        await api(`/api/pool/accounts/${id}`, { method: "PATCH", body: JSON.stringify({ request_proxy_mode: nextMode }) });
        delete state.ipCache[id];
        toast(`#${id} API 请求出口已切换为 ${proxyModeLabel(nextMode)}（登录授权仍走 711）`);
        await Promise.all([loadOverview(), loadAccounts()]);
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
      }
      return;
    }
    if (act === "relogin_main") {
      const acc = state.accounts.find((x) => x.id === id);
      if (!acc || !acc.account_id) return;
      try {
        await api("/api/login-tasks", {
          method: "POST",
          body: JSON.stringify({ account_ids: [acc.account_id], mode: "session_only", force_relogin: true }),
        });
        toast(`主号 #${acc.account_id} 已加入网页重登队列（可前往主控台或 noVNC 查看进度）`);
      } catch (e) {
        toast(e.message, "err");
      }
      return;
    }
    if (act === "reauth") {
      const acc = state.accounts.find((x) => x.id === id);
      if (!acc || !acc.account_id) return;
      try {
        await enqueueBatchTasks("siwc_auth", [
          { account_id: acc.account_id, workspace_name: acc.workspace_name, group_name: acc.group_name, label: acc.label },
        ]);
        switchTab("tasks");
      } catch (e) {
        toast(e.message, "err");
      }
      return;
    }
    if (act === "delete") {
      if (!confirm(`确定从 SIWC 号池移除 #${id} 并吊销其 Refresh Token？`)) return;
      try {
        await api(`/api/pool/accounts/${id}?revoke=true`, { method: "DELETE" });
        state.selectedPoolIds.delete(id);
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
        } else if (r.banned) {
          toast(`🚫 #${id} 检测到账号已被 OpenAI 封禁/停用，已自动移出号池`, "err");
        } else {
          toast(`#${id} 探活未通过：${r.status} (${r.error_code || r.error})`, "err");
        }
      } else if (act === "quota") {
        const r = await api(`/api/pool/accounts/${id}/sync-quota`, { method: "POST" });
        if (r.ok) {
          toast(`#${id} 额度已更新：5h 已用 ${r.primary_used_pct ?? "-"}% / 7d 已用 ${r.secondary_used_pct ?? "-"}%`);
        } else if (r.banned) {
          toast(`🚫 #${id} ${r.reason || "账号已被 OpenAI 封禁/停用，已移出号池"}`, "err");
        } else if (r.auto_relogin_enqueued) {
          toast(`🔄 #${id} ${r.reason || "已自动触发主号网页重登，成功后将自动回刷额度"}`);
        } else {
          toast(`#${id} 无法同步额度：${r.reason || "未知原因"}`, "err");
        }
      } else if (act === "check_ip") {
        const r = await api(`/api/pool/accounts/${id}/check-ip`);
        state.ipCache[id] = r;
        if (r.ok) {
          toast(`#${id} 当前出口 IP: ${r.ip} (${[r.country, r.city].filter(Boolean).join("·") || "未知"}, ${r.latency_ms}ms)`);
        } else {
          toast(`#${id} 出口 IP 检测失败: ${r.error || "未知错误"}`, "err");
        }
        renderAccounts();
        return;
      } else if (act === "rotate_ip") {
        const r = await api(`/api/pool/accounts/${id}/rotate-ip`, { method: "POST" });
        toast(`#${id} 已切换代理 Session (Nonce #${r.session_nonce})，正在检测新出口 IP...`);
        try {
          const ipRes = await api(`/api/pool/accounts/${id}/check-ip`);
          state.ipCache[id] = ipRes;
          if (ipRes.ok) {
            toast(`#${id} 新出口 IP: ${ipRes.ip} (${[ipRes.country, ipRes.city].filter(Boolean).join("·") || "未知"})`);
          }
        } catch {}
        renderAccounts();
        return;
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
  }

  function handleAccountCheckboxChange(ev) {
    const box = ev.target.closest("input[data-pool-check]");
    if (!box) return;
    const id = Number(box.dataset.poolCheck);
    if (box.checked) state.selectedPoolIds.add(id);
    else state.selectedPoolIds.delete(id);
    const card = box.closest(".acc-card");
    if (card) card.classList.toggle("selected", box.checked);
    syncPoolBatchBar();
  }

  async function runPlaygroundStream() {
    const model = getSelectedPgModel();
    const prompt = $("pgPromptInput").value.trim();
    if (!model || !prompt) {
      toast("请选择或输入测试模型与提示词", "err");
      return;
    }
    const bodyObj = {
      model,
      prompt,
      api_mode: $("pgApiModeSelect").value || "responses",
      fast_mode: $("pgFastModeCheck").checked,
      system_prompt: $("pgSystemInput").value.trim() || null,
      reasoning_effort: $("pgEffortSelect").value || null,
      group_name: $("pgGroupInput").value.trim(),
      pool_account_id: $("pgAccountSelect").value ? Number($("pgAccountSelect").value) : null,
    };

    const useStream = $("pgStreamCheck").checked;
    const btn = $("btnRunPlayground");
    const stopBtn = $("btnStopPlayground");
    const outBox = $("pgOutputBox");
    const rDetails = $("pgReasoningDetails");
    const rBox = $("pgReasoningBox");

    btn.disabled = true;
    btn.textContent = "请求中...";
    outBox.classList.remove("hidden");
    outBox.textContent = "";
    rDetails.classList.add("hidden");
    rBox.textContent = "";
    updatePgSvgPreview("");

    if (!useStream) {
      $("pgMetaLine").textContent = "正在通过 SIWC 号池请求（非流式）...";
      try {
        const res = await api("/api/pool/playground", { method: "POST", body: JSON.stringify(bodyObj) });
        const tierStr = res.service_tier === "priority" ? "⚡Fast" : "Standard";
        $("pgMetaLine").textContent = `命中: #${res.pool_account_id} ${res.pool_label} | ${tierStr} | ${res.latency_ms}ms | ${res.input_tokens} in / ${res.output_tokens} out`;
        outBox.textContent = res.reply || "(空响应)";
        updatePgSvgPreview(outBox.textContent);
        await Promise.all([loadOverview(), loadLogs(), loadAccounts()]);
      } catch (e) {
        $("pgMetaLine").textContent = `失败: ${e.message}`;
        outBox.textContent = e.message;
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "▶ 发送测试请求";
      }
      return;
    }

    const ac = new AbortController();
    state.pgAbortController = ac;
    stopBtn.classList.remove("hidden");
    $("pgMetaLine").textContent = "正在建立 SIWC 实时流式连接...";

    try {
      const res = await fetch("/api/pool/playground/stream", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj),
        signal: ac.signal,
      });
      if (res.status === 401) {
        $("poolAdminGate").classList.remove("hidden");
        throw new Error("需要管理员密码登录");
      }
      if (!res.ok) {
        const errTxt = await res.text();
        let detail = errTxt;
        try {
          const j = JSON.parse(errTxt);
          detail = j.detail || errTxt;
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
        $("pgMetaLine").textContent = `${metaPrefix} | ${ttftTxt}${elapsedSec.toFixed(1)}s · 实时 ~${estTps} tok/s`;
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
            $("pgMetaLine").textContent = `${metaPrefix} | 等待首字响应...`;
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
                updatePgSvgPreview(outBox.textContent);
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
            $("pgMetaLine").textContent = `命中: #${ev.pool_account_id} ${ev.pool_label} | ${tierStr} | ${ttftStr}总 ${fmtDurationMs(ev.latency_ms)}${tpsStr} | ${ev.input_tokens}/${ev.output_tokens} tok`;
            updatePgSvgPreview(outBox.textContent);
          } else if (curEvent === "error") {
            $("pgMetaLine").textContent = `错误: [${ev.code}] ${ev.message}`;
            toast(ev.message || "流式调用错误", "err");
          }
        }
      }
      if (!outBox.textContent) outBox.textContent = "(流结束，无文本内容)";
      await Promise.all([loadOverview(), loadLogs(), loadAccounts()]);
    } catch (e) {
      if (e.name === "AbortError") {
        $("pgMetaLine").textContent = "已手动停止流式输出";
      } else {
        $("pgMetaLine").textContent = `失败: ${e.message}`;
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

  function bindEvents() {
    document.querySelectorAll(".pool-tab").forEach((btn) => {
      btn.addEventListener("click", () => switchTab(btn.dataset.tab));
    });

    $("kpiTasksCard").addEventListener("click", () => switchTab("tasks"));
    $("btnJumpOnboard").addEventListener("click", () => switchTab("onboard"));
    $("btnJumpTasksFromJob").addEventListener("click", () => switchTab("tasks"));
    $("btnOpenPolicyModal").addEventListener("click", () => openPolicyModal());
    $("btnRefreshPoolAll").addEventListener("click", () => refreshAll().then(() => toast("已刷新")).catch((e) => toast(e.message, "err")));
    $("btnCopyBaseUrl").addEventListener("click", () => copyText(`${window.location.origin}/v1`, "网关 Base URL"));

    // Health monitor toggle & alert actions
    $("btnToggleHealthDetails").addEventListener("click", () => {
      state.healthDetailsOpen = !state.healthDetailsOpen;
      $("healthDetailsDrawer").classList.toggle("hidden", !state.healthDetailsOpen);
      $("btnToggleHealthDetails").textContent = state.healthDetailsOpen ? "收起详情 ▴" : "展开详情 ▾";
    });

    $("healthAlertsStrip").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-health-act]");
      if (!btn) return;
      const act = btn.dataset.healthAct;
      if (act === "jump_onboard") switchTab("onboard");
      else if (act === "jump_logs") {
        switchTab("playground");
        switchPgSubTab("logs");
        $("logStatusFilter").value = "error";
        loadLogs().catch(() => {});
      } else if (act === "filter_reauth") {
        switchTab("accounts");
        setStatusPill("reauth_required");
      } else if (act === "filter_tight_quota") {
        switchTab("accounts");
        setStatusPill("tight_quota");
      } else if (act === "sync_quota_all") {
        $("btnSyncQuotaAll").click();
      } else if (act === "probe_all") {
        $("btnProbeAllPool").click();
      } else if (act === "clean_ineligible") {
        $("btnQuickCleanIneligible").click();
      }
    });

    // Status pills & multi-dimensional filters
    $("accStatusPills").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-status-pill]");
      if (!btn) return;
      setStatusPill(btn.dataset.statusPill || "");
    });

    let searchTimer = null;
    $("accSearchInput").addEventListener("input", () => {
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => loadAccounts().catch(() => {}), 200);
    });
    $("accScopeFilter").addEventListener("change", () => loadAccounts().catch(() => {}));
    $("accGroupFilter").addEventListener("change", () => loadAccounts().catch(() => {}));
    $("accQuotaFilter").addEventListener("change", () => loadAccounts().catch(() => {}));
    $("accFastFilter").addEventListener("change", () => loadAccounts().catch(() => {}));
    $("accProxyModeFilter").addEventListener("change", () => loadAccounts().catch(() => {}));
    $("accSortSelect").addEventListener("change", () => loadAccounts().catch(() => {}));

    $("btnResetAccFilters").addEventListener("click", () => {
      $("accSearchInput").value = "";
      $("accScopeFilter").value = "";
      $("accGroupFilter").value = "";
      $("accQuotaFilter").value = "";
      $("accFastFilter").value = "";
      $("accProxyModeFilter").value = "";
      $("accSortSelect").value = "priority";
      setStatusPill("");
    });

    $("btnViewCards").addEventListener("click", () => applyViewMode("cards"));
    $("btnViewTable").addEventListener("click", () => applyViewMode("table"));

    // Bulk toolbar buttons
    $("btnSyncQuotaAll").addEventListener("click", async () => {
      const btn = $("btnSyncQuotaAll");
      btn.disabled = true;
      btn.textContent = "刷额度中...";
      try {
        const r = await api("/api/pool/accounts/sync-quota-all", { method: "POST", body: JSON.stringify({}) });
        const extras = [
          r.auto_relogin_count ? `自动触发 ${r.auto_relogin_count} 个主号重登` : "",
          r.banned_count ? `发现 ${r.banned_count} 个封禁号` : "",
        ].filter(Boolean);
        toast(`批量额度同步完成：成功 ${r.succeeded} / 总计 ${r.total}${extras.length ? `（${extras.join("，")}）` : ""}`, r.banned_count ? "err" : "ok");
        await Promise.all([loadOverview(), loadAccounts()]);
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
        btn.textContent = "📊 刷额度";
      }
    });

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
        btn.textContent = "🩺 批量探活";
      }
    });

    $("btnQuickCleanIneligible").addEventListener("click", async () => {
      if (!confirm("确定清理所有状态为「无资格 (ineligible)」的号池账号并吊销其 RT？")) return;
      try {
        await runPoolBatchAction("clean_ineligible", { revoke: true });
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Pool multi-select checkboxes + actions (both Card Grid and Table View)
    $("selectAllPoolAccounts").addEventListener("change", (ev) => {
      if (ev.target.checked) {
        state.accounts.forEach((a) => state.selectedPoolIds.add(a.id));
      } else {
        state.selectedPoolIds.clear();
      }
      renderAccounts();
    });

    $("poolAccountsCards").addEventListener("change", handleAccountCheckboxChange);
    $("poolAccountsCards").addEventListener("click", handleAccountActionClick);
    $("poolAccountsTbody").addEventListener("change", handleAccountCheckboxChange);
    $("poolAccountsTbody").addEventListener("click", handleAccountActionClick);

    $("btnBatchSetGroup").addEventListener("click", () => {
      const g = $("batchGroupInput").value.trim() || "default";
      runPoolBatchAction("set_group", { group_name: g }).catch((e) => toast(e.message, "err"));
    });
    $("btnBatchAssignGrant").addEventListener("click", async () => {
      const ids = Array.from(state.selectedPoolIds);
      if (!ids.length) {
        toast("请先勾选要分配给个人的号池账号", "err");
        return;
      }
      if (!state.allAccounts.length) {
        try {
          await loadGrants();
        } catch {}
      }
      switchTab("grants");
      openGrantEditor(null, ids);
    });
    $("btnBatchEnableFast").addEventListener("click", () => runPoolBatchAction("enable_fast").catch((e) => toast(e.message, "err")));
    $("btnBatchDisableFast").addEventListener("click", () => runPoolBatchAction("disable_fast").catch((e) => toast(e.message, "err")));
    $("btnBatchProxyWarp").addEventListener("click", () => runPoolBatchAction("set_proxy_warp").catch((e) => toast(e.message, "err")));
    $("btnBatchProxy711").addEventListener("click", () => runPoolBatchAction("set_proxy_711").catch((e) => toast(e.message, "err")));
    $("btnBatchQuota").addEventListener("click", async () => {
      const ids = Array.from(state.selectedPoolIds);
      if (!ids.length) return;
      try {
        const r = await api("/api/pool/accounts/sync-quota-all", { method: "POST", body: JSON.stringify({ pool_account_ids: ids }) });
        const extras = [
          r.auto_relogin_count ? `自动触发 ${r.auto_relogin_count} 个主号重登` : "",
          r.banned_count ? `发现 ${r.banned_count} 个封禁号` : "",
        ].filter(Boolean);
        toast(`已刷额度：成功 ${r.succeeded}/${r.total}${extras.length ? `（${extras.join("，")}）` : ""}`, r.banned_count ? "err" : "ok");
        await Promise.all([loadOverview(), loadAccounts()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });
    $("btnBatchProbe").addEventListener("click", async () => {
      const ids = Array.from(state.selectedPoolIds);
      if (!ids.length) return;
      try {
        const r = await api("/api/pool/accounts/probe-all", { method: "POST", body: JSON.stringify({ pool_account_ids: ids }) });
        toast(`批量探活：成功 ${r.succeeded}/${r.total}`);
        await Promise.all([loadOverview(), loadAccounts()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });
    $("btnBatchEnable").addEventListener("click", () => runPoolBatchAction("enable").catch((e) => toast(e.message, "err")));
    $("btnBatchDisable").addEventListener("click", () => runPoolBatchAction("disable").catch((e) => toast(e.message, "err")));
    $("btnBatchReset").addEventListener("click", () => runPoolBatchAction("reset_cooldown").catch((e) => toast(e.message, "err")));
    $("btnBatchDelete").addEventListener("click", () => {
      if (!confirm(`确定吊销 RT 并移除已勾选的 ${state.selectedPoolIds.size} 个号池账号？`)) return;
      runPoolBatchAction("delete", { revoke: true }).catch((e) => toast(e.message, "err"));
    });
    $("btnBatchClear").addEventListener("click", () => {
      state.selectedPoolIds.clear();
      renderAccounts();
    });

    // Edit Pool Modal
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
            allow_fast_mode: $("editPoolAllowFast").checked,
            request_proxy_mode: $("editPoolProxyMode").value || "warp",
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

    // Unified Create / Edit Key Modal & Snippets Modal
    const closeKeyEditor = () => $("keyEditorModal").classList.add("hidden");
    $("btnCloseKeyEditor").addEventListener("click", closeKeyEditor);
    $("btnCancelKeyEditor").addEventListener("click", closeKeyEditor);

    const openSnippetsModal = () => $("snippetsModal").classList.remove("hidden");
    const closeSnippetsModal = () => $("snippetsModal").classList.add("hidden");
    $("btnOpenSnippetsModal").addEventListener("click", openSnippetsModal);
    $("btnOpenSnippetsFromBanner").addEventListener("click", openSnippetsModal);
    $("btnCloseSnippetsModal").addEventListener("click", closeSnippetsModal);
    $("btnCloseSnippetsModalFooter").addEventListener("click", closeSnippetsModal);

    $("btnOpenCreateKey").addEventListener("click", () => openKeyEditor(null));
    $("btnRefreshKeys").addEventListener("click", () => loadKeys().then(() => toast("API Key 列表已刷新")).catch((e) => toast(e.message, "err")));
    $("btnDismissKeyBanner").addEventListener("click", () => $("newKeyBanner").classList.add("hidden"));
    $("keySearchInput").addEventListener("input", () => renderKeys());
    $("keyScopeFilter").addEventListener("change", () => renderKeys());

    $("keExpiryPresets").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-ke-exp-days]");
      if (!btn) return;
      const days = Number(btn.dataset.keExpDays || 0);
      if (days <= 0) {
        $("keExpiresInput").value = "";
      } else {
        const dt = new Date(Date.now() + days * 86400 * 1000);
        $("keExpiresInput").value = toDatetimeLocalValue(dt.toISOString());
      }
      updateKeyAdvSummary();
    });

    ["keStickyInput", "keRpmInput", "keTpmInput", "keDailyTokInput", "keTotalTokInput", "keExpiresInput", "keAllowedModelsInput"].forEach((id) => {
      const el = $(id);
      if (el) el.addEventListener("input", updateKeyAdvSummary);
      if (el) el.addEventListener("change", updateKeyAdvSummary);
    });

    $("keyEditorForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const editId = $("keyEditorId").value.trim();
      let aliases = {};
      const rawA = $("keAliasesInput").value.trim();
      if (rawA) {
        try {
          aliases = JSON.parse(rawA);
        } catch {
          toast("模型别名映射必须是合法 JSON 对象", "err");
          return;
        }
      }
      const payload = {
        name: $("keNameInput").value.trim(),
        group_name: $("keGroupInput").value.trim(),
        strategy: $("keStrategySelect").value,
        default_service_tier: $("keServiceTierSelect").value,
        expose_fast_models: $("keExposeFastCheck").checked,
        sticky_ttl_seconds: Number($("keStickyInput").value || 0),
        rpm_limit: Number($("keRpmInput").value || 0),
        tpm_limit: Number($("keTpmInput").value || 0),
        daily_token_limit: Number($("keDailyTokInput").value || 0),
        total_token_limit: Number($("keTotalTokInput").value || 0),
        expires_at: fromDatetimeLocalValue($("keExpiresInput").value),
        allowed_models: parseCommaList($("keAllowedModelsInput").value),
        use_account_proxy: $("keUseProxyCheck").checked,
        model_aliases: aliases,
      };
      try {
        if (editId) {
          payload.enabled = $("keEnabledCheck").checked;
          await api(`/api/pool/keys/${Number(editId)}`, { method: "PATCH", body: JSON.stringify(payload) });
          closeKeyEditor();
          toast("API Key 已更新 ✅");
        } else {
          if (!payload.expires_at) payload.expires_at = null;
          const res = await api("/api/pool/keys", { method: "POST", body: JSON.stringify(payload) });
          closeKeyEditor();
          $("newKeyPlaintext").textContent = res.api_key;
          $("newKeyBanner").classList.remove("hidden");
          toast("网关 API Key 已创建 ✅");
        }
        await Promise.all([loadOverview(), loadKeys()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Models & Task Logs Modals
    const closeModels = () => $("modelsModal").classList.add("hidden");
    $("btnCloseModelsModal").addEventListener("click", closeModels);
    $("btnCloseModelsModalFooter").addEventListener("click", closeModels);
    const closeTaskLogs = () => $("taskLogsModal").classList.add("hidden");
    $("btnCloseTaskLogsModal").addEventListener("click", closeTaskLogs);
    $("btnCloseTaskLogsModalFooter").addEventListener("click", closeTaskLogs);

    // Policy & Encrypted Backup Modal
    const closePolicyModal = () => $("poolPolicyModal").classList.add("hidden");
    $("btnClosePolicyModal").addEventListener("click", closePolicyModal);
    $("btnClosePolicyModalFooter").addEventListener("click", closePolicyModal);
    $("poolPolicyForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const res = await api("/api/pool/policy", {
          method: "PUT",
          body: JSON.stringify({
            soft_quota_limit_pct: Number($("polSoftQuotaPct").value || 90),
            circuit_breaker_threshold: Number($("polCbThreshold").value || 4),
            circuit_breaker_cooldown_minutes: Number($("polCbCooldown").value || 15),
            log_retention_days: Number($("polLogDays").value || 14),
            auto_quota_sync_minutes: Number($("polAutoSyncMins").value ?? 30),
            auto_relogin_on_quota_fail: $("polAutoReloginCheck") ? $("polAutoReloginCheck").checked : true,
            warp_proxy_url: $("polWarpProxyUrl").value.trim(),
            price_input_per_m: Number($("polPriceIn").value || 2.5),
            price_cached_per_m: Number($("polPriceCached").value || 0.25),
            price_output_per_m: Number($("polPriceOut").value || 15),
            fast_cost_multiplier: Number($("polFastMult").value || 2),
          }),
        });
        state.policy = res;
        toast("号池策略与统一美元换算基准已保存 ✅");
        await Promise.all([loadOverview(), loadAccounts(), loadGrants()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    $("btnExportPoolBackup").addEventListener("click", async () => {
      try {
        const res = await api("/api/pool/backup/export", {
          method: "POST",
          body: JSON.stringify({ passphrase: $("backupPassphraseInput").value || null }),
        });
        $("backupBlobTextarea").value = res.encrypted_blob || "";
        toast(`已导出 ${res.accounts_count} 个号池账号加密备份 ✅`);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    $("btnCopyBackupBlob").addEventListener("click", () => {
      const txt = $("backupBlobTextarea").value.trim();
      if (!txt) {
        toast("请先导出加密备份", "err");
        return;
      }
      copyText(txt, "加密备份密文");
    });

    $("btnDownloadBackupBlob").addEventListener("click", () => {
      const txt = $("backupBlobTextarea").value.trim();
      if (!txt) {
        toast("请先导出加密备份", "err");
        return;
      }
      const blob = new Blob([txt], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `siwc-pool-backup-${new Date().toISOString().slice(0, 10)}.txt`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });

    $("btnImportPoolBackup").addEventListener("click", async () => {
      const blob = $("backupBlobTextarea").value.trim();
      if (!blob) {
        toast("请先粘贴加密备份密文", "err");
        return;
      }
      try {
        const res = await api("/api/pool/backup/import", {
          method: "POST",
          body: JSON.stringify({
            encrypted_blob: blob,
            passphrase: $("backupPassphraseInput").value || null,
            overwrite_existing: $("backupOverwriteCheck").checked,
            restore_policy: $("backupRestorePolicyCheck").checked,
          }),
        });
        toast(`备份恢复完成：新增 ${res.created}、覆盖 ${res.updated}、跳过 ${res.skipped}`);
        await refreshAll();
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Dedicated Share Grants (/share) CRUD & Unified Editor Modal
    $("btnCopyGrantLink").addEventListener("click", () => copyText($("newGrantShareUrl").textContent, "专属分发链接"));
    $("btnCopyGrantToken").addEventListener("click", () => copyText($("newGrantRawToken").textContent, "专属分发令牌"));
    $("btnDismissGrantBanner").addEventListener("click", () => $("newGrantBanner").classList.add("hidden"));
    $("btnRefreshGrants").addEventListener("click", () => loadGrants().then(() => toast("专属分发列表已刷新")).catch((e) => toast(e.message, "err")));
    $("btnOpenCreateGrant").addEventListener("click", () => openGrantEditor(null, []));
    $("grantSearchInput").addEventListener("input", () => renderGrants());

    const closeGrantEditor = () => $("grantEditorModal").classList.add("hidden");
    $("btnCloseGrantEditor").addEventListener("click", closeGrantEditor);
    $("btnCancelGrantEditor").addEventListener("click", closeGrantEditor);

    $("geExpiryPresets").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-exp-days]");
      if (!btn) return;
      const days = Number(btn.dataset.expDays || 0);
      if (days <= 0) {
        $("geExpiresInput").value = "";
      } else {
        const dt = new Date(Date.now() + days * 86400 * 1000);
        $("geExpiresInput").value = toDatetimeLocalValue(dt.toISOString());
      }
    });

    $("geAccSearchInput").addEventListener("input", () => renderGrantEditorAccountPicker());
    $("geAccPublicOnly").addEventListener("change", () => renderGrantEditorAccountPicker());
    $("btnGeAccClear").addEventListener("click", () => {
      state.geSelectedIds.clear();
      renderGrantEditorAccountPicker();
    });
    $("geAccountsList").addEventListener("change", (ev) => {
      const box = ev.target.closest("input[data-ge-acc-id]");
      if (!box) return;
      const id = Number(box.dataset.geAccId);
      if (box.checked) state.geSelectedIds.add(id);
      else state.geSelectedIds.delete(id);
      renderGrantEditorAccountPicker();
    });

    ["geStrategySelect", "geServiceTierSelect", "geRpmInput", "geTpmInput", "geDailyTokInput", "geTotalTokInput", "geDailyUsdInput", "geTotalUsdInput", "geAllowedModelsInput"].forEach((id) => {
      const el = $(id);
      if (el) el.addEventListener("input", updateGrantAdvSummary);
      if (el) el.addEventListener("change", updateGrantAdvSummary);
    });

    $("grantEditorForm").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const editId = $("grantEditorId").value.trim();
      const selectedAccIds = Array.from(state.geSelectedIds);
      const payload = {
        name: $("geNameInput").value.trim(),
        pool_account_ids: selectedAccIds,
        max_api_keys: Number($("geMaxKeysInput").value || 3),
        expires_at: fromDatetimeLocalValue($("geExpiresInput").value),
        notes: $("geNotesInput").value.trim(),
        locked_strategy: $("geStrategySelect").value,
        locked_service_tier: $("geServiceTierSelect").value,
        locked_expose_fast_models: $("geExposeFastCheck").checked,
        locked_use_account_proxy: $("geUseProxyCheck").checked,
        locked_rpm_limit: Number($("geRpmInput").value || 0),
        locked_tpm_limit: Number($("geTpmInput").value || 0),
        locked_daily_token_limit: Number($("geDailyTokInput").value || 0),
        locked_total_token_limit: Number($("geTotalTokInput").value || 0),
        locked_daily_usd_limit: Number($("geDailyUsdInput").value || 0),
        locked_total_usd_limit: Number($("geTotalUsdInput").value || 0),
        locked_allowed_models: parseCommaList($("geAllowedModelsInput").value),
      };
      try {
        if (editId) {
          payload.enabled = $("geEnabledCheck").checked;
          await api(`/api/pool/grants/${Number(editId)}`, { method: "PATCH", body: JSON.stringify(payload) });
          closeGrantEditor();
          toast("专属分发配置已更新并同步至名下 API Key ✅");
        } else {
          if (!payload.expires_at) payload.expires_at = null;
          if (!payload.notes) payload.notes = null;
          const res = await api("/api/pool/grants", { method: "POST", body: JSON.stringify(payload) });
          closeGrantEditor();
          state.selectedPoolIds.clear();
          showGrantTokenBanner(res.share_path, res.share_token);
          toast(`专属分发「${res.grant.name}」已创建（已隔离 ${selectedAccIds.length} 个账号）`);
        }
        await Promise.all([loadOverview(), loadAccounts(), loadGrants(), loadKeys()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    $("grantsListHost").addEventListener("click", async (ev) => {
      if (ev.target.closest("button[data-open-create-grant]")) {
        openGrantEditor(null, []);
        return;
      }
      const btn = ev.target.closest("button[data-grant-act]");
      if (!btn) return;
      const act = btn.dataset.grantAct;
      const id = Number(btn.dataset.id);
      if (act === "copy_link") {
        const g = state.grants.find((x) => x.id === id);
        if (g && g.share_path) {
          copyText(`${window.location.origin}${g.share_path}`, `「${g.name}」专属访问链接`);
          return;
        }
        if (!confirm("该旧分发创建于升级前，未保存可复制链接。是否立即重置令牌并复制新访问链接？")) return;
        try {
          const res = await api(`/api/pool/grants/${id}/reset-token`, { method: "POST" });
          const fullUrl = `${window.location.origin}${res.share_path}`;
          showGrantTokenBanner(res.share_path, res.share_token);
          copyText(fullUrl, "新专属访问链接");
          await loadGrants();
        } catch (e) {
          toast(e.message, "err");
        }
        return;
      }
      if (act === "logs") {
        $("logScopeFilter").value = `grant:${id}`;
        $("logKeyFilter").value = "";
        $("logAccountFilter").value = "";
        $("logStatusFilter").value = "";
        switchTab("playground");
        switchPgSubTab("logs");
        loadLogs().catch(() => {});
        return;
      }
      if (act === "edit") {
        openGrantEditor(id);
        return;
      }
      try {
        if (act === "reset_token") {
          if (!confirm("确定重置此专属分发令牌？旧分发链接与登录态会立即失效（用户已有 API Key 仍保留）。")) return;
          const res = await api(`/api/pool/grants/${id}/reset-token`, { method: "POST" });
          showGrantTokenBanner(res.share_path, res.share_token);
          toast("专属分发令牌已重置，请复制新链接发送给用户");
        } else if (act === "toggle") {
          const cur = btn.dataset.enabled === "1";
          await api(`/api/pool/grants/${id}`, { method: "PATCH", body: JSON.stringify({ enabled: !cur }) });
          toast(cur ? "已停用此专属分发" : "已启用此专属分发");
        } else if (act === "delete") {
          if (!confirm("确定删除此专属分发？关联个人 API Key 会被删除，专属账号将自动释放回公共号池。")) return;
          const r = await api(`/api/pool/grants/${id}`, { method: "DELETE" });
          toast(`已删除分发，释放 ${r.released_accounts} 个账号回公共号池`);
        }
        await Promise.all([loadOverview(), loadAccounts(), loadGrants(), loadKeys()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    // Eligible Team-RT accounts + batch enqueue
    $("btnSearchEligible").addEventListener("click", () => loadEligibleAccounts().catch((e) => toast(e.message, "err")));
    $("eligibleSearchInput").addEventListener("keydown", (e) => {
      if (e.key === "Enter") loadEligibleAccounts().catch(() => {});
    });
    $("eligibleRoleFilter").addEventListener("change", () => loadEligibleAccounts().catch(() => {}));

    $("selectAllEligible").addEventListener("change", (ev) => {
      if (ev.target.checked) state.eligible.forEach((a) => state.selectedEligibleIds.add(a.id));
      else state.selectedEligibleIds.clear();
      renderEligibleAccounts();
    });

    $("eligibleAccountsList").addEventListener("change", (ev) => {
      const box = ev.target.closest("input[data-el-check]");
      if (!box) return;
      const id = Number(box.dataset.elCheck);
      if (box.checked) state.selectedEligibleIds.add(id);
      else state.selectedEligibleIds.delete(id);
      syncEligibleBatchBar();
    });

    const buildSelectedEligibleItems = () => {
      const group = $("autoDefaultGroup").value.trim() || "default";
      return Array.from(state.selectedEligibleIds).map((accId) => {
        const a = state.eligible.find((x) => x.id === accId);
        const firstTeam = a && a.owned_teams && a.owned_teams[0];
        return {
          account_id: accId,
          team_id: firstTeam ? firstTeam.team_id : null,
          workspace_name: getSelectedWorkspaceForEligible(accId),
          group_name: group,
        };
      });
    };

    $("btnBatchEnqueueOss").addEventListener("click", () =>
      enqueueBatchTasks("oss_enable", buildSelectedEligibleItems()).catch((e) => toast(e.message, "err"))
    );
    $("btnBatchEnqueueSiwc").addEventListener("click", () =>
      enqueueBatchTasks("siwc_auth", buildSelectedEligibleItems()).catch((e) => toast(e.message, "err"))
    );
    $("btnBatchEnqueueBoth").addEventListener("click", () =>
      enqueueBatchTasks("oss_and_siwc", buildSelectedEligibleItems()).catch((e) => toast(e.message, "err"))
    );

    $("eligibleAccountsList").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-el-act]");
      if (!btn) return;
      const act = btn.dataset.elAct;
      const accId = Number(btn.dataset.accId);
      const teamId = btn.dataset.teamId ? Number(btn.dataset.teamId) : null;
      const ws = getSelectedWorkspaceForEligible(accId);
      const group = $("autoDefaultGroup").value.trim() || "default";
      btn.disabled = true;
      try {
        const ttype = act === "oss" ? "oss_enable" : act === "both" ? "oss_and_siwc" : "siwc_auth";
        await enqueueBatchTasks(ttype, [{ account_id: accId, team_id: teamId, workspace_name: ws, group_name: group }]);
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
      }
    });

    // Browser job & Tasks tab controls
    const cancelActiveJob = async () => {
      try {
        const res = await api("/api/pool/browser-job/cancel", { method: "POST" });
        renderBrowserJob(res);
        toast("已取消当前浏览器任务");
        await Promise.all([loadOverview(), loadTasks()]);
      } catch (e) {
        toast(e.message, "err");
      }
    };
    $("btnCancelBrowserJob").addEventListener("click", cancelActiveJob);
    $("btnTaskCancelActive").addEventListener("click", cancelActiveJob);
    $("btnToggleInlineNoVnc").addEventListener("click", () => toggleInlineNoVnc());

    $("taskStatusFilter").addEventListener("change", () => loadTasks().catch(() => {}));
    $("btnRefreshTasks").addEventListener("click", () => loadTasks().then(() => toast("任务队列已刷新")).catch((e) => toast(e.message, "err")));

    $("btnCancelQueuedTasks").addEventListener("click", async () => {
      if (!confirm("确定取消所有正在排队的任务？")) return;
      try {
        const r = await api("/api/pool/tasks/cancel-queued", { method: "POST" });
        toast(`已取消 ${r.cancelled} 条排队任务`);
        await Promise.all([loadOverview(), loadTasks()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    $("btnClearFinishedTasks").addEventListener("click", async () => {
      try {
        const r = await api("/api/pool/tasks/finished", { method: "DELETE" });
        toast(`已清理 ${r.deleted} 条已结束任务记录`);
        await Promise.all([loadOverview(), loadTasks()]);
      } catch (e) {
        toast(e.message, "err");
      }
    });

    $("siwcTasksTbody").addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-task-act]");
      if (!btn) return;
      const act = btn.dataset.taskAct;
      const id = Number(btn.dataset.id);
      if (act === "logs") {
        openTaskLogsModal(id);
        return;
      }
      btn.disabled = true;
      try {
        if (act === "cancel") {
          await api(`/api/pool/tasks/${id}/cancel`, { method: "POST" });
          toast(`任务 #${id} 已取消`);
        } else if (act === "retry") {
          await api(`/api/pool/tasks/${id}/retry`, { method: "POST" });
          toast(`任务 #${id} 已重新加入队列`);
          startPolling();
        }
        await Promise.all([loadOverview(), loadTasks()]);
      } catch (e) {
        toast(e.message, "err");
      } finally {
        btn.disabled = false;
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

    // Snippet Tabs inside Snippets Modal
    document.querySelectorAll(".pool-snip-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.snip;
        document.querySelectorAll(".pool-snip-tab").forEach((b) => b.classList.toggle("active", b === btn));
        ["chat", "responses", "anthropic", "python"].forEach((k) => {
          const pane = $(`snipPane-${k}`);
          if (pane) pane.classList.toggle("hidden", k !== target);
        });
      });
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
      if (act === "edit") {
        openKeyEditor(id);
        return;
      }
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

    // Playground Sub-Tabs, Presets (Pelican SVG!), Catalog & Logs
    $("pgSubTabs").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-pg-sub]");
      if (!btn) return;
      switchPgSubTab(btn.dataset.pgSub);
    });

    const applyPgPreset = (key) => {
      const p = TEST_PRESETS[key];
      if (!p) return;
      $("pgSystemInput").value = p.system || "";
      $("pgPromptInput").value = p.prompt;
      $("pgStreamCheck").checked = true;
      toast(p.toast);
    };
    $("btnPgPelican").addEventListener("click", () => applyPgPreset("pelican"));
    $("btnPgCandy").addEventListener("click", () => applyPgPreset("candy"));
    $("btnPgCarWash").addEventListener("click", () => applyPgPreset("carwash"));
    $("btnPgLogic3").addEventListener("click", () => applyPgPreset("logic3"));
    $("btnPgStrictFmt").addEventListener("click", () => applyPgPreset("strictfmt"));
    $("btnPgQuickPing").addEventListener("click", () => applyPgPreset("ping"));

    $("btnPgCopyOutput").addEventListener("click", () => {
      const txt = $("pgOutputBox").textContent || "";
      if (!txt.trim()) return;
      copyText(txt, "测试台输出");
    });

    $("btnPgSvgBgToggle").addEventListener("click", () => {
      const c = $("pgSvgCanvas");
      if (!c) return;
      c.classList.toggle("dark");
      c.classList.toggle("light");
    });

    $("btnPgHtmlOpen").addEventListener("click", () => {
      if (!state.pgLastHtml) return;
      const blob = new Blob([state.pgLastHtml], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      window.open(url, "_blank", "noopener,noreferrer");
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    });

    // Custom dark searchable Model Picker
    $("pgModelTrigger").addEventListener("click", (ev) => {
      ev.stopPropagation();
      if ($("pgModelMenu").classList.contains("hidden")) openPgModelPicker();
      else closePgModelPicker();
    });
    $("pgModelSearch").addEventListener("input", () => renderPgModelPickerList());
    $("pgModelSearch").addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") {
        closePgModelPicker();
      } else if (ev.key === "Enter") {
        ev.preventDefault();
        const first = $("pgModelListBox").querySelector("button[data-mp-pick]");
        if (first) {
          setSelectedPgModel(first.dataset.mpPick, true);
          closePgModelPicker();
        }
      }
    });
    $("pgModelTabs").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-mp-filter]");
      if (!btn) return;
      state.pgModelFilter = btn.dataset.mpFilter || "all";
      $("pgModelTabs").querySelectorAll(".mp-tab").forEach((b) => b.classList.toggle("active", b === btn));
      renderPgModelPickerList();
    });
    $("pgModelListBox").addEventListener("click", (ev) => {
      const btn = ev.target.closest("button[data-mp-pick]");
      if (!btn) return;
      setSelectedPgModel(btn.dataset.mpPick, true);
      closePgModelPicker();
    });
    document.addEventListener("click", (ev) => {
      if (!$("pgModelMenu").classList.contains("hidden") && !$("pgModelPicker").contains(ev.target)) {
        closePgModelPicker();
      }
      if (!ev.target.closest(".acc-more-wrap")) {
        closeAllAccMoreMenus();
      }
    });

    $("btnPgHtmlDownload").addEventListener("click", () => {
      if (!state.pgLastHtml) return;
      const blob = new Blob([state.pgLastHtml], { type: "text/html;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `pelican-${(getSelectedPgModel() || "siwc").replace(/[^a-zA-Z0-9._-]/g, "_")}.html`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });

    $("btnPgSvgDownload").addEventListener("click", () => {
      if (!state.pgLastSvg) return;
      const blob = new Blob([state.pgLastSvg], { type: "image/svg+xml;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `pelican-${(getSelectedPgModel() || "siwc").replace(/[^a-zA-Z0-9._-]/g, "_")}.svg`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    });

    $("btnRunPlayground").addEventListener("click", () => runPlaygroundStream());
    $("btnStopPlayground").addEventListener("click", () => {
      if (state.pgAbortController) state.pgAbortController.abort();
    });

    $("poolModelsCatalogTbody").addEventListener("click", (ev) => {
      const pBtn = ev.target.closest("button[data-pelican-model]");
      if (pBtn) {
        setSelectedPgModel(pBtn.dataset.pelicanModel);
        $("pgFastModeCheck").checked = pBtn.dataset.isFast === "1";
        $("pgSystemInput").value = TEST_PRESETS.pelican.system;
        $("pgPromptInput").value = TEST_PRESETS.pelican.prompt;
        switchPgSubTab("studio");
        toast(`已填入 ${pBtn.dataset.pelicanModel} 与动态鹈鹕测试提示词，点击「▶ 发送测试请求」开始`);
        return;
      }
      const btn = ev.target.closest("button[data-use-model]");
      if (!btn) return;
      setSelectedPgModel(btn.dataset.useModel);
      $("pgFastModeCheck").checked = btn.dataset.isFast === "1";
      switchPgSubTab("studio");
      toast(`已填入测试模型：${btn.dataset.useModel}`);
    });

    $("logScopeFilter").addEventListener("change", () => loadLogs(true).catch(() => {}));
    $("logStatusFilter").addEventListener("change", () => loadLogs(true).catch(() => {}));
    $("logKeyFilter").addEventListener("change", () => loadLogs(true).catch(() => {}));
    $("logAccountFilter").addEventListener("change", () => loadLogs(true).catch(() => {}));
    $("logTierFilter").addEventListener("change", () => loadLogs(true).catch(() => {}));
    $("logLimitSelect").addEventListener("change", () => loadLogs(true).catch(() => {}));
    $("btnLogsPrev").addEventListener("click", () => {
      if (state.logPage > 1) {
        state.logPage -= 1;
        loadLogs(false).catch(() => {});
      }
    });
    $("btnLogsNext").addEventListener("click", () => {
      const totalPages = Math.max(1, Math.ceil((state.logTotal || 0) / Math.max(1, state.logLimit || 80)));
      if (state.logPage < totalPages) {
        state.logPage += 1;
        loadLogs(false).catch(() => {});
      }
    });
    $("btnClearErrLogs").addEventListener("click", async () => {
      if (!confirm("确定一键清空所有 4xx / 5xx 失败调用日志？")) return;
      try {
        const r = await api("/api/pool/logs?mode=errors", { method: "DELETE" });
        toast(`已清理 ${r.deleted} 条失败日志`);
        await Promise.all([loadOverview(), loadLogs(true)]);
      } catch (e) {
        toast(e.message, "err");
      }
    });
    $("btnClearOldLogs").addEventListener("click", async () => {
      if (!confirm("确定清理 7 天前的历史调用日志？")) return;
      try {
        const r = await api("/api/pool/logs?mode=older_than_days&days=7", { method: "DELETE" });
        toast(`已清理 ${r.deleted} 条 7 天前日志`);
        await Promise.all([loadOverview(), loadLogs(true)]);
      } catch (e) {
        toast(e.message, "err");
      }
    });
    let logSearchTimer = null;
    const scheduleLogLoad = () => {
      clearTimeout(logSearchTimer);
      logSearchTimer = setTimeout(() => loadLogs(true).catch(() => {}), 220);
    };
    $("logModelInput").addEventListener("input", scheduleLogLoad);
    $("logSearchInput").addEventListener("input", scheduleLogLoad);
    $("btnExportLogsCsv").addEventListener("click", () => {
      const params = buildLogsQueryParams(2000);
      window.location.href = `/api/pool/logs/export.csv?${params.toString()}`;
    });
    $("gatewayLogsTbody").addEventListener("click", (ev) => {
      const note = ev.target.closest("[data-log-note-toggle]");
      if (note) note.classList.toggle("expanded");
    });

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
    applyViewMode(state.viewMode);
    bindEvents();
    try {
      const v = await fetch("/api/version").then((r) => (r.ok ? r.json() : null));
      if (v && v.version) {
        $("poolVersionPill").textContent = `v${v.version} · #${v.build || ""}`;
      }
    } catch {}
    try {
      await refreshAll();
    } catch (e) {
      if (!String(e.message || "").includes("管理员密码")) {
        toast(e.message || "初始化加载失败", "err");
      }
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();
