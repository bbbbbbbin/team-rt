(() => {
  "use strict";

  const state = {
    view: "teams",
    teams: [],
    teamStatusFilter: "all",
    teamSeatsFilter: "all",
    teamDualOwnerFilter: "all",
    teamOwnerTotpFilter: "all",
    teamOwnerAuthFilter: "all",
    teamLabelFilter: "all",
    teamPriceFilter: "all",
    teamExpiryFilter: "all",
    teamExpiryFrom: "",
    teamExpiryTo: "",
    teamCreatedPreset: "all",
    teamCreatedFrom: "",
    teamCreatedTo: "",
    teamAdvOpen: false,
    teamSortBy: "default",
    teamSearch: "",
    teamCoOwnerFilter: "",
    teamPage: 1,
    teamPageSize: 24,
    teamLoadSeq: 0,
    coOwnersCache: [],
    calDateMode: "expiry",
    calStatusFilter: "all",
    calYear: new Date().getFullYear(),
    calMonth: new Date().getMonth() + 1,
    calSelectedDate: null,
    calDaySearch: "",
    calDayFilteredTeamIds: [],
    calInitialized: false,
    allAccounts: [],
    accountsLoaded: false,
    accounts: [],
    accountsTotalCount: 0,
    accountRoleFilter: "all",
    accountAuthStatusFilter: "all",
    accountTotpFilter: "all",
    accountLabelFilter: "all",
    accountDomainFilter: "all",
    accountTeamFilter: "all",
    accountDualOwnerFilter: "all",
    accountSpaceCountFilter: "all",
    accountCoOwnerFilter: "",
    accountProxyModeFilter: "all",
    accountWebmailFilter: "all",
    accountExpiryFilter: "all",
    accountExpiryFrom: "",
    accountExpiryTo: "",
    accountCreatedPreset: "all",
    accountCreatedFrom: "",
    accountCreatedTo: "",
    accountRtFilter: "all",
    accountAtFilter: "all",
    accountStFilter: "all",
    accountAdvOpen: false,
    accountSortBy: "default",
    accountSearch: "",
    accountPage: 1,
    accountPageSize: 30,
    accountCurrentPageIds: [],
    accountLoadSeq: 0,
    selectedAccountIds: new Set(),
    expandedAccountTeams: new Set(),
    exportMembersCache: [],
    exportSelectedTeamIds: new Set(),
    exportCountSeq: 0,
    exportCountTimer: null,
    allProfiles: [],
    profilesLoaded: false,
    profiles: [],
    profilesTotalCount: 0,
    profilesMeta: { chrome_installed: false, chrome_path: null, active_window: null },
    profileRoleFilter: "all",
    profileAuthFilter: "all",
    profileRegionFilter: "all",
    profileProxyFilter: "all",
    profileEngineFilter: "all",
    profileLabelFilter: "all",
    profileTotpFilter: "all",
    profileCacheFilter: "all",
    profileSortBy: "default",
    profileAdvOpen: false,
    profileSearch: "",
    profilePage: 1,
    profilePageSize: 30,
    profileLoadSeq: 0,
    activeTeamId: null,
    activeTeamDetail: null,
    drawerSelectedMembers: new Set(),
    drawerSelectedInvites: new Set(),
    loginTasksData: { tasks: [], active_task: null, novnc_url: "", novnc_port: 18766 },
    lastTaskDoneSig: null,
    vncLoaded: false,
    inviteTab: "owned",
    pollTimer: null,
    pollInFlight: false,
    pollTick: 0,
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

  // ---------- Unified Smart Search & Filter Helpers ----------
  const SMART_EMAIL_RE = /[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/g;
  const SMART_EMAIL_ONE_RE = /[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/;
  const SMART_BATCH_SEP_RE = /[\r\n,;\uff0c\uff1b]+/;

  function parseSmartSearch(rawQuery) {
    const q = String(rawQuery || "").trim();
    if (!q) return { mode: "empty", includes: [], excludes: [] };
    const emailsFound = q.match(SMART_EMAIL_RE) || [];
    const isBatch =
      q.includes("\n") ||
      q.includes("\r") ||
      q.includes(",") ||
      q.includes(";") ||
      q.includes("\uff0c") ||
      q.includes("\uff1b") ||
      q.includes("----") ||
      emailsFound.length >= 2;

    const includes = [];
    const excludes = [];
    if (isBatch) {
      const chunks = q.split(SMART_BATCH_SEP_RE).map((s) => s.trim()).filter(Boolean);
      for (const chunk of chunks) {
        const isExc = chunk.startsWith("-") && chunk.length > 1;
        let body = isExc ? chunk.slice(1).trim() : chunk;
        if (body.includes("----")) body = body.split("----", 1)[0].trim();
        const m = body.match(SMART_EMAIL_ONE_RE);
        const tok = (m ? m[0] : body).trim().toLowerCase();
        if (!tok) continue;
        if (isExc) excludes.push(tok);
        else includes.push(tok);
      }
      if (!includes.length && !excludes.length) return { mode: "empty", includes: [], excludes: [] };
      return {
        mode: "batch",
        includes: Array.from(new Set(includes)),
        excludes: Array.from(new Set(excludes)),
      };
    }

    for (const part of q.split(/\s+/)) {
      const low = part.trim().toLowerCase();
      if (!low) continue;
      if (low.startsWith("-") && low.length > 1) excludes.push(low.slice(1));
      else includes.push(low);
    }
    if (!includes.length && !excludes.length) return { mode: "empty", includes: [], excludes: [] };
    return { mode: "and", includes, excludes };
  }

  function matchesSmartSearchParsed(parsed, fields) {
    if (!parsed || parsed.mode === "empty") return true;
    const hay = fields.filter((f) => f !== null && f !== undefined && f !== "").join(" ").toLowerCase();
    if (parsed.excludes.length && parsed.excludes.some((exc) => hay.includes(exc))) return false;
    if (!parsed.includes.length) return true;
    if (parsed.mode === "batch") return parsed.includes.some((inc) => hay.includes(inc));
    return parsed.includes.every((inc) => hay.includes(inc));
  }

  function matchesSmartSearch(rawQuery, fields) {
    return matchesSmartSearchParsed(parseSmartSearch(rawQuery), fields);
  }

  function findMatchedSubEmails(rawQuery, emailList) {
    const parsed = parseSmartSearch(rawQuery);
    if (parsed.mode === "empty" || !parsed.includes.length || !Array.isArray(emailList) || !emailList.length) {
      return [];
    }
    const hits = [];
    for (const em of emailList) {
      const low = String(em || "").toLowerCase();
      if (!low) continue;
      const ok = parsed.mode === "batch"
        ? parsed.includes.some((inc) => low.includes(inc))
        : parsed.includes.some((inc) => low.includes(inc));
      if (ok) hits.push(em);
      if (hits.length >= 3) break;
    }
    return hits;
  }

  function isoMatchesDateRange(iso, fromStr, toStr) {
    const f = String(fromStr || "").trim();
    const t = String(toStr || "").trim();
    if (!f && !t) return true;
    const key = toLocalDateKey(iso);
    if (!key) return false;
    if (f && key < f) return false;
    if (t && key > t) return false;
    return true;
  }

  function resolveDatePresetBounds(preset) {
    if (!preset || preset === "all") return { from: "", to: "" };
    const now = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    const fmt = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
    const to = fmt(now);
    const daysBack = preset === "today" ? 0 : (preset === "3d" ? 2 : (preset === "7d" ? 6 : (preset === "30d" ? 29 : 0)));
    const start = new Date(now.getFullYear(), now.getMonth(), now.getDate() - daysBack);
    return { from: fmt(start), to };
  }

  function matchesTotpFilter(hasTotp, totpRotated, hasRecovery, filterVal) {
    if (!filterVal || filterVal === "all") return true;
    if (filterVal === "rotated") return !!totpRotated;
    if (filterVal === "unrotated") return !!hasTotp && !totpRotated;
    if (filterVal === "has") return !!hasTotp;
    if (filterVal === "none") return !hasTotp;
    if (filterVal === "has_recovery") return !!hasRecovery;
    return true;
  }

  function matchesAuthStatusFilter(authStatus, filterVal) {
    if (!filterVal || filterVal === "all") return true;
    const st = String(authStatus || "").toLowerCase();
    if (filterVal === "in_progress") return st === "logging_in" || st === "needs_human";
    if (filterVal === "attention") return ["unverified", "expired", "error", "banned"].includes(st);
    return st === filterVal;
  }

  function renderActiveFilterChips(containerId, chips) {
    const el = $(containerId);
    if (!el) return;
    if (!chips || !chips.length) {
      el.classList.add("hidden");
      el.innerHTML = "";
      return;
    }
    el.innerHTML = chips.map((c) => (
      `<span class="filter-chip"><span class="filter-chip-text" title="${escapeHtml(c.label)}">${escapeHtml(c.label)}</span><button type="button" class="filter-chip-x" data-clear-chip="${escapeHtml(c.key)}" title="移除此筛选">✕</button></span>`
    )).join("");
    el.classList.remove("hidden");
  }

  function refillSelectOptions(selectId, defaultLabel, items, { noneLabel = null } = {}) {
    const sel = $(selectId);
    if (!sel) return;
    const cur = sel.value || "all";
    const opts = [`<option value="all">${escapeHtml(defaultLabel)}</option>`];
    if (noneLabel) {
      opts.push(`<option value="__none__">${escapeHtml(noneLabel)}</option>`);
    }
    for (const item of items) {
      opts.push(`<option value="${escapeHtml(item.value)}">${escapeHtml(item.label)}</option>`);
    }
    sel.innerHTML = opts.join("");
    if (Array.from(sel.options).some((o) => o.value === cur)) {
      sel.value = cur;
    } else {
      sel.value = "all";
    }
  }

  function populateDynamicFilterOptions() {
    // 1. Labels across accounts + teams
    const accLabelCounts = new Map();
    for (const a of (state.allAccounts || [])) {
      const lbl = (a.label || "").trim();
      if (lbl) accLabelCounts.set(lbl, (accLabelCounts.get(lbl) || 0) + 1);
    }
    const teamLabelCounts = new Map();
    for (const t of (state.teams || [])) {
      const lbl = (t.owner_label || "").trim();
      if (lbl) teamLabelCounts.set(lbl, (teamLabelCounts.get(lbl) || 0) + 1);
    }
    const toSortedItems = (map, prefix = "") =>
      Array.from(map.entries())
        .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
        .map(([val, cnt]) => ({ value: val, label: `${prefix}${val} (${cnt})` }));

    const accLabels = toSortedItems(accLabelCounts, "#");
    const teamLabels = toSortedItems(teamLabelCounts.size ? teamLabelCounts : accLabelCounts, "#");
    refillSelectOptions("accountLabelFilter", "标签：全部", accLabels, { noneLabel: "无标签" });
    refillSelectOptions("exportLabel", "全部标签", accLabels, { noneLabel: "无标签" });
    refillSelectOptions("profileLabelFilter", "全部标签", accLabels, { noneLabel: "无标签" });
    refillSelectOptions("teamLabelFilter", "标签：全部", teamLabels, { noneLabel: "无标签" });

    // 2. Email domains across accounts
    const domCounts = new Map();
    for (const a of (state.allAccounts || [])) {
      const em = String(a.email || "");
      const idx = em.lastIndexOf("@");
      if (idx > 0) {
        const dom = em.slice(idx + 1).toLowerCase();
        domCounts.set(dom, (domCounts.get(dom) || 0) + 1);
      }
    }
    const domItems = toSortedItems(domCounts, "@");
    refillSelectOptions("accountDomainFilter", "全部域名", domItems);
    refillSelectOptions("exportEmailDomain", "全部域名", domItems);

    // 3. Exit regions across profiles
    const regCounts = new Map();
    for (const p of (state.allProfiles || [])) {
      const reg = (p.exit_region || "").trim().toUpperCase();
      if (reg) regCounts.set(reg, (regCounts.get(reg) || 0) + 1);
    }
    const regItems = toSortedItems(regCounts, "🌐 ");
    refillSelectOptions("profileRegionFilter", "出口区域：全部", regItems, { noneLabel: "未指定区域" });
  }

  function paginateItems(items, page, pageSize) {
    const arr = Array.isArray(items) ? items : [];
    const total = arr.length;
    const size = Number(pageSize) || 0;
    if (size <= 0 || total === 0) {
      return {
        page: 1,
        pageSize: size,
        totalPages: 1,
        total,
        start: total ? 1 : 0,
        end: total,
        slice: arr,
      };
    }
    const totalPages = Math.max(1, Math.ceil(total / size));
    const safePage = Math.min(Math.max(1, Number(page) || 1), totalPages);
    const startIdx = (safePage - 1) * size;
    const endIdx = Math.min(total, startIdx + size);
    return {
      page: safePage,
      pageSize: size,
      totalPages,
      total,
      start: startIdx + 1,
      end: endIdx,
      slice: arr.slice(startIdx, endIdx),
    };
  }

  function buildPageNumbers(current, totalPages) {
    if (totalPages <= 7) {
      return Array.from({ length: totalPages }, (_, i) => i + 1);
    }
    const pages = [1];
    const left = Math.max(2, current - 1);
    const right = Math.min(totalPages - 1, current + 1);
    if (left > 2) pages.push("...");
    for (let p = left; p <= right; p += 1) pages.push(p);
    if (right < totalPages - 1) pages.push("...");
    pages.push(totalPages);
    return pages;
  }

  function renderPaginationBar(containerId, { scope, pg, sizeOptions = [20, 30, 50, 100, 0], unit = "条" }) {
    const el = $(containerId);
    if (!el) return;
    const minOpt = Math.min(...sizeOptions.filter((n) => n > 0));
    if (!pg || pg.total === 0 || (pg.totalPages <= 1 && pg.pageSize > 0 && pg.total <= minOpt)) {
      el.classList.add("hidden");
      el.innerHTML = "";
      return;
    }
    el.classList.remove("hidden");
    const pageNums = buildPageNumbers(pg.page, pg.totalPages);
    const numsHtml = pageNums.map((p) => {
      if (p === "...") return `<span class="page-ellipsis">…</span>`;
      return `<button type="button" class="page-btn ${p === pg.page ? "active" : ""}" data-pg-scope="${scope}" data-pg-go="${p}">${p}</button>`;
    }).join("");
    const optsHtml = sizeOptions.map((n) => (
      `<option value="${n}" ${Number(pg.pageSize) === n ? "selected" : ""}>${n === 0 ? "全部" : `${n} / 页`}</option>`
    )).join("");
    const jumpHtml = pg.totalPages > 5
      ? `<span class="page-jump-wrap">跳至<input type="number" class="input-compact mono page-jump-input" min="1" max="${pg.totalPages}" value="${pg.page}" data-pg-jump="${scope}" />页</span>`
      : "";

    el.innerHTML = `
      <div class="pagination-info">
        第 <strong class="mono">${pg.page} / ${pg.totalPages}</strong> 页 · 显示 <strong class="mono">${pg.start}–${pg.end}</strong> / 共 <strong class="mono">${pg.total}</strong> ${escapeHtml(unit)}
      </div>
      <div class="pagination-controls">
        <button type="button" class="page-btn" data-pg-scope="${scope}" data-pg-go="${pg.page - 1}" ${pg.page <= 1 ? "disabled" : ""}>‹ 上一页</button>
        ${numsHtml}
        <button type="button" class="page-btn" data-pg-scope="${scope}" data-pg-go="${pg.page + 1}" ${pg.page >= pg.totalPages ? "disabled" : ""}>下一页 ›</button>
        ${jumpHtml}
        <select class="input-compact page-size-select" data-pg-size="${scope}" title="每页显示条数">${optsHtml}</select>
      </div>
    `;
  }

  function scrollViewTopIfNeeded(sectionId) {
    const sec = $(sectionId);
    if (!sec) return;
    const rect = sec.getBoundingClientRect();
    if (rect.top < 0) {
      sec.scrollIntoView({ behavior: "smooth", block: "start" });
    }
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

  function formatDateTimeFull(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return iso;
      const pad = (n) => String(n).padStart(2, "0");
      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    } catch {
      return iso;
    }
  }

  function toLocalDateKey(iso) {
    if (!iso) return "";
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return "";
      const pad = (n) => String(n).padStart(2, "0");
      return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
    } catch {
      return "";
    }
  }

  function toLocalTimeOnly(iso) {
    if (!iso) return "";
    try {
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return "";
      const pad = (n) => String(n).padStart(2, "0");
      return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    } catch {
      return "";
    }
  }

  function calMonthKey(year, month) {
    return `${year}-${String(month).padStart(2, "0")}`;
  }

  function getCalendarScopedTeams() {
    const f = state.calStatusFilter;
    return (state.teams || []).filter((t) => {
      const st = (t.subscription_status || "").toLowerCase();
      if (f === "active") return st === "active";
      if (f === "no_dual") return st === "active" && Number(t.owners_count || 0) < 2;
      if (f === "deactivated") return st === "deactivated" || st === "banned";
      return true;
    });
  }

  function buildCalendarIndex(teams) {
    const mode = state.calDateMode;
    const byDate = new Map(); // YYYY-MM-DD -> { created: [{team, iso}], expiry: [{team, iso}] }
    const monthSets = new Map(); // YYYY-MM -> { allIds: Set, created: number, expiry: number }
    const missing = [];

    const ensureDay = (key) => {
      if (!byDate.has(key)) byDate.set(key, { created: [], expiry: [] });
      return byDate.get(key);
    };
    const ensureMonth = (mkey) => {
      if (!monthSets.has(mkey)) monthSets.set(mkey, { allIds: new Set(), created: 0, expiry: 0 });
      return monthSets.get(mkey);
    };

    for (const t of teams) {
      const createdIso = t.workspace_created_at || t.created_at || "";
      const expiryIso = t.renewal_date || t.active_until || "";
      const createdKey = toLocalDateKey(createdIso);
      const expiryKey = toLocalDateKey(expiryIso);

      let placed = false;
      if ((mode === "created" || mode === "both") && createdKey) {
        ensureDay(createdKey).created.push({ team: t, iso: createdIso, kind: "created" });
        const m = ensureMonth(createdKey.slice(0, 7));
        m.allIds.add(t.id);
        m.created += 1;
        placed = true;
      }
      if ((mode === "expiry" || mode === "both") && expiryKey) {
        ensureDay(expiryKey).expiry.push({ team: t, iso: expiryIso, kind: "expiry" });
        const m = ensureMonth(expiryKey.slice(0, 7));
        m.allIds.add(t.id);
        m.expiry += 1;
        placed = true;
      }
      if (!placed) {
        missing.push(t);
      }
    }

    const activeMonths = Array.from(monthSets.keys()).sort();
    return { byDate, monthSets, activeMonths, missing };
  }

  let lastCalendarIndex = null;

  function renderCalendar(opts = {}) {
    const gridEl = $("calGrid");
    if (!gridEl) return;
    const scoped = getCalendarScopedTeams();
    const index = buildCalendarIndex(scoped);
    lastCalendarIndex = index;

    const mode = state.calDateMode;
    const now = new Date();
    const todayKey = toLocalDateKey(now.toISOString());
    const todayMonthKey = calMonthKey(now.getFullYear(), now.getMonth() + 1);

    let curMKey = calMonthKey(state.calYear, state.calMonth);
    if (opts.autoJump && !index.monthSets.has(curMKey) && index.activeMonths.length) {
      let targetMKey = index.activeMonths[0];
      if (mode === "expiry") {
        targetMKey = index.activeMonths.find((mk) => mk >= todayMonthKey) || index.activeMonths[index.activeMonths.length - 1];
      } else {
        const past = index.activeMonths.filter((mk) => mk <= todayMonthKey);
        targetMKey = past.length ? past[past.length - 1] : index.activeMonths[0];
      }
      const [yy, mm] = targetMKey.split("-").map(Number);
      state.calYear = yy;
      state.calMonth = mm;
      curMKey = targetMKey;
    }

    if ($("calMonthPicker")) $("calMonthPicker").value = curMKey;

    // Active months quick-jump chips
    const chipsEl = $("calMonthChips");
    if (chipsEl) {
      if (!index.activeMonths.length) {
        chipsEl.innerHTML = `<span class="muted text-xs">当前筛选下暂无带日期的空间</span>`;
      } else {
        chipsEl.innerHTML = index.activeMonths.map((mk) => {
          const info = index.monthSets.get(mk);
          const countLabel = mode === "both"
            ? `创${info.created} / 满${info.expiry}`
            : `${info.allIds.size}车`;
          return `<button type="button" class="cal-month-chip ${mk === curMKey ? "active" : ""}" data-cal-jump-month="${mk}">${mk} · ${countLabel}</button>`;
        }).join("");
      }
    }

    // Gather month stats
    const monthUniqueMap = new Map();
    let monthCreatedTotal = 0;
    let monthExpiryTotal = 0;
    let peakKey = "";
    let peakCount = 0;
    let maxDayHeat = 0;

    for (const [dkey, bucket] of index.byDate.entries()) {
      if (!dkey.startsWith(`${curMKey}-`)) continue;
      const dayItems = mode === "created"
        ? bucket.created
        : (mode === "expiry" ? bucket.expiry : [...bucket.created, ...bucket.expiry]);
      const cnt = mode === "both" ? (bucket.created.length + bucket.expiry.length) : dayItems.length;
      if (cnt > maxDayHeat) maxDayHeat = cnt;
      if (cnt > peakCount) {
        peakCount = cnt;
        peakKey = dkey;
      }
      monthCreatedTotal += bucket.created.length;
      monthExpiryTotal += bucket.expiry.length;
      for (const it of dayItems) {
        monthUniqueMap.set(it.team.id, it.team);
      }
    }

    const monthTeams = Array.from(monthUniqueMap.values());
    const sumEntitled = monthTeams.reduce((s, t) => s + Number(t.seats_entitled || 0), 0);
    const sumAvail = monthTeams.reduce((s, t) => s + Number(t.seats_available || 0), 0);
    const singleOwnerCnt = monthTeams.filter((t) => (t.subscription_status || "").toLowerCase() === "active" && Number(t.owners_count || 0) < 2).length;
    const bannedCnt = monthTeams.filter((t) => ["deactivated", "banned"].includes((t.subscription_status || "").toLowerCase())).length;

    if ($("calStatMonthLabel")) {
      $("calStatMonthLabel").textContent = mode === "created"
        ? "本月创建空间数"
        : (mode === "expiry" ? "本月到期空间数" : "本月创建 / 到期空间数");
    }
    if ($("calStatMonthTeams")) {
      $("calStatMonthTeams").textContent = mode === "both"
        ? `创 ${monthCreatedTotal} / 到期 ${monthExpiryTotal}`
        : String(monthTeams.length);
    }
    if ($("calStatPeakDay")) {
      $("calStatPeakDay").textContent = peakKey ? `${peakKey.slice(5)} · ${peakCount} 个` : "—";
    }
    if ($("calStatSeats")) {
      $("calStatSeats").textContent = `${sumEntitled} / 余 ${sumAvail}`;
    }
    if ($("calStatRisk")) {
      $("calStatRisk").textContent = `${singleOwnerCnt} / ${bannedCnt}`;
    }

    // Keep selected day valid inside displayed month (or auto-select peak day)
    if (state.calSelectedDate !== "__missing__") {
      if (!state.calSelectedDate || !state.calSelectedDate.startsWith(`${curMKey}-`)) {
        if (todayKey.startsWith(`${curMKey}-`) && index.byDate.has(todayKey)) {
          state.calSelectedDate = todayKey;
        } else if (peakKey) {
          state.calSelectedDate = peakKey;
        } else {
          state.calSelectedDate = null;
        }
      }
    }

    // Build Monday-first grid cells for (state.calYear, state.calMonth)
    const firstDay = new Date(state.calYear, state.calMonth - 1, 1);
    const daysInMonth = new Date(state.calYear, state.calMonth, 0).getDate();
    const startWeekdayMon = (firstDay.getDay() + 6) % 7; // Mon=0..Sun=6
    const totalCells = Math.ceil((startWeekdayMon + daysInMonth) / 7) * 7;

    const cellsHtml = [];
    for (let i = 0; i < totalCells; i += 1) {
      const cellDate = new Date(state.calYear, state.calMonth - 1, 1 - startWeekdayMon + i);
      const pad = (n) => String(n).padStart(2, "0");
      const dkey = `${cellDate.getFullYear()}-${pad(cellDate.getMonth() + 1)}-${pad(cellDate.getDate())}`;
      const isOtherMonth = cellDate.getMonth() !== (state.calMonth - 1);
      const isToday = dkey === todayKey;
      const isSelected = dkey === state.calSelectedDate;
      const bucket = index.byDate.get(dkey);
      const cList = bucket ? bucket.created : [];
      const eList = bucket ? bucket.expiry : [];
      const totalDay = mode === "created" ? cList.length : (mode === "expiry" ? eList.length : (cList.length + eList.length));

      let heatClass = "";
      if (!isOtherMonth && totalDay > 0 && maxDayHeat > 0) {
        const ratio = totalDay / maxDayHeat;
        if (ratio >= 0.75) heatClass = "cal-heat-4";
        else if (ratio >= 0.45) heatClass = "cal-heat-3";
        else if (ratio >= 0.2) heatClass = "cal-heat-2";
        else heatClass = "cal-heat-1";
      }

      let bodyHtml = "";
      if (totalDay > 0) {
        if (mode === "both") {
          bodyHtml = `
            <div class="cal-dual-badges">
              ${cList.length ? `<span class="cal-dual-pill is-created"><span>创</span><span>${cList.length}</span></span>` : ""}
              ${eList.length ? `<span class="cal-dual-pill is-expiry"><span>期</span><span>${eList.length}</span></span>` : ""}
            </div>
          `;
        } else {
          const items = mode === "created" ? cList : eList;
          const dayBanned = items.filter((x) => ["deactivated", "banned"].includes((x.team.subscription_status || "").toLowerCase())).length;
          const dayAvail = items.reduce((s, x) => s + Number(x.team.seats_available || 0), 0);
          const metaParts = [];
          if (dayBanned > 0) metaParts.push(`⛔${dayBanned}`);
          metaParts.push(`余${dayAvail}位`);
          bodyHtml = `
            <div class="cal-cell-body">
              <div class="cal-count-main">${totalDay}<span class="cal-count-unit">空间</span></div>
              <div class="cal-cell-meta">${metaParts.join(" · ")}</div>
            </div>
          `;
        }
      }

      const cls = [
        "cal-cell",
        mode === "expiry" ? "mode-expiry" : "",
        isOtherMonth ? "is-other-month" : "",
        isToday ? "is-today" : "",
        heatClass,
        isSelected ? "is-selected" : "",
      ].filter(Boolean).join(" ");

      cellsHtml.push(`
        <button type="button" class="${cls}" data-cal-date="${dkey}">
          <div class="cal-cell-head">
            <span class="cal-day-num">${cellDate.getDate()}</span>
            ${isToday ? `<span class="cal-today-tag">今</span>` : ""}
          </div>
          ${bodyHtml}
        </button>
      `);
    }
    gridEl.innerHTML = cellsHtml.join("");

    // Missing date footer
    const missEl = $("calMissingDateNote");
    if (missEl) {
      if (index.missing.length > 0) {
        missEl.innerHTML = `
          <span>另有 <strong class="mono">${index.missing.length}</strong> 个空间缺少该维度的日期字段</span>
          <button type="button" class="btn btn-ghost btn-xs" id="btnCalShowMissing">查看列表</button>
        `;
        missEl.classList.remove("hidden");
      } else {
        missEl.classList.add("hidden");
        missEl.innerHTML = "";
      }
    }

    renderCalendarDayPanel(index);
  }

  function renderCalendarDayPanel(indexArg) {
    const index = indexArg || lastCalendarIndex;
    const listEl = $("calDayList");
    if (!listEl || !index) return;

    const mode = state.calDateMode;
    const sel = state.calSelectedDate;
    const q = (state.calDaySearch || "").trim().toLowerCase();

    let entries = [];
    if (sel === "__missing__") {
      if ($("calDetailTitle")) $("calDetailTitle").textContent = "缺少日期的空间";
      if ($("calDetailSub")) $("calDetailSub").textContent = mode === "created" ? "无创建日期" : "无到期日期";
      entries = index.missing.map((team) => ({ team, iso: "", kind: mode }));
    } else if (sel) {
      const bucket = index.byDate.get(sel) || { created: [], expiry: [] };
      const modeText = mode === "created" ? "创建日期" : (mode === "expiry" ? "到期 / 账单日期" : "创建 + 到期");
      if ($("calDetailTitle")) $("calDetailTitle").textContent = sel;
      if ($("calDetailSub")) $("calDetailSub").textContent = modeText;
      if (mode === "created") entries = [...bucket.created];
      else if (mode === "expiry") entries = [...bucket.expiry];
      else entries = [...bucket.created, ...bucket.expiry];
      entries.sort((a, b) => (a.iso || "").localeCompare(b.iso || ""));
    } else {
      if ($("calDetailTitle")) $("calDetailTitle").textContent = "当日空间明细";
      if ($("calDetailSub")) $("calDetailSub").textContent = "点击左侧任意日期查看";
    }

    const filtered = q
      ? entries.filter((x) => {
        const t = x.team;
        return matchesSmartSearch(state.calDaySearch, [
          t.name,
          t.owner_email,
          t.owner_label,
          t.owner_notes,
          t.account_id,
          ...(t.co_owner_emails || []),
          ...(t.pending_owner_emails || []),
          ...(t.member_emails || []),
          ...(t.pending_invite_emails || []),
        ]);
      })
      : entries;

    const uniqDayTeamIds = Array.from(new Set(filtered.map((x) => x.team.id)));
    state.calDayFilteredTeamIds = uniqDayTeamIds;
    if ($("btnExportCalDayTeams")) {
      $("btnExportCalDayTeams").classList.toggle("hidden", uniqDayTeamIds.length === 0);
    }

    if ($("calDetailBadge")) {
      $("calDetailBadge").textContent = `${filtered.length} 空间`;
    }

    if (!filtered.length) {
      listEl.innerHTML = `<div class="empty-state" style="padding:26px 14px">${sel ? "该日期下暂无匹配空间" : "请点击左侧日历中的任意日期"}</div>`;
      return;
    }

    listEl.innerHTML = filtered.map(({ team: t, iso, kind }) => {
      const st = (t.subscription_status || "").toLowerCase();
      const isBan = st === "deactivated" || st === "banned";
      const timeStr = toLocalTimeOnly(iso) || "—";
      const oc = Number(t.owners_count || 0);
      const kindTag = mode === "both"
        ? (kind === "created" ? `<span class="pill pill-emerald">创</span>` : `<span class="pill pill-amber">期</span>`)
        : "";
      const statusTag = isBan
        ? `<span class="pill pill-crimson">⛔ 空间已封禁</span>`
        : (st === "expired" ? `<span class="pill pill-amber">已过期</span>` : `<span class="pill pill-emerald">active</span>`);
      const ownerTag = oc >= 2
        ? `<span class="pill pill-emerald">👑 ${oc}所有者</span>`
        : `<span class="pill pill-amber">👑 ${oc}所有者</span>`;
      const priceTag = t.seat_price_formatted
        ? `<span class="pill pill-cyan">+1席 ${escapeHtml(t.seat_price_formatted)}</span>`
        : "";
      const coOwnerLineParts = [
        ...(t.co_owner_emails || []).map((em) => `👑 ${em}`),
        ...(t.pending_owner_emails || []).map((em) => `⏳ ${em}`),
      ];
      const coOwnerSub = coOwnerLineParts.length
        ? `<div class="mono text-xs text-cyan" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="子所有者: ${escapeHtml(coOwnerLineParts.join(", "))}">子所有者: ${escapeHtml(coOwnerLineParts.join(" · "))}</div>`
        : "";
      return `
        <div class="cal-day-item ${isBan ? "is-banned" : ""}" data-cal-open-team="${t.id}">
          <div class="cal-day-item-top">
            <span class="cal-day-item-name">${escapeHtml(t.name)}</span>
            <span class="mono text-xs muted" style="flex-shrink:0">${kindTag} ${escapeHtml(timeStr)}</span>
          </div>
          <div class="mono text-xs muted" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(t.owner_email)}</div>
          ${coOwnerSub}
          <div class="badge-row" style="margin-top:2px">
            ${statusTag}
            ${ownerTag}
            <span class="pill pill-muted mono">${t.seats_in_use}/${t.seats_entitled || "?"} · 余${t.seats_available}</span>
            ${priceTag}
          </div>
        </div>
      `;
    }).join("");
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
    const includeMeta = !!options.includeMeta;
    const opts = {
      credentials: "same-origin",
      headers: { ...(options.headers || {}) },
      ...options,
    };
    delete opts.includeMeta;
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
      const data = await resp.json();
      return includeMeta ? { data, headers: resp.headers } : data;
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
    if (viewName === "calendar") {
      const firstOpen = !state.calInitialized;
      state.calInitialized = true;
      renderCalendar({ autoJump: firstOpen });
    } else if (viewName === "settings") {
      loadSettings();
      loadLogs();
      loadDbBackups().catch(() => {});
    } else if (viewName === "export") {
      populateDynamicFilterOptions();
      populateExportTeams();
      populateExportMemberAccounts();
      loadCoOwners().catch(() => {});
      scheduleExportLiveCount();
    } else if (viewName === "profiles") {
      if (state.profilesLoaded) {
        applyProfileFilters({ resetPage: false });
        loadProfiles({ silent: true }).catch(() => {});
      } else {
        loadProfiles();
      }
    } else if (viewName === "login") {
      loadLoginTasks();
      if (!state.profilesLoaded || state.profilesMeta.active_window) {
        loadProfiles({ silent: true }).catch(() => {});
      }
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
    if ($("navProfileCount") && !state.profilesTotalCount) {
      $("navProfileCount").textContent = data.accounts.total;
    }
    state.accountsTotalCount = data.accounts.total;
    updateAccountFilterSummary();
    $("navRtCount").textContent = data.accounts.with_rt;
    $("sideFreeSeats").textContent = data.teams.seats_available;
    $("sideMemberRt").textContent = data.accounts.member_with_rt;
    $("sideActiveAt").textContent = data.accounts.active_at;

    const trashBadge = $("trashCountBadge");
    const trashCnt = Number(data.accounts?.trash || 0);
    if (trashBadge) {
      trashBadge.textContent = trashCnt;
      trashBadge.classList.toggle("hidden", trashCnt <= 0);
    }

    const qBadge = $("navQueueBadge");
    if (data.login_queue.active > 0) {
      qBadge.textContent = data.login_queue.active;
      qBadge.classList.remove("hidden");
    } else {
      qBadge.classList.add("hidden");
    }
    renderRiskSummary(data);
  }

  function renderRiskSummary(data) {
    const bar = $("riskSummaryBar");
    if (!bar || !data) return;
    const chips = [];
    const accBanned = Number(data.accounts?.banned || 0);
    const teamBanned = Number(data.teams?.deactivated || 0);
    const exp7d = Number(data.teams?.expiring_7d || 0);
    const noDual = Number(data.teams?.without_dual_owner || 0);
    const ownersNoTeam = Number(data.accounts?.owners_without_team || 0);

    if (accBanned > 0) {
      chips.push(`<button type="button" class="risk-chip risk-chip-crimson" data-risk-jump="banned_accounts">⛔ ${accBanned} 个账号已封禁</button>`);
    }
    if (teamBanned > 0) {
      chips.push(`<button type="button" class="risk-chip risk-chip-crimson" data-risk-jump="banned_teams">🚫 ${teamBanned} 个空间已封禁</button>`);
    }
    if (exp7d > 0) {
      chips.push(`<button type="button" class="risk-chip risk-chip-amber" data-risk-jump="expiring_teams">⏰ ${exp7d} 个空间 7 天内到期</button>`);
    }
    if (noDual > 0) {
      chips.push(`<button type="button" class="risk-chip risk-chip-amber" data-risk-jump="single_owner_teams">👑 ${noDual} 个空间无双所有者</button>`);
    }
    if (ownersNoTeam > 0) {
      chips.push(`<button type="button" class="risk-chip risk-chip-cyan" data-risk-jump="owners_no_team">👤 ${ownersNoTeam} 个母号无车队</button>`);
    }

    if (!chips.length) {
      bar.classList.add("hidden");
      bar.innerHTML = "";
      return;
    }
    bar.innerHTML = `<span class="risk-summary-label">快捷巡检</span>${chips.join("")}`;
    bar.classList.remove("hidden");
  }

  function countActiveTeamAdvFilters() {
    let n = 0;
    if (state.teamSeatsFilter !== "all") n += 1;
    if (state.teamOwnerAuthFilter !== "all") n += 1;
    if (state.teamPriceFilter !== "all") n += 1;
    if (state.teamCreatedPreset !== "all") n += 1;
    if (state.teamExpiryFrom || state.teamExpiryTo) n += 1;
    if (state.teamCreatedFrom || state.teamCreatedTo) n += 1;
    return n;
  }

  function hasActiveTeamFilters() {
    return (
      state.teamStatusFilter !== "all" ||
      state.teamSeatsFilter !== "all" ||
      state.teamDualOwnerFilter !== "all" ||
      state.teamOwnerTotpFilter !== "all" ||
      state.teamOwnerAuthFilter !== "all" ||
      state.teamLabelFilter !== "all" ||
      state.teamPriceFilter !== "all" ||
      state.teamExpiryFilter !== "all" ||
      state.teamExpiryFrom !== "" ||
      state.teamExpiryTo !== "" ||
      state.teamCreatedPreset !== "all" ||
      state.teamCreatedFrom !== "" ||
      state.teamCreatedTo !== "" ||
      state.teamSortBy !== "default" ||
      state.teamSearch.trim() !== "" ||
      state.teamCoOwnerFilter.trim() !== ""
    );
  }

  function updateTeamFilterSummary(shownCount) {
    const active = hasActiveTeamFilters();
    const total = state.teams.length;
    const countEl = $("teamFilterCount");
    if (countEl) {
      countEl.textContent = active ? `显示 ${shownCount} / 共 ${total}` : `共 ${total} 个车队`;
      countEl.classList.toggle("is-filtered", active);
    }
    const resetBtn = $("btnResetTeamFilters");
    if (resetBtn) resetBtn.classList.toggle("hidden", !active);
    const expBtn = $("btnExportFilteredTeams");
    if (expBtn) expBtn.classList.toggle("hidden", !(active && shownCount > 0));

    const advCnt = countActiveTeamAdvFilters();
    const advBadge = $("teamAdvCountBadge");
    if (advBadge) {
      advBadge.textContent = advCnt;
      advBadge.classList.toggle("hidden", advCnt <= 0);
    }

    const mark = (id, isOn) => {
      const el = $(id);
      if (el) el.classList.toggle("is-filtered", !!isOn);
    };
    mark("teamSeatsFilter", state.teamSeatsFilter !== "all");
    mark("teamDualOwnerFilter", state.teamDualOwnerFilter !== "all");
    mark("teamOwnerTotpFilter", state.teamOwnerTotpFilter !== "all");
    mark("teamOwnerAuthFilter", state.teamOwnerAuthFilter !== "all");
    mark("teamLabelFilter", state.teamLabelFilter !== "all");
    mark("teamPriceFilter", state.teamPriceFilter !== "all");
    mark("teamExpiryFilter", state.teamExpiryFilter !== "all");
    mark("teamCreatedPreset", state.teamCreatedPreset !== "all");
    mark("teamSortSelect", state.teamSortBy !== "default");
    mark("teamSearch", state.teamSearch.trim() !== "");
    mark("teamCoOwnerFilter", state.teamCoOwnerFilter.trim() !== "");

    const chips = [];
    const stNames = { active: "正常", deactivated: "空间已封禁", attention: "过期/异常" };
    const dualNames = { no: "无双所有者", no_incl_pending: "含待邀仍单所有者", yes: "已配双所有者" };
    const totpNames = { rotated: "已改2FA", unrotated: "未改2FA", has: "有2FA", none: "无2FA", has_recovery: "有恢复码" };
    const seatNames = { avail: "有空位", full: "已满", has_pending: "有待邀", no_pending: "无待邀" };
    const priceNames = { has: "已查单席费", none: "未查单席费" };
    if (state.teamStatusFilter !== "all") chips.push({ key: "status", label: `状态: ${stNames[state.teamStatusFilter] || state.teamStatusFilter}` });
    if (state.teamDualOwnerFilter !== "all") chips.push({ key: "dual", label: `所有者: ${dualNames[state.teamDualOwnerFilter] || state.teamDualOwnerFilter}` });
    if (state.teamOwnerTotpFilter !== "all") chips.push({ key: "totp", label: `母号2FA: ${totpNames[state.teamOwnerTotpFilter] || state.teamOwnerTotpFilter}` });
    if (state.teamOwnerAuthFilter !== "all") chips.push({ key: "ownAuth", label: `母号状态: ${state.teamOwnerAuthFilter}` });
    if (state.teamLabelFilter !== "all") chips.push({ key: "label", label: `标签: ${state.teamLabelFilter === "__none__" ? "无标签" : `#${state.teamLabelFilter}`}` });
    if (state.teamSeatsFilter !== "all") chips.push({ key: "seats", label: `席位: ${seatNames[state.teamSeatsFilter] || state.teamSeatsFilter}` });
    if (state.teamPriceFilter !== "all") chips.push({ key: "price", label: `单席费: ${priceNames[state.teamPriceFilter] || state.teamPriceFilter}` });
    if (state.teamExpiryFilter !== "all") chips.push({ key: "expiry", label: `到期: ${state.teamExpiryFilter}` });
    if (state.teamExpiryFrom || state.teamExpiryTo) chips.push({ key: "expiryRange", label: `到期日: ${state.teamExpiryFrom || "*"}~${state.teamExpiryTo || "*"}` });
    if (state.teamCreatedFrom || state.teamCreatedTo) chips.push({ key: "createdRange", label: `建车日: ${state.teamCreatedFrom || "*"}~${state.teamCreatedTo || "*"}` });
    if (state.teamCoOwnerFilter.trim()) chips.push({ key: "coOwner", label: `子所有者: ${state.teamCoOwnerFilter.trim()}` });
    if (state.teamSearch.trim()) {
      const p = parseSmartSearch(state.teamSearch);
      const lbl = p.mode === "batch" && p.includes.length >= 2
        ? `批量搜索 (${p.includes.length} 项)`
        : `搜索: ${state.teamSearch.trim().slice(0, 28)}`;
      chips.push({ key: "search", label: lbl });
    }
    renderActiveFilterChips("teamActiveChips", chips);
  }

  function clearTeamFilterChip(key) {
    if (key === "status") {
      state.teamStatusFilter = "all";
      $("teamStatusFilter")?.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.teamStatus === "all"));
    } else if (key === "dual") { state.teamDualOwnerFilter = "all"; if ($("teamDualOwnerFilter")) $("teamDualOwnerFilter").value = "all"; }
    else if (key === "totp") { state.teamOwnerTotpFilter = "all"; if ($("teamOwnerTotpFilter")) $("teamOwnerTotpFilter").value = "all"; }
    else if (key === "ownAuth") { state.teamOwnerAuthFilter = "all"; if ($("teamOwnerAuthFilter")) $("teamOwnerAuthFilter").value = "all"; }
    else if (key === "label") { state.teamLabelFilter = "all"; if ($("teamLabelFilter")) $("teamLabelFilter").value = "all"; }
    else if (key === "seats") { state.teamSeatsFilter = "all"; if ($("teamSeatsFilter")) $("teamSeatsFilter").value = "all"; }
    else if (key === "price") { state.teamPriceFilter = "all"; if ($("teamPriceFilter")) $("teamPriceFilter").value = "all"; }
    else if (key === "expiry") { state.teamExpiryFilter = "all"; if ($("teamExpiryFilter")) $("teamExpiryFilter").value = "all"; }
    else if (key === "expiryRange") {
      state.teamExpiryFrom = ""; state.teamExpiryTo = "";
      if ($("teamExpiryFrom")) $("teamExpiryFrom").value = "";
      if ($("teamExpiryTo")) $("teamExpiryTo").value = "";
    } else if (key === "createdRange") {
      state.teamCreatedPreset = "all"; state.teamCreatedFrom = ""; state.teamCreatedTo = "";
      if ($("teamCreatedPreset")) $("teamCreatedPreset").value = "all";
      if ($("teamCreatedFrom")) $("teamCreatedFrom").value = "";
      if ($("teamCreatedTo")) $("teamCreatedTo").value = "";
    } else if (key === "coOwner") { state.teamCoOwnerFilter = ""; if ($("teamCoOwnerFilter")) $("teamCoOwnerFilter").value = ""; }
    else if (key === "search") { state.teamSearch = ""; if ($("teamSearch")) $("teamSearch").value = ""; }
    state.teamPage = 1;
    renderTeams();
  }

  function resetTeamFilters(rerender = true) {
    state.teamStatusFilter = "all";
    state.teamSeatsFilter = "all";
    state.teamDualOwnerFilter = "all";
    state.teamOwnerTotpFilter = "all";
    state.teamOwnerAuthFilter = "all";
    state.teamLabelFilter = "all";
    state.teamPriceFilter = "all";
    state.teamExpiryFilter = "all";
    state.teamExpiryFrom = "";
    state.teamExpiryTo = "";
    state.teamCreatedPreset = "all";
    state.teamCreatedFrom = "";
    state.teamCreatedTo = "";
    state.teamSortBy = "default";
    state.teamSearch = "";
    state.teamCoOwnerFilter = "";
    state.teamPage = 1;
    $("teamStatusFilter")
      ?.querySelectorAll(".seg-btn")
      .forEach((b) => b.classList.toggle("active", b.dataset.teamStatus === "all"));
    if ($("teamSeatsFilter")) $("teamSeatsFilter").value = "all";
    if ($("teamDualOwnerFilter")) $("teamDualOwnerFilter").value = "all";
    if ($("teamOwnerTotpFilter")) $("teamOwnerTotpFilter").value = "all";
    if ($("teamOwnerAuthFilter")) $("teamOwnerAuthFilter").value = "all";
    if ($("teamLabelFilter")) $("teamLabelFilter").value = "all";
    if ($("teamPriceFilter")) $("teamPriceFilter").value = "all";
    if ($("teamExpiryFilter")) $("teamExpiryFilter").value = "all";
    if ($("teamExpiryFrom")) $("teamExpiryFrom").value = "";
    if ($("teamExpiryTo")) $("teamExpiryTo").value = "";
    if ($("teamCreatedPreset")) $("teamCreatedPreset").value = "all";
    if ($("teamCreatedFrom")) $("teamCreatedFrom").value = "";
    if ($("teamCreatedTo")) $("teamCreatedTo").value = "";
    if ($("teamSortSelect")) $("teamSortSelect").value = "default";
    if ($("teamSearch")) $("teamSearch").value = "";
    if ($("teamCoOwnerFilter")) $("teamCoOwnerFilter").value = "";
    if (rerender) renderTeams();
  }

  function getFilteredTeams() {
    const nowMs = Date.now();
    const parsedSearch = parseSmartSearch(state.teamSearch);
    const coQ = state.teamCoOwnerFilter.trim().toLowerCase();
    const dayMs = 86400 * 1000;
    const expDays = { "3d": 3, "7d": 7, "15d": 15, "30d": 30 };

    const list = state.teams.filter((t) => {
      const subSt = (t.subscription_status || "").toLowerCase();
      const coAll = [...(t.co_owner_emails || []), ...(t.pending_owner_emails || [])];
      if (coQ) {
        if (!coAll.some((em) => String(em).toLowerCase().includes(coQ))) return false;
      }
      if (parsedSearch.mode !== "empty") {
        const ok = matchesSmartSearchParsed(parsedSearch, [
          t.name,
          t.owner_email,
          t.owner_label,
          t.owner_notes,
          t.account_id,
          ...coAll,
          ...(t.member_emails || []),
          ...(t.pending_invite_emails || []),
        ]);
        if (!ok) return false;
      }
      if (state.teamStatusFilter === "active" && subSt !== "active") return false;
      if (state.teamStatusFilter === "deactivated" && subSt !== "deactivated" && subSt !== "banned") return false;
      if (state.teamStatusFilter === "attention") {
        const hasIssue = subSt !== "active" || !!t.sync_error || t.owner_auth_status === "banned";
        if (!hasIssue) return false;
      }

      const avail = Number(t.seats_available || 0);
      const hasPending = Number(t.pending_invites_count || 0) > 0 || (t.pending_invite_emails || []).length > 0;
      if (state.teamSeatsFilter === "avail" && avail <= 0) return false;
      if (state.teamSeatsFilter === "full" && avail > 0) return false;
      if (state.teamSeatsFilter === "has_pending" && !hasPending) return false;
      if (state.teamSeatsFilter === "no_pending" && hasPending) return false;

      const oc = Number(t.owners_count || 0);
      const poc = Number(t.pending_owner_invites_count || 0);
      if (state.teamDualOwnerFilter === "no" && oc >= 2) return false;
      if (state.teamDualOwnerFilter === "no_incl_pending" && (oc + poc) >= 2) return false;
      if (state.teamDualOwnerFilter === "yes" && oc < 2) return false;

      if (!matchesAuthStatusFilter(t.owner_auth_status, state.teamOwnerAuthFilter)) return false;
      if (!matchesTotpFilter(t.owner_has_totp, t.owner_totp_rotated, t.owner_has_recovery_codes, state.teamOwnerTotpFilter)) return false;

      if (state.teamLabelFilter !== "all") {
        const lbl = (t.owner_label || "").trim();
        if (state.teamLabelFilter === "__none__") {
          if (lbl) return false;
        } else if (lbl.toLowerCase() !== state.teamLabelFilter.toLowerCase()) {
          return false;
        }
      }

      if (state.teamPriceFilter === "has" && !t.seat_price_amount) return false;
      if (state.teamPriceFilter === "none" && t.seat_price_amount) return false;

      const effIso = t.renewal_date || t.active_until;
      const effMs = effIso ? Date.parse(effIso) : NaN;
      if (state.teamExpiryFilter === "expired") {
        if (Number.isNaN(effMs) || effMs > nowMs) return false;
      } else if (expDays[state.teamExpiryFilter]) {
        const cutoff = nowMs + expDays[state.teamExpiryFilter] * dayMs;
        if (Number.isNaN(effMs) || effMs > cutoff) return false;
      } else if (state.teamExpiryFilter === "missing") {
        if (t.renewal_date) return false;
      }

      if ((state.teamExpiryFrom || state.teamExpiryTo) && !isoMatchesDateRange(effIso, state.teamExpiryFrom, state.teamExpiryTo)) {
        return false;
      }
      if ((state.teamCreatedFrom || state.teamCreatedTo) && !isoMatchesDateRange(t.workspace_created_at || t.created_at, state.teamCreatedFrom, state.teamCreatedTo)) {
        return false;
      }
      return true;
    });

    const sortBy = state.teamSortBy;
    if (sortBy === "expiry_asc" || sortBy === "expiry_desc") {
      list.sort((a, b) => {
        const ta = (a.renewal_date || a.active_until) ? Date.parse(a.renewal_date || a.active_until) : NaN;
        const tb = (b.renewal_date || b.active_until) ? Date.parse(b.renewal_date || b.active_until) : NaN;
        if (Number.isNaN(ta) && Number.isNaN(tb)) return b.id - a.id;
        if (Number.isNaN(ta)) return 1;
        if (Number.isNaN(tb)) return -1;
        return sortBy === "expiry_asc" ? ta - tb : tb - ta;
      });
    } else if (sortBy === "avail_desc") {
      list.sort((a, b) => (b.seats_available || 0) - (a.seats_available || 0) || b.id - a.id);
    } else if (sortBy === "owners_asc") {
      list.sort((a, b) => (a.owners_count || 0) - (b.owners_count || 0) || (a.pending_owner_invites_count || 0) - (b.pending_owner_invites_count || 0) || b.id - a.id);
    } else if (sortBy === "price_asc" || sortBy === "price_desc") {
      list.sort((a, b) => {
        const pa = a.seat_price_amount !== null && a.seat_price_amount !== undefined ? Number(a.seat_price_amount) : NaN;
        const pb = b.seat_price_amount !== null && b.seat_price_amount !== undefined ? Number(b.seat_price_amount) : NaN;
        if (Number.isNaN(pa) && Number.isNaN(pb)) return b.id - a.id;
        if (Number.isNaN(pa)) return 1;
        if (Number.isNaN(pb)) return -1;
        return sortBy === "price_asc" ? pa - pb : pb - pa;
      });
    } else if (sortBy === "name_asc") {
      list.sort((a, b) => (a.name || "").localeCompare(b.name || ""));
    }
    return list;
  }

  function renderExpiryCountdownPill(iso) {
    if (!iso) return "";
    const ms = Date.parse(iso);
    if (Number.isNaN(ms)) return "";
    const diffMs = ms - Date.now();
    if (diffMs <= 0) {
      return `<span class="pill pill-crimson">已过期</span>`;
    }
    const days = Math.ceil(diffMs / (86400 * 1000));
    if (days <= 3) {
      return `<span class="pill pill-crimson">剩 ${days} 天</span>`;
    }
    if (days <= 7) {
      return `<span class="pill pill-amber">剩 ${days} 天</span>`;
    }
    return `<span class="muted text-xs">剩${days}天</span>`;
  }

  function populateCoOwnerDatalists() {
    const items = state.coOwnersCache || [];
    const optionsHtml = items.map((item) => {
      const kind = item.is_local_account ? "本地账号" : "外部手填";
      const countParts = [];
      if (item.joined_count) countParts.push(`${item.joined_count}已入`);
      if (item.pending_count) countParts.push(`${item.pending_count}待邀`);
      const label = `${kind} · ${countParts.join("/") || `${item.total_count}车`}`;
      return `<option value="${escapeHtml(item.email)}" label="${escapeHtml(label)}"></option>`;
    }).join("");
    if ($("teamCoOwnerList")) $("teamCoOwnerList").innerHTML = optionsHtml;
    if ($("exportCoOwnerList")) $("exportCoOwnerList").innerHTML = optionsHtml;
  }

  async function loadCoOwners() {
    try {
      state.coOwnersCache = await api("/api/teams/co-owners");
      populateCoOwnerDatalists();
    } catch {
      // Non-fatal: keep existing datalist options
    }
  }

  async function loadTeams() {
    const seq = ++state.teamLoadSeq;
    const data = await api("/api/teams");
    if (seq !== state.teamLoadSeq) return;
    state.teams = data || [];
    populateDynamicFilterOptions();
    renderTeams();
    if (state.view === "calendar") renderCalendar();
    if (state.view === "export") {
      populateExportTeams();
      scheduleExportLiveCount();
    }
    loadCoOwners().catch(() => {});
  }

  function countActiveAccountAdvFilters() {
    let n = 0;
    if (state.accountRtFilter !== "all") n += 1;
    if (state.accountAtFilter !== "all") n += 1;
    if (state.accountStFilter !== "all") n += 1;
    if (state.accountDomainFilter !== "all") n += 1;
    if (state.accountDualOwnerFilter !== "all") n += 1;
    if (state.accountSpaceCountFilter !== "all") n += 1;
    if (state.accountProxyModeFilter !== "all") n += 1;
    if (state.accountWebmailFilter !== "all") n += 1;
    if (state.accountExpiryFilter !== "all") n += 1;
    if (state.accountCoOwnerFilter.trim() !== "") n += 1;
    if (state.accountCreatedPreset !== "all" || state.accountCreatedFrom || state.accountCreatedTo) n += 1;
    if (state.accountExpiryFrom || state.accountExpiryTo) n += 1;
    return n;
  }

  function hasActiveAccountFilters() {
    return (
      state.accountRoleFilter !== "all" ||
      state.accountAuthStatusFilter !== "all" ||
      state.accountTotpFilter !== "all" ||
      state.accountLabelFilter !== "all" ||
      state.accountDomainFilter !== "all" ||
      state.accountTeamFilter !== "all" ||
      state.accountDualOwnerFilter !== "all" ||
      state.accountSpaceCountFilter !== "all" ||
      state.accountCoOwnerFilter.trim() !== "" ||
      state.accountProxyModeFilter !== "all" ||
      state.accountWebmailFilter !== "all" ||
      state.accountExpiryFilter !== "all" ||
      state.accountExpiryFrom !== "" ||
      state.accountExpiryTo !== "" ||
      state.accountCreatedPreset !== "all" ||
      state.accountCreatedFrom !== "" ||
      state.accountCreatedTo !== "" ||
      state.accountRtFilter !== "all" ||
      state.accountAtFilter !== "all" ||
      state.accountStFilter !== "all" ||
      state.accountSortBy !== "default" ||
      state.accountSearch.trim() !== ""
    );
  }

  function updateAccountFilterSummary() {
    const active = hasActiveAccountFilters();
    const shown = state.accounts.length;
    const total = Math.max(shown, Number(state.accountsTotalCount) || 0);
    const ownerCnt = state.accounts.filter((a) => a.role === "owner").length;
    const memberCnt = shown - ownerCnt;
    const countEl = $("accountFilterCount");
    if (countEl) {
      countEl.textContent = active
        ? `显示 ${shown} / ${total}（母 ${ownerCnt} · 子 ${memberCnt}）`
        : `共 ${total} 个账号`;
      countEl.classList.toggle("is-filtered", active);
    }
    const resetBtn = $("btnResetAccountFilters");
    if (resetBtn) resetBtn.classList.toggle("hidden", !active);
    const expBtn = $("btnExportFilteredAccounts");
    if (expBtn) expBtn.classList.toggle("hidden", !(active && shown > 0));

    const advCnt = countActiveAccountAdvFilters();
    const advBadge = $("accountAdvCountBadge");
    if (advBadge) {
      advBadge.textContent = advCnt;
      advBadge.classList.toggle("hidden", advCnt <= 0);
    }

    const mark = (id, isOn) => {
      const el = $(id);
      if (el) el.classList.toggle("is-filtered", !!isOn);
    };
    mark("accountAuthStatusFilter", state.accountAuthStatusFilter !== "all");
    mark("accountTotpFilter", state.accountTotpFilter !== "all");
    mark("accountLabelFilter", state.accountLabelFilter !== "all");
    mark("accountDomainFilter", state.accountDomainFilter !== "all");
    mark("accountTeamFilter", state.accountTeamFilter !== "all");
    mark("accountDualOwnerFilter", state.accountDualOwnerFilter !== "all");
    mark("accountSpaceCountFilter", state.accountSpaceCountFilter !== "all");
    mark("accountCoOwnerFilter", state.accountCoOwnerFilter.trim() !== "");
    mark("accountProxyModeFilter", state.accountProxyModeFilter !== "all");
    mark("accountWebmailFilter", state.accountWebmailFilter !== "all");
    mark("accountExpiryFilter", state.accountExpiryFilter !== "all");
    mark("accountCreatedPreset", state.accountCreatedPreset !== "all");
    mark("accountRtFilter", state.accountRtFilter !== "all");
    mark("accountAtFilter", state.accountAtFilter !== "all");
    mark("accountStFilter", state.accountStFilter !== "all");
    mark("accountSortSelect", state.accountSortBy !== "default");
    mark("accountSearch", state.accountSearch.trim() !== "");

    const chips = [];
    const totpNames = { rotated: "已改2FA", unrotated: "未改2FA", has: "有2FA", none: "无2FA", has_recovery: "有恢复码" };
    const dualNames = { yes: "已有双所有者", no: "单所有者", none: "无活跃车队" };
    const spNames = { multi: "多空间(≥2)", single: "单空间(1)", none: "未入空间(0)" };
    if (state.accountRoleFilter !== "all") chips.push({ key: "role", label: `角色: ${state.accountRoleFilter === "owner" ? "母号" : "子号"}` });
    if (state.accountAuthStatusFilter !== "all") chips.push({ key: "auth", label: `状态: ${state.accountAuthStatusFilter}` });
    if (state.accountTotpFilter !== "all") chips.push({ key: "totp", label: `2FA: ${totpNames[state.accountTotpFilter] || state.accountTotpFilter}` });
    if (state.accountLabelFilter !== "all") chips.push({ key: "label", label: `标签: ${state.accountLabelFilter === "__none__" ? "无标签" : `#${state.accountLabelFilter}`}` });
    if (state.accountDomainFilter !== "all") chips.push({ key: "domain", label: `域名: @${state.accountDomainFilter}` });
    if (state.accountTeamFilter !== "all") chips.push({ key: "team", label: `车队: ${state.accountTeamFilter}` });
    if (state.accountDualOwnerFilter !== "all") chips.push({ key: "dual", label: `双所有者: ${dualNames[state.accountDualOwnerFilter] || state.accountDualOwnerFilter}` });
    if (state.accountSpaceCountFilter !== "all") chips.push({ key: "spaceCnt", label: `空间数: ${spNames[state.accountSpaceCountFilter] || state.accountSpaceCountFilter}` });
    if (state.accountCoOwnerFilter.trim()) chips.push({ key: "coOwner", label: `子所有者: ${state.accountCoOwnerFilter.trim()}` });
    if (state.accountRtFilter !== "all") chips.push({ key: "rt", label: `RT: ${state.accountRtFilter === "yes" ? "有" : "无"}` });
    if (state.accountAtFilter !== "all") chips.push({ key: "at", label: `AT: ${state.accountAtFilter}` });
    if (state.accountStFilter !== "all") chips.push({ key: "st", label: `ST: ${state.accountStFilter === "yes" ? "有" : "无"}` });
    if (state.accountProxyModeFilter !== "all") chips.push({ key: "proxy", label: `代理: ${state.accountProxyModeFilter === "custom" ? "独立" : "全局/动态"}` });
    if (state.accountWebmailFilter !== "all") chips.push({ key: "webmail", label: `接码链接: ${state.accountWebmailFilter === "yes" ? "有" : "无"}` });
    if (state.accountExpiryFilter !== "all") chips.push({ key: "expiry", label: `到期: ${state.accountExpiryFilter}` });
    if (state.accountExpiryFrom || state.accountExpiryTo) chips.push({ key: "expiryRange", label: `到期日: ${state.accountExpiryFrom || "*"}~${state.accountExpiryTo || "*"}` });
    if (state.accountCreatedFrom || state.accountCreatedTo) chips.push({ key: "createdRange", label: `导入日: ${state.accountCreatedFrom || "*"}~${state.accountCreatedTo || "*"}` });
    if (state.accountSearch.trim()) {
      const p = parseSmartSearch(state.accountSearch);
      const lbl = p.mode === "batch" && p.includes.length >= 2
        ? `批量搜索 (${p.includes.length} 项)`
        : `搜索: ${state.accountSearch.trim().slice(0, 28)}`;
      chips.push({ key: "search", label: lbl });
    }
    renderActiveFilterChips("accountActiveChips", chips);
  }

  function clearAccountFilterChip(key) {
    if (key === "role") {
      state.accountRoleFilter = "all";
      $("accountRoleFilter")?.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.role === "all"));
    } else if (key === "auth") { state.accountAuthStatusFilter = "all"; if ($("accountAuthStatusFilter")) $("accountAuthStatusFilter").value = "all"; }
    else if (key === "totp") { state.accountTotpFilter = "all"; if ($("accountTotpFilter")) $("accountTotpFilter").value = "all"; }
    else if (key === "label") { state.accountLabelFilter = "all"; if ($("accountLabelFilter")) $("accountLabelFilter").value = "all"; }
    else if (key === "domain") { state.accountDomainFilter = "all"; if ($("accountDomainFilter")) $("accountDomainFilter").value = "all"; }
    else if (key === "team") { state.accountTeamFilter = "all"; if ($("accountTeamFilter")) $("accountTeamFilter").value = "all"; }
    else if (key === "dual") { state.accountDualOwnerFilter = "all"; if ($("accountDualOwnerFilter")) $("accountDualOwnerFilter").value = "all"; }
    else if (key === "spaceCnt") { state.accountSpaceCountFilter = "all"; if ($("accountSpaceCountFilter")) $("accountSpaceCountFilter").value = "all"; }
    else if (key === "coOwner") { state.accountCoOwnerFilter = ""; if ($("accountCoOwnerFilter")) $("accountCoOwnerFilter").value = ""; }
    else if (key === "rt") { state.accountRtFilter = "all"; if ($("accountRtFilter")) $("accountRtFilter").value = "all"; }
    else if (key === "at") { state.accountAtFilter = "all"; if ($("accountAtFilter")) $("accountAtFilter").value = "all"; }
    else if (key === "st") { state.accountStFilter = "all"; if ($("accountStFilter")) $("accountStFilter").value = "all"; }
    else if (key === "proxy") { state.accountProxyModeFilter = "all"; if ($("accountProxyModeFilter")) $("accountProxyModeFilter").value = "all"; }
    else if (key === "webmail") { state.accountWebmailFilter = "all"; if ($("accountWebmailFilter")) $("accountWebmailFilter").value = "all"; }
    else if (key === "expiry") { state.accountExpiryFilter = "all"; if ($("accountExpiryFilter")) $("accountExpiryFilter").value = "all"; }
    else if (key === "expiryRange") {
      state.accountExpiryFrom = ""; state.accountExpiryTo = "";
      if ($("accountExpiryFrom")) $("accountExpiryFrom").value = "";
      if ($("accountExpiryTo")) $("accountExpiryTo").value = "";
    } else if (key === "createdRange") {
      state.accountCreatedPreset = "all"; state.accountCreatedFrom = ""; state.accountCreatedTo = "";
      if ($("accountCreatedPreset")) $("accountCreatedPreset").value = "all";
      if ($("accountCreatedFrom")) $("accountCreatedFrom").value = "";
      if ($("accountCreatedTo")) $("accountCreatedTo").value = "";
    } else if (key === "search") { state.accountSearch = ""; if ($("accountSearch")) $("accountSearch").value = ""; }
    applyAccountFilters({ resetPage: true });
  }

  function resetAccountFilters(rerender = true) {
    state.accountRoleFilter = "all";
    state.accountAuthStatusFilter = "all";
    state.accountTotpFilter = "all";
    state.accountLabelFilter = "all";
    state.accountDomainFilter = "all";
    state.accountTeamFilter = "all";
    state.accountDualOwnerFilter = "all";
    state.accountSpaceCountFilter = "all";
    state.accountCoOwnerFilter = "";
    state.accountProxyModeFilter = "all";
    state.accountWebmailFilter = "all";
    state.accountExpiryFilter = "all";
    state.accountExpiryFrom = "";
    state.accountExpiryTo = "";
    state.accountCreatedPreset = "all";
    state.accountCreatedFrom = "";
    state.accountCreatedTo = "";
    state.accountRtFilter = "all";
    state.accountAtFilter = "all";
    state.accountStFilter = "all";
    state.accountSortBy = "default";
    state.accountSearch = "";
    state.accountPage = 1;

    $("accountRoleFilter")
      ?.querySelectorAll(".seg-btn")
      .forEach((b) => b.classList.toggle("active", b.dataset.role === "all"));
    const setVal = (id, v) => { if ($(id)) $(id).value = v; };
    setVal("accountAuthStatusFilter", "all");
    setVal("accountTotpFilter", "all");
    setVal("accountLabelFilter", "all");
    setVal("accountDomainFilter", "all");
    setVal("accountTeamFilter", "all");
    setVal("accountDualOwnerFilter", "all");
    setVal("accountSpaceCountFilter", "all");
    setVal("accountCoOwnerFilter", "");
    setVal("accountProxyModeFilter", "all");
    setVal("accountWebmailFilter", "all");
    setVal("accountExpiryFilter", "all");
    setVal("accountExpiryFrom", "");
    setVal("accountExpiryTo", "");
    setVal("accountCreatedPreset", "all");
    setVal("accountCreatedFrom", "");
    setVal("accountCreatedTo", "");
    setVal("accountRtFilter", "all");
    setVal("accountAtFilter", "all");
    setVal("accountStFilter", "all");
    setVal("accountSortSelect", "default");
    setVal("accountSearch", "");
    if (rerender) applyAccountFilters({ resetPage: true });
  }

  function getFilteredAccounts() {
    const nowMs = Date.now();
    const dayMs = 86400 * 1000;
    const expDays = { "3d": 3, "7d": 7, "15d": 15, "30d": 30 };
    const roleF = state.accountRoleFilter;
    const authF = state.accountAuthStatusFilter;
    const totpF = state.accountTotpFilter;
    const labelF = state.accountLabelFilter;
    const domF = state.accountDomainFilter;
    const teamF = state.accountTeamFilter;
    const dualF = state.accountDualOwnerFilter;
    const spaceF = state.accountSpaceCountFilter;
    const coOwnerQ = state.accountCoOwnerFilter.trim().toLowerCase();
    const proxyF = state.accountProxyModeFilter;
    const webmailF = state.accountWebmailFilter;
    const expF = state.accountExpiryFilter;
    const rtF = state.accountRtFilter;
    const atF = state.accountAtFilter;
    const stF = state.accountStFilter;
    const parsedSearch = parseSmartSearch(state.accountSearch);
    const isMultiBatch = parsedSearch.mode === "batch" && parsedSearch.includes.length >= 2;

    const list = (state.allAccounts || []).filter((a) => {
      if (roleF !== "all" && a.role !== roleF) return false;
      if (!matchesAuthStatusFilter(a.auth_status, authF)) return false;
      if (!matchesTotpFilter(a.has_totp, a.totp_rotated, a.has_recovery_codes, totpF)) return false;

      if (labelF !== "all") {
        const lbl = (a.label || "").trim();
        if (labelF === "__none__") {
          if (lbl) return false;
        } else if (lbl.toLowerCase() !== labelF.toLowerCase()) {
          return false;
        }
      }

      if (domF !== "all") {
        const em = String(a.email || "");
        const dom = em.includes("@") ? em.slice(em.lastIndexOf("@") + 1).toLowerCase() : "";
        if (dom !== domF.toLowerCase()) return false;
      }

      if (rtF === "yes" && !a.has_rt) return false;
      if (rtF === "no" && a.has_rt) return false;

      if (atF === "valid" && (!a.has_at || a.at_is_expired)) return false;
      if (atF === "expired" && (!a.has_at || !a.at_is_expired)) return false;
      if (atF === "missing" && a.has_at) return false;

      if (stF === "yes" && !a.has_st) return false;
      if (stF === "no" && a.has_st) return false;

      if (proxyF === "custom" && !(a.proxy_url || "").trim()) return false;
      if (proxyF === "global" && (a.proxy_url || "").trim()) return false;

      if (webmailF !== "all") {
        const hasWm = !!extractWebmailUrl(a.notes);
        if (webmailF === "yes" && !hasWm) return false;
        if (webmailF === "no" && hasWm) return false;
      }

      if ((state.accountCreatedFrom || state.accountCreatedTo) && !isoMatchesDateRange(a.created_at, state.accountCreatedFrom, state.accountCreatedTo)) {
        return false;
      }

      const ownedList = a.owned_teams || [];
      const joinedList = a.member_of_teams || [];
      const invitedList = a.pending_in_teams || [];
      const hasAnyTeam = ownedList.length > 0 || joinedList.length > 0 || invitedList.length > 0;

      if (teamF === "has_team" && !hasAnyTeam) return false;
      if (teamF === "no_team" && hasAnyTeam) return false;
      if (teamF === "owner_has_team" && !(a.role === "owner" && ownedList.length > 0)) return false;
      if (teamF === "owner_no_team" && !(a.role === "owner" && ownedList.length === 0)) return false;
      if (teamF === "has_banned_team" && !a.has_banned_team) return false;
      if (teamF === "has_pending_invites" && invitedList.length === 0) return false;

      if (dualF !== "all" && (a.dual_owner_status || "none") !== dualF) return false;

      const spCnt = Number(a.active_space_count || 0);
      if (spaceF === "none" && spCnt !== 0) return false;
      if (spaceF === "single" && spCnt !== 1) return false;
      if (spaceF === "multi" && spCnt < 2) return false;

      if (coOwnerQ) {
        const coList = a.co_owner_emails || [];
        if (!coList.some((em) => String(em).toLowerCase().includes(coOwnerQ))) return false;
      }

      const expMs = a.nearest_team_expiry ? Date.parse(a.nearest_team_expiry) : NaN;
      if (expF === "expired") {
        if (Number.isNaN(expMs) || expMs > nowMs) return false;
      } else if (expDays[expF]) {
        const cutoff = nowMs + expDays[expF] * dayMs;
        if (Number.isNaN(expMs) || expMs > cutoff) return false;
      } else if (expF === "none") {
        if (!Number.isNaN(expMs)) return false;
      }

      if ((state.accountExpiryFrom || state.accountExpiryTo) && !isoMatchesDateRange(a.nearest_team_expiry, state.accountExpiryFrom, state.accountExpiryTo)) {
        return false;
      }

      if (parsedSearch.mode !== "empty") {
        const parts = [
          a.email,
          a.label,
          a.notes,
          a.chatgpt_account_id,
          a.proxy_url,
          a.exit_region,
          a.last_exit_ip,
        ];
        for (const t of [...ownedList, ...joinedList, ...invitedList]) {
          if (t.team_name) parts.push(t.team_name);
          if (t.account_id) parts.push(t.account_id);
          if (!isMultiBatch && t.owner_email) parts.push(t.owner_email);
        }
        if (!isMultiBatch) {
          parts.push(...(a.co_owner_emails || []));
          parts.push(...(a.team_member_emails || []));
        }
        if (!matchesSmartSearchParsed(parsedSearch, parts)) return false;
      }
      return true;
    });

    const sortBy = state.accountSortBy;
    const parseIso = (iso) => (iso ? Date.parse(iso) : NaN);
    if (sortBy === "team_exp_asc" || sortBy === "team_exp_desc") {
      list.sort((a, b) => {
        const ta = parseIso(a.nearest_team_expiry);
        const tb = parseIso(b.nearest_team_expiry);
        if (Number.isNaN(ta) && Number.isNaN(tb)) return b.id - a.id;
        if (Number.isNaN(ta)) return 1;
        if (Number.isNaN(tb)) return -1;
        return sortBy === "team_exp_asc" ? (ta - tb || b.id - a.id) : (tb - ta || b.id - a.id);
      });
    } else if (sortBy === "created_desc") {
      list.sort((a, b) => (parseIso(b.created_at) || 0) - (parseIso(a.created_at) || 0) || b.id - a.id);
    } else if (sortBy === "refresh_desc") {
      list.sort((a, b) => {
        const ta = parseIso(a.last_refresh_at);
        const tb = parseIso(b.last_refresh_at);
        if (Number.isNaN(ta) && Number.isNaN(tb)) return b.id - a.id;
        if (Number.isNaN(ta)) return 1;
        if (Number.isNaN(tb)) return -1;
        return tb - ta || b.id - a.id;
      });
    } else if (sortBy === "at_exp_asc") {
      list.sort((a, b) => {
        const ta = parseIso(a.at_expires_at);
        const tb = parseIso(b.at_expires_at);
        if (Number.isNaN(ta) && Number.isNaN(tb)) return b.id - a.id;
        if (Number.isNaN(ta)) return 1;
        if (Number.isNaN(tb)) return -1;
        return ta - tb || b.id - a.id;
      });
    } else if (sortBy === "email_asc") {
      list.sort((a, b) => (a.email || "").localeCompare(b.email || ""));
    } else {
      list.sort((a, b) => (b.role || "").localeCompare(a.role || "") || b.id - a.id);
    }
    return list;
  }

  function applyAccountFilters({ resetPage = false } = {}) {
    if (!state.accountsLoaded) {
      loadAccounts({ resetPage });
      return;
    }
    if (resetPage) state.accountPage = 1;
    state.accounts = getFilteredAccounts();
    const visibleIds = new Set(state.accounts.map((a) => a.id));
    for (const id of Array.from(state.selectedAccountIds)) {
      if (!visibleIds.has(id)) state.selectedAccountIds.delete(id);
    }
    renderAccounts();
  }

  async function loadAccounts({ resetPage = false } = {}) {
    if (resetPage) state.accountPage = 1;
    const seq = ++state.accountLoadSeq;
    const countEl = $("accountFilterCount");
    if (countEl && state.view === "accounts" && !state.accountsLoaded) {
      countEl.textContent = "加载中...";
    }

    try {
      const res = await api("/api/accounts", { includeMeta: true });
      if (seq !== state.accountLoadSeq) return;
      state.allAccounts = res.data || [];
      state.accountsLoaded = true;
      const headerTotal = Number(res.headers.get("X-Total-Count"));
      state.accountsTotalCount = !Number.isNaN(headerTotal) && headerTotal >= 0
        ? headerTotal
        : state.allAccounts.length;
      populateDynamicFilterOptions();
      applyAccountFilters({ resetPage: false });
    } catch (err) {
      if (seq !== state.accountLoadSeq) return;
      updateAccountFilterSummary();
      toast(`加载账号列表失败: ${err.message}`, "error");
    }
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

  function countActiveProfileAdvFilters() {
    let n = 0;
    if (state.profileEngineFilter !== "all") n += 1;
    if (state.profileLabelFilter !== "all") n += 1;
    if (state.profileTotpFilter !== "all") n += 1;
    if (state.profileCacheFilter !== "all") n += 1;
    return n;
  }

  function hasActiveProfileFilters() {
    return (
      state.profileRoleFilter !== "all" ||
      state.profileAuthFilter !== "all" ||
      state.profileRegionFilter !== "all" ||
      state.profileProxyFilter !== "all" ||
      state.profileEngineFilter !== "all" ||
      state.profileLabelFilter !== "all" ||
      state.profileTotpFilter !== "all" ||
      state.profileCacheFilter !== "all" ||
      state.profileSortBy !== "default" ||
      state.profileSearch.trim() !== ""
    );
  }

  function updateProfileFilterSummary() {
    const active = hasActiveProfileFilters();
    const shown = state.profiles.length;
    const total = Math.max(shown, Number(state.profilesTotalCount) || 0);
    const countEl = $("profileFilterCount");
    if (countEl) {
      countEl.textContent = active ? `显示 ${shown} / 共 ${total}` : `共 ${total} 个环境`;
      countEl.classList.toggle("is-filtered", active);
    }
    const resetBtn = $("btnResetProfileFilters");
    if (resetBtn) resetBtn.classList.toggle("hidden", !active);

    const advCnt = countActiveProfileAdvFilters();
    const advBadge = $("profileAdvCountBadge");
    if (advBadge) {
      advBadge.textContent = advCnt;
      advBadge.classList.toggle("hidden", advCnt <= 0);
    }

    const mark = (id, isOn) => {
      const el = $(id);
      if (el) el.classList.toggle("is-filtered", !!isOn);
    };
    mark("profileAuthFilter", state.profileAuthFilter !== "all");
    mark("profileRegionFilter", state.profileRegionFilter !== "all");
    mark("profileProxyFilter", state.profileProxyFilter !== "all");
    mark("profileEngineFilter", state.profileEngineFilter !== "all");
    mark("profileLabelFilter", state.profileLabelFilter !== "all");
    mark("profileTotpFilter", state.profileTotpFilter !== "all");
    mark("profileCacheFilter", state.profileCacheFilter !== "all");
    mark("profileSortSelect", state.profileSortBy !== "default");
    mark("profileSearch", state.profileSearch.trim() !== "");

    const chips = [];
    const proxyNames = { probed: "已测IP", unprobed: "未测IP", custom: "独立代理", global: "全局/动态" };
    const totpNames = { rotated: "已改2FA", unrotated: "未改2FA", has: "有2FA", none: "无2FA" };
    if (state.profileRoleFilter !== "all") chips.push({ key: "role", label: `角色: ${state.profileRoleFilter === "owner" ? "母号" : "子号"}` });
    if (state.profileAuthFilter !== "all") chips.push({ key: "auth", label: `状态: ${state.profileAuthFilter}` });
    if (state.profileRegionFilter !== "all") chips.push({ key: "region", label: `区域: ${state.profileRegionFilter === "__none__" ? "未指定" : state.profileRegionFilter}` });
    if (state.profileProxyFilter !== "all") chips.push({ key: "proxy", label: `代理: ${proxyNames[state.profileProxyFilter] || state.profileProxyFilter}` });
    if (state.profileEngineFilter !== "all") chips.push({ key: "engine", label: `引擎: ${state.profileEngineFilter}` });
    if (state.profileLabelFilter !== "all") chips.push({ key: "label", label: `标签: ${state.profileLabelFilter === "__none__" ? "无标签" : `#${state.profileLabelFilter}`}` });
    if (state.profileTotpFilter !== "all") chips.push({ key: "totp", label: `2FA: ${totpNames[state.profileTotpFilter] || state.profileTotpFilter}` });
    if (state.profileCacheFilter !== "all") chips.push({ key: "cache", label: `缓存: ${state.profileCacheFilter === "has" ? "有缓存" : "无缓存"}` });
    if (state.profileSearch.trim()) chips.push({ key: "search", label: `搜索: ${state.profileSearch.trim().slice(0, 28)}` });
    renderActiveFilterChips("profileActiveChips", chips);
  }

  function clearProfileFilterChip(key) {
    if (key === "role") {
      state.profileRoleFilter = "all";
      $("profileRoleFilter")?.querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b.dataset.role === "all"));
    } else if (key === "auth") { state.profileAuthFilter = "all"; if ($("profileAuthFilter")) $("profileAuthFilter").value = "all"; }
    else if (key === "region") { state.profileRegionFilter = "all"; if ($("profileRegionFilter")) $("profileRegionFilter").value = "all"; }
    else if (key === "proxy") { state.profileProxyFilter = "all"; if ($("profileProxyFilter")) $("profileProxyFilter").value = "all"; }
    else if (key === "engine") { state.profileEngineFilter = "all"; if ($("profileEngineFilter")) $("profileEngineFilter").value = "all"; }
    else if (key === "label") { state.profileLabelFilter = "all"; if ($("profileLabelFilter")) $("profileLabelFilter").value = "all"; }
    else if (key === "totp") { state.profileTotpFilter = "all"; if ($("profileTotpFilter")) $("profileTotpFilter").value = "all"; }
    else if (key === "cache") { state.profileCacheFilter = "all"; if ($("profileCacheFilter")) $("profileCacheFilter").value = "all"; }
    else if (key === "search") { state.profileSearch = ""; if ($("profileSearch")) $("profileSearch").value = ""; }
    applyProfileFilters({ resetPage: true });
  }

  function resetProfileFilters(rerender = true) {
    state.profileRoleFilter = "all";
    state.profileAuthFilter = "all";
    state.profileRegionFilter = "all";
    state.profileProxyFilter = "all";
    state.profileEngineFilter = "all";
    state.profileLabelFilter = "all";
    state.profileTotpFilter = "all";
    state.profileCacheFilter = "all";
    state.profileSortBy = "default";
    state.profileSearch = "";
    state.profilePage = 1;
    $("profileRoleFilter")
      ?.querySelectorAll(".seg-btn")
      .forEach((b) => b.classList.toggle("active", b.dataset.role === "all"));
    const setVal = (id, v) => { if ($(id)) $(id).value = v; };
    setVal("profileAuthFilter", "all");
    setVal("profileRegionFilter", "all");
    setVal("profileProxyFilter", "all");
    setVal("profileEngineFilter", "all");
    setVal("profileLabelFilter", "all");
    setVal("profileTotpFilter", "all");
    setVal("profileCacheFilter", "all");
    setVal("profileSortSelect", "default");
    setVal("profileSearch", "");
    if (rerender) applyProfileFilters({ resetPage: true });
  }

  function getFilteredProfiles() {
    const roleF = state.profileRoleFilter;
    const authF = state.profileAuthFilter;
    const regF = state.profileRegionFilter;
    const proxyF = state.profileProxyFilter;
    const engF = state.profileEngineFilter;
    const lblF = state.profileLabelFilter;
    const totpF = state.profileTotpFilter;
    const cacheF = state.profileCacheFilter;
    const parsedSearch = parseSmartSearch(state.profileSearch);

    const list = (state.allProfiles || []).filter((p) => {
      if (roleF !== "all" && p.account_role !== roleF) return false;
      if (!matchesAuthStatusFilter(p.auth_status, authF)) return false;
      if (engF !== "all" && (p.engine || "").toLowerCase() !== engF) return false;

      if (regF !== "all") {
        const pr = (p.exit_region || "").trim().toUpperCase();
        if (regF === "__none__") {
          if (pr) return false;
        } else if (pr !== regF.toUpperCase()) {
          return false;
        }
      }

      if (lblF !== "all") {
        const pl = (p.label || "").trim();
        if (lblF === "__none__") {
          if (pl) return false;
        } else if (pl.toLowerCase() !== lblF.toLowerCase()) {
          return false;
        }
      }

      if (!matchesTotpFilter(p.has_totp, p.totp_rotated, false, totpF)) return false;

      const hasCustom = !!(p.proxy_override || "").trim();
      if (proxyF === "probed" && !p.last_exit_ip) return false;
      if (proxyF === "unprobed" && p.last_exit_ip) return false;
      if (proxyF === "custom" && !hasCustom) return false;
      if (proxyF === "global" && hasCustom) return false;

      if (cacheF === "has" && !p.cache_exists) return false;
      if (cacheF === "none" && p.cache_exists) return false;

      if (parsedSearch.mode !== "empty") {
        const ok = matchesSmartSearchParsed(parsedSearch, [
          p.email,
          p.label,
          p.profile_name,
          p.last_exit_ip,
          p.last_exit_location,
          p.exit_region,
          p.notes,
          ...(p.team_names || []),
        ]);
        if (!ok) return false;
      }
      return true;
    });

    const sortBy = state.profileSortBy;
    if (sortBy === "cache_desc") {
      list.sort((a, b) => (b.cache_size_mb || 0) - (a.cache_size_mb || 0) || b.account_id - a.account_id);
    } else if (sortBy === "used_desc") {
      list.sort((a, b) => (Date.parse(b.last_used_at || "") || 0) - (Date.parse(a.last_used_at || "") || 0) || b.account_id - a.account_id);
    } else if (sortBy === "session_desc") {
      list.sort((a, b) => (b.proxy_session_nonce || 0) - (a.proxy_session_nonce || 0) || b.account_id - a.account_id);
    } else if (sortBy === "email_asc") {
      list.sort((a, b) => (a.email || "").localeCompare(b.email || ""));
    }
    return list;
  }

  function applyProfileFilters({ resetPage = false } = {}) {
    if (!state.profilesLoaded) {
      loadProfiles({ resetPage });
      return;
    }
    if (resetPage) state.profilePage = 1;
    state.profiles = getFilteredProfiles();
    renderProfiles();
  }

  async function loadProfiles({ resetPage = false, silent = false } = {}) {
    if (resetPage) state.profilePage = 1;
    const seq = ++state.profileLoadSeq;
    const countEl = $("profileFilterCount");
    if (countEl && state.view === "profiles" && !silent && !state.profilesLoaded) {
      countEl.textContent = "加载中...";
    }
    try {
      const data = await api("/api/profiles");
      if (seq !== state.profileLoadSeq) return;
      state.allProfiles = data.profiles || [];
      state.profilesLoaded = true;
      const totalCnt = Number(data.total_count);
      state.profilesTotalCount = !Number.isNaN(totalCnt) && totalCnt >= 0 ? totalCnt : state.allProfiles.length;
      state.profilesMeta = {
        chrome_installed: !!data.chrome_installed,
        chrome_path: data.chrome_path || null,
        total_cache_mb: data.total_cache_mb,
        active_window: data.active_window || null,
      };
      if ($("navProfileCount")) {
        $("navProfileCount").textContent = state.profilesTotalCount;
      }
      populateDynamicFilterOptions();
      applyProfileFilters({ resetPage: false });
      renderActiveProfileWindowControls();
    } catch (err) {
      if (seq !== state.profileLoadSeq) return;
      updateProfileFilterSummary();
      if (!silent) toast(`加载浏览器环境失败: ${err.message}`, "error");
    }
  }

  async function refreshAllData() {
    await Promise.all([loadOverview(), loadTeams(), loadAccounts(), loadLoginTasks()]);
    if (state.view === "profiles") {
      await loadProfiles();
    }
  }

  async function runPollTick() {
    if (state.pollInFlight) return;
    if (document.hidden) return;
    if (!$("adminGate").classList.contains("hidden")) return;
    state.pollInFlight = true;
    state.pollTick += 1;
    try {
      const hasActiveTask = !!(
        state.loginTasksData.active_task ||
        (state.loginTasksData.tasks || []).some((t) => t.status === "queued" || t.status === "running" || t.status === "needs_human")
      );
      const shouldPollTasks = state.view === "login" || hasActiveTask || state.pollTick % 3 === 0;
      const shouldPollOverview = hasActiveTask ? (state.pollTick % 2 === 0) : (state.pollTick % 6 === 0);
      const shouldPollProfiles = !!state.profilesMeta.active_window && (state.pollTick % 2 === 0);

      const jobs = [];
      if (shouldPollTasks) jobs.push(loadLoginTasks().catch(() => {}));
      if (shouldPollOverview) jobs.push(loadOverview().catch(() => {}));
      if (shouldPollProfiles) jobs.push(loadProfiles().catch(() => {}));
      if (jobs.length) await Promise.all(jobs);
    } finally {
      state.pollInFlight = false;
    }
  }

  function startPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTick = 0;
    state.pollTimer = setInterval(() => {
      runPollTick().catch(() => {});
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
      updateTeamFilterSummary(0);
      renderPaginationBar("teamsPagination", { scope: "teams", pg: { total: 0 }, sizeOptions: [12, 24, 48, 96, 0], unit: "个车队" });
      grid.innerHTML = `
        <div class="empty-state">
          <h3>尚未同步任何 ChatGPT Team 车队</h3>
          <p>请先在「账号池」批量导入 <strong>母号 (Owner)</strong>，完成登录拿到 AT/RT 后点击「一键同步全部母号」。</p>
        </div>
      `;
      return;
    }

    const filtered = getFilteredTeams();
    updateTeamFilterSummary(filtered.length);

    if (!filtered.length) {
      renderPaginationBar("teamsPagination", { scope: "teams", pg: { total: 0 }, sizeOptions: [12, 24, 48, 96, 0], unit: "个车队" });
      grid.innerHTML = `
        <div class="empty-state">
          <h3>当前筛选条件下暂无匹配车队</h3>
          <p class="muted">共 ${state.teams.length} 个 Team 车队，可调整筛选条件或一键重置。</p>
          <div style="margin-top:10px">
            <button type="button" class="btn btn-secondary btn-sm" data-reset-team-filters="1">↺ 重置车队筛选</button>
          </div>
        </div>
      `;
      return;
    }

    const pg = paginateItems(filtered, state.teamPage, state.teamPageSize);
    state.teamPage = pg.page;
    renderPaginationBar("teamsPagination", { scope: "teams", pg, sizeOptions: [12, 24, 48, 96, 0], unit: "个车队" });

    const nowMs = Date.now();
    grid.innerHTML = pg.slice.map((t) => {
      const total = Math.max(t.seats_entitled || 0, (t.seats_in_use || 0) + (t.pending_invites_count || 0), 1);
      const usedPct = Math.min(100, Math.round(((t.seats_in_use || 0) / total) * 100));
      const pendingPct = Math.min(100 - usedPct, Math.round(((t.pending_invites_count || 0) / total) * 100));
      const subSt = (t.subscription_status || "").toLowerCase();
      const isDeactivated = subSt === "deactivated" || subSt === "banned";
      const isExpired = subSt === "expired";
      const isOwnerBanned = t.owner_auth_status === "banned";
      const statusPill = isDeactivated
        ? `<span class="pill pill-crimson">⛔ 空间已封禁</span>`
        : (isExpired
          ? `<span class="pill pill-amber">已过期</span>`
          : (subSt === "active"
            ? `<span class="pill pill-emerald">active</span>`
            : `<span class="pill pill-crimson">${escapeHtml(t.subscription_status)}</span>`));

      const oc = Number(t.owners_count || 0);
      const poc = Number(t.pending_owner_invites_count || 0);
      const ownerCountPill = oc >= 2
        ? `<span class="pill pill-emerald" title="该空间已配置双所有者/多所有者（现役 ${oc} 位）">👑 ${oc}所有者</span>`
        : `<span class="pill pill-amber" title="当前仅 ${oc} 位现役所有者${poc ? `（另有 ${poc} 位待接受所有者邀请）` : ""}，建议补充备用所有者">👑 ${oc}所有者${poc ? ` +${poc}待邀` : ""}</span>`;

      const effIso = t.renewal_date || t.active_until;
      const effMs = effIso ? Date.parse(effIso) : NaN;
      const isExpiringSoon = !Number.isNaN(effMs) && effMs <= nowMs + 7 * 86400 * 1000;
      const cardClasses = [
        "team-card",
        isDeactivated ? "is-banned" : (isOwnerBanned ? "is-owner-banned" : (isExpiringSoon ? "is-expiring" : "")),
      ].filter(Boolean).join(" ");

      const billingLabel = t.renewal_date ? "账单" : "到期";
      const billingTimeText = formatDateTimeFull(effIso);
      const billingCountdown = renderExpiryCountdownPill(effIso);
      const billingTip = t.renewal_date
        ? `精确续费账单时间 (UTC: ${t.renewal_date})${t.active_until ? ` · 宽限截止: ${formatDateTimeFull(t.active_until)}` : ""}`
        : `订阅宽限截止时间${t.active_until ? ` (UTC: ${t.active_until})` : ""} · 点击「💳 账单」可手动获取精确账单时间与单席费用`;
      const seatPriceBadge = t.seat_price_formatted
        ? `<span class="pill pill-cyan" title="只读预览：新增 1 席费用 (${escapeHtml(t.seat_price_currency || "")})">+1席 ${escapeHtml(t.seat_price_formatted)}</span>`
        : `<span class="muted text-xs">未查单席费</span>`;

      const coChips = [
        ...(t.co_owner_emails || []).map((em) => (
          `<button type="button" class="co-owner-chip" data-filter-co-owner="${escapeHtml(em)}" title="已加入子所有者 · 点击筛选此子所有者的全部空间">👑 ${escapeHtml(em)}</button>`
        )),
        ...(t.pending_owner_emails || []).map((em) => (
          `<button type="button" class="co-owner-chip is-pending" data-filter-co-owner="${escapeHtml(em)}" title="待接受所有者邀请 · 点击筛选此子所有者的全部空间">⏳ ${escapeHtml(em)}</button>`
        )),
      ];
      const coOwnersRow = coChips.length
        ? `<div class="team-co-owners-row">${coChips.join("")}</div>`
        : "";

      let matchedSubRow = "";
      if (state.teamSearch.trim()) {
        const visibleSet = new Set([
          (t.owner_email || "").toLowerCase(),
          ...(t.co_owner_emails || []).map((x) => x.toLowerCase()),
          ...(t.pending_owner_emails || []).map((x) => x.toLowerCase()),
        ]);
        const subCandidates = [
          ...(t.member_emails || []).filter((em) => !visibleSet.has(em.toLowerCase())).map((em) => ({ em, kind: "子号" })),
          ...(t.pending_invite_emails || []).filter((em) => !visibleSet.has(em.toLowerCase())).map((em) => ({ em, kind: "待邀" })),
        ];
        const hitEmails = findMatchedSubEmails(state.teamSearch, subCandidates.map((x) => x.em));
        if (hitEmails.length) {
          const hitMap = new Map(subCandidates.map((x) => [x.em, x.kind]));
          matchedSubRow = `<div class="badge-row" style="margin-top:4px">${hitEmails.map((em) => (
            `<span class="pill pill-cyan mono" title="搜索命中该车队成员/待邀">🔍 ${hitMap.get(em) || "子号"}: ${escapeHtml(em)}</span>`
          )).join("")}</div>`;
        }
      }

      return `
        <article class="${cardClasses}" data-team-id="${t.id}">
          <div class="team-card-head">
            <div style="min-width:0">
              <div class="team-card-title">${escapeHtml(t.name)}</div>
              <div class="muted text-xs mono" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(t.owner_email)}${t.owner_label ? ` · #${escapeHtml(t.owner_label)}` : ""}</div>
              ${coOwnersRow}
              ${matchedSubRow}
              ${isOwnerBanned ? `<div style="margin-top:4px"><span class="pill pill-crimson">⛔ 主控母号已封禁</span></div>` : ""}
            </div>
            <div class="team-card-badges">
              ${statusPill}
              ${ownerCountPill}
            </div>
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

          <div class="team-billing-strip" title="${escapeHtml(billingTip)}">
            <span class="team-billing-date">
              <span>${billingLabel}</span>
              <span class="mono">${escapeHtml(billingTimeText)}</span>
              ${billingCountdown}
            </span>
            ${seatPriceBadge}
          </div>

          ${t.sync_error ? `<div class="text-xs text-crimson">${escapeHtml(t.sync_error)}</div>` : ""}

          <div class="team-card-foot">
            <span class="muted text-xs">${t.last_synced_at ? `同步 ${formatTime(t.last_synced_at)}` : "尚未同步"}</span>
            <div class="row-actions">
              <button class="btn btn-ghost btn-xs" data-billing-team="${t.id}" title="只读查询精确账单时间与新增 1 席费用">💳 账单</button>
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
      banned: ["pill-crimson", "⛔ 已封禁"],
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
    updateAccountFilterSummary();

    if (!state.accounts.length) {
      state.accountCurrentPageIds = [];
      updateBatchBar();
      renderPaginationBar("accountsPagination", { scope: "accounts", pg: { total: 0 }, sizeOptions: [20, 30, 50, 100, 0], unit: "个账号" });
      if (hasActiveAccountFilters()) {
        body.innerHTML = `<tr><td colspan="7"><div class="empty-state">当前筛选条件下暂无匹配账号（总计 ${state.accountsTotalCount || 0} 个账号）。<div style="margin-top:10px"><button type="button" class="btn btn-secondary btn-xs" data-reset-acc-filters="1">↺ 重置筛选条件</button></div></div></td></tr>`;
      } else {
        body.innerHTML = `<tr><td colspan="7"><div class="empty-state">暂无账号，请点击右上角「批量导入账号」导入母号或自有子号（邮箱----密码----2FA）。</div></td></tr>`;
      }
      return;
    }

    const pg = paginateItems(state.accounts, state.accountPage, state.accountPageSize);
    state.accountPage = pg.page;
    state.accountCurrentPageIds = pg.slice.map((a) => a.id);
    updateBatchBar();
    renderPaginationBar("accountsPagination", { scope: "accounts", pg, sizeOptions: [20, 30, 50, 100, 0], unit: "个账号" });

    body.innerHTML = pg.slice.map((a) => {
      const checked = state.selectedAccountIds.has(a.id) ? "checked" : "";
      const rolePill = a.role === "owner"
        ? `<span class="pill pill-emerald">母号 Owner</span>`
        : `<span class="pill pill-cyan">自有子号</span>`;

      const joinedTeams = a.member_of_teams || [];
      const pendingTeams = a.pending_in_teams || [];
      const hasJoinedOrPending = joinedTeams.length > 0 || pendingTeams.length > 0;
      const ownedBadge = a.role === "owner"
        ? (a.owned_team_count > 0
          ? `<span class="pill pill-emerald" title="${escapeHtml((a.owned_teams || []).map((t) => t.team_name).join(", "))}">主控 ${a.owned_team_count} 车</span>`
          : (hasJoinedOrPending
            ? `<span class="pill pill-muted">无主控车</span>`
            : `<span class="pill pill-muted">无车队</span>`))
        : "";
      const bannedTeamBadge = a.has_banned_team
        ? `<span class="pill pill-crimson">⛔ 空间已封禁</span>`
        : "";

      const renderTeamPillBtn = (t, isPending) => {
        const isBan = (t.subscription_status || "").toLowerCase() === "deactivated";
        const isOwnerRole = !isPending && t.role === "account-owner";
        const cls = isPending ? "pill-amber" : (isBan ? "pill-crimson" : (isOwnerRole ? "pill-emerald" : "pill-muted"));
        const prefix = isPending ? "⏳ 待接邀: " : (isBan ? "⛔ " : (isOwnerRole ? "👑 " : "车队: "));
        const tip = `${t.team_name}${t.role ? ` (${t.role})` : ""} · 点击打开车队详情`;
        return `<button type="button" class="pill ${cls} pill-link" data-open-team-from-acc="${t.team_id}" title="${escapeHtml(tip)}">${prefix}${escapeHtml(t.team_name)}</button>`;
      };

      const isJoinedExpanded = state.expandedAccountTeams.has(`m:${a.id}`);
      const isPendingExpanded = state.expandedAccountTeams.has(`p:${a.id}`);
      let joinedSummaryPill = "";
      let joinedExpandedHtml = "";
      if (joinedTeams.length > 2) {
        const ownerCnt = joinedTeams.filter((t) => t.role === "account-owner").length;
        const banCnt = joinedTeams.filter((t) => (t.subscription_status || "").toLowerCase() === "deactivated").length;
        const tip = joinedTeams.map((t) => `${t.team_name}${t.role ? ` (${t.role})` : ""}`).join("\n");
        joinedSummaryPill = `<button type="button" class="pill ${banCnt ? "pill-amber" : "pill-cyan"} pill-toggle" data-toggle-acc-teams="m:${a.id}" title="${escapeHtml(tip)}">已入 ${joinedTeams.length} 车${ownerCnt ? ` · 👑${ownerCnt}` : ""} ${isJoinedExpanded ? "▴" : "▾"}</button>`;
        if (isJoinedExpanded) {
          joinedExpandedHtml = `<div class="acc-teams-expanded">${joinedTeams.map((t) => renderTeamPillBtn(t, false)).join("")}</div>`;
        }
      } else {
        joinedSummaryPill = joinedTeams.map((t) => renderTeamPillBtn(t, false)).join("");
      }

      let pendingSummaryPill = "";
      let pendingExpandedHtml = "";
      if (pendingTeams.length > 2) {
        const tip = pendingTeams.map((t) => t.team_name).join("\n");
        pendingSummaryPill = `<button type="button" class="pill pill-amber pill-toggle" data-toggle-acc-teams="p:${a.id}" title="${escapeHtml(tip)}">⏳ 待接邀 ${pendingTeams.length} 车 ${isPendingExpanded ? "▴" : "▾"}</button>`;
        if (isPendingExpanded) {
          pendingExpandedHtml = `<div class="acc-teams-expanded">${pendingTeams.map((t) => renderTeamPillBtn(t, true)).join("")}</div>`;
        }
      } else {
        pendingSummaryPill = pendingTeams.map((t) => renderTeamPillBtn(t, true)).join("");
      }

      const teamBadges = [ownedBadge, bannedTeamBadge, joinedSummaryPill, pendingSummaryPill].filter(Boolean).join("");
      const expandedTeamsBlock = `${joinedExpandedHtml}${pendingExpandedHtml}`;
      const expiryLine = a.nearest_team_expiry
        ? `<div class="muted text-xs mono" style="margin-top:3px;display:flex;align-items:center;gap:6px"><span>车队账单 ${escapeHtml(formatDateTimeFull(a.nearest_team_expiry))}</span>${renderExpiryCountdownPill(a.nearest_team_expiry)}</div>`
        : "";

      const totpProtectedBadge = a.totp_rotated
        ? `<span class="pill pill-emerald" title="该账号 2FA 已在线上更换${a.totp_rotated_at ? ` (${escapeHtml(formatTime(a.totp_rotated_at))})` : ""}，受保护不会被批量导入覆盖">🔒 已换</span>`
        : "";
      const credBadges = `
        <div class="badge-row">
          ${a.has_password ? `<span class="pill pill-muted">密码</span>` : `<span class="pill pill-crimson">无密码</span>`}
          ${a.has_totp
            ? `<button class="btn btn-secondary btn-xs" data-totp-id="${a.id}" title="点击生成并复制当前 6 位 2FA 验证码">🔑 2FA</button>${totpProtectedBadge}`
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

      const showReloginBtn = pendingTeams.length > 0 || (a.role === "member" && (a.has_at || a.has_st));
      const showCheckInvBtn = (pendingTeams.length > 0 || a.role === "member") && (a.has_at || a.has_rt || a.has_st);

      let accSubMatchBadge = "";
      if (state.accountSearch.trim()) {
        const parsedAccQ = parseSmartSearch(state.accountSearch);
        const ownMatched = matchesSmartSearchParsed(parsedAccQ, [a.email, a.label, a.notes, a.chatgpt_account_id]);
        if (!ownMatched) {
          const subHits = findMatchedSubEmails(state.accountSearch, a.team_member_emails || []);
          if (subHits.length) {
            accSubMatchBadge = `<span class="pill pill-cyan mono" title="搜索命中该母号车队下的子账号">🔍 含子号: ${escapeHtml(subHits[0])}${subHits.length > 1 ? ` +${subHits.length - 1}` : ""}</span>`;
          }
        }
      }

      return `
        <tr class="${a.auth_status === "banned" ? "row-banned" : ""}">
          <td><input type="checkbox" class="acc-checkbox" data-acc-id="${a.id}" ${checked} /></td>
          <td>
            <div class="mono" style="font-weight:600">${escapeHtml(a.email)}</div>
            <div class="badge-row">
              ${rolePill}
              ${a.label ? `<span class="pill pill-muted">#${escapeHtml(a.label)}</span>` : ""}
              ${teamBadges}
              ${accSubMatchBadge}
            </div>
            ${expandedTeamsBlock}
            ${expiryLine}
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
              ${showReloginBtn ? `<button class="btn ${pendingTeams.length ? "btn-amber" : "btn-secondary"} btn-xs" data-relogin-acc="${a.id}" title="强制清空旧会话并仅 Web 重新登录，一次性接受所有待处理 Team 空间邀请并自动同步车队">🔄 重登接邀</button>` : ""}
              ${showCheckInvBtn ? `<button class="btn btn-secondary btn-xs" data-check-invites-acc="${a.id}" title="纯 API 快速核验远端待接邀状态，若已接受则立即联动同步关联车队（无需开浏览器）">✓ 核验接邀</button>` : ""}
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

    const pageIds = state.accountCurrentPageIds || [];
    const pageSelectedCount = pageIds.filter((id) => state.selectedAccountIds.has(id)).length;
    const selectAllEl = $("selectAllAccounts");
    if (selectAllEl) {
      selectAllEl.checked = pageIds.length > 0 && pageSelectedCount === pageIds.length;
      selectAllEl.indeterminate = pageSelectedCount > 0 && pageSelectedCount < pageIds.length;
    }

    const selectAllFilteredBtn = $("btnSelectAllFilteredAccounts");
    if (selectAllFilteredBtn) {
      const showSelectAllFiltered = count > 0 && state.accounts.length > pageIds.length && count < state.accounts.length;
      selectAllFilteredBtn.classList.toggle("hidden", !showSelectAllFiltered);
      if (showSelectAllFiltered) {
        selectAllFilteredBtn.textContent = `全选全部 ${state.accounts.length} 条`;
      }
    }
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
    updateProfileFilterSummary();
    if (!body) return;
    if (!state.profiles.length) {
      renderPaginationBar("profilesPagination", { scope: "profiles", pg: { total: 0 }, sizeOptions: [20, 30, 50, 100, 0], unit: "个环境" });
      if (hasActiveProfileFilters()) {
        body.innerHTML = `<tr><td colspan="5"><div class="empty-state">当前筛选条件下暂无匹配浏览器环境（总计 ${state.profilesTotalCount || 0} 个环境）。<div style="margin-top:10px"><button type="button" class="btn btn-secondary btn-xs" data-reset-profile-filters="1">↺ 重置筛选条件</button></div></div></td></tr>`;
      } else {
        body.innerHTML = `<tr><td colspan="5"><div class="empty-state">暂无浏览器环境。先在「账号池」导入账号，系统会自动为每个账号创建独立隔离的浏览器环境。</div></td></tr>`;
      }
      return;
    }

    const pg = paginateItems(state.profiles, state.profilePage, state.profilePageSize);
    state.profilePage = pg.page;
    renderPaginationBar("profilesPagination", { scope: "profiles", pg, sizeOptions: [20, 30, 50, 100, 0], unit: "个环境" });

    body.innerHTML = pg.slice.map((p) => {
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
      const sessionBadge = (p.proxy_session_nonce || 0) > 0
        ? ` <span class="pill pill-muted mono" title="当前 711Proxy 粘性 Session 轮换版本">S#${p.proxy_session_nonce}</span>`
        : "";
      const proxyLabel = p.proxy_override
        ? `<span class="pill pill-cyan" title="${escapeHtml(p.proxy_override)}">独立代理</span>${sessionBadge}`
        : (p.effective_proxy
          ? `<span class="muted text-xs" title="${escapeHtml(p.effective_proxy)}">${p.effective_proxy.includes("->") ? "动态链式" : "继承全局/711粘性"}</span>${sessionBadge}`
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
              <button class="btn btn-secondary btn-xs" data-rotate-profile-session="${p.account_id}" title="立即切换新的 711Proxy 粘性 Session（换新 IP）并实测连通性与对齐时区">🔄 换IP</button>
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
    const p = (state.allProfiles.length ? state.allProfiles : state.profiles).find((x) => x.account_id === accountId);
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
      const canRetryRotate = t.status === "failed" && t.step !== "banned";
      const rawMsg = t.message || t.error || t.step || "";

      return `
        <div class="task-item ${cls}">
          <div class="task-item-top">
            <div class="task-email mono" title="${escapeHtml(t.email)}">${escapeHtml(t.email)}</div>
            <div class="task-badges">
              ${t.force_relogin ? `<span class="pill pill-cyan" title="强制清空旧会话重新登录以接受空间邀请并联动同步车队">🔄 重登接邀</span>` : ""}
              ${t.rotate_2fa ? `<span class="pill pill-amber" title="登录成功后自动更换 2FA 并覆盖密钥">🔐 更换2FA</span>` : ""}
              ${t.webmail_url ? `<a class="btn btn-secondary btn-xs" href="${escapeHtml(t.webmail_url)}" target="_blank" rel="noopener noreferrer" title="打开该账号接码邮箱">✉ 查邮件</a>` : ""}
              <span class="pill ${pCls}">${pTxt}</span>
              ${canRetryRotate ? `<button class="btn btn-secondary btn-xs" data-retry-rotate-task="${t.id}" title="自动切换新 711Proxy Session 并重新加入登录队列">🔄 换IP重试</button>` : ""}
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
    const dSubSt = (detail.subscription_status || "").toLowerCase();
    const dIsBanned = dSubSt === "deactivated" || dSubSt === "banned";
    const dIsExpired = dSubSt === "expired";
    const statusEl = $("drawerTeamStatus");
    statusEl.textContent = dIsBanned ? "⛔ 空间已封禁" : (dIsExpired ? "已过期" : detail.subscription_status);
    statusEl.className = `pill ${dIsBanned ? "pill-crimson" : (dIsExpired ? "pill-amber" : (dSubSt === "active" ? "pill-emerald" : "pill-crimson"))}`;

    const banAlert = $("drawerBanAlert");
    if (banAlert) {
      if (dIsBanned || detail.owner_auth_status === "banned") {
        const msgs = [];
        if (dIsBanned) {
          msgs.push(`⛔ 该 Team 空间已被 OpenAI 封禁/停用${detail.sync_error ? `（${detail.sync_error}）` : ""}`);
        }
        if (detail.owner_auth_status === "banned") {
          msgs.push(`⛔ 当前主控母号 ${detail.owner_email} 已被封禁`);
        }
        banAlert.innerHTML = `
          <span>${escapeHtml(msgs.join(" · "))}</span>
          ${dIsBanned || dIsExpired ? `<button type="button" class="btn btn-danger btn-xs" id="drawerDeleteCachedTeamBtn" title="仅删除本地缓存记录，不操作 OpenAI">🗑 移除本地记录</button>` : ""}
        `;
        banAlert.classList.remove("hidden");
      } else {
        banAlert.classList.add("hidden");
        banAlert.innerHTML = "";
      }
    }

    const oc = Number(detail.owners_count || 0);
    const poc = Number(detail.pending_owner_invites_count || 0);
    $("drawerTeamMeta").textContent = `母号: ${detail.owner_email} · 所有者: ${oc} 位${poc ? ` (+${poc} 待邀)` : ""} · Account ID: ${detail.account_id} · 订阅截止: ${formatDateTimeFull(detail.active_until)}`;
    $("drawerSeatsTotal").textContent = detail.seats_entitled || 0;
    $("drawerSeatsUsed").textContent = detail.seats_in_use || 0;
    $("drawerSeatsPending").textContent = detail.pending_invites_count || 0;
    $("drawerSeatsAvail").textContent = detail.seats_available || 0;
    $("drawerMemberCount").textContent = detail.members.length;
    $("drawerInviteCount").textContent = detail.invites.length;

    const renewalEl = $("drawerRenewalDate");
    if (renewalEl) {
      if (detail.renewal_date) {
        renewalEl.textContent = formatDateTimeFull(detail.renewal_date);
        renewalEl.title = `精确续费账单时间 UTC: ${detail.renewal_date}`;
      } else {
        renewalEl.textContent = detail.active_until ? `${formatDateTimeFull(detail.active_until)}（宽限截止，点右上角查账单）` : "—";
        renewalEl.title = "点击「💳 查账单」或「↻ 同步最新」获取精确账单日期时间";
      }
    }
    const priceEl = $("drawerSeatPrice");
    if (priceEl) {
      priceEl.textContent = detail.seat_price_formatted
        ? `${detail.seat_price_formatted}${detail.seat_price_currency ? ` (${detail.seat_price_currency})` : ""}`
        : "未查询";
    }
    const extraEl = $("drawerBillingExtra");
    if (extraEl) {
      const card = state.billingCardByTeam?.[detail.id];
      extraEl.textContent = card ? `· ${card}` : "";
    }

    renderDrawerMembers();
    renderDrawerInvites();
  }

  const TEAM_ROLE_LABEL_MAP = {
    "account-owner": "所有者 (Owner)",
    "account-admin": "管理员 (Admin)",
    "standard-user": "普通成员",
  };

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
      const roleTone = m.role === "account-owner"
        ? "role-owner"
        : (m.role === "account-admin" ? "role-admin" : "role-member");
      const roleCell = m.is_primary_owner
        ? `<span class="pill pill-emerald" title="当前管理该 Team 的主控母号，受保护；如需降级请先将另一位所有者设为主控">👑 主控所有者</span>`
        : `<select class="role-select-xs ${roleTone}" data-role-uid="${escapeHtml(m.remote_user_id)}" data-role-email="${escapeHtml(m.email)}" data-current-role="${escapeHtml(m.role)}" title="直接修改该成员在 ChatGPT Team 中的远端角色">
            <option value="standard-user" ${m.role === "standard-user" ? "selected" : ""}>普通成员</option>
            <option value="account-admin" ${m.role === "account-admin" ? "selected" : ""}>管理员 (Admin)</option>
            <option value="account-owner" ${m.role === "account-owner" ? "selected" : ""}>所有者 (Owner)</option>
          </select>`;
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
      const canSwitchPrimary = m.is_owner && !m.is_primary_owner && !!m.local_account_id;

      return `
        <tr>
          <td>
            ${m.is_owner ? "" : `<input type="checkbox" class="drawer-member-cb" data-uid="${escapeHtml(m.remote_user_id)}" ${checked} />`}
          </td>
          <td>
            <div class="mono text-xs" style="font-weight:600">${escapeHtml(m.email)}</div>
            <div class="badge-row">${ownBadge}</div>
          </td>
          <td>${roleCell}</td>
          <td>${rtCol}</td>
          <td>
            <div class="row-actions">
              ${canSwitchPrimary ? `<button class="btn btn-secondary btn-xs" data-switch-owner-acc="${m.local_account_id}" data-switch-owner-email="${escapeHtml(m.email)}" title="将本车的主控母号切换为此所有者账号（切换后可安全降级/移出原母号）">👑 设为主控</button>` : ""}
              ${m.local_account_id ? `<button class="btn btn-primary btn-xs" data-login-acc="${m.local_account_id}" title="${isLocalOwner ? "Web 登录刷新母号 AT+ST" : "为该自有子号执行浏览器登录拿 Team RT"}">${isLocalOwner ? "▶ Web登录" : "▶ 登录拿RT"}</button>` : ""}
              ${m.local_account_id && (m.local_has_rt || m.local_has_at) ? `<button class="btn btn-secondary btn-xs" data-secrets-acc="${m.local_account_id}">${m.local_has_rt ? "复制RT" : "查看凭证"}</button>` : ""}
              ${m.is_owner
                ? `<span class="muted text-xs" title="请先将角色降为普通成员后再移出">${m.is_primary_owner ? "主控保护" : "不可踢"}</span>`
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
              ${inv.local_account_id ? `<button class="btn btn-primary btn-xs" data-relogin-acc="${inv.local_account_id}" title="强制清空旧会话并仅 Web 重新登录，一次性接受空间邀请并同步车队">🔄 重登接邀</button>` : ""}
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
    if ($("inviteRole")) $("inviteRole").value = "standard-user";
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

  // ---------- Multi-Team Batch Invite Modal ----------
  const btiState = {
    mode: "distribute",
    source: "owned",
    teams: [],
    accounts: [],
    selectedTeamIds: new Set(),
    selectedAccountIds: new Set(),
  };

  function parseBtiManualEmails() {
    return ($("btiManualEmails")?.value || "")
      .split(/[\n,;]+/)
      .map((s) => s.trim().toLowerCase())
      .filter((s) => s && s.includes("@"));
  }

  function updateBtiCounters() {
    let seatsSum = 0;
    btiState.teams.forEach((t) => {
      if (btiState.selectedTeamIds.has(t.id)) {
        seatsSum += Math.max(0, t.seats_available || 0);
      }
    });
    if ($("btiSelectedTeamsCount")) $("btiSelectedTeamsCount").textContent = btiState.selectedTeamIds.size;
    if ($("btiSelectedSeatsSum")) $("btiSelectedSeatsSum").textContent = seatsSum;

    const uniqTargets = new Set();
    btiState.accounts.forEach((a) => {
      if (btiState.selectedAccountIds.has(a.id)) uniqTargets.add(a.email.toLowerCase());
    });
    parseBtiManualEmails().forEach((em) => uniqTargets.add(em));
    if ($("btiSelectedTargetsCount")) $("btiSelectedTargetsCount").textContent = uniqTargets.size;
  }

  function isBtiTeamSelectable(t) {
    const subSt = (t.subscription_status || "").toLowerCase();
    if (subSt === "deactivated" || subSt === "banned" || subSt === "expired") return false;
    if (t.owner_auth_status === "banned") return false;
    const hasCred = !!(t.owner_has_at || t.owner_has_rt || t.owner_auth_status === "active");
    return hasCred && (t.seats_available || 0) > 0;
  }

  function getFilteredBtiTeams() {
    const q = ($("btiTeamSearch")?.value || "").trim().toLowerCase();
    const ownerFilter = $("btiTeamOwnerFilter")?.value || "all";
    return btiState.teams.filter((t) => {
      if (q) {
        const coPart = [...(t.co_owner_emails || []), ...(t.pending_owner_emails || [])].join(" ");
        const hay = `${t.name || ""} ${t.owner_email || ""} ${t.account_id || ""} ${coPart}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      const oc = Number(t.owners_count || 0);
      const poc = Number(t.pending_owner_invites_count || 0);
      if (ownerFilter === "no_dual" && oc >= 2) return false;
      if (ownerFilter === "no_dual_incl_pending" && (oc + poc) >= 2) return false;
      return true;
    });
  }

  function renderBtiTeamsList() {
    const list = $("btiTeamsList");
    if (!list) return;
    if (!btiState.teams.length) {
      list.innerHTML = `<div style="padding:18px;text-align:center" class="muted text-xs">暂无 Team 空间，请先同步母号</div>`;
      updateBtiCounters();
      return;
    }
    const filtered = getFilteredBtiTeams();
    if (!filtered.length) {
      list.innerHTML = `<div style="padding:18px;text-align:center" class="muted text-xs">当前筛选下无可勾选的 Team 空间</div>`;
      updateBtiCounters();
      return;
    }
    list.innerHTML = filtered.map((t) => {
      const subSt = (t.subscription_status || "").toLowerCase();
      const isBanned = subSt === "deactivated" || subSt === "banned";
      const isExpired = subSt === "expired";
      const isOwnerBanned = t.owner_auth_status === "banned";
      const hasCred = !!(t.owner_has_at || t.owner_has_rt || t.owner_auth_status === "active");
      const avail = Math.max(0, t.seats_available || 0);
      const disabled = !isBtiTeamSelectable(t);
      const checked = !disabled && btiState.selectedTeamIds.has(t.id) ? "checked" : "";
      if (disabled) btiState.selectedTeamIds.delete(t.id);

      const oc = Number(t.owners_count || 0);
      const poc = Number(t.pending_owner_invites_count || 0);
      const ownerPill = oc >= 2
        ? `<span class="pill pill-emerald">👑 ${oc}所有者</span>`
        : `<span class="pill pill-amber">👑 ${oc}所有者${poc ? `+${poc}邀` : ""}</span>`;

      const statusPill = isBanned
        ? `<span class="pill pill-crimson">⛔ 已封禁</span>`
        : (isOwnerBanned
          ? `<span class="pill pill-crimson">⛔ 母号封禁</span>`
          : (isExpired
            ? `<span class="pill pill-amber">已过期</span>`
            : (!hasCred
              ? `<span class="pill pill-crimson">母号未登录</span>`
              : (avail > 0
                ? `<span class="pill pill-emerald">余 ${avail} 位</span>`
                : `<span class="pill pill-muted">已满</span>`))));

      return `
        <label class="sub-picker-item ${disabled ? "disabled" : ""}">
          <div class="sub-picker-left">
            <input type="checkbox" class="bti-team-cb" value="${t.id}" ${checked} ${disabled ? "disabled" : ""} />
            <div style="min-width:0">
              <div class="text-xs" style="font-weight:600">${escapeHtml(t.name)}</div>
              <div class="mono text-xs muted">${escapeHtml(t.owner_email)} · ${t.seats_in_use}+${t.pending_invites_count}/${t.seats_entitled}</div>
            </div>
          </div>
          <div style="display:flex;gap:4px;align-items:center;flex-shrink:0">
            ${ownerPill}
            ${statusPill}
          </div>
        </label>
      `;
    }).join("");
    updateBtiCounters();
  }

  function getAccountActiveTeamLoad(a) {
    const tids = new Set();
    const collect = (arr) => {
      (arr || []).forEach((x) => {
        const st = (x.subscription_status || "").toLowerCase();
        if (st !== "deactivated" && st !== "banned" && x.team_id != null) {
          tids.add(x.team_id);
        }
      });
    };
    collect(a.member_of_teams);
    collect(a.pending_in_teams || a.invited_to_teams);
    return tids.size;
  }

  function renderBtiAccList() {
    const list = $("btiAccList");
    if (!list) return;
    const q = ($("btiAccSearch")?.value || "").trim().toLowerCase();
    const roleFilter = $("btiAccRoleFilter")?.value || "member";
    const filtered = btiState.accounts.filter((a) => {
      if (roleFilter === "member" && a.role !== "member") return false;
      if (q && !a.email.toLowerCase().includes(q) && !(a.label || "").toLowerCase().includes(q)) return false;
      return true;
    });
    if (!filtered.length) {
      list.innerHTML = `<div style="padding:18px;text-align:center" class="muted text-xs">当前筛选下无可勾选账号</div>`;
      updateBtiCounters();
      return;
    }
    const balanceCap = Math.max(1, Number($("btiMaxTeamsPerAcc")?.value) || 10);
    list.innerHTML = filtered.map((a) => {
      const checked = btiState.selectedAccountIds.has(a.id) ? "checked" : "";
      const joinedArr = a.member_of_teams || [];
      const invitedArr = a.pending_in_teams || a.invited_to_teams || [];
      const joined = joinedArr.map((x) => x.team_name);
      const invited = invitedArr.map((x) => x.team_name);
      const totalLoad = getAccountActiveTeamLoad(a);
      const inAny = totalLoad > 0;
      let teamDesc = "未入车队";
      if (joined.length && invited.length) {
        teamDesc = `已入 ${joined.length} 车 · 待接邀 ${invited.length} 车`;
      } else if (joined.length > 2) {
        teamDesc = `已入 ${joined.length} 车（${joined.slice(0, 2).join(", ")} 等）`;
      } else if (joined.length) {
        teamDesc = `已在: ${joined.join(", ")}`;
      } else if (invited.length > 2) {
        teamDesc = `待接邀 ${invited.length} 车（${invited.slice(0, 2).join(", ")} 等）`;
      } else if (invited.length) {
        teamDesc = `已邀: ${invited.join(", ")}`;
      }
      const roleTag = a.role === "owner" ? `<span class="pill pill-emerald">母号</span>` : "";
      const banTag = a.auth_status === "banned" ? `<span class="pill pill-crimson">⛔ 封禁</span>` : "";
      let loadTag = "";
      if (btiState.mode === "balance") {
        const lCls = totalLoad >= balanceCap ? "pill-crimson" : (totalLoad > 0 ? "pill-amber" : "pill-cyan");
        loadTag = `<span class="pill ${lCls} mono" title="当前已占 ${totalLoad} 个空间（上限 ${balanceCap}）">${totalLoad}/${balanceCap} 车</span>`;
      } else {
        loadTag = inAny ? `<span class="pill pill-amber">已占 ${totalLoad} 车</span>` : `<span class="pill pill-cyan">空闲</span>`;
      }
      return `
        <label class="sub-picker-item">
          <div class="sub-picker-left">
            <input type="checkbox" class="bti-acc-cb" value="${a.id}" ${checked} />
            <div style="min-width:0">
              <div class="mono text-xs" style="font-weight:600">${escapeHtml(a.email)}</div>
              <div class="text-xs muted">${a.label ? `#${escapeHtml(a.label)} · ` : ""}${escapeHtml(teamDesc)}</div>
            </div>
          </div>
          <div style="display:flex;gap:4px;align-items:center;flex-shrink:0">
            ${banTag}
            ${roleTag}
            ${loadTag}
          </div>
        </label>
      `;
    }).join("");
    updateBtiCounters();
  }

  async function openBatchTeamInviteModal() {
    try {
      const [teams, accounts] = await Promise.all([api("/api/teams"), api("/api/accounts")]);
      btiState.teams = teams || [];
      btiState.accounts = accounts || [];
      btiState.mode = "distribute";
      btiState.source = "owned";
      btiState.selectedTeamIds.clear();
      btiState.selectedAccountIds.clear();

      // Default select all active, credentialed teams with available seats
      btiState.teams.forEach((t) => {
        if (isBtiTeamSelectable(t)) {
          btiState.selectedTeamIds.add(t.id);
        }
      });

      document.querySelectorAll("[data-bti-mode]").forEach((b) => {
        b.classList.toggle("active", b.dataset.btiMode === "distribute");
      });
      document.querySelectorAll("[data-bti-source]").forEach((b) => {
        b.classList.toggle("active", b.dataset.btiSource === "owned");
      });
      $("btiSourceOwned").classList.remove("hidden");
      $("btiSourceManual").classList.add("hidden");
      $("btiSkipAnyWrap").classList.remove("hidden");
      $("btiMaxTeamsPerAccWrap")?.classList.add("hidden");
      if ($("btiMaxTeamsPerAcc")) $("btiMaxTeamsPerAcc").value = "10";
      $("btiSkipAnyTeam").checked = true;
      $("btiRole").value = "standard-user";
      $("btiMaxPerTeam").value = "";
      $("btiMaxPerTeam").placeholder = "不限";
      if ($("btnBtiPickFreeSubs")) $("btnBtiPickFreeSubs").textContent = "一键勾未入车";
      if ($("btiTeamSearch")) $("btiTeamSearch").value = "";
      if ($("btiTeamOwnerFilter")) $("btiTeamOwnerFilter").value = "all";
      $("btiAccSearch").value = "";
      $("btiAccRoleFilter").value = "member";
      $("btiManualEmails").value = "";
      $("btiPreviewBox").classList.add("hidden");
      $("btiPreviewBox").innerHTML = "";

      renderBtiTeamsList();
      renderBtiAccList();
      openModal("batchTeamInviteModal");
    } catch (err) {
      toast(err.message, "error");
    }
  }

  function buildBatchTeamInvitePayload(dryRun) {
    const teamIds = Array.from(btiState.selectedTeamIds);
    const accountIds = Array.from(btiState.selectedAccountIds);
    const manualEmails = parseBtiManualEmails();
    const maxRaw = ($("btiMaxPerTeam")?.value || "").trim();
    const maxPerTeam = maxRaw && Number(maxRaw) > 0 ? Number(maxRaw) : null;
    const maxTeamsRaw = ($("btiMaxTeamsPerAcc")?.value || "").trim();
    const maxTeamsPerEmail = btiState.mode === "balance"
      ? (maxTeamsRaw && Number(maxTeamsRaw) > 0 ? Number(maxTeamsRaw) : 10)
      : null;
    const ownerFilter = $("btiTeamOwnerFilter")?.value || "all";
    return {
      team_ids: teamIds,
      mode: btiState.mode,
      account_ids: accountIds,
      emails: manualEmails,
      role: $("btiRole")?.value || "standard-user",
      resend_emails: true,
      skip_already_in_any_team: !!$("btiSkipAnyTeam")?.checked,
      only_without_dual_owner: ownerFilter === "no_dual" || ownerFilter === "no_dual_incl_pending",
      include_pending_owner_in_dual_check: ownerFilter === "no_dual_incl_pending",
      max_per_team: maxPerTeam,
      max_teams_per_email: maxTeamsPerEmail,
      dry_run: !!dryRun,
    };
  }

  function renderBtiPreview(res) {
    const box = $("btiPreviewBox");
    if (!box) return;
    const modeLabel = res.mode === "broadcast"
      ? "广播拉入多车"
      : (res.mode === "balance" ? "⚖ 均摊配对（1号挂多车）" : "按空位自动分车");
    const roleLabel = TEAM_ROLE_LABEL_MAP[res.role] || res.role;

    const headBadge = res.dry_run
      ? `<span class="pill pill-cyan">预览计划</span>`
      : `<span class="pill ${res.failed ? "pill-amber" : "pill-emerald"}">执行完成 · 成功 ${res.succeeded} / 失败 ${res.failed}</span>`;

    const notes = [];
    if (res.skipped_emails && res.skipped_emails.length) {
      const skipLabel = res.mode === "balance"
        ? `已达每号空间上限跳过 ${res.skipped_emails.length} 个账号`
        : `已自动跳过 ${res.skipped_emails.length} 个已入车/已占坑邮箱`;
      notes.push(`${skipLabel}：${res.skipped_emails.slice(0, 6).join(", ")}${res.skipped_emails.length > 6 ? " ..." : ""}`);
    }
    if (res.unassigned_emails && res.unassigned_emails.length) {
      const unLabel = res.mode === "balance"
        ? `本次未分配到新空间的候选账号 ${res.unassigned_emails.length} 个`
        : `空位不足未分配 ${res.unassigned_emails.length} 个邮箱`;
      notes.push(`${unLabel}：${res.unassigned_emails.slice(0, 6).join(", ")}${res.unassigned_emails.length > 6 ? " ..." : ""}`);
    }

    let loadSummaryHtml = "";
    if (res.mode === "balance" && res.total_planned > 0) {
      const perEmailNew = new Map();
      (res.plan || []).forEach((item) => {
        (item.emails || []).forEach((em) => {
          perEmailNew.set(em, (perEmailNew.get(em) || 0) + 1);
        });
      });
      if (perEmailNew.size) {
        loadSummaryHtml = `<div class="bti-load-summary">${Array.from(perEmailNew.entries()).map(([em, cnt]) => `<span class="pill pill-cyan mono">${escapeHtml(em)}: +${cnt} 车</span>`).join("")}</div>`;
      }
    }

    const planHtml = (res.plan || []).map((item) => {
      const rightPill = item.emails.length
        ? `<span class="pill pill-emerald">拟拉 ${item.emails.length} 人（余 ${item.seats_available} 位）</span>`
        : `<span class="pill pill-muted">0 人</span>`;
      const bodyLine = item.emails.length
        ? `<div class="bti-plan-emails mono">${escapeHtml(item.emails.join(" , "))}</div>`
        : "";
      const reasonLine = item.skipped_reason
        ? `<div class="text-xs text-amber">${escapeHtml(item.skipped_reason)}</div>`
        : "";
      return `
        <div class="bti-plan-row">
          <div class="bti-plan-row-head">
            <span><strong>${escapeHtml(item.team_name)}</strong> <span class="muted mono">(${escapeHtml(item.owner_email)})</span></span>
            ${rightPill}
          </div>
          ${bodyLine}
          ${reasonLine}
        </div>
      `;
    }).join("");

    const resultsHtml = (!res.dry_run && res.results && res.results.length)
      ? `<div style="display:flex;flex-direction:column;gap:4px;margin-top:4px">
          <div class="text-xs muted"><strong>执行明细</strong></div>
          ${res.results.map((r) => `
            <div class="bti-result-row mono">
              <span>${escapeHtml(r.target)}</span>
              <span class="${r.ok ? "text-emerald" : "text-crimson"}">${r.ok ? "✓" : "✕"} ${escapeHtml(r.detail)}</span>
            </div>
          `).join("")}
        </div>`
      : "";

    box.innerHTML = `
      <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
        <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
          ${headBadge}
          <span class="text-xs muted">${modeLabel} · 角色: <strong>${escapeHtml(roleLabel)}</strong> · 共计划发送 <strong class="mono">${res.total_planned}</strong> 条邀请</span>
        </div>
      </div>
      ${notes.map((n) => `<div class="text-xs text-amber">⚠ ${escapeHtml(n)}</div>`).join("")}
      ${loadSummaryHtml}
      ${res.dry_run ? planHtml : resultsHtml}
    `;
    box.classList.remove("hidden");
  }

  // ---------- Export & Settings ----------
  function getFilteredExportTeams() {
    const dualVal = $("exportDualOwner")?.value || "all";
    const statusVal = $("exportTeamStatus")?.value || "all";
    const expiryVal = $("exportTeamExpiry")?.value || "all";
    const expiryFrom = ($("exportExpiryFrom")?.value || "").trim();
    const expiryTo = ($("exportExpiryTo")?.value || "").trim();
    const createdFrom = ($("exportTeamCreatedFrom")?.value || "").trim();
    const createdTo = ($("exportTeamCreatedTo")?.value || "").trim();
    const seatsVal = $("exportHasSeats")?.value || "all";
    const pendInvVal = $("exportPendingInvites")?.value || "all";
    const searchRaw = ($("exportTeamSearch")?.value || "").trim();
    const parsedSearch = parseSmartSearch(searchRaw);
    const coOwnerVal = ($("exportCoOwnerEmail")?.value || "").trim().toLowerCase();
    const memberAccId = Number($("exportMemberAccountId")?.value || 0);

    let memberAllowedTids = null;
    if (memberAccId > 0) {
      const ref = (state.exportMembersCache || []).find((a) => a.id === memberAccId);
      if (ref) {
        memberAllowedTids = new Set();
        const collect = (arr) => {
          (arr || []).forEach((x) => {
            const st = (x.subscription_status || "").toLowerCase();
            if ((statusVal === "deactivated" || (st !== "deactivated" && st !== "banned")) && x.team_id != null) {
              memberAllowedTids.add(x.team_id);
            }
          });
        };
        collect(ref.member_of_teams);
        collect(ref.pending_in_teams);
      }
    }

    const nowMs = Date.now();
    const expDaysMap = { "3d": 3, "7d": 7, "15d": 15, "30d": 30 };

    return (state.teams || []).filter((t) => {
      const subSt = (t.subscription_status || "").toLowerCase();
      const isDeact = subSt === "deactivated" || subSt === "banned";
      const isActive = !isDeact;
      const coAll = [...(t.co_owner_emails || []), ...(t.pending_owner_emails || [])];
      const avail = Number(t.seats_available || 0);
      const hasPending = Number(t.pending_invites_count || 0) > 0 || (t.pending_invite_emails || []).length > 0;

      if (statusVal === "active" && subSt !== "active") return false;
      if (statusVal === "expired" && subSt !== "expired") return false;
      if (statusVal === "deactivated" && !isDeact) return false;
      if (statusVal === "attention" && subSt === "active" && !t.sync_error && t.owner_auth_status !== "banned") return false;

      const allowDualPool = (statusVal === "deactivated" || statusVal === "attention") ? true : isActive;
      if (dualVal === "yes") {
        if (!allowDualPool || Number(t.owners_count || 0) < 2) return false;
      } else if (dualVal === "no") {
        if (!allowDualPool || Number(t.owners_count || 0) >= 2) return false;
      } else if (dualVal === "no_incl_pending") {
        if (!allowDualPool || (Number(t.owners_count || 0) + Number(t.pending_owner_invites_count || 0)) >= 2) return false;
      }

      if (seatsVal === "yes" && avail <= 0) return false;
      if (seatsVal === "no" && avail > 0) return false;
      if (pendInvVal === "yes" && !hasPending) return false;
      if (pendInvVal === "no" && hasPending) return false;

      if (coOwnerVal) {
        if (statusVal !== "deactivated" && isDeact) return false;
        if (!coAll.some((em) => String(em).toLowerCase().includes(coOwnerVal))) return false;
      }

      if (memberAllowedTids && !memberAllowedTids.has(t.id)) return false;

      const effIso = t.renewal_date || t.active_until;
      if (expiryVal !== "all") {
        if (expiryVal === "missing") {
          if (t.renewal_date) return false;
        } else {
          const ms = effIso ? Date.parse(effIso) : NaN;
          if (Number.isNaN(ms)) return false;
          if (expiryVal === "expired") {
            if (ms > nowMs) return false;
          } else if (expDaysMap[expiryVal]) {
            if (ms > nowMs + expDaysMap[expiryVal] * 86400 * 1000) return false;
          }
        }
      }

      if ((expiryFrom || expiryTo) && !isoMatchesDateRange(effIso, expiryFrom, expiryTo)) return false;
      if ((createdFrom || createdTo) && !isoMatchesDateRange(t.workspace_created_at || t.created_at, createdFrom, createdTo)) return false;

      if (parsedSearch.mode !== "empty") {
        const ok = matchesSmartSearchParsed(parsedSearch, [
          t.name,
          t.owner_email,
          t.owner_label,
          t.owner_notes,
          t.account_id,
          ...coAll,
          ...(t.member_emails || []),
          ...(t.pending_invite_emails || []),
        ]);
        if (!ok) return false;
      }

      return true;
    });
  }

  function updateExportTeamCounters(matchedCount) {
    if ($("exportSelectedTeamsCount")) {
      $("exportSelectedTeamsCount").textContent = state.exportSelectedTeamIds.size;
    }
    if ($("exportMatchedTeamsCount") && matchedCount !== undefined) {
      $("exportMatchedTeamsCount").textContent = matchedCount;
    }
  }

  function populateExportTeams() {
    const list = $("exportTeamsList");
    if (!list) return;
    const filteredTeams = getFilteredExportTeams();
    const allowedSet = new Set(filteredTeams.map((t) => t.id));
    for (const tid of Array.from(state.exportSelectedTeamIds)) {
      if (!allowedSet.has(tid)) state.exportSelectedTeamIds.delete(tid);
    }

    updateExportTeamCounters(filteredTeams.length);
    if (!filteredTeams.length) {
      list.innerHTML = `<div style="padding:14px;text-align:center" class="muted text-xs">当前筛选条件下无匹配空间</div>`;
      return;
    }

    list.innerHTML = filteredTeams.map((t) => {
      const checked = state.exportSelectedTeamIds.has(t.id) ? "checked" : "";
      const oc = Number(t.owners_count || 0);
      const subSt = (t.subscription_status || "").toLowerCase();
      const isDeact = subSt === "deactivated" || subSt === "banned";
      const dualPill = oc >= 2
        ? `<span class="pill pill-emerald">👑${oc}</span>`
        : `<span class="pill pill-amber">👑${oc}</span>`;
      const stPill = isDeact
        ? `<span class="pill pill-crimson">⛔封禁</span>`
        : (subSt === "expired" ? `<span class="pill pill-amber">过期</span>` : "");
      const effIso = t.renewal_date || t.active_until;
      const expShort = effIso ? formatDateShort(effIso) : "—";
      const coParts = [
        ...(t.co_owner_emails || []).map((em) => `👑${em}`),
        ...(t.pending_owner_emails || []).map((em) => `⏳${em}`),
      ];
      const coLine = coParts.length
        ? `<div class="mono text-xs text-cyan" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="子所有者: ${escapeHtml(coParts.join(", "))}">${escapeHtml(coParts.join(" · "))}</div>`
        : "";
      return `
        <label class="sub-picker-item">
          <div class="sub-picker-left">
            <input type="checkbox" class="export-team-cb" value="${t.id}" ${checked} />
            <div style="min-width:0">
              <div class="text-xs" style="font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(t.name)}</div>
              <div class="mono text-xs muted" style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${escapeHtml(t.owner_email)} · 到期 ${escapeHtml(expShort)}</div>
              ${coLine}
            </div>
          </div>
          <div style="display:flex;gap:4px;align-items:center;flex-shrink:0">
            ${stPill}
            ${dualPill}
          </div>
        </label>
      `;
    }).join("");
  }

  async function populateExportMemberAccounts() {
    const sel = $("exportMemberAccountId");
    if (!sel) return;
    const current = sel.value;
    try {
      const members = await api("/api/accounts?role=member");
      state.exportMembersCache = members || [];
      const withSpaces = state.exportMembersCache
        .map((a) => {
          const isActiveTeam = (x) => {
            const st = (x.subscription_status || "").toLowerCase();
            return st !== "deactivated" && st !== "banned";
          };
          const joined = (a.member_of_teams || []).filter(isActiveTeam);
          const pending = (a.pending_in_teams || []).filter(isActiveTeam);
          const totalSpaces = new Set([
            ...joined.map((x) => x.team_id),
            ...pending.map((x) => x.team_id),
          ]).size;
          const ownerCnt = joined.filter((x) => x.role === "account-owner").length;
          return { a, totalSpaces, ownerCnt, pendingCnt: pending.length };
        })
        .filter((x) => x.totalSpaces > 0)
        .sort((x, y) => y.totalSpaces - x.totalSpaces || y.ownerCnt - x.ownerCnt || x.a.email.localeCompare(y.a.email));

      sel.innerHTML = `<option value="">不限子号空间组</option>` +
        withSpaces.map(({ a, totalSpaces, ownerCnt, pendingCnt }) => {
          const parts = [`${totalSpaces} 空间`];
          if (ownerCnt) parts.push(`👑${ownerCnt}所有者`);
          if (pendingCnt) parts.push(`${pendingCnt}待邀`);
          return `<option value="${a.id}">${escapeHtml(a.email)}（${parts.join(" · ")}）</option>`;
        }).join("");
      if (current && Array.from(sel.options).some((o) => o.value === current)) {
        sel.value = current;
      }
      populateExportTeams();
    } catch {
      // Non-fatal: keep existing options
    }
  }

  function scheduleExportLiveCount() {
    if (state.view !== "export") return;
    const badge = $("exportLiveCountBadge");
    if (!badge) return;
    clearTimeout(state.exportCountTimer);
    state.exportCountTimer = setTimeout(async () => {
      const seq = ++state.exportCountSeq;
      try {
        const res = await api("/api/exports/count", { method: "POST", body: getExportPayload() });
        if (seq !== state.exportCountSeq) return;
        const cnt = Number(res.count || 0);
        const rtCnt = Number(res.rt_ready_count || 0);
        badge.textContent = `预计命中 ${cnt} 条${cnt > 0 && rtCnt !== cnt ? `（含RT ${rtCnt}）` : ""}`;
        badge.className = `filter-count-pill mono ${cnt > 0 ? "pill-cyan" : "pill-amber"}`;
      } catch {
        if (seq !== state.exportCountSeq) return;
        badge.textContent = "预计命中 —";
      }
    }, 220);
  }

  function resetExportFilters() {
    const setVal = (id, v) => { if ($(id)) $(id).value = v; };
    setVal("exportRole", "member");
    setVal("exportAuthStatus", "all");
    setVal("exportTotpStatus", "all");
    setVal("exportLabel", "all");
    setVal("exportEmailDomain", "all");
    setVal("exportAtStatus", "all");
    setVal("exportHasSt", "all");
    setVal("exportCreatedFrom", "");
    setVal("exportCreatedTo", "");
    setVal("exportAccountSearch", "");
    setVal("exportTeamStatus", "all");
    setVal("exportDualOwner", "all");
    setVal("exportHasSeats", "all");
    setVal("exportPendingInvites", "all");
    setVal("exportSpaceCount", "all");
    setVal("exportWorkspaceRole", "all");
    setVal("exportCoOwnerEmail", "");
    setVal("exportMemberAccountId", "");
    setVal("exportTeamExpiry", "all");
    setVal("exportExpiryFrom", "");
    setVal("exportExpiryTo", "");
    setVal("exportTeamCreatedFrom", "");
    setVal("exportTeamCreatedTo", "");
    setVal("exportTeamSearch", "");
    setVal("exportSortBy", "default");
    state.exportSelectedTeamIds.clear();
    const fmt = $("exportFormat")?.value || "email_pass_2fa";
    if ($("exportOnlyWithRt")) {
      $("exportOnlyWithRt").checked = fmt === "email_rt" || fmt === "rt_only";
    }
    if ($("exportExcludeBanned")) $("exportExcludeBanned").checked = true;
    populateExportTeams();
    scheduleExportLiveCount();
  }

  function getExportPayload() {
    const memberAccVal = $("exportMemberAccountId")?.value || "";
    const pickedTeamIds = Array.from(state.exportSelectedTeamIds);
    const hasStVal = $("exportHasSt")?.value || "all";
    const hasSeatsVal = $("exportHasSeats")?.value || "all";
    return {
      role: $("exportRole").value,
      account_search: ($("exportAccountSearch")?.value || "").trim(),
      auth_status: $("exportAuthStatus")?.value || "all",
      totp_status: $("exportTotpStatus")?.value || "all",
      label: $("exportLabel")?.value || "all",
      email_domain: $("exportEmailDomain")?.value || "all",
      at_status: $("exportAtStatus")?.value || "all",
      has_st: hasStVal === "yes" ? true : (hasStVal === "no" ? false : null),
      created_from: ($("exportCreatedFrom")?.value || "").trim(),
      created_to: ($("exportCreatedTo")?.value || "").trim(),
      team_ids: pickedTeamIds.length ? pickedTeamIds : null,
      team_status: $("exportTeamStatus")?.value || "all",
      team_expiry: $("exportTeamExpiry")?.value || "all",
      expiry_from: ($("exportExpiryFrom")?.value || "").trim(),
      expiry_to: ($("exportExpiryTo")?.value || "").trim(),
      team_created_from: ($("exportTeamCreatedFrom")?.value || "").trim(),
      team_created_to: ($("exportTeamCreatedTo")?.value || "").trim(),
      team_search: ($("exportTeamSearch")?.value || "").trim(),
      co_owner_email: ($("exportCoOwnerEmail")?.value || "").trim(),
      member_account_id: memberAccVal ? Number(memberAccVal) : null,
      has_seats: hasSeatsVal === "yes" ? true : (hasSeatsVal === "no" ? false : null),
      pending_invites: $("exportPendingInvites")?.value || "all",
      dual_owner: $("exportDualOwner")?.value || "all",
      space_count: $("exportSpaceCount")?.value || "all",
      workspace_role: $("exportWorkspaceRole")?.value || "all",
      sort_by: $("exportSortBy")?.value || "default",
      exclude_banned: !!$("exportExcludeBanned")?.checked,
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

  async function loadDbBackups() {
    const statusEl = $("dbBackupStatusText");
    const listEl = $("dbBackupList");
    if (!statusEl || !listEl) return;
    try {
      const data = await api("/api/settings/backups");
      const items = data.backups || [];
      if (!items.length) {
        statusEl.textContent = "暂无应用内备份（可点左侧立即备份）";
        listEl.innerHTML = "";
        return;
      }
      statusEl.textContent = `共 ${items.length} 份 · 最新 ${formatTime(items[0].created_at)}`;
      listEl.innerHTML = items.slice(0, 5).map((b) => (
        `<div>• ${escapeHtml(b.filename)} <span class="muted">(${b.size_kb} KB · ${formatTime(b.created_at)})</span></div>`
      )).join("");
    } catch {
      statusEl.textContent = "备份列表加载失败";
    }
  }

  async function loadTrashModal() {
    const body = $("trashListBody");
    if (!body) return;
    body.innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;padding:18px">加载中...</td></tr>`;
    try {
      const items = await api("/api/accounts/trash");
      if ($("trashCountBadge")) {
        $("trashCountBadge").textContent = items.length;
        $("trashCountBadge").classList.toggle("hidden", items.length <= 0);
      }
      if (!items.length) {
        body.innerHTML = `<tr><td colspan="4" class="muted" style="text-align:center;padding:24px">回收站为空（删除账号后会自动在此加密保留 30 天）</td></tr>`;
        return;
      }
      body.innerHTML = items.map((t) => {
        const rolePill = t.role === "owner"
          ? `<span class="pill pill-emerald">母号</span>`
          : `<span class="pill pill-cyan">子号</span>`;
        const totpTag = t.has_totp
          ? `<span class="pill ${t.totp_rotated ? "pill-emerald" : "pill-muted"} mono" title="2FA 指纹">${t.totp_rotated ? "🔒 已换 2FA" : "2FA"}${t.totp_preview ? ` (${escapeHtml(t.totp_preview)})` : ""}</span>`
          : `<span class="pill pill-muted">无 2FA</span>`;
        const recTag = t.has_recovery_codes ? `<span class="pill pill-cyan">恢复码</span>` : "";
        const pwdTag = t.has_password ? `<span class="pill pill-muted">密码</span>` : "";
        const tokTag = t.has_rt ? `<span class="pill pill-cyan">RT</span>` : (t.has_at ? `<span class="pill pill-emerald">AT</span>` : "");
        return `
          <tr>
            <td>
              <div class="mono text-xs" style="font-weight:600">${escapeHtml(t.email)}</div>
              <div class="badge-row">${rolePill}${t.label ? `<span class="pill pill-muted">#${escapeHtml(t.label)}</span>` : ""}</div>
            </td>
            <td>
              <div class="badge-row" style="margin-top:0">${totpTag}${recTag}${pwdTag}${tokTag}</div>
            </td>
            <td>
              <div class="mono text-xs">${formatTime(t.deleted_at)}</div>
              <div class="muted text-xs">过期清理 ${formatDateShort(t.expires_at)}</div>
            </td>
            <td>
              <div class="row-actions">
                <button class="btn btn-primary btn-xs" data-restore-trash="${t.id}" title="一键恢复该账号及加密 2FA/恢复码">↺ 一键还原</button>
                ${t.has_totp ? `<button class="btn btn-secondary btn-xs" data-copy-trash-2fa="${t.id}" title="直接复制该条记录保存的 2FA 密钥">🔑 复制2FA</button>` : ""}
                <button class="btn btn-danger btn-xs" data-purge-trash="${t.id}" title="彻底清除该回收站记录">彻底删除</button>
              </div>
            </td>
          </tr>
        `;
      }).join("");
    } catch (err) {
      body.innerHTML = `<tr><td colspan="4" class="text-crimson" style="text-align:center;padding:18px">${escapeHtml(err.message)}</td></tr>`;
    }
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
  let pendingLoginOpt = null;

  function syncLoginOptSubmitUi() {
    const rotate = !!($("loginOptRotate2fa") && $("loginOptRotate2fa").checked);
    const forceRelogin = !!($("loginOptForceRelogin") && $("loginOptForceRelogin").checked);
    const card = $("loginOptRotateCard");
    const reloginCard = $("loginOptForceReloginCard");
    const btn = $("btnConfirmLoginOpt");
    if (card) card.classList.toggle("is-active", rotate);
    if (reloginCard) reloginCard.classList.toggle("is-active", forceRelogin);
    if (btn) {
      if (forceRelogin && rotate) {
        btn.textContent = "🔄 重登接邀并更换 2FA";
      } else if (rotate) {
        btn.textContent = "🔐 开始登录并更换 2FA";
      } else if (forceRelogin) {
        btn.textContent = "🔄 开始重登接邀";
      } else {
        btn.textContent = "▶ 开始登录";
      }
      btn.classList.toggle("btn-amber", rotate);
      btn.classList.toggle("btn-primary", !rotate);
    }
  }

  function openLoginOptionsModal(
    accountIds,
    { targetWorkspaceId = null, modeOverride = null, forceRelogin = false, onQueued = null } = {}
  ) {
    const uniqIds = Array.from(new Set((accountIds || []).map(Number).filter((x) => x > 0)));
    if (!uniqIds.length) return;

    pendingLoginOpt = {
      accountIds: uniqIds,
      targetWorkspaceId: targetWorkspaceId || null,
      onQueued: typeof onQueued === "function" ? onQueued : null,
    };

    const resolved = uniqIds.map((id) => {
      const acc = (state.allAccounts.length ? state.allAccounts : state.accounts).find((a) => a.id === id);
      if (acc) return { id, email: acc.email, role: acc.role, has_totp: !!acc.has_totp, pending_cnt: (acc.pending_in_teams || []).length };
      const pf = (state.allProfiles.length ? state.allProfiles : state.profiles).find((p) => p.account_id === id);
      if (pf) return { id, email: pf.email, role: pf.account_role, has_totp: null, pending_cnt: 0 };
      return { id, email: `账号 #${id}`, role: "", has_totp: null, pending_cnt: 0 };
    });

    const summaryEl = $("loginOptTargetSummary");
    if (summaryEl) {
      if (resolved.length === 1) {
        const one = resolved[0];
        const roleTag = one.role === "owner"
          ? `<span class="pill pill-emerald">母号</span>`
          : (one.role === "member" ? `<span class="pill pill-cyan">子号</span>` : "");
        const totpTag = one.has_totp === true
          ? `<span class="pill pill-emerald">已有 2FA</span>`
          : (one.has_totp === false ? `<span class="pill pill-muted">暂无本地 2FA</span>` : "");
        const pendingTag = one.pending_cnt > 0
          ? `<span class="pill pill-amber">⏳ 待接邀 ${one.pending_cnt} 车</span>`
          : "";
        summaryEl.innerHTML = `
          <div class="mono text-xs" style="font-weight:600">${escapeHtml(one.email)}</div>
          <div class="badge-row" style="margin-top:4px">${roleTag}${totpTag}${pendingTag}</div>
        `;
      } else {
        const preview = resolved.slice(0, 3).map((x) => x.email).join("、");
        const more = resolved.length > 3 ? ` 等共 ${resolved.length} 个账号` : `（共 ${resolved.length} 个账号）`;
        const withTotp = resolved.filter((x) => x.has_totp === true).length;
        const withPending = resolved.filter((x) => x.pending_cnt > 0).length;
        summaryEl.innerHTML = `
          <div class="text-xs" style="font-weight:600">批量发起登录：${escapeHtml(preview)}${escapeHtml(more)}</div>
          <div class="muted text-xs" style="margin-top:4px">已有本地 2FA：${withTotp} 个${withPending ? ` · 含待接邀账号 ${withPending} 个` : ""} · 将按队列顺序逐个执行</div>
        `;
      }
    }

    const defaultMode = modeOverride
      || (forceRelogin ? "session_only" : ($("loginModeSelect") ? $("loginModeSelect").value : "auto"))
      || "auto";
    if ($("loginOptMode")) $("loginOptMode").value = defaultMode;
    if ($("loginOptForceRelogin")) $("loginOptForceRelogin").checked = !!forceRelogin;
    if ($("loginOptRotate2fa")) $("loginOptRotate2fa").checked = false;
    if ($("loginOptRotateProxy")) $("loginOptRotateProxy").checked = false;
    syncLoginOptSubmitUi();
    openModal("loginOptionsModal");
    setTimeout(() => {
      if ($("btnConfirmLoginOpt")) $("btnConfirmLoginOpt").focus();
    }, 30);
  }

  async function enqueueLogin(
    accountIds,
    targetWorkspaceId = null,
    modeOverride = null,
    rotate2fa = false,
    forceRelogin = false,
    rotateProxySession = false
  ) {
    if (!accountIds.length) return false;
    const mode = modeOverride || ($("loginModeSelect") ? $("loginModeSelect").value : "auto") || "auto";
    try {
      const body = {
        account_ids: accountIds,
        mode,
        rotate_2fa: !!rotate2fa,
        force_relogin: !!forceRelogin,
        rotate_proxy_session: !!rotateProxySession,
      };
      if (targetWorkspaceId) body.target_workspace_id = targetWorkspaceId;
      const tasks = await api("/api/login-tasks", {
        method: "POST",
        body,
      });
      const extras = [
        forceRelogin ? "强制重登接邀" : "",
        rotate2fa ? "含更换 2FA" : "",
        rotateProxySession ? "已切换新 711 IP" : "",
      ].filter(Boolean).join(" · ");
      toast(`已加入登录队列（${tasks.length} 个账号${extras ? ` · ${extras}` : ""}），可前往「登录队列」查看进度与实时画面`);
      await Promise.all([loadLoginTasks(), loadOverview()]);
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
      const hasTotpSecret = !!(data.totp_secret && data.totp_secret.trim());
      if ($("secretTotpVal")) $("secretTotpVal").value = data.totp_secret || "";
      if ($("copySecretTotp")) $("copySecretTotp").disabled = !hasTotpSecret;
      if ($("copySecretTotpCode")) $("copySecretTotpCode").disabled = !hasTotpSecret;
      const recCodes = Array.isArray(data.totp_recovery_codes) ? data.totp_recovery_codes.filter(Boolean) : [];
      if ($("secretRecoveryBlock")) $("secretRecoveryBlock").classList.toggle("hidden", !recCodes.length);
      if ($("secretRecoveryVal")) $("secretRecoveryVal").value = recCodes.join("\n");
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
    $("btnBatchTeamInvite").addEventListener("click", openBatchTeamInviteModal);

    // Multi-Team Batch Invite modal events
    document.querySelectorAll("[data-bti-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        btiState.mode = btn.dataset.btiMode;
        document.querySelectorAll("[data-bti-mode]").forEach((b) => b.classList.toggle("active", b === btn));
        $("btiSkipAnyWrap").classList.toggle("hidden", btiState.mode !== "distribute");
        $("btiMaxTeamsPerAccWrap")?.classList.toggle("hidden", btiState.mode !== "balance");
        if ($("btiMaxPerTeam")) {
          $("btiMaxPerTeam").placeholder = btiState.mode === "balance" ? "默认 1" : "不限";
        }
        if ($("btnBtiPickFreeSubs")) {
          $("btnBtiPickFreeSubs").textContent = btiState.mode === "balance" ? "一键勾未满上限" : "一键勾未入车";
        }
        if (btiState.mode === "broadcast" && $("btiAccRoleFilter").value === "member") {
          $("btiAccRoleFilter").value = "all";
        }
        renderBtiAccList();
        $("btiPreviewBox").classList.add("hidden");
      });
    });

    $("btiMaxTeamsPerAcc")?.addEventListener("input", () => {
      renderBtiAccList();
      $("btiPreviewBox")?.classList.add("hidden");
    });

    document.querySelectorAll("[data-bti-source]").forEach((btn) => {
      btn.addEventListener("click", () => {
        btiState.source = btn.dataset.btiSource;
        document.querySelectorAll("[data-bti-source]").forEach((b) => b.classList.toggle("active", b === btn));
        $("btiSourceOwned").classList.toggle("hidden", btiState.source !== "owned");
        $("btiSourceManual").classList.toggle("hidden", btiState.source !== "manual");
      });
    });

    $("btiTeamsList").addEventListener("change", (e) => {
      const cb = e.target.closest(".bti-team-cb");
      if (!cb) return;
      const tid = Number(cb.value);
      if (cb.checked) btiState.selectedTeamIds.add(tid);
      else btiState.selectedTeamIds.delete(tid);
      updateBtiCounters();
    });

    $("btiRole")?.addEventListener("change", (e) => {
      if (e.target.value === "account-owner" && $("btiAccRoleFilter")?.value === "member") {
        $("btiAccRoleFilter").value = "all";
        renderBtiAccList();
      }
      $("btiPreviewBox")?.classList.add("hidden");
    });

    $("btiTeamSearch")?.addEventListener("input", renderBtiTeamsList);
    $("btiTeamOwnerFilter")?.addEventListener("change", () => {
      // Prune selections outside the newly narrowed owner filter so user never invites dual-owner spaces by mistake
      const allowed = new Set(getFilteredBtiTeams().filter(isBtiTeamSelectable).map((t) => t.id));
      for (const tid of Array.from(btiState.selectedTeamIds)) {
        if (!allowed.has(tid)) btiState.selectedTeamIds.delete(tid);
      }
      renderBtiTeamsList();
    });

    $("btnBtiPickNoDualOwner")?.addEventListener("click", () => {
      const sel = $("btiTeamOwnerFilter");
      if (sel && sel.value === "all") sel.value = "no_dual_incl_pending";
      btiState.selectedTeamIds.clear();
      getFilteredBtiTeams().forEach((t) => {
        if (isBtiTeamSelectable(t)) btiState.selectedTeamIds.add(t.id);
      });
      renderBtiTeamsList();
      const exclPendingNote = sel?.value === "no_dual_incl_pending" ? "（已自动排除已有待邀所有者的空间）" : "";
      toast(`已选中 ${btiState.selectedTeamIds.size} 个无双所有者且有空位的空间${exclPendingNote}`);
    });

    $("btnBtiPickAvailTeams").addEventListener("click", () => {
      getFilteredBtiTeams().forEach((t) => {
        if (isBtiTeamSelectable(t)) btiState.selectedTeamIds.add(t.id);
      });
      renderBtiTeamsList();
    });

    $("btnBtiClearTeams").addEventListener("click", () => {
      btiState.selectedTeamIds.clear();
      renderBtiTeamsList();
    });

    $("btiAccList").addEventListener("change", (e) => {
      const cb = e.target.closest(".bti-acc-cb");
      if (!cb) return;
      const aid = Number(cb.value);
      if (cb.checked) btiState.selectedAccountIds.add(aid);
      else btiState.selectedAccountIds.delete(aid);
      updateBtiCounters();
    });

    $("btiAccSearch").addEventListener("input", renderBtiAccList);
    $("btiAccRoleFilter").addEventListener("change", renderBtiAccList);
    $("btiManualEmails").addEventListener("input", updateBtiCounters);

    $("btnBtiPickFreeSubs").addEventListener("click", () => {
      const roleFilter = $("btiAccRoleFilter")?.value || "member";
      const balanceCap = Math.max(1, Number($("btiMaxTeamsPerAcc")?.value) || 10);
      btiState.accounts.forEach((a) => {
        if (a.auth_status === "banned") return;
        if (roleFilter === "member" && a.role !== "member") return;
        const load = getAccountActiveTeamLoad(a);
        if (btiState.mode === "balance") {
          if (load < balanceCap) btiState.selectedAccountIds.add(a.id);
        } else if (a.role === "member" && load === 0) {
          btiState.selectedAccountIds.add(a.id);
        }
      });
      renderBtiAccList();
    });

    $("btnBtiClearAccs").addEventListener("click", () => {
      btiState.selectedAccountIds.clear();
      renderBtiAccList();
    });

    $("btnBtiPreview").addEventListener("click", async () => {
      const payload = buildBatchTeamInvitePayload(true);
      if (!payload.team_ids.length) {
        toast("请至少勾选一个有空位的 Team 空间", "amber");
        return;
      }
      if (!payload.account_ids.length && !payload.emails.length) {
        toast("请至少勾选一个账号或粘贴一个有效邮箱", "amber");
        return;
      }
      const btn = $("btnBtiPreview");
      btn.disabled = true;
      try {
        const res = await api("/api/teams/batch-invite", { method: "POST", body: payload });
        renderBtiPreview(res);
        if (res.total_planned === 0) {
          toast("当前条件下无可发送的新邀请（可能均已入车或空位不足）", "amber");
        }
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    $("btnBtiExecute").addEventListener("click", async () => {
      const previewPayload = buildBatchTeamInvitePayload(true);
      if (!previewPayload.team_ids.length) {
        toast("请至少勾选一个有空位的 Team 空间", "amber");
        return;
      }
      if (!previewPayload.account_ids.length && !previewPayload.emails.length) {
        toast("请至少勾选一个账号或粘贴一个有效邮箱", "amber");
        return;
      }
      const btn = $("btnBtiExecute");
      btn.disabled = true;
      const origTxt = btn.textContent;
      btn.textContent = "计算分配中...";
      try {
        const planRes = await api("/api/teams/batch-invite", { method: "POST", body: previewPayload });
        renderBtiPreview(planRes);
        if (!planRes.total_planned) {
          toast("当前条件下无可发送的新邀请，已中止发送", "amber");
          return;
        }
        const activeTeams = (planRes.plan || []).filter((p) => p.emails.length > 0).length;
        const roleLabel = TEAM_ROLE_LABEL_MAP[planRes.role] || planRes.role;
        if (!confirm(`确认向 ${activeTeams} 个 Team 空间共计发送 ${planRes.total_planned} 条邀请（角色：${roleLabel}）吗？`)) {
          return;
        }
        btn.textContent = "并发发送中...";
        const execRes = await api("/api/teams/batch-invite", {
          method: "POST",
          body: buildBatchTeamInvitePayload(false),
        });
        renderBtiPreview(execRes);
        toast(`多空间批量拉人完成：成功 ${execRes.succeeded} / 失败 ${execRes.failed}`, execRes.failed ? "amber" : "ok");
        const [, , , freshAllAccounts] = await Promise.all([
          loadTeams(),
          loadAccounts(),
          loadOverview(),
          api("/api/accounts"),
        ]);
        // Refresh picker teams & accounts lists with updated seat counts and per-account loads
        btiState.teams = state.teams || [];
        btiState.accounts = freshAllAccounts || [];
        const allowedTeams = new Set(getFilteredBtiTeams().filter(isBtiTeamSelectable).map((t) => t.id));
        for (const tid of Array.from(btiState.selectedTeamIds)) {
          if (!allowedTeams.has(tid)) btiState.selectedTeamIds.delete(tid);
        }
        renderBtiTeamsList();
        renderBtiAccList();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = origTxt;
      }
    });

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

    // Risk summary quick-jump strip
    $("riskSummaryBar")?.addEventListener("click", (e) => {
      const chip = e.target.closest("[data-risk-jump]");
      if (!chip) return;
      const kind = chip.dataset.riskJump;
      if (kind === "banned_accounts") {
        resetAccountFilters(false);
        state.accountAuthStatusFilter = "banned";
        if ($("accountAuthStatusFilter")) $("accountAuthStatusFilter").value = "banned";
        switchView("accounts");
        applyAccountFilters({ resetPage: true });
      } else if (kind === "owners_no_team") {
        resetAccountFilters(false);
        state.accountRoleFilter = "owner";
        state.accountTeamFilter = "owner_no_team";
        $("accountRoleFilter")
          ?.querySelectorAll(".seg-btn")
          .forEach((b) => b.classList.toggle("active", b.dataset.role === "owner"));
        if ($("accountTeamFilter")) $("accountTeamFilter").value = "owner_no_team";
        switchView("accounts");
        applyAccountFilters({ resetPage: true });
      } else if (kind === "banned_teams") {
        resetTeamFilters(false);
        state.teamStatusFilter = "deactivated";
        $("teamStatusFilter")
          ?.querySelectorAll(".seg-btn")
          .forEach((b) => b.classList.toggle("active", b.dataset.teamStatus === "deactivated"));
        switchView("teams");
        renderTeams();
      } else if (kind === "expiring_teams") {
        resetTeamFilters(false);
        state.teamExpiryFilter = "7d";
        state.teamSortBy = "expiry_asc";
        if ($("teamExpiryFilter")) $("teamExpiryFilter").value = "7d";
        if ($("teamSortSelect")) $("teamSortSelect").value = "expiry_asc";
        switchView("teams");
        renderTeams();
      } else if (kind === "single_owner_teams") {
        resetTeamFilters(false);
        state.teamStatusFilter = "active";
        state.teamDualOwnerFilter = "no";
        $("teamStatusFilter")
          ?.querySelectorAll(".seg-btn")
          .forEach((b) => b.classList.toggle("active", b.dataset.teamStatus === "active"));
        if ($("teamDualOwnerFilter")) $("teamDualOwnerFilter").value = "no";
        switchView("teams");
        renderTeams();
      }
    });

    // Team Calendar view controls
    $("btnRefreshCalendar")?.addEventListener("click", async () => {
      const btn = $("btnRefreshCalendar");
      btn.disabled = true;
      try {
        await loadTeams();
        toast("空间日历数据已刷新");
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
      }
    });

    $("calDateMode")?.addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn) return;
      state.calDateMode = btn.dataset.calMode || "expiry";
      $("calDateMode").querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
      state.calSelectedDate = null;
      renderCalendar({ autoJump: true });
    });

    $("calStatusFilter")?.addEventListener("change", (e) => {
      state.calStatusFilter = e.target.value;
      state.calSelectedDate = null;
      renderCalendar({ autoJump: true });
    });

    $("calPrevMonth")?.addEventListener("click", () => {
      state.calMonth -= 1;
      if (state.calMonth < 1) {
        state.calMonth = 12;
        state.calYear -= 1;
      }
      state.calSelectedDate = null;
      renderCalendar();
    });

    $("calNextMonth")?.addEventListener("click", () => {
      state.calMonth += 1;
      if (state.calMonth > 12) {
        state.calMonth = 1;
        state.calYear += 1;
      }
      state.calSelectedDate = null;
      renderCalendar();
    });

    $("calTodayBtn")?.addEventListener("click", () => {
      const now = new Date();
      state.calYear = now.getFullYear();
      state.calMonth = now.getMonth() + 1;
      state.calSelectedDate = toLocalDateKey(now.toISOString());
      renderCalendar();
    });

    $("calMonthPicker")?.addEventListener("change", (e) => {
      const val = (e.target.value || "").trim();
      const m = val.match(/^(\d{4})-(\d{2})$/);
      if (!m) return;
      state.calYear = Number(m[1]);
      state.calMonth = Number(m[2]);
      state.calSelectedDate = null;
      renderCalendar();
    });

    $("calMonthChips")?.addEventListener("click", (e) => {
      const chip = e.target.closest("[data-cal-jump-month]");
      if (!chip) return;
      const [yy, mm] = chip.dataset.calJumpMonth.split("-").map(Number);
      state.calYear = yy;
      state.calMonth = mm;
      state.calSelectedDate = null;
      renderCalendar();
    });

    $("calGrid")?.addEventListener("click", (e) => {
      const cell = e.target.closest("[data-cal-date]");
      if (!cell) return;
      const dkey = cell.dataset.calDate;
      const [yy, mm] = dkey.split("-").map(Number);
      state.calSelectedDate = dkey;
      if (yy !== state.calYear || mm !== state.calMonth) {
        state.calYear = yy;
        state.calMonth = mm;
      }
      renderCalendar();
    });

    $("calMissingDateNote")?.addEventListener("click", (e) => {
      if (e.target.closest("#btnCalShowMissing")) {
        state.calSelectedDate = "__missing__";
        renderCalendar();
      }
    });

    $("calDaySearch")?.addEventListener("input", (e) => {
      state.calDaySearch = e.target.value;
      renderCalendarDayPanel();
    });

    $("btnExportCalDayTeams")?.addEventListener("click", () => {
      const tids = state.calDayFilteredTeamIds || [];
      if (!tids.length) {
        toast("当日暂无可导出的空间", "amber");
        return;
      }
      resetExportFilters();
      tids.forEach((tid) => state.exportSelectedTeamIds.add(tid));
      if ($("exportRole")) $("exportRole").value = "owner";
      if ($("exportFormat")) $("exportFormat").value = "email_pass_2fa";
      if ($("exportOnlyWithRt")) $("exportOnlyWithRt").checked = false;
      switchView("export");
      populateExportTeams();
      scheduleExportLiveCount();
      $("btnPreviewExport")?.click();
    });

    $("calDayList")?.addEventListener("click", async (e) => {
      const row = e.target.closest("[data-cal-open-team]");
      if (!row) return;
      await openTeamDrawer(Number(row.dataset.calOpenTeam));
    });

    // Team cards filter bar
    $("teamStatusFilter")?.addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn) return;
      state.teamStatusFilter = btn.dataset.teamStatus || "all";
      state.teamPage = 1;
      $("teamStatusFilter").querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
      renderTeams();
    });
    $("teamSeatsFilter")?.addEventListener("change", (e) => {
      state.teamSeatsFilter = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamDualOwnerFilter")?.addEventListener("change", (e) => {
      state.teamDualOwnerFilter = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamOwnerTotpFilter")?.addEventListener("change", (e) => {
      state.teamOwnerTotpFilter = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamOwnerAuthFilter")?.addEventListener("change", (e) => {
      state.teamOwnerAuthFilter = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamLabelFilter")?.addEventListener("change", (e) => {
      state.teamLabelFilter = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamPriceFilter")?.addEventListener("change", (e) => {
      state.teamPriceFilter = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamExpiryFilter")?.addEventListener("change", (e) => {
      state.teamExpiryFilter = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamExpiryFrom")?.addEventListener("change", (e) => {
      state.teamExpiryFrom = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamExpiryTo")?.addEventListener("change", (e) => {
      state.teamExpiryTo = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamCreatedPreset")?.addEventListener("change", (e) => {
      state.teamCreatedPreset = e.target.value;
      const b = resolveDatePresetBounds(state.teamCreatedPreset);
      state.teamCreatedFrom = b.from;
      state.teamCreatedTo = b.to;
      if ($("teamCreatedFrom")) $("teamCreatedFrom").value = b.from;
      if ($("teamCreatedTo")) $("teamCreatedTo").value = b.to;
      state.teamPage = 1;
      renderTeams();
    });
    $("teamCreatedFrom")?.addEventListener("change", (e) => {
      state.teamCreatedFrom = e.target.value;
      state.teamCreatedPreset = "all";
      if ($("teamCreatedPreset")) $("teamCreatedPreset").value = "all";
      state.teamPage = 1;
      renderTeams();
    });
    $("teamCreatedTo")?.addEventListener("change", (e) => {
      state.teamCreatedTo = e.target.value;
      state.teamCreatedPreset = "all";
      if ($("teamCreatedPreset")) $("teamCreatedPreset").value = "all";
      state.teamPage = 1;
      renderTeams();
    });
    $("btnToggleTeamAdvFilters")?.addEventListener("click", () => {
      state.teamAdvOpen = !state.teamAdvOpen;
      $("teamAdvFilters")?.classList.toggle("hidden", !state.teamAdvOpen);
      $("btnToggleTeamAdvFilters")?.classList.toggle("is-open", state.teamAdvOpen);
    });
    $("teamActiveChips")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-clear-chip]");
      if (btn) clearTeamFilterChip(btn.dataset.clearChip);
    });
    $("teamSortSelect")?.addEventListener("change", (e) => {
      state.teamSortBy = e.target.value;
      state.teamPage = 1;
      renderTeams();
    });
    let teamSearchTimer = null;
    const onTeamSearchChange = (e) => {
      state.teamSearch = e.target.value;
      state.teamPage = 1;
      clearTimeout(teamSearchTimer);
      teamSearchTimer = setTimeout(() => renderTeams(), 150);
    };
    $("teamSearch")?.addEventListener("input", onTeamSearchChange);
    $("teamSearch")?.addEventListener("search", onTeamSearchChange);

    let teamCoOwnerTimer = null;
    const onTeamCoOwnerChange = (e) => {
      state.teamCoOwnerFilter = e.target.value;
      state.teamPage = 1;
      clearTimeout(teamCoOwnerTimer);
      teamCoOwnerTimer = setTimeout(() => renderTeams(), 150);
    };
    $("teamCoOwnerFilter")?.addEventListener("input", onTeamCoOwnerChange);
    $("teamCoOwnerFilter")?.addEventListener("search", onTeamCoOwnerChange);
    $("btnExportFilteredTeams")?.addEventListener("click", () => {
      const matched = getFilteredTeams();
      if (!matched.length) {
        toast("当前筛选条件下没有可导出的空间", "amber");
        return;
      }
      resetExportFilters();
      populateDynamicFilterOptions();
      if ($("exportRole")) $("exportRole").value = "owner";
      if ($("exportFormat")) $("exportFormat").value = "email_pass_2fa";
      if ($("exportOnlyWithRt")) $("exportOnlyWithRt").checked = false;
      if ($("exportExcludeBanned")) $("exportExcludeBanned").checked = state.teamStatusFilter !== "deactivated" && state.teamStatusFilter !== "attention" && state.teamOwnerAuthFilter !== "banned";
      if ($("exportCoOwnerEmail")) $("exportCoOwnerEmail").value = state.teamCoOwnerFilter.trim();
      if ($("exportTeamSearch")) $("exportTeamSearch").value = state.teamSearch.trim();
      if ($("exportTeamStatus") && ["active", "deactivated", "attention"].includes(state.teamStatusFilter)) {
        $("exportTeamStatus").value = state.teamStatusFilter;
      }
      if ($("exportDualOwner") && ["yes", "no", "no_incl_pending"].includes(state.teamDualOwnerFilter)) {
        $("exportDualOwner").value = state.teamDualOwnerFilter;
      }
      if ($("exportTotpStatus") && state.teamOwnerTotpFilter !== "all") {
        $("exportTotpStatus").value = state.teamOwnerTotpFilter;
      }
      if ($("exportAuthStatus") && state.teamOwnerAuthFilter !== "all") {
        $("exportAuthStatus").value = state.teamOwnerAuthFilter;
      }
      if ($("exportLabel") && state.teamLabelFilter !== "all") {
        $("exportLabel").value = state.teamLabelFilter;
      }
      if ($("exportHasSeats")) {
        if (state.teamSeatsFilter === "avail") $("exportHasSeats").value = "yes";
        else if (state.teamSeatsFilter === "full") $("exportHasSeats").value = "no";
      }
      if ($("exportPendingInvites")) {
        if (state.teamSeatsFilter === "has_pending") $("exportPendingInvites").value = "yes";
        else if (state.teamSeatsFilter === "no_pending") $("exportPendingInvites").value = "no";
      }
      if ($("exportTeamExpiry") && state.teamExpiryFilter !== "all") {
        $("exportTeamExpiry").value = state.teamExpiryFilter;
      }
      if ($("exportExpiryFrom")) $("exportExpiryFrom").value = state.teamExpiryFrom;
      if ($("exportExpiryTo")) $("exportExpiryTo").value = state.teamExpiryTo;
      if ($("exportTeamCreatedFrom")) $("exportTeamCreatedFrom").value = state.teamCreatedFrom;
      if ($("exportTeamCreatedTo")) $("exportTeamCreatedTo").value = state.teamCreatedTo;
      if (state.teamPriceFilter !== "all") {
        matched.forEach((t) => state.exportSelectedTeamIds.add(t.id));
      }
      switchView("export");
      populateExportTeams();
      scheduleExportLiveCount();
      $("btnPreviewExport")?.click();
    });
    $("btnResetTeamFilters")?.addEventListener("click", resetTeamFilters);

    $("teamsGrid").addEventListener("click", async (e) => {
      if (e.target.closest("[data-reset-team-filters]")) {
        resetTeamFilters();
        return;
      }
      const coChip = e.target.closest("[data-filter-co-owner]");
      if (coChip) {
        e.stopPropagation();
        const em = coChip.dataset.filterCoOwner || "";
        state.teamCoOwnerFilter = em;
        state.teamPage = 1;
        if ($("teamCoOwnerFilter")) $("teamCoOwnerFilter").value = em;
        renderTeams();
        toast(`已按子所有者筛选：${em}`);
        return;
      }
      const billBtn = e.target.closest("[data-billing-team]");
      if (billBtn) {
        e.stopPropagation();
        const tid = Number(billBtn.dataset.billingTeam);
        billBtn.disabled = true;
        const origText = billBtn.textContent;
        billBtn.textContent = "查询中...";
        try {
          const res = await api(`/api/teams/${tid}/billing-preview`, { method: "POST" });
          if (res.payment_card) {
            state.billingCardByTeam = state.billingCardByTeam || {};
            state.billingCardByTeam[tid] = res.payment_card;
          }
          toast(
            `账单时间 ${formatDateTimeFull(res.renewal_date)} · 新增 1 席 ${res.seat_price_formatted || "—"} (${res.current_seats}→${res.updated_seats}席)`
          );
          await loadTeams();
          if (state.activeTeamId === tid) await reloadTeamDrawer();
        } catch (err) {
          toast(err.message, "error");
        } finally {
          billBtn.disabled = false;
          billBtn.textContent = origText;
        }
        return;
      }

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

    // Accounts filters & batch buttons (0ms local filter on cached list)
    $("accountRoleFilter").addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn) return;
      state.accountRoleFilter = btn.dataset.role;
      $("accountRoleFilter").querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
      applyAccountFilters({ resetPage: true });
    });

    $("accountAuthStatusFilter")?.addEventListener("change", (e) => {
      state.accountAuthStatusFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountTotpFilter")?.addEventListener("change", (e) => {
      state.accountTotpFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountLabelFilter")?.addEventListener("change", (e) => {
      state.accountLabelFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountDomainFilter")?.addEventListener("change", (e) => {
      state.accountDomainFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountTeamFilter")?.addEventListener("change", (e) => {
      state.accountTeamFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountDualOwnerFilter")?.addEventListener("change", (e) => {
      state.accountDualOwnerFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountSpaceCountFilter")?.addEventListener("change", (e) => {
      state.accountSpaceCountFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    let accCoOwnerTimer = null;
    const onAccCoOwnerChange = (e) => {
      state.accountCoOwnerFilter = e.target.value;
      clearTimeout(accCoOwnerTimer);
      accCoOwnerTimer = setTimeout(() => applyAccountFilters({ resetPage: true }), 140);
    };
    $("accountCoOwnerFilter")?.addEventListener("input", onAccCoOwnerChange);
    $("accountCoOwnerFilter")?.addEventListener("search", onAccCoOwnerChange);

    $("accountProxyModeFilter")?.addEventListener("change", (e) => {
      state.accountProxyModeFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountWebmailFilter")?.addEventListener("change", (e) => {
      state.accountWebmailFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountExpiryFilter")?.addEventListener("change", (e) => {
      state.accountExpiryFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountExpiryFrom")?.addEventListener("change", (e) => {
      state.accountExpiryFrom = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountExpiryTo")?.addEventListener("change", (e) => {
      state.accountExpiryTo = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountCreatedPreset")?.addEventListener("change", (e) => {
      state.accountCreatedPreset = e.target.value;
      const b = resolveDatePresetBounds(state.accountCreatedPreset);
      state.accountCreatedFrom = b.from;
      state.accountCreatedTo = b.to;
      if ($("accountCreatedFrom")) $("accountCreatedFrom").value = b.from;
      if ($("accountCreatedTo")) $("accountCreatedTo").value = b.to;
      applyAccountFilters({ resetPage: true });
    });

    $("accountCreatedFrom")?.addEventListener("change", (e) => {
      state.accountCreatedFrom = e.target.value;
      state.accountCreatedPreset = "all";
      if ($("accountCreatedPreset")) $("accountCreatedPreset").value = "all";
      applyAccountFilters({ resetPage: true });
    });

    $("accountCreatedTo")?.addEventListener("change", (e) => {
      state.accountCreatedTo = e.target.value;
      state.accountCreatedPreset = "all";
      if ($("accountCreatedPreset")) $("accountCreatedPreset").value = "all";
      applyAccountFilters({ resetPage: true });
    });

    $("accountRtFilter").addEventListener("change", (e) => {
      state.accountRtFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountAtFilter")?.addEventListener("change", (e) => {
      state.accountAtFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountStFilter")?.addEventListener("change", (e) => {
      state.accountStFilter = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("accountSortSelect")?.addEventListener("change", (e) => {
      state.accountSortBy = e.target.value;
      applyAccountFilters({ resetPage: true });
    });

    $("btnToggleAccAdvFilters")?.addEventListener("click", () => {
      state.accountAdvOpen = !state.accountAdvOpen;
      $("accountAdvFilters")?.classList.toggle("hidden", !state.accountAdvOpen);
      $("btnToggleAccAdvFilters")?.classList.toggle("is-open", state.accountAdvOpen);
    });

    $("accountActiveChips")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-clear-chip]");
      if (btn) clearAccountFilterChip(btn.dataset.clearChip);
    });

    $("btnExportFilteredAccounts")?.addEventListener("click", () => {
      const matched = state.accounts || [];
      if (!matched.length) {
        toast("当前筛选条件下没有可导出的账号", "amber");
        return;
      }
      resetExportFilters();
      populateDynamicFilterOptions();
      const anyHasRt = matched.some((a) => a.has_rt);
      const useRtFmt = state.accountRtFilter === "yes" || (state.accountRoleFilter === "member" && anyHasRt);
      if ($("exportFormat")) $("exportFormat").value = useRtFmt ? "email_rt" : "email_pass_2fa";
      if ($("exportOnlyWithRt")) $("exportOnlyWithRt").checked = useRtFmt;
      if ($("exportExcludeBanned")) $("exportExcludeBanned").checked = state.accountAuthStatusFilter !== "banned" && state.accountAuthStatusFilter !== "attention";

      const hasSpecialClientFilter =
        state.accountTeamFilter !== "all" ||
        state.accountProxyModeFilter !== "all" ||
        state.accountWebmailFilter !== "all" ||
        state.accountDualOwnerFilter === "none" ||
        state.accountExpiryFilter === "none" ||
        state.accountRtFilter === "no";

      if (hasSpecialClientFilter) {
        if ($("exportRole")) $("exportRole").value = "all";
        if ($("exportAccountSearch")) $("exportAccountSearch").value = matched.map((a) => a.email).join("\n");
      } else {
        if ($("exportRole")) $("exportRole").value = state.accountRoleFilter;
        if ($("exportAuthStatus")) $("exportAuthStatus").value = state.accountAuthStatusFilter;
        if ($("exportTotpStatus")) $("exportTotpStatus").value = state.accountTotpFilter;
        if ($("exportLabel")) $("exportLabel").value = state.accountLabelFilter;
        if ($("exportEmailDomain")) $("exportEmailDomain").value = state.accountDomainFilter;
        if ($("exportAtStatus")) $("exportAtStatus").value = state.accountAtFilter;
        if ($("exportHasSt")) $("exportHasSt").value = state.accountStFilter;
        if ($("exportCreatedFrom")) $("exportCreatedFrom").value = state.accountCreatedFrom;
        if ($("exportCreatedTo")) $("exportCreatedTo").value = state.accountCreatedTo;
        if ($("exportDualOwner") && ["yes", "no"].includes(state.accountDualOwnerFilter)) {
          $("exportDualOwner").value = state.accountDualOwnerFilter;
        }
        if ($("exportSpaceCount")) $("exportSpaceCount").value = state.accountSpaceCountFilter;
        if ($("exportCoOwnerEmail")) $("exportCoOwnerEmail").value = state.accountCoOwnerFilter.trim();
        if ($("exportTeamExpiry") && state.accountExpiryFilter !== "all") {
          $("exportTeamExpiry").value = state.accountExpiryFilter;
        }
        if ($("exportExpiryFrom")) $("exportExpiryFrom").value = state.accountExpiryFrom;
        if ($("exportExpiryTo")) $("exportExpiryTo").value = state.accountExpiryTo;
        if ($("exportAccountSearch")) $("exportAccountSearch").value = state.accountSearch.trim();
      }
      if ($("exportSortBy") && ["default", "created_desc", "email_asc", "team_exp_asc", "team_exp_desc"].includes(state.accountSortBy)) {
        $("exportSortBy").value = state.accountSortBy;
      }
      switchView("export");
      populateExportTeams();
      scheduleExportLiveCount();
      $("btnPreviewExport")?.click();
    });

    $("btnResetAccountFilters")?.addEventListener("click", () => resetAccountFilters(true));

    $("btnClearSelectedAccounts")?.addEventListener("click", () => {
      state.selectedAccountIds.clear();
      renderAccounts();
    });

    $("btnSelectAllFilteredAccounts")?.addEventListener("click", () => {
      state.accounts.forEach((a) => state.selectedAccountIds.add(a.id));
      renderAccounts();
      toast(`已勾选当前筛选结果中的全部 ${state.accounts.length} 个账号`);
    });

    let searchTimer = null;
    const onAccountSearchChange = (e) => {
      state.accountSearch = e.target.value;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => applyAccountFilters({ resetPage: true }), 120);
    };
    $("accountSearch").addEventListener("input", onAccountSearchChange);
    $("accountSearch").addEventListener("search", onAccountSearchChange);

    $("selectAllAccounts").addEventListener("change", (e) => {
      const pageIds = state.accountCurrentPageIds || [];
      if (e.target.checked) {
        pageIds.forEach((id) => state.selectedAccountIds.add(id));
      } else {
        pageIds.forEach((id) => state.selectedAccountIds.delete(id));
      }
      renderAccounts();
    });

    $("btnOpenTrashModal")?.addEventListener("click", async () => {
      openModal("trashModal");
      await loadTrashModal();
    });

    $("btnEmptyTrash")?.addEventListener("click", async () => {
      if (!confirm("确定彻底清空回收站吗？清空后已删账号的 2FA 将无法再从回收站恢复！")) return;
      try {
        const res = await api("/api/accounts/trash", { method: "DELETE" });
        toast(`已清空回收站（共 ${res.deleted} 条）`);
        await Promise.all([loadTrashModal(), loadOverview()]);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("trashListBody")?.addEventListener("click", async (e) => {
      const restoreBtn = e.target.closest("[data-restore-trash]");
      if (restoreBtn) {
        const tid = Number(restoreBtn.dataset.restoreTrash);
        restoreBtn.disabled = true;
        try {
          const restored = await api(`/api/accounts/trash/${tid}/restore`, { method: "POST" });
          toast(`已恢复账号 ${restored.email}（含加密 2FA 与凭证）`);
          await Promise.all([loadTrashModal(), refreshAllData()]);
        } catch (err) {
          toast(err.message, "error");
          restoreBtn.disabled = false;
        }
        return;
      }

      const copyBtn = e.target.closest("[data-copy-trash-2fa]");
      if (copyBtn) {
        const tid = Number(copyBtn.dataset.copyTrash2fa);
        try {
          const sec = await api(`/api/accounts/trash/${tid}/secrets`);
          if (sec.totp_secret) {
            await copyText(sec.totp_secret, `${sec.email} 的 2FA 密钥`);
          } else {
            toast("该记录不含 2FA 密钥", "amber");
          }
        } catch (err) {
          toast(err.message, "error");
        }
        return;
      }

      const purgeBtn = e.target.closest("[data-purge-trash]");
      if (purgeBtn) {
        const tid = Number(purgeBtn.dataset.purgeTrash);
        if (!confirm("确定从回收站彻底删除这条记录吗？删除后将无法恢复！")) return;
        try {
          await api(`/api/accounts/trash/${tid}`, { method: "DELETE" });
          toast("已从回收站彻底删除");
          await Promise.all([loadTrashModal(), loadOverview()]);
        } catch (err) {
          toast(err.message, "error");
        }
      }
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
      $("accFormTotpLockNote")?.classList.add("hidden");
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

    $("btnBatchLogin").addEventListener("click", () => {
      const ids = Array.from(state.selectedAccountIds);
      openLoginOptionsModal(ids, {
        onQueued: () => {
          state.selectedAccountIds.clear();
          $("selectAllAccounts").checked = false;
          renderAccounts();
        },
      });
    });

    $("btnBatchForceRelogin")?.addEventListener("click", () => {
      const ids = Array.from(state.selectedAccountIds);
      openLoginOptionsModal(ids, {
        forceRelogin: true,
        modeOverride: "session_only",
        onQueued: () => {
          state.selectedAccountIds.clear();
          $("selectAllAccounts").checked = false;
          renderAccounts();
        },
      });
    });

    $("btnBatchExportSelected").addEventListener("click", async () => {
      const ids = Array.from(state.selectedAccountIds);
      if (!ids.length) return;
      const selectedRows = (state.accounts || []).filter((a) => state.selectedAccountIds.has(a.id));
      const anyHasRt = selectedRows.some((a) => a.has_rt);
      const anyHasPwd = selectedRows.some((a) => a.has_password || a.has_totp);
      const fmt = anyHasRt ? "email_rt" : (anyHasPwd ? "email_pass_2fa" : "json");
      const onlyRt = anyHasRt;
      try {
        const res = await api("/api/exports/preview", {
          method: "POST",
          body: { format: fmt, role: "all", account_ids: ids, only_with_rt: onlyRt },
        });
        switchView("export");
        if ($("exportFormat")) $("exportFormat").value = fmt;
        if ($("exportOnlyWithRt")) $("exportOnlyWithRt").checked = onlyRt;
        $("exportMeta").textContent = `已选中导出 ${res.count} 条 (${res.filename})`;
        $("exportPreviewText").value = res.preview;
        const fmtLabel = fmt === "email_rt" ? " RT " : (fmt === "email_pass_2fa" ? " 账密2FA " : " JSON ");
        toast(`已生成选中账号的${fmtLabel}预览（${res.count} 条）`);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("btnBatchDelete").addEventListener("click", async () => {
      const ids = Array.from(state.selectedAccountIds);
      if (!ids.length) return;
      if (!confirm(`确定删除选中的 ${ids.length} 个账号吗？（账密与 2FA 将自动加密归档至「回收站」保留 30 天，可随时一键还原）`)) return;
      try {
        await api("/api/accounts/batch-delete", { method: "POST", body: ids });
        state.selectedAccountIds.clear();
        $("selectAllAccounts").checked = false;
        toast(`已删除 ${ids.length} 个账号（已归档至回收站保留 30 天）`);
        await refreshAllData();
      } catch (err) {
        toast(err.message, "error");
      }
    });

    // Accounts table delegated actions
    $("accountsTableBody").addEventListener("click", async (e) => {
      if (e.target.closest("[data-reset-acc-filters]")) {
        resetAccountFilters();
        return;
      }
      const toggleTeamsBtn = e.target.closest("[data-toggle-acc-teams]");
      if (toggleTeamsBtn) {
        const key = toggleTeamsBtn.dataset.toggleAccTeams;
        if (state.expandedAccountTeams.has(key)) state.expandedAccountTeams.delete(key);
        else state.expandedAccountTeams.add(key);
        renderAccounts();
        return;
      }
      const openTeamBtn = e.target.closest("[data-open-team-from-acc]");
      if (openTeamBtn) {
        const tid = Number(openTeamBtn.dataset.openTeamFromAcc);
        if (tid) await openTeamDrawer(tid);
        return;
      }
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
        openLoginOptionsModal([Number(loginBtn.dataset.loginAcc)], {
          targetWorkspaceId: state.activeTeamDetail?.account_id || null,
        });
        return;
      }

      const reloginBtn = e.target.closest("[data-relogin-acc]");
      if (reloginBtn) {
        openLoginOptionsModal([Number(reloginBtn.dataset.reloginAcc)], {
          forceRelogin: true,
          modeOverride: "session_only",
        });
        return;
      }

      const checkInvBtn = e.target.closest("[data-check-invites-acc]");
      if (checkInvBtn) {
        const id = Number(checkInvBtn.dataset.checkInvitesAcc);
        checkInvBtn.disabled = true;
        const origTxt = checkInvBtn.textContent;
        checkInvBtn.textContent = "核验中...";
        try {
          const res = await api(`/api/accounts/${id}/check-invites`, { method: "POST" });
          toast(res.detail || "接邀状态核验完成", res.remote_pending_count > 0 ? "amber" : "ok");
          await Promise.all([loadAccounts(), loadTeams(), loadOverview()]);
        } catch (err) {
          toast(err.message, "error");
        } finally {
          checkInvBtn.disabled = false;
          checkInvBtn.textContent = origTxt;
        }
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
        $("accFormTotpLockNote")?.classList.toggle("hidden", !acc.totp_rotated);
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
        if (!confirm(`确定删除账号 ${acc ? acc.email : id} 吗？（账密与 2FA 将自动归档至「回收站」保留 30 天，可随时还原）`)) return;
        try {
          await api(`/api/accounts/${id}`, { method: "DELETE" });
          toast("账号已删除并归档至回收站（保留 30 天）");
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
        const protMsg = res.protected_2fa ? `，🔒 已保护 ${res.protected_2fa} 个线上 2FA 未被覆盖` : "";
        const errMsg = res.errors.length ? `，异常 ${res.errors.length} 行` : "";
        toast(
          `导入完成：新增 ${res.created}，更新 ${res.updated}，跳过 ${res.skipped}${protMsg}${errMsg}`,
          (res.errors.length || res.protected_2fa) ? "amber" : "ok"
        );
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
          const existingAcc = state.accounts.find((x) => x.id === Number(id));
          const body = {
            role: $("accFormRole").value,
            proxy_url: $("accFormProxy").value,
            label: $("accFormLabel").value,
            notes: $("accFormNotes").value,
          };
          if ($("accFormPassword").value.trim()) body.password = $("accFormPassword").value;
          if ($("accFormTotp").value.trim()) {
            if (existingAcc && existingAcc.totp_rotated) {
              if (!confirm(`账号 ${existingAcc.email} 的 2FA 已在线上更换并受保护，确定要手动强制覆盖为新的 2FA 密钥吗？`)) {
                return;
              }
              body.force_overwrite_totp = true;
            }
            body.totp_secret = $("accFormTotp").value;
          }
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
    if ($("copySecretTotp")) {
      $("copySecretTotp").addEventListener("click", () => copyText($("secretTotpVal").value, "2FA 密钥"));
    }
    if ($("copySecretRecovery")) {
      $("copySecretRecovery").addEventListener("click", () => copyText($("secretRecoveryVal").value, "2FA 恢复码"));
    }
    if ($("copySecretTotpCode")) {
      $("copySecretTotpCode").addEventListener("click", async () => {
        if (!secretsModalAccountId) return;
        try {
          const info = await api(`/api/accounts/${secretsModalAccountId}/totp`);
          await copyText(info.code, `2FA 验证码 ${info.code}（剩余 ${info.remaining}s）`);
        } catch (err) {
          toast(err.message, "error");
        }
      });
    }
    $("copySecretRt").addEventListener("click", () => copyText($("secretRtVal").value, "RT"));

    // Login options modal
    if ($("loginOptRotate2fa")) {
      $("loginOptRotate2fa").addEventListener("change", syncLoginOptSubmitUi);
    }
    if ($("loginOptForceRelogin")) {
      $("loginOptForceRelogin").addEventListener("change", () => {
        if ($("loginOptForceRelogin").checked && $("loginOptMode") && $("loginOptMode").value === "auto") {
          $("loginOptMode").value = "session_only";
        }
        syncLoginOptSubmitUi();
      });
    }
    if ($("loginOptionsForm")) {
      $("loginOptionsForm").addEventListener("submit", async (e) => {
        e.preventDefault();
        if (!pendingLoginOpt) return;
        const btn = $("btnConfirmLoginOpt");
        btn.disabled = true;
        try {
          const mode = $("loginOptMode")?.value || "auto";
          const rotate2fa = !!($("loginOptRotate2fa") && $("loginOptRotate2fa").checked);
          const forceRelogin = !!($("loginOptForceRelogin") && $("loginOptForceRelogin").checked);
          const rotateProxy = !!($("loginOptRotateProxy") && $("loginOptRotateProxy").checked);
          const ok = await enqueueLogin(
            pendingLoginOpt.accountIds,
            pendingLoginOpt.targetWorkspaceId,
            mode,
            rotate2fa,
            forceRelogin,
            rotateProxy
          );
          if (ok) {
            const cb = pendingLoginOpt.onQueued;
            pendingLoginOpt = null;
            closeModal("loginOptionsModal");
            if (cb) cb();
            if (rotate2fa) {
              closeTeamDrawer();
              switchView("login");
              connectNoVncEmbed();
            }
          }
        } finally {
          btn.disabled = false;
        }
      });
    }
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

    $("drawerBanAlert")?.addEventListener("click", async (e) => {
      const delBtn = e.target.closest("#drawerDeleteCachedTeamBtn");
      if (!delBtn || !state.activeTeamId) return;
      const name = state.activeTeamDetail?.name || `#${state.activeTeamId}`;
      if (!confirm(`确定仅从本地面板移除已失效/封禁车队「${name}」的缓存记录吗？（不会对 OpenAI 远端做任何修改）`)) return;
      try {
        await api(`/api/teams/${state.activeTeamId}`, { method: "DELETE" });
        toast(`已移除本地车队记录：${name}`);
        closeTeamDrawer();
        await Promise.all([loadTeams(), loadAccounts(), loadOverview()]);
      } catch (err) {
        toast(err.message, "error");
      }
    });

    $("drawerBillingBtn")?.addEventListener("click", async () => {
      if (!state.activeTeamId) return;
      const tid = state.activeTeamId;
      const btn = $("drawerBillingBtn");
      btn.disabled = true;
      const origText = btn.textContent;
      btn.textContent = "查询中...";
      try {
        const res = await api(`/api/teams/${tid}/billing-preview`, { method: "POST" });
        if (res.payment_card) {
          state.billingCardByTeam = state.billingCardByTeam || {};
          state.billingCardByTeam[tid] = res.payment_card;
        }
        toast(
          `账单时间 ${formatDateTimeFull(res.renewal_date)} · 新增 1 席 ${res.seat_price_formatted || "—"}${res.payment_card ? ` · ${res.payment_card}` : ""}`
        );
        await Promise.all([reloadTeamDrawer(), loadTeams()]);
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = origText;
      }
    });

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
      openLoginOptionsModal(list, {
        targetWorkspaceId: state.activeTeamDetail.account_id,
        modeOverride: "oauth_and_session",
      });
    });

    $("drawerExportTeamRtBtn").addEventListener("click", () => {
      if (!state.activeTeamId) return;
      const tid = state.activeTeamId;
      const anyMemberHasRt = (state.activeTeamDetail?.members || []).some((m) => m.local_has_rt);
      closeTeamDrawer();
      resetExportFilters();
      state.exportSelectedTeamIds.add(tid);
      switchView("export");
      $("exportRole").value = "all";
      if ($("exportFormat")) $("exportFormat").value = anyMemberHasRt ? "email_rt" : "email_pass_2fa";
      if ($("exportOnlyWithRt")) $("exportOnlyWithRt").checked = anyMemberHasRt;
      populateExportTeams();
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
      const reloginBtn = e.target.closest("[data-relogin-acc]");
      if (reloginBtn) {
        openLoginOptionsModal([Number(reloginBtn.dataset.reloginAcc)], {
          targetWorkspaceId: state.activeTeamDetail?.account_id || null,
          forceRelogin: true,
          modeOverride: "session_only",
        });
        return;
      }
      const loginBtn = e.target.closest("[data-login-acc]");
      if (loginBtn) {
        openLoginOptionsModal([Number(loginBtn.dataset.loginAcc)], {
          targetWorkspaceId: state.activeTeamDetail?.account_id || null,
        });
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
      const switchOwnerBtn = e.target.closest("[data-switch-owner-acc]");
      if (switchOwnerBtn) {
        const accId = Number(switchOwnerBtn.dataset.switchOwnerAcc);
        const email = switchOwnerBtn.dataset.switchOwnerEmail;
        if (!confirm(`确定将当前 Team 的主控母号切换为 ${email} 吗？\n切换后系统将使用该账号的凭证同步与管理本车，原母号也可安全降级或移出。`)) return;
        switchOwnerBtn.disabled = true;
        try {
          await api(`/api/teams/${state.activeTeamId}/switch-owner`, {
            method: "POST",
            body: { account_id: accId },
          });
          toast(`已将主控母号切换为 ${email}`);
          await Promise.all([reloadTeamDrawer(), loadTeams(), loadAccounts(), loadOverview()]);
        } catch (err) {
          toast(err.message, "error");
        } finally {
          switchOwnerBtn.disabled = false;
        }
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

    $("drawerMembersBody").addEventListener("change", async (e) => {
      const sel = e.target.closest("[data-role-uid]");
      if (!sel) return;
      const uid = sel.dataset.roleUid;
      const email = sel.dataset.roleEmail;
      const prevRole = sel.dataset.currentRole || "standard-user";
      const nextRole = sel.value;
      if (nextRole === prevRole) return;

      const prevLabel = TEAM_ROLE_LABEL_MAP[prevRole] || prevRole;
      const nextLabel = TEAM_ROLE_LABEL_MAP[nextRole] || nextRole;
      if (!confirm(`确定将 ${email} 的 ChatGPT Team 角色从「${prevLabel}」修改为「${nextLabel}」吗？`)) {
        sel.value = prevRole;
        return;
      }

      sel.disabled = true;
      try {
        const res = await api(`/api/teams/${state.activeTeamId}/members/${encodeURIComponent(uid)}/role`, {
          method: "PATCH",
          body: { role: nextRole },
        });
        toast(res.detail || `已将 ${email} 角色修改为 ${nextLabel}`);
        await Promise.all([reloadTeamDrawer(), loadTeams(), loadAccounts(), loadOverview()]);
      } catch (err) {
        sel.value = prevRole;
        toast(err.message, "error");
      } finally {
        sel.disabled = false;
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
      const reloginBtn = e.target.closest("[data-relogin-acc]");
      if (reloginBtn) {
        openLoginOptionsModal([Number(reloginBtn.dataset.reloginAcc)], {
          targetWorkspaceId: state.activeTeamDetail?.account_id || null,
          forceRelogin: true,
          modeOverride: "session_only",
        });
        return;
      }
      const loginBtn = e.target.closest("[data-login-acc]");
      if (loginBtn) {
        openLoginOptionsModal([Number(loginBtn.dataset.loginAcc)], {
          targetWorkspaceId: state.activeTeamDetail?.account_id || null,
        });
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
        const inviteRole = $("inviteRole")?.value || "standard-user";
        const res = await api(`/api/teams/${inviteTargetTeamId}/invite`, {
          method: "POST",
          body: { account_ids: accountIds, emails: manualEmails, role: inviteRole },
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
      const retryBtn = e.target.closest("[data-retry-rotate-task]");
      if (retryBtn) {
        const tid = Number(retryBtn.dataset.retryRotateTask);
        const task = (state.loginTasksData.tasks || []).find((x) => x.id === tid);
        if (!task) return;
        retryBtn.disabled = true;
        try {
          await enqueueLogin(
            [task.account_id],
            task.target_workspace_id || null,
            task.mode || "auto",
            !!task.rotate_2fa,
            !!task.force_relogin,
            true
          );
          await loadProfiles();
        } finally {
          retryBtn.disabled = false;
        }
        return;
      }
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
    const onExportTeamFilterChange = () => {
      populateExportTeams();
      scheduleExportLiveCount();
    };
    [
      "exportDualOwner",
      "exportMemberAccountId",
      "exportTeamStatus",
      "exportTeamExpiry",
      "exportHasSeats",
      "exportPendingInvites",
      "exportExpiryFrom",
      "exportExpiryTo",
      "exportTeamCreatedFrom",
      "exportTeamCreatedTo",
    ].forEach((id) => $(id)?.addEventListener("change", onExportTeamFilterChange));
    $("exportCoOwnerEmail")?.addEventListener("input", onExportTeamFilterChange);
    $("exportTeamSearch")?.addEventListener("input", onExportTeamFilterChange);

    [
      "exportRole",
      "exportAuthStatus",
      "exportTotpStatus",
      "exportLabel",
      "exportEmailDomain",
      "exportAtStatus",
      "exportHasSt",
      "exportCreatedFrom",
      "exportCreatedTo",
      "exportSpaceCount",
      "exportWorkspaceRole",
      "exportSortBy",
      "exportOnlyWithRt",
      "exportExcludeBanned",
    ].forEach((id) => $(id)?.addEventListener("change", scheduleExportLiveCount));
    $("exportAccountSearch")?.addEventListener("input", scheduleExportLiveCount);

    $("exportTeamsList")?.addEventListener("change", (e) => {
      const cb = e.target.closest(".export-team-cb");
      if (!cb) return;
      const tid = Number(cb.value);
      if (cb.checked) state.exportSelectedTeamIds.add(tid);
      else state.exportSelectedTeamIds.delete(tid);
      updateExportTeamCounters();
      scheduleExportLiveCount();
    });

    $("btnExportSelectAllTeams")?.addEventListener("click", () => {
      getFilteredExportTeams().forEach((t) => state.exportSelectedTeamIds.add(t.id));
      populateExportTeams();
      scheduleExportLiveCount();
    });

    $("btnExportClearTeams")?.addEventListener("click", () => {
      state.exportSelectedTeamIds.clear();
      populateExportTeams();
      scheduleExportLiveCount();
    });

    $("exportFormat")?.addEventListener("change", (e) => {
      const fmt = e.target.value;
      if ($("exportOnlyWithRt")) {
        if (fmt === "email_pass_2fa" || fmt === "email_only") {
          $("exportOnlyWithRt").checked = false;
        } else if (fmt === "email_rt" || fmt === "rt_only") {
          $("exportOnlyWithRt").checked = true;
        }
      }
      scheduleExportLiveCount();
    });

    $("btnResetExportFilters")?.addEventListener("click", () => {
      resetExportFilters();
      toast("已重置导出筛选条件");
    });

    $("btnPreviewExport").addEventListener("click", async () => {
      try {
        const payload = getExportPayload();
        const res = await api("/api/exports/preview", { method: "POST", body: payload });
        $("exportMeta").textContent = `命中 ${res.count} 条 · ${res.filename}`;
        $("exportPreviewText").value = res.preview;
        if (res.count === 0) {
          const isRtFmt = payload.format === "email_rt" || payload.format === "rt_only";
          let hint = "";
          if (payload.role === "member" && (payload.co_owner_email || payload.member_account_id || (payload.team_ids && payload.team_ids.length))) {
            hint = "（当前角色筛选为「仅自有子号」，如需导出对应空间母号，请将顶部角色切换为「仅母号」或「全部账号」）";
          } else if (isRtFmt) {
            hint = "（当前格式仅输出含 RT 账号；导出账密 2FA 或仅 Web 账号请切换「账号----密码----2FA」或「完整标准 JSON」）";
          } else if (payload.only_with_rt) {
            hint = "（若目标为仅 Web 登录账号，请取消勾选「仅导出已获取 RT」）";
          }
          toast(`当前筛选条件下暂无可导出记录${hint}`, "amber");
        }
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

    $("btnRunDbBackupNow")?.addEventListener("click", async () => {
      const btn = $("btnRunDbBackupNow");
      btn.disabled = true;
      const orig = btn.textContent;
      btn.textContent = "备份中...";
      try {
        const res = await api("/api/settings/backups/run", { method: "POST" });
        toast(`数据库热备份完成：${res.backup.filename} (${res.backup.size_kb} KB)`);
        await Promise.all([loadDbBackups(), loadLogs()]);
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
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

    // Browser Profiles Management events (0ms local filter on cached list)
    $("profileRoleFilter").addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn) return;
      state.profileRoleFilter = btn.dataset.role;
      $("profileRoleFilter").querySelectorAll(".seg-btn").forEach((b) => b.classList.toggle("active", b === btn));
      applyProfileFilters({ resetPage: true });
    });

    let pfSearchTimer = null;
    const onProfileSearchChange = (e) => {
      state.profileSearch = e.target.value;
      clearTimeout(pfSearchTimer);
      pfSearchTimer = setTimeout(() => applyProfileFilters({ resetPage: true }), 120);
    };
    $("profileSearch").addEventListener("input", onProfileSearchChange);
    $("profileSearch").addEventListener("search", onProfileSearchChange);

    $("profileAuthFilter")?.addEventListener("change", (e) => {
      state.profileAuthFilter = e.target.value;
      applyProfileFilters({ resetPage: true });
    });
    $("profileRegionFilter")?.addEventListener("change", (e) => {
      state.profileRegionFilter = e.target.value;
      applyProfileFilters({ resetPage: true });
    });
    $("profileProxyFilter")?.addEventListener("change", (e) => {
      state.profileProxyFilter = e.target.value;
      applyProfileFilters({ resetPage: true });
    });
    $("profileEngineFilter")?.addEventListener("change", (e) => {
      state.profileEngineFilter = e.target.value;
      applyProfileFilters({ resetPage: true });
    });
    $("profileLabelFilter")?.addEventListener("change", (e) => {
      state.profileLabelFilter = e.target.value;
      applyProfileFilters({ resetPage: true });
    });
    $("profileTotpFilter")?.addEventListener("change", (e) => {
      state.profileTotpFilter = e.target.value;
      applyProfileFilters({ resetPage: true });
    });
    $("profileCacheFilter")?.addEventListener("change", (e) => {
      state.profileCacheFilter = e.target.value;
      applyProfileFilters({ resetPage: true });
    });
    $("profileSortSelect")?.addEventListener("change", (e) => {
      state.profileSortBy = e.target.value;
      applyProfileFilters({ resetPage: true });
    });
    $("btnToggleProfileAdvFilters")?.addEventListener("click", () => {
      state.profileAdvOpen = !state.profileAdvOpen;
      $("profileAdvFilters")?.classList.toggle("hidden", !state.profileAdvOpen);
      $("btnToggleProfileAdvFilters")?.classList.toggle("is-open", state.profileAdvOpen);
    });
    $("profileActiveChips")?.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-clear-chip]");
      if (btn) clearProfileFilterChip(btn.dataset.clearChip);
    });

    $("btnResetProfileFilters")?.addEventListener("click", () => resetProfileFilters(true));

    // Shared Pagination Controls (Teams / Accounts / Profiles)
    const applyPaginationAction = (scope, { page, pageSize }) => {
      if (scope === "teams") {
        if (pageSize !== undefined) { state.teamPageSize = pageSize; state.teamPage = 1; }
        if (page !== undefined) state.teamPage = page;
        renderTeams();
        scrollViewTopIfNeeded("view-teams");
      } else if (scope === "accounts") {
        if (pageSize !== undefined) { state.accountPageSize = pageSize; state.accountPage = 1; }
        if (page !== undefined) state.accountPage = page;
        renderAccounts();
        scrollViewTopIfNeeded("view-accounts");
      } else if (scope === "profiles") {
        if (pageSize !== undefined) { state.profilePageSize = pageSize; state.profilePage = 1; }
        if (page !== undefined) state.profilePage = page;
        renderProfiles();
        scrollViewTopIfNeeded("view-profiles");
      }
    };

    ["teamsPagination", "accountsPagination", "profilesPagination"].forEach((cid) => {
      const el = $(cid);
      if (!el) return;
      el.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-pg-go]");
        if (!btn || btn.disabled) return;
        const page = Number(btn.dataset.pgGo);
        if (!Number.isFinite(page) || page < 1) return;
        applyPaginationAction(btn.dataset.pgScope, { page });
      });
      el.addEventListener("change", (e) => {
        const sel = e.target.closest("[data-pg-size]");
        if (sel) {
          applyPaginationAction(sel.dataset.pgSize, { pageSize: Number(sel.value) || 0 });
          return;
        }
        const jump = e.target.closest("[data-pg-jump]");
        if (jump) {
          const p = Math.max(1, Number(jump.value) || 1);
          applyPaginationAction(jump.dataset.pgJump, { page: p });
        }
      });
    });

    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && $("adminGate").classList.contains("hidden")) {
        runPollTick().catch(() => {});
      }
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

    $("btnRotateAllSessions")?.addEventListener("click", async () => {
      if (!confirm("确定为全部账号切换新的 711Proxy 粘性 Session 吗？切换后所有账号下次登录/同步/打开环境都将分配新出口 IP（彼此仍独立粘性）。")) return;
      const btn = $("btnRotateAllSessions");
      btn.disabled = true;
      const origTxt = btn.textContent;
      btn.textContent = "切换中...";
      try {
        const res = await api("/api/profiles/rotate-all-sessions", { method: "POST" });
        toast(`已为 ${res.rotated_count} 个账号切换至新的 711Proxy Session`);
        await loadProfiles();
      } catch (err) {
        toast(err.message, "error");
      } finally {
        btn.disabled = false;
        btn.textContent = origTxt;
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
      if (e.target.closest("[data-reset-profile-filters]")) {
        resetProfileFilters(true);
        return;
      }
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
        openLoginOptionsModal([Number(loginBtn.dataset.loginProfile)]);
        return;
      }

      const rotateSessBtn = e.target.closest("[data-rotate-profile-session]");
      if (rotateSessBtn) {
        const aid = Number(rotateSessBtn.dataset.rotateProfileSession);
        rotateSessBtn.disabled = true;
        const origTxt = rotateSessBtn.textContent;
        rotateSessBtn.textContent = "换IP中...";
        try {
          const res = await api(`/api/profiles/${aid}/rotate-session`, {
            method: "POST",
            body: { probe: true, align_timezone: true },
          });
          if (res.ok) {
            const note = res.rotatable === false ? "（注意：当前为静态代理，IP 可能未变化）" : "";
            toast(
              `已切至 S#${res.proxy_session_nonce} · 新 IP: ${res.exit_ip || "已连通"}${res.location ? ` (${res.location})` : ""}${res.aligned_timezone ? ` · 时区 ${res.timezone}` : ""}${note}`,
              res.rotatable === false ? "amber" : "ok"
            );
          } else {
            toast(`已切至 S#${res.proxy_session_nonce}，但实测失败（尝试 ${res.attempts} 次）: ${res.detail || "连接异常"}`, "error");
          }
          await loadProfiles();
        } catch (err) {
          toast(err.message, "error");
        } finally {
          rotateSessBtn.disabled = false;
          rotateSessBtn.textContent = origTxt;
        }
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
