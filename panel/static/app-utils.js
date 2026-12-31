/* 多平台自动签到总控台 · 脱敏、格式化、排序、主题与请求辅助模块（零外部依赖） */
(function (global) {
  "use strict";

  const Hub = global.CheckinHub;
  const state = Hub.state;
  const {
    PAGE_META, TAB_ORDER, MAX_SCHEDULES, GENERIC_PLATFORM_IDS, ALL_PLATFORM_IDS, isGenericPlatform,
    PLATFORM_UI_META, EDITION_LABEL, MODE_LABEL, EDITION_MODE_OPTIONS, TRIGGER_LABEL, STATUS_META,
    HEALTH_BADGE, WEEKDAY_CN, UI_ICONS, NOTIFY_CHANNEL_DEFS, RECOMMENDED_SCHEDULES, TASK_ALIAS_DEFS,
    HEALTH_PRIORITY, EXPORT_FORMAT_DEFS, INTL_EXPORT_FORMAT_DEFS, MAX_IMPORT_FILE_BYTES, NET_REGION_LABELS,
  } = Hub.config;

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg, isErrorOrType) {
    const root = $("toast-root");
    if (!root) return;
    const toastType = isErrorOrType === "warn" ? "warn" : (isErrorOrType ? "err" : "ok");
    const node = document.createElement("div");
    node.className = "toast " + toastType;
    const dot = document.createElement("span");
    dot.className = "toast-dot";
    const text = document.createElement("span");
    text.textContent = String(msg || "");
    node.appendChild(dot);
    node.appendChild(text);
    root.appendChild(node);
    // 控制同时显示的气泡数量（最多 2 条），防止连续操作遮挡表单按钮与窄屏导航
    while (root.children.length > 2) {
      root.removeChild(root.firstChild);
    }
    const ttl = toastType === "warn" ? 4600 : 3000;
    setTimeout(() => {
      if (node.parentNode) node.parentNode.removeChild(node);
    }, ttl);
  }

  async function withBusyButton(btn, busyText, fn) {
    if (!btn) return fn();
    if (btn.disabled) return undefined;
    const origHtml = btn.innerHTML;
    btn.disabled = true;
    btn.classList.add("is-loading");
    if (busyText) btn.textContent = busyText;
    try {
      return await fn();
    } finally {
      btn.classList.remove("is-loading");
      btn.innerHTML = origHtml;
      btn.disabled = false;
    }
  }

  async function copyTextSafe(text) {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text);
      return;
    }
    // 兼容非加密自部署地址（纯 HTTP 局域网/公网 IP）的降级复制方案
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "-9999px";
    area.style.left = "-9999px";
    document.body.appendChild(area);
    area.select();
    let copied = false;
    try {
      copied = document.execCommand("copy");
    } finally {
      document.body.removeChild(area);
    }
    if (!copied) {
      throw new Error("浏览器限制了剪贴板权限");
    }
  }

  function formatDuration(sec) {
    const s = Math.max(0, Math.round(Number(sec) || 0));
    if (s < 60) return s + " 秒";
    const m = Math.floor(s / 60);
    const rem = s % 60;
    return m + " 分 " + rem + " 秒";
  }

  function formatCountdown(sec) {
    const s = Math.max(0, Math.floor(Number(sec) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (h > 0) return h + " 小时 " + m + " 分后";
    if (m > 0) return m + " 分钟后";
    return "即将触发";
  }

  function normalizeCnPhone(rawPhone) {
    const raw = String(rawPhone || "").trim().replace(/[\s\-()]+/g, "");
    if (!raw) return "";
    const prefixes = ["+86", "0086", "86"];
    for (let i = 0; i < prefixes.length; i++) {
      const p = prefixes[i];
      if (raw.startsWith(p)) {
        const rest = raw.slice(p.length);
        if (/^1\d{10}$/.test(rest)) return rest;
      }
    }
    return raw;
  }

  function formatNumber(n) {
    const num = Number(n);
    if (!Number.isFinite(num)) return String(n);
    return num.toLocaleString("zh-CN", { maximumFractionDigits: 2 });
  }

  function getBeijingDateParts() {
    const now = new Date();
    const utcMs = now.getTime() + now.getTimezoneOffset() * 60000;
    const bj = new Date(utcMs + 8 * 3600000);
    const hh = bj.getHours();
    const mm = bj.getMinutes();
    const ss = bj.getSeconds();
    const pad = (x) => (x < 10 ? "0" + x : String(x));
    const dateText = pad(bj.getMonth() + 1) + "月" + pad(bj.getDate()) + "日 · " + WEEKDAY_CN[bj.getDay()];
    return {
      hh,
      mm,
      ss,
      text: pad(hh) + ":" + pad(mm) + ":" + pad(ss),
      dateText,
      minuteOfDay: hh * 60 + mm,
    };
  }

  // ---------------- 主题切换 ----------------

  function applyTheme(theme) {
    const mode = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", mode);
    try {
      localStorage.setItem("wb_panel_theme", mode);
    } catch (_) {}
    const lbl = $("theme-toggle-text");
    if (lbl) lbl.textContent = mode === "dark" ? "浅色" : "深色";
  }

  function toggleTheme() {
    const cur = document.documentElement.getAttribute("data-theme") || "dark";
    applyTheme(cur === "dark" ? "light" : "dark");
  }

  function initTheme() {
    let saved = "dark";
    try {
      saved = localStorage.getItem("wb_panel_theme") || "dark";
    } catch (_) {}
    applyTheme(saved);
  }

  // ---------------- 全局隐私模式（隐藏全站账号、邮箱、手机号与备注） ----------------

  function isPrivacyOn() {
    return Boolean(state.privacyMode);
  }

  function maskPrivacyText(text, placeholder) {
    if (!state.privacyMode) return String(text == null ? "" : text);
    return placeholder || "账号已隐藏";
  }

  function maskPrivacyTarget(targetText) {
    const raw = String(targetText || "");
    if (!state.privacyMode) return raw;
    // 群体范围标签（全部启用 / 按人数汇总的补签批次）不含个人账号信息，隐私模式下保持原样展示
    if (
      !raw ||
      raw.indexOf("全部") !== -1 ||
      raw === "单账号" ||
      raw === "仅补签未成功" ||
      /^补签[^\r\n]*（\d+\s*个）$/.test(raw) ||
      /^补签(?:国内号|国际号)$/.test(raw)
    ) {
      return raw;
    }
    return "指定账号（已隐藏）";
  }

  function maskPrivacyAccountSlot(idx, fallbackLabel) {
    if (!state.privacyMode) return String(fallbackLabel || "");
    return "隐私账号 #" + String(Number(idx) + 1);
  }

  function getFocusableIn(container) {
    if (!container) return [];
    const selector = [
      'button:not([disabled]):not(.hidden)',
      'input:not([disabled]):not([type="hidden"]):not(.hidden)',
      'select:not([disabled]):not(.hidden)',
      'textarea:not([disabled]):not(.hidden)',
      'a[href]',
      '[tabindex]:not([tabindex="-1"])',
    ].join(",");
    return Array.from(container.querySelectorAll(selector)).filter((el) => {
      return el.offsetParent !== null && !el.closest(".hidden");
    });
  }

  function setModalBusy(busy) {
    state.modalBusy = Boolean(busy);
    if (!state.activeModalId) return;
    const modal = $(state.activeModalId);
    if (!modal) return;
    modal.querySelectorAll(".btn-close, [data-close-modal]").forEach((btn) => {
      btn.disabled = state.modalBusy;
    });
  }

  async function api(url, opts) {
    const options = Object.assign({ method: "GET", credentials: "same-origin" }, opts || {});
    const headers = Object.assign({ "X-Requested-With": "fetch" }, options.headers || {});
    if (options.body && typeof options.body === "object") {
      headers["Content-Type"] = "application/json";
      options.body = JSON.stringify(options.body);
    }
    options.headers = headers;

    let resp;
    try {
      resp = await fetch(url, options);
    } catch (_) {
      throw new Error("无法连接到面板服务，请检查网络或确认服务是否正在重启");
    }

    let data = {};
    try {
      data = await resp.json();
    } catch (_) {
      data = { ok: false, message: "服务端返回了无法解析的响应" };
    }
    if (resp.status === 401 && url !== "/api/auth/login") {
      if (Hub.actions && typeof Hub.actions.enterLoginView === "function") Hub.actions.enterLoginView("登录态已过期，请重新输入管理员密码");
      const err = new Error(data.message || "未登录");
      err.status = 401;
      err.data = data;
      throw err;
    }
    if (!resp.ok || data.ok === false) {
      const err = new Error(data.message || ("请求失败（状态码 " + resp.status + "）"));
      err.status = resp.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async function apiDownload(url, body, fallbackFilename) {
    let resp;
    try {
      resp = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: {
          "X-Requested-With": "fetch",
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body || {}),
      });
    } catch (_) {
      throw new Error("无法连接到面板服务，请检查网络或确认服务是否正在重启");
    }
    if (resp.status === 401) {
      if (Hub.actions && typeof Hub.actions.enterLoginView === "function") Hub.actions.enterLoginView("登录态已过期，请重新输入管理员密码");
      const err = new Error("未登录");
      err.status = 401;
      throw err;
    }
    if (!resp.ok) {
      let msg = "导出失败（状态码 " + resp.status + "）";
      try {
        const errData = await resp.json();
        if (errData && errData.message) msg = errData.message;
      } catch (_) {
        // 忽略非 JSON 错误体
      }
      const err = new Error(msg);
      err.status = resp.status;
      throw err;
    }
    const cd = resp.headers.get("Content-Disposition") || "";
    const match = cd.match(/filename="?([^";\r\n]+)"?/i);
    const filename = (match && match[1]) ? match[1] : (fallbackFilename || "workbuddy-accounts.txt");
    const blob = await resp.blob();
    const objUrl = URL.createObjectURL(blob);
    try {
      const a = document.createElement("a");
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
    } finally {
      setTimeout(() => URL.revokeObjectURL(objUrl), 1500);
    }
    return filename;
  }

  function normalizeGenericAccount(raw) {
    const a = Object.assign({}, raw || {});
    const healthMap = { healthy: "正常", expiring: "即将到期", expired: "凭据失效", paused: "已暂停" };
    a.id = String(a.account_id || a.id || "");
    a.health_label = a.health_label || healthMap[a.health] || "正常";
    a.masked_phone = a.display_name || a.label || a.id;
    return a;
  }

  function getEditionAccounts(edition) {
    const ed = String(edition || "cn");
    if (isGenericPlatform(ed)) {
      const cached = state.platformAccounts[ed];
      return Array.isArray(cached) ? cached : [];
    }
    if (!state.overview) return [];
    return ed === "intl"
      ? (Array.isArray(state.overview.intl_accounts) ? state.overview.intl_accounts : [])
      : (Array.isArray(state.overview.accounts) ? state.overview.accounts : []);
  }

  function getSelectedSetForEdition(edition) {
    const ed = String(edition || "cn");
    if (ed === "cn") return state.selectedAccountIds;
    if (ed === "intl") return state.selectedIntlIds;
    if (!state.selectedPlatformIds[ed]) state.selectedPlatformIds[ed] = new Set();
    return state.selectedPlatformIds[ed];
  }

  function getAccountApiBase(edition) {
    const ed = String(edition || "cn");
    if (ed === "intl") return "/api/intl/accounts/";
    if (isGenericPlatform(ed)) return "/api/platforms/" + encodeURIComponent(ed) + "/accounts/";
    return "/api/accounts/";
  }

  function renderEditionBadge(edition) {
    const ed = String(edition || "cn");
    const lbl = EDITION_LABEL[ed] || ed;
    return '<span class="edition-badge edition-badge-' + escapeHtml(ed) + '">' + escapeHtml(lbl) + "</span>";
  }

  function getBeijingDateKey(offsetDays) {
    const now = new Date();
    const utcMs = now.getTime() + now.getTimezoneOffset() * 60000;
    const bj = new Date(utcMs + 8 * 3600000 + (offsetDays || 0) * 86400000);
    const pad = (x) => (x < 10 ? "0" + x : String(x));
    const y = bj.getFullYear();
    const m = pad(bj.getMonth() + 1);
    const d = pad(bj.getDate());
    return { date: y + "-" + m + "-" + d, label: m + "-" + d };
  }

  function normalizeDailyTrend(rawTrend, recentRuns) {
    if (Array.isArray(rawTrend) && rawTrend.length > 0) {
      return rawTrend.slice(-7).map((item) => {
        const dStr = String(item.date || item.day || "");
        const success = Math.max(0, Number(item.success != null ? item.success : item.ok) || 0);
        const partial = Math.max(0, Number(item.partial) || 0);
        const failed = Math.max(0, Number(item.failed != null ? item.failed : item.fail) || 0);
        const cancelled = Math.max(0, Number(item.cancelled) || 0);
        const total = Math.max(success + partial + failed + cancelled, Number(item.total) || 0);
        return {
          date: dStr,
          label: String(item.label || (dStr.length >= 10 ? dStr.slice(5, 10) : dStr)),
          success,
          partial,
          failed,
          cancelled,
          total,
        };
      });
    }
    // 兼容未提供 daily_trend 的后端版本：按近 7 天北京时间日期从 recent_runs 兜底聚合
    const buckets = [];
    const byDate = {};
    for (let offset = -6; offset <= 0; offset++) {
      const info = getBeijingDateKey(offset);
      const row = { date: info.date, label: info.label, success: 0, partial: 0, failed: 0, cancelled: 0, total: 0 };
      buckets.push(row);
      byDate[info.date] = row;
    }
    (Array.isArray(recentRuns) ? recentRuns : []).forEach((r) => {
      const dayKey = String(r.started_at || "").slice(0, 10);
      const b = byDate[dayKey];
      if (!b) return;
      if (r.status === "success") b.success += 1;
      else if (r.status === "partial") b.partial += 1;
      else if (r.status === "failed") b.failed += 1;
      else if (r.status === "cancelled") b.cancelled += 1;
      else return;
      b.total += 1;
    });
    return buckets;
  }

  function formatTrendDayDetail(item) {
    if (!item) return "按北京时间统计每日执行结果，悬停或点击柱条查看当日明细";
    if (!item.total) return item.date + "：当日暂无已完成执行记录";
    const parts = ["成功 " + item.success];
    if (item.partial > 0) parts.push("部分 " + item.partial);
    if (item.failed > 0) parts.push("失败 " + item.failed);
    if (item.cancelled > 0) parts.push("中止 " + item.cancelled);
    return item.date + "（共 " + item.total + " 次）：" + parts.join(" · ");
  }

  function formatDiskUsage(kb) {
    const n = Number(kb);
    if (!Number.isFinite(n) || n <= 0) return "";
    if (n >= 1024) return "存储 " + (n / 1024).toFixed(1) + " 兆";
    return "存储 " + Math.round(n) + " 千字节";
  }

  function isFocusInsidePlatformOptionsDrawer() {
    const activeEl = document.activeElement;
    if (!activeEl) return false;
    const card = $("platform-options-card");
    const fields = $("platform-options-fields");
    const inDrawer = Boolean((card && card.contains(activeEl)) || (fields && fields.contains(activeEl)));
    if (!inDrawer) return false;
    const tag = String(activeEl.tagName || "").toUpperCase();
    return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || Boolean(activeEl.isContentEditable);
  }

  function formatShortTimeHm(raw) {
    const text = String(raw || "").trim();
    if (!text) return "";
    const m = text.match(/(\d{2}:\d{2})(?::\d{2})?/);
    return m ? m[1] : text.slice(0, 16);
  }

  function formatCheckinShortTime(timeStr, todayKey) {
    const raw = String(timeStr || "").trim();
    if (!raw) return "";
    const today = todayKey || getBeijingDateKey(0).date;
    if (raw.length >= 16 && raw.slice(0, 10) === today) {
      return "今日 " + raw.slice(11, 16);
    }
    if (raw.slice(0, 10) === today) {
      return "今日";
    }
    if (raw.length >= 16) {
      return raw.slice(5, 16);
    }
    return raw;
  }

  function isCheckinHardFailedState(st) {
    return st === "failed" || st === "auth_failed" || st === "cancelled";
  }

  function isCheckinAbnormalState(st) {
    return (
      st === "failed" ||
      st === "auth_failed" ||
      st === "cancelled" ||
      st === "rate_limited" ||
      st === "pending"
    );
  }

  function getCheckinStatusTone(cs) {
    const st = String((cs && cs.state) || "never");
    if (st === "success") return "ok";
    if (isCheckinHardFailedState(st)) return "fail";
    if (st === "rate_limited" || st === "pending") return "warn";
    return "idle";
  }

  function resolveAccountCheckinStatus(acc) {
    const todayKey = getBeijingDateKey(0).date;
    const validStates = ["success", "failed", "auth_failed", "rate_limited", "pending", "cancelled", "not_today", "never"];

    // 优先采用后端全平台统一结构化字段 checkin_status，并做健壮字段归一化
    if (acc && acc.checkin_status && typeof acc.checkin_status === "object" && acc.checkin_status.state) {
      const raw = acc.checkin_status;
      const st = validStates.indexOf(String(raw.state)) !== -1 ? String(raw.state) : "never";
      const timeStr = String(raw.time || "").trim();
      const isToday = typeof raw.is_today === "boolean"
        ? raw.is_today
        : Boolean(timeStr && timeStr.slice(0, 10) === todayKey);
      const shortTime = String(raw.short_time || "").trim() || formatCheckinShortTime(timeStr, todayKey);
      const runIdNum = Number(raw.run_id);
      const runId = Number.isFinite(runIdNum) && runIdNum > 0 ? Math.floor(runIdNum) : 0;
      const fallbackLabelMap = {
        success: "今日已签到",
        failed: isToday ? "今日签到失败" : "上次签到失败",
        auth_failed: "凭据已失效",
        rate_limited: "限流待补签",
        pending: "需人工领取",
        cancelled: isToday ? "今日任务中止" : "任务已中止",
        not_today: "今日待签到",
        never: "尚未签到",
      };
      return {
        state: st,
        label: String(raw.label || "").trim() || fallbackLabelMap[st] || "尚未签到",
        is_today: isToday,
        time: timeStr,
        short_time: shortTime,
        summary: String(raw.summary || "").trim(),
        reason: String(raw.reason || "").trim(),
        run_id: runId,
        mode: String(raw.mode || "").trim(),
        last_op_note: String(raw.last_op_note || "").trim(),
      };
    }

    // 兼容旧数据或未升级后端：按历史字段安全推导，绝不将查资产/续期伪装为今日已签到
    const a = acc || {};
    const rawTime = String(a.last_checkin_at || a.last_run_at || "").trim();
    const isToday = Boolean(rawTime && rawTime.slice(0, 10) === todayKey);
    const shortTime = formatCheckinShortTime(rawTime, todayKey);
    const rawStatus = String(a.last_checkin_status || a.last_status || a.last_run_status || "").trim().toLowerCase();
    const rawMsg = String(a.last_checkin_message || a.last_message || a.last_run_message || "").trim();
    const rawReason = String(a.last_checkin_reason || "").trim();
    const rawMode = String(a.last_checkin_mode || a.last_run_mode || "").trim().toLowerCase();
    const rawRunId = Number(a.last_checkin_run_id || a.last_run_id);
    const runId = Number.isFinite(rawRunId) && rawRunId > 0 ? Math.floor(rawRunId) : 0;

    const isNonCheckinOp =
      rawMode === "query" ||
      rawMode === "refresh" ||
      /资产与成长状态查询完成|国际版资产查询完成|余额与账单查询|刷新令牌续期成功|令牌检查完成|仅查|仅续期|令牌已续期/.test(rawMsg);

    if (
      a.health === "expired" ||
      rawStatus === "auth_failed" ||
      /凭据失效|凭据已失效|未授权|401|重新登录|重新授权|已失效|token.*过期/i.test(rawMsg)
    ) {
      return {
        state: "auth_failed",
        label: "凭据已失效",
        is_today: isToday,
        time: rawTime,
        short_time: shortTime,
        summary: "",
        reason: rawReason || rawMsg || "登录凭据已过期或被吊销，请重新登录或授权",
        run_id: runId,
        mode: rawMode,
        last_op_note: "",
      };
    }

    if (
      a.needs_manual_action ||
      rawStatus === "pending" ||
      /滑块|人工领取|人机验证|待人工|未开窗|尚未开窗|10:00/.test(rawMsg)
    ) {
      const isWindow = /开窗|10:00/.test(rawMsg);
      return {
        state: "pending",
        label: isWindow ? "待开窗" : "需人工领取",
        is_today: isToday,
        time: rawTime,
        short_time: shortTime,
        summary: "",
        reason: rawReason || rawMsg || (isWindow ? "当前未到每日领取时间窗口，请稍后重试" : "今日每日积分需前往官网完成人机验证后手动领取"),
        run_id: runId,
        mode: rawMode,
        last_op_note: "",
      };
    }

    if (rawStatus === "rate_limited" || /9074|限流|冷却|熔断|频率限制/i.test(rawMsg)) {
      return {
        state: "rate_limited",
        label: "限流待补签",
        is_today: isToday,
        time: rawTime,
        short_time: shortTime,
        summary: "",
        reason: rawReason || rawMsg || "触发平台频率限制，等待冷却后自动补签",
        run_id: runId,
        mode: rawMode,
        last_op_note: "",
      };
    }

    if (rawStatus === "cancelled" || /被中止|手动中止|任务中止|已中止|取消执行/.test(rawMsg)) {
      return {
        state: "cancelled",
        label: isToday ? "今日任务中止" : "任务已中止",
        is_today: isToday,
        time: rawTime,
        short_time: shortTime,
        summary: "",
        reason: rawReason || rawMsg || "任务在完成前被中止，该账号未完成签到",
        run_id: runId,
        mode: rawMode,
        last_op_note: "",
      };
    }

    if (
      rawStatus === "error" ||
      rawStatus === "failed" ||
      /失败|异常|超时|未返回|报错|错误|ProxyError|SSLError|ConnectionError|HTTP\s*[45]\d\d/i.test(rawMsg)
    ) {
      return {
        state: "failed",
        label: isToday ? "今日签到失败" : "上次签到失败",
        is_today: isToday,
        time: rawTime,
        short_time: shortTime,
        summary: "",
        reason: rawReason || rawMsg || "执行过程中发生异常，请点击「看日志」定位报错原因",
        run_id: runId,
        mode: rawMode,
        last_op_note: "",
      };
    }

    if (isNonCheckinOp) {
      const opAction = (rawMode === "refresh" || /续期|令牌/.test(rawMsg)) ? "已续期令牌" : "已查资产";
      return {
        state: rawTime ? "not_today" : "never",
        label: "今日待签到",
        is_today: false,
        time: "",
        short_time: "",
        summary: "今日尚未执行签到，点击下方签到按钮立即执行",
        reason: "",
        run_id: runId,
        mode: rawMode,
        last_op_note: (shortTime ? (shortTime + " ") : "") + opAction,
      };
    }

    if (rawStatus === "ok" || rawStatus === "success") {
      if (isToday) {
        return {
          state: "success",
          label: "今日已签到",
          is_today: true,
          time: rawTime,
          short_time: shortTime,
          summary: rawMsg || "任务全部完成",
          reason: "",
          run_id: runId,
          mode: rawMode || "full",
          last_op_note: "",
        };
      }
      return {
        state: "not_today",
        label: "今日待签到",
        is_today: false,
        time: rawTime,
        short_time: shortTime,
        summary: shortTime ? ("今日尚未执行签到 · 上次成功（" + shortTime + "）") : "今日尚未执行签到",
        reason: "",
        run_id: runId,
        mode: rawMode,
        last_op_note: "",
      };
    }

    if (!rawTime && !rawMsg) {
      return {
        state: "never",
        label: "尚未签到",
        is_today: false,
        time: "",
        short_time: "",
        summary: "点击下方签到按钮立即执行",
        reason: "",
        run_id: 0,
        mode: "",
        last_op_note: "",
      };
    }

    return {
      state: "not_today",
      label: "今日待签到",
      is_today: false,
      time: rawTime,
      short_time: shortTime,
      summary: rawMsg || "今日尚未执行签到，点击下方签到按钮立即执行",
      reason: "",
      run_id: runId,
      mode: rawMode,
      last_op_note: "",
    };
  }

  function countRetryableAccounts(accounts) {
    const list = Array.isArray(accounts) ? accounts : [];
    let count = 0;
    list.forEach((acc) => {
      if (!acc) return;
      if (acc.enabled === false || acc.health === "paused" || acc.health === "expired") return;
      const cs = resolveAccountCheckinStatus(acc);
      if (cs.state === "success" || cs.state === "auth_failed") return;
      count += 1;
    });
    return count;
  }

  function summarizeCheckinStatuses(accounts) {
    const list = Array.isArray(accounts) ? accounts : [];
    let ok = 0;
    let hardFail = 0;
    let warn = 0;
    let idle = 0;
    let retryable = 0;
    list.forEach((acc) => {
      const cs = resolveAccountCheckinStatus(acc);
      if (cs.state === "success") ok += 1;
      else if (isCheckinHardFailedState(cs.state)) hardFail += 1;
      else if (cs.state === "rate_limited" || cs.state === "pending") warn += 1;
      else idle += 1;
      if (
        acc &&
        acc.enabled !== false &&
        acc.health !== "paused" &&
        acc.health !== "expired" &&
        cs.state !== "success" &&
        cs.state !== "auth_failed"
      ) {
        retryable += 1;
      }
    });
    return {
      total: list.length,
      ok: ok,
      hardFail: hardFail,
      warn: warn,
      fail: hardFail + warn,
      idle: idle,
      retryable: retryable,
    };
  }

  function normalizeActiveRunState(active) {
    const src = active && typeof active === "object" ? active : {};
    const normalizedRuns = [];
    const seenIds = new Set();

    const pushRun = (raw) => {
      if (!raw || typeof raw !== "object") return;
      const rid = Number(raw.run_id != null ? raw.run_id : raw.id);
      if (!Number.isFinite(rid) || rid <= 0) return;
      const intId = Math.floor(rid);
      if (seenIds.has(intId)) return;
      seenIds.add(intId);
      const hasKeysArr = Array.isArray(raw.account_keys);
      const hasIdsArr = Array.isArray(raw.account_ids);
      const keys = [];
      if (hasKeysArr) {
        raw.account_keys.forEach((k) => {
          const s = String(k == null ? "" : k).trim();
          if (s && keys.indexOf(s) === -1) keys.push(s);
        });
      }
      if (hasIdsArr) {
        raw.account_ids.forEach((k) => {
          const s = String(k == null ? "" : k).trim();
          if (s && keys.indexOf(s) === -1) keys.push(s);
        });
      }
      normalizedRuns.push({
        run_id: intId,
        edition: String(raw.edition || "cn").trim().toLowerCase() || "cn",
        mode: String(raw.mode || "full").trim() || "full",
        target_masked: String(raw.target_masked || "").trim(),
        target_account: String(raw.target_account || "").trim(),
        only_unsuccessful: Boolean(raw.only_unsuccessful),
        account_keys: keys,
        has_explicit_keys: hasKeysArr || hasIdsArr,
        started_at: String(raw.started_at || "").trim(),
        total_accounts: Number(raw.total_accounts) || 0,
        line_count: Number(raw.line_count) || 0,
        stopping: Boolean(raw.stopping),
        elapsed_sec: Math.max(0, Number(raw.elapsed_sec) || 0),
        idle_sec: Math.max(0, Number(raw.idle_sec) || 0),
        last_output_at: String(raw.last_output_at || "").trim(),
        process_alive: raw.process_alive !== false,
      });
    };

    if (Array.isArray(src.runs)) {
      src.runs.forEach(pushRun);
    } else if (src.running && Number(src.run_id) > 0) {
      pushRun(src);
    }

    const activeCount = normalizedRuns.length;
    const running = activeCount > 0;
    const primary = running ? normalizedRuns[0] : null;
    const topRunId = running
      ? (seenIds.has(Number(src.run_id)) ? Number(src.run_id) : primary.run_id)
      : null;

    return {
      running: running,
      run_id: topRunId,
      active_count: activeCount,
      edition: primary ? String(src.edition || primary.edition || "cn") : "",
      mode: primary ? String(src.mode || primary.mode || "full") : "",
      target_masked: primary ? String(src.target_masked || primary.target_masked || "") : "",
      started_at: primary ? String(src.started_at || primary.started_at || "") : "",
      line_count: primary ? (Number(src.line_count != null ? src.line_count : primary.line_count) || 0) : 0,
      runs: normalizedRuns,
    };
  }

  function findRunningRunForAccount(acc, edition, activeRuns) {
    if (!acc) return null;
    const list = Array.isArray(activeRuns) ? activeRuns : (Array.isArray(state.activeRuns) ? state.activeRuns : []);
    if (!list.length) return null;
    const ed = String(edition || acc.edition || "cn").trim().toLowerCase() || "cn";
    const candidates = [];
    [acc.id, acc.account_id, acc.uid].forEach((val) => {
      const s = String(val == null ? "" : val).trim();
      if (s && candidates.indexOf(s) === -1) candidates.push(s);
    });
    if (!candidates.length) return null;

    for (let i = 0; i < list.length; i++) {
      const r = list[i];
      if (!r || String(r.edition || "cn").trim().toLowerCase() !== ed) continue;
      const keys = Array.isArray(r.account_keys) ? r.account_keys : [];
      if (keys.length > 0) {
        if (candidates.some((c) => keys.indexOf(c) !== -1)) return r;
        continue;
      }
      const targetAcc = String(r.target_account || "").trim();
      if (targetAcc) {
        if (candidates.indexOf(targetAcc) !== -1) return r;
        continue;
      }
      // 仅在旧后端未下发 account_keys 且无 target_account 的整平台任务时，按启用状态兜底匹配
      if (!r.has_explicit_keys && acc.enabled !== false && acc.health !== "paused") {
        return r;
      }
    }
    return null;
  }

  function formatRemoteIsoDate(raw) {
    const text = String(raw || "").trim();
    if (!text) return "未知";
    const dt = new Date(text);
    if (Number.isNaN(dt.getTime())) return text.slice(0, 19).replace("T", " ");
    const bj = new Date(dt.getTime() + 8 * 3600 * 1000);
    const y = bj.getUTCFullYear();
    const mo = String(bj.getUTCMonth() + 1).padStart(2, "0");
    const d = String(bj.getUTCDate()).padStart(2, "0");
    const h = String(bj.getUTCHours()).padStart(2, "0");
    const mi = String(bj.getUTCMinutes()).padStart(2, "0");
    return y + "-" + mo + "-" + d + " " + h + ":" + mi;
  }

  function getCreditExpiryDetail(sm) {
    if (!sm || typeof sm !== "object") return { has_data: false };
    if (sm.credits_expiry_detail && typeof sm.credits_expiry_detail === "object") {
      return sm.credits_expiry_detail;
    }
    const raw = String(sm.credits_expiry || "").replace(/^[⏰⏳⚠️\s]+/, "").trim();
    if (!raw) return { has_data: false };
    return {
      has_data: true,
      raw: raw,
      urgency: "normal",
      fallback_text: raw,
      soon_points: 0,
      nearest_points: 0,
      buckets: [],
    };
  }

  function buildCreditExpiryTooltip(ed) {
    if (!ed || !ed.has_data) return "暂无积分到期明细，点击「查资产」或执行签到后自动同步";
    if (ed.fallback_text) return "积分有效期：" + ed.fallback_text;
    const lines = ["积分分批到期时间表："];
    const buckets = Array.isArray(ed.buckets) ? ed.buckets : [];
    buckets.forEach((b) => {
      const bNote = b.batches > 1 ? (" · 合 " + b.batches + " 批") : "";
      lines.push("• " + (b.full_date || b.date) + " " + b.tag + " " + formatNumber(b.points) + " 积分（" + b.when + bNote + "）");
    });
    if (ed.soon_points > 0) {
      const batchNote = ed.soon_batches > 0 ? ("（共 " + ed.soon_batches + " 批）") : "";
      lines.push("• " + (ed.soon_days || 7) + " 天内即将到期合计：" + formatNumber(ed.soon_points) + " 积分" + batchNote);
    }
    return lines.join("\n");
  }

  function getAccountSortName(acc) {
    if (!acc) return "";
    return String(acc.display_name || acc.remark || acc.label || acc.masked_phone || acc.masked_uid || acc.id || "").trim();
  }

  function getAccountCreditsNum(acc) {
    if (!acc) return null;
    if (acc.last_summary && acc.last_summary.credits_num != null && Number.isFinite(Number(acc.last_summary.credits_num))) {
      return Number(acc.last_summary.credits_num);
    }
    if (acc.last_credits != null && acc.last_credits !== "" && Number.isFinite(Number(acc.last_credits))) {
      return Number(acc.last_credits);
    }
    return null;
  }

  function parseGenericExpiryDays(text) {
    const raw = String(text || "").trim();
    if (!raw) return null;
    const dayMatch = raw.match(/(\d+(?:\.\d+)?)\s*天/);
    if (dayMatch) {
      const n = Number(dayMatch[1]);
      if (Number.isFinite(n)) return n;
    }
    const dateMatch = raw.match(/(\d{4})[-/](\d{1,2})[-/](\d{1,2})/);
    if (dateMatch) {
      const targetTs = Date.UTC(Number(dateMatch[1]), Number(dateMatch[2]) - 1, Number(dateMatch[3]));
      if (Number.isFinite(targetTs)) {
        const nowBj = new Date(Date.now() + 8 * 3600 * 1000);
        const todayTs = Date.UTC(nowBj.getUTCFullYear(), nowBj.getUTCMonth(), nowBj.getUTCDate());
        return Math.round((targetTs - todayTs) / 86400000);
      }
    }
    return null;
  }

  function getAccountMinDaysLeft(acc) {
    const vals = [];
    [acc && acc.at_meta, acc && acc.rt_meta].forEach((m) => {
      if (!m) return;
      if (m.expired) {
        vals.push(-999);
      } else if (m.days_left != null && Number.isFinite(Number(m.days_left))) {
        vals.push(Number(m.days_left));
      }
    });
    if (acc && acc.at_days_left != null && Number.isFinite(Number(acc.at_days_left))) {
      vals.push(Number(acc.at_days_left));
    }
    if (!vals.length && acc && acc.health === "expired") {
      return -999;
    }
    return vals.length ? Math.min.apply(null, vals) : 9999;
  }

  function sortAccounts(list, mode) {
    const arr = Array.isArray(list) ? list.slice() : [];
    const cmpName = (a, b) => getAccountSortName(a).localeCompare(getAccountSortName(b), "zh-CN");
    if (mode === "credit_expiry_asc") {
      arr.sort((a, b) => {
        const ea = getCreditExpiryDetail(a && a.last_summary);
        const eb = getCreditExpiryDetail(b && b.last_summary);
        const ga = ea.has_data && ea.nearest_days_left != null ? Number(ea.nearest_days_left) : parseGenericExpiryDays(a && a.last_expiry_text);
        const gb = eb.has_data && eb.nearest_days_left != null ? Number(eb.nearest_days_left) : parseGenericExpiryDays(b && b.last_expiry_text);
        const da = ga != null ? ga : 99999;
        const db = gb != null ? gb : 99999;
        if (da !== db) return da - db;
        const sa = Number(ea.soon_points || ea.nearest_points || 0);
        const sb = Number(eb.soon_points || eb.nearest_points || 0);
        if (sb !== sa) return sb - sa;
        return cmpName(a, b);
      });
      return arr;
    }
    if (mode === "credits_desc") {
      arr.sort((a, b) => {
        const ca = getAccountCreditsNum(a);
        const cb = getAccountCreditsNum(b);
        const va = ca != null ? ca : -Infinity;
        const vb = cb != null ? cb : -Infinity;
        if (vb !== va) return vb - va;
        return cmpName(a, b);
      });
      return arr;
    }
    if (mode === "credits_asc") {
      arr.sort((a, b) => {
        const ca = getAccountCreditsNum(a);
        const cb = getAccountCreditsNum(b);
        const va = ca != null ? ca : Infinity;
        const vb = cb != null ? cb : Infinity;
        if (va !== vb) return va - vb;
        return cmpName(a, b);
      });
      return arr;
    }
    if (mode === "expiry_asc") {
      arr.sort((a, b) => {
        const da = getAccountMinDaysLeft(a);
        const db = getAccountMinDaysLeft(b);
        if (da !== db) return da - db;
        return cmpName(a, b);
      });
      return arr;
    }
    if (mode === "name") {
      arr.sort((a, b) => {
        const n = cmpName(a, b);
        if (n !== 0) return n;
        const pa = Object.prototype.hasOwnProperty.call(HEALTH_PRIORITY, a.health) ? HEALTH_PRIORITY[a.health] : 9;
        const pb = Object.prototype.hasOwnProperty.call(HEALTH_PRIORITY, b.health) ? HEALTH_PRIORITY[b.health] : 9;
        return pa - pb;
      });
      return arr;
    }
    // 默认智能排序：凭据失效与即将到期置顶，其次待人工处理与到期升序
    arr.sort((a, b) => {
      const pa = Object.prototype.hasOwnProperty.call(HEALTH_PRIORITY, a.health) ? HEALTH_PRIORITY[a.health] : 9;
      const pb = Object.prototype.hasOwnProperty.call(HEALTH_PRIORITY, b.health) ? HEALTH_PRIORITY[b.health] : 9;
      if (pa !== pb) return pa - pb;
      const ma = a && a.needs_manual_action ? 0 : 1;
      const mb = b && b.needs_manual_action ? 0 : 1;
      if (ma !== mb) return ma - mb;
      const da = getAccountMinDaysLeft(a);
      const db = getAccountMinDaysLeft(b);
      if (da !== db) return da - db;
      return cmpName(a, b);
    });
    return arr;
  }

  function buildMaskedAccountSummary(acc) {
    const sm = acc.last_summary || {};
    const credits = sm.credits_num != null && Number.isFinite(Number(sm.credits_num))
      ? formatNumber(sm.credits_num) + " 积分"
      : (sm.credits_text || "暂无数据");
    const atExp = (acc.at_meta && acc.at_meta.exp_str) || "未知";
    const rtExp = (acc.rt_meta && acc.rt_meta.exp_str) || "未知";
    const ed = getCreditExpiryDetail(sm);
    let creditExpLine = "待同步（运行一次查资产或签到后显示）";
    if (ed.has_data) {
      if (ed.nearest_points > 0) {
        const parts = [
          (ed.nearest_full_date || ed.nearest_date) + " " + (ed.nearest_tag || "到期") + " " + formatNumber(ed.nearest_points) + " 分" + (ed.nearest_when ? "（" + ed.nearest_when + "）" : ""),
        ];
        if (ed.soon_points > ed.nearest_points) {
          parts.push((ed.soon_days || 7) + "天内共到期 " + formatNumber(ed.soon_points) + " 分");
        }
        if (ed.monthly_points > 0 && !(ed.nearest_tag === "月包清零" && ed.monthly_full_date === ed.nearest_full_date)) {
          parts.push(ed.monthly_date + " 月包清零 " + formatNumber(ed.monthly_points) + " 分");
        }
        creditExpLine = parts.join("｜");
      } else {
        creditExpLine = ed.fallback_text || ed.raw || "暂无近期到期批次";
      }
    }
    const cs = resolveAccountCheckinStatus(acc);
    const checkinLine = cs.label + (cs.short_time ? ("（" + cs.short_time + "）") : "") +
      (cs.reason ? (" · 原因：" + cs.reason) : (cs.summary ? (" · " + cs.summary) : ""));
    const lines = [
      acc.edition === "intl" ? "WorkBuddy 国际版账号脱敏摘要" : "WorkBuddy 账号脱敏摘要",
      "账号：" + (acc.edition === "intl" ? ((acc.display_name || acc.masked_uid) + "（" + acc.masked_uid + "）") : ((acc.masked_phone || "未知") + (acc.remark ? "（" + acc.remark + "）" : ""))),
      "凭据：" + (acc.health_label || "未知") + "（" + (acc.enabled ? "已启用" : "已暂停") + "）",
      "签到：" + checkinLine,
      acc.edition === "intl"
        ? ("资产：" + credits +
            "｜连登 " + (sm.checkin_streak != null && sm.checkin_streak !== "?" ? sm.checkin_streak + " 天" : "--") +
            "｜活跃 " + (sm.report_ok === true ? "已上报" : (sm.report_ok === false ? "异常" : "--")))
        : ("资产：" + credits +
            "｜等级 " + (sm.level && sm.level !== "?" ? "Lv." + sm.level : "待查") +
            "｜连签 " + (sm.checkin_streak != null && sm.checkin_streak !== "?" ? sm.checkin_streak + " 天" : "--") +
            "｜活跃 " + (sm.active_streak != null && sm.active_streak !== "?" ? sm.active_streak + " 天" : "--")),
      "积分到期：" + creditExpLine,
      "访问到期：" + atExp + "｜刷新到期：" + rtExp,
      "最近记录：" + (acc.last_message || "待执行") + (acc.last_run_at ? "（" + acc.last_run_at + "）" : ""),
    ];
    return lines.join("\n");
  }

  function getExportScopeCounts() {
    const accounts = getEditionAccounts(state.accountEdition);
    const selSet = getSelectedSetForEdition(state.accountEdition);
    const selectedValid = accounts.filter((a) => selSet.has(String(a.id))).length;
    return {
      all: accounts.length,
      selected: selectedValid,
      enabled: accounts.filter((a) => a.enabled).length,
      healthy: accounts.filter((a) => a.health === "healthy").length,
    };
  }

  function buildIntlExportSample(fmt) {
    const uid = "intl_user****89";
    const name = "国际主力号";
    const at = "eyJ...国际访问令牌...";
    const rt = "eyJ...国际长效刷新令牌...";
    if (fmt === "intl_lines") {
      return name + "|" + at + "|" + uid + "|" + rt;
    }
    if (fmt === "intl_env") {
      return 'WORKBUDDY_INTL_TOKENS="' + name + "|" + at + "|" + uid + "|" + rt + '&备用号|..."';
    }
    if (fmt === "json") {
      return JSON.stringify(
        {
          format: "workbuddy-checkin-panel-intl",
          edition: "intl",
          accounts: [{ uid: uid, nickname: "GoogleUser", remark: name, access_token: at, refresh_token: rt, enabled: true }],
        },
        null,
        2
      );
    }
    if (fmt === "agent2api") {
      return JSON.stringify(
        {
          version: 2,
          exportedAt: 1797512847000,
          accounts: [
            {
              id: "user-" + uid,
              provider: "workbuddy-intl",
              edition: "intl",
              uid: uid,
              name: name,
              nickname: "GoogleUser",
              accessToken: at,
              refreshToken: rt,
              enabled: true,
            },
          ],
        },
        null,
        2
      );
    }
    if (fmt === "magpie") {
      return JSON.stringify(
        [
          {
            type: "oauth",
            access: at,
            refresh: rt,
            expires: 1800441314000,
            refreshExpiresAt: 1831977314000,
            domain: "www.workbuddy.ai",
            tokenType: "Bearer",
            accountId: name,
            nickname: "GoogleUser",
            uid: uid,
          },
        ],
        null,
        2
      );
    }
    if (fmt === "intl_vault") {
      const obj = {};
      obj[uid] = { access_token: at, refresh_token: rt, uid: uid, name: name, remark: name, enabled: true };
      return JSON.stringify(obj, null, 2);
    }
    if (fmt === "csv") {
      return "uid,nickname,remark,access_token,refresh_token,enabled,health,at_exp,rt_exp\n"
        + [uid, "GoogleUser", name, at, rt, "true", "正常", "2027-01-10 12:00", "2027-12-15 12:00"].join(",");
    }
    if (fmt === "yaml") {
      return 'edition: "intl"\naccounts:\n  - uid: "' + uid + '"\n    remark: "' + name + '"\n    access_token: "' + at + '"\n    refresh_token: "' + rt + '"\n    enabled: true';
    }
    return "";
  }

  function buildExportSample(fmt, rtOnly, includeRemark) {
    const p = "138****11";
    const at = rtOnly ? "" : "eyJ...访问令牌...";
    const rt = "eyJ...刷新令牌...";
    const rm = includeRemark ? "主力满级号" : "";
    if (fmt === "lines") {
      if (rtOnly) return p + ":" + rt;
      return rm ? (p + ":" + at + ":" + rt + ":" + rm) : (p + ":" + at + ":" + rt);
    }
    if (fmt === "env") {
      const one = rtOnly ? (p + ":" + rt) : (p + ":" + at + ":" + rt);
      return 'WORKBUDDY_REFRESH_TOKEN="' + one + "@188****22:...\"";
    }
    if (fmt === "json") {
      return JSON.stringify(
        {
          format: "workbuddy-checkin-panel",
          accounts: [{ phone: p, access_token: at, refresh_token: rt, remark: rm, enabled: true }],
        },
        null,
        2
      );
    }
    if (fmt === "agent2api") {
      return JSON.stringify(
        {
          version: 2,
          exportedAt: 1797512847000,
          accounts: [
            {
              id: "user-uid_示例",
              provider: "workbuddy",
              edition: "cn",
              uid: "uid_示例",
              name: rm || p,
              nickname: p,
              accessToken: at,
              refreshToken: rt,
              enabled: true,
            },
          ],
        },
        null,
        2
      );
    }
    if (fmt === "magpie") {
      return JSON.stringify(
        [
          {
            type: "oauth",
            access: at,
            refresh: rt,
            expires: 1800441314000,
            refreshExpiresAt: 1800614114000,
            domain: "copilot.tencent.com",
            tokenType: "Bearer",
            accountId: rm || p,
            nickname: rm || p,
            uid: "uid_示例",
          },
        ],
        null,
        2
      );
    }
    if (fmt === "vault") {
      const obj = {};
      obj[p] = { access_token: at, refresh_token: rt, remark: rm, enabled: true };
      return JSON.stringify(obj, null, 2);
    }
    if (fmt === "csv") {
      return "phone,access_token,refresh_token,remark,enabled,health,at_exp,rt_exp\n"
        + [p, at, rt, rm, "true", "正常", "2026-12-30 12:00", "2027-01-05 12:00"].join(",");
    }
    if (fmt === "tsv") {
      return "phone\taccess_token\trefresh_token\tremark\tenabled\n"
        + [p, at, rt, rm, "true"].join("\t");
    }
    if (fmt === "dash4") {
      const cols = [p, at, rt];
      if (rm) cols.push(rm);
      return cols.join("----");
    }
    if (fmt === "pipe") {
      const cols = [p, at, rt];
      if (rm) cols.push(rm);
      return cols.join("|");
    }
    if (fmt === "yaml") {
      return "accounts:\n  - phone: \"" + p + "\"\n    access_token: \"" + at + "\"\n    refresh_token: \"" + rt + "\"\n    remark: \"" + rm + "\"\n    enabled: true";
    }
    return "";
  }

  function getActiveExportFormatDefs(ed) {
    if (ed === "intl") return INTL_EXPORT_FORMAT_DEFS;
    if (isGenericPlatform(ed)) {
      const list = state.platformExportFormats[ed] || [];
      return list.map((f) => ({
        id: f.id,
        name: f.label,
        ext: "." + String(f.ext || "txt").replace(/^\./, ""),
        desc: f.desc || "",
      }));
    }
    return EXPORT_FORMAT_DEFS;
  }

  function evaluateNotifyChannelStatus(chDef, fieldsMap) {
    const allKeys = chDef.allKeys || (chDef.fields || []).map((f) => f.key);
    const reqKeys = chDef.requiredKeys || [];
    const reqDone = reqKeys.filter((k) => fieldsMap[k] && fieldsMap[k].configured).length;
    const anyDone = allKeys.some((k) => fieldsMap[k] && fieldsMap[k].configured);
    if (reqKeys.length > 0 && reqDone === reqKeys.length) {
      return { state: "configured", label: "已配置", badgeCls: "badge-ok", cardCls: " is-configured" };
    }
    if (anyDone) {
      return { state: "partial", label: "待补全", badgeCls: "badge-warn", cardCls: " is-partial" };
    }
    return {
      state: "empty",
      label: chDef.featured ? "待配置" : "未配置",
      badgeCls: "badge-muted",
      cardCls: "",
    };
  }

  function classifyLogLine(line) {
    if (/❌|失败|凭据失效|HTTP\s*401|HTTP\s*403|异常|revoked|not active/i.test(line)) return "is-err";
    if (/⚠️|警告|未完成|即将到期|跳过/.test(line)) return "is-warn";
    if (/✅|全部完成|已续期|已自动续期|成功/.test(line)) return "is-ok";
    if (/📊|👤|💰|🌱|══|╭─/.test(line)) return "is-head";
    return "";
  }

  function highlightLogText(text, kwLower) {
    const raw = String(text == null ? "" : text);
    if (!kwLower) return escapeHtml(raw);
    const lower = raw.toLowerCase();
    const len = kwLower.length;
    let out = "";
    let pos = 0;
    let hits = 0;
    const maxMarksPerLine = 64;
    while (pos < raw.length) {
      if (hits >= maxMarksPerLine) {
        out += escapeHtml(raw.slice(pos));
        break;
      }
      const idx = lower.indexOf(kwLower, pos);
      if (idx === -1) {
        out += escapeHtml(raw.slice(pos));
        break;
      }
      if (idx > pos) {
        out += escapeHtml(raw.slice(pos, idx));
      }
      out += '<mark class="log-hl">' + escapeHtml(raw.slice(idx, idx + len)) + "</mark>";
      pos = idx + len;
      hits += 1;
    }
    return out;
  }

  function formatRunMetaCompact(run) {
    const startRaw = String((run && run.started_at) || "").trim();
    const endRaw = String((run && run.finished_at) || "").trim();
    let spanText = startRaw || "-";
    if (startRaw && endRaw) {
      if (startRaw.length >= 19 && endRaw.length >= 19 && startRaw.slice(0, 10) === endRaw.slice(0, 10)) {
        // 同日省略年份与重复日期，确保 1280px 桌面终端头完整显示不截断
        spanText = startRaw.slice(5, 19) + "–" + endRaw.slice(11, 19);
      } else if (startRaw.length >= 16 && endRaw.length >= 16) {
        spanText = startRaw.slice(5, 16) + "–" + endRaw.slice(5, 16);
      } else {
        spanText = startRaw + "–" + endRaw;
      }
    } else if (startRaw.length >= 19) {
      spanText = startRaw.slice(5, 19);
    }
    const compact =
      spanText +
      " · 耗时 " + formatDuration(run && run.duration_sec) +
      " · 成功 " + ((run && run.ok_accounts) || 0) + "/" + ((run && run.total_accounts) || 0);
    const full =
      "开始：" + (startRaw || "-") +
      " ｜ 结束：" + (endRaw || "-") +
      " ｜ 耗时：" + formatDuration(run && run.duration_sec) +
      " ｜ 成功：" + ((run && run.ok_accounts) || 0) + "/" + ((run && run.total_accounts) || 0);
    return { compact, full };
  }

  function validateTaskOptions() {
    const mpGap = Number($("opt-mp-gap").value);
    const actionGap = Number($("opt-action-gap").value);
    const makeupMax = Number($("opt-makeup-max").value);
    const timeoutMin = Number($("opt-timeout").value);
    const keepRuns = Number($("opt-keep-runs").value);

    if (!Number.isInteger(mpGap) || mpGap < 5 || mpGap > 180) {
      return { ok: false, message: "小程序对话间隔必须为 5 至 180 之间的整数秒" };
    }
    if (!Number.isFinite(actionGap) || actionGap < 1.0 || actionGap > 10.0) {
      return { ok: false, message: "写动作间隔必须在 1.0 至 10.0 秒之间" };
    }
    if (!Number.isInteger(makeupMax) || makeupMax < 0 || makeupMax > 31) {
      return { ok: false, message: "单次最多消耗补签卡必须为 0 至 31 之间的整数" };
    }
    if (!Number.isInteger(timeoutMin) || timeoutMin < 5 || timeoutMin > 180) {
      return { ok: false, message: "单次任务超时上限必须为 5 至 180 之间的整数分钟" };
    }
    if (!Number.isInteger(keepRuns) || keepRuns < 10 || keepRuns > 1000) {
      return { ok: false, message: "历史运行日志保留条数必须为 10 至 1000 之间的整数" };
    }
    return {
      ok: true,
      payload: {
        cn_proxy: ($("opt-cn-proxy") && $("opt-cn-proxy").value.trim()) || "",
        clear_cn_proxy: Boolean($("opt-clear-cn-proxy") && $("opt-clear-cn-proxy").checked),
        tasks: $("opt-tasks").value.trim(),
        skip_tasks: $("opt-skip-tasks").value.trim(),
        mp_gap: mpGap,
        action_gap: Math.round(actionGap * 10) / 10,
        makeup_max_per_run: makeupMax,
        run_timeout_minutes: timeoutMin,
        keep_runs: keepRuns,
        activity_chat_fallback: $("opt-activity-fallback").checked,
        activity_force_chat: $("opt-activity-force").checked,
        no_desktop: $("opt-no-desktop").checked,
        skip_campaign_app: Boolean($("opt-skip-campaign-app") && $("opt-skip-campaign-app").checked),
        skip_campaign: Boolean($("opt-skip-campaign") && $("opt-skip-campaign").checked),
      },
    };
  }

  Hub.utils = {
    $, escapeHtml, showToast, withBusyButton, copyTextSafe, formatDuration,
    formatCountdown, normalizeCnPhone, formatNumber, getBeijingDateParts, applyTheme, toggleTheme,
    initTheme, isPrivacyOn, maskPrivacyText, maskPrivacyTarget, maskPrivacyAccountSlot, getFocusableIn,
    setModalBusy, api, apiDownload, normalizeGenericAccount, getEditionAccounts, getSelectedSetForEdition,
    getAccountApiBase, renderEditionBadge, getBeijingDateKey, normalizeDailyTrend, formatTrendDayDetail, formatDiskUsage,
    isFocusInsidePlatformOptionsDrawer, formatShortTimeHm, formatCheckinShortTime, isCheckinHardFailedState, isCheckinAbnormalState,
    getCheckinStatusTone, resolveAccountCheckinStatus, countRetryableAccounts, summarizeCheckinStatuses, normalizeActiveRunState, findRunningRunForAccount, formatRemoteIsoDate, getCreditExpiryDetail, buildCreditExpiryTooltip, getAccountSortName,
    getAccountCreditsNum, parseGenericExpiryDays, getAccountMinDaysLeft, sortAccounts, buildMaskedAccountSummary, getExportScopeCounts,
    buildIntlExportSample, buildExportSample, getActiveExportFormatDefs, evaluateNotifyChannelStatus, classifyLogLine, highlightLogText,
    formatRunMetaCompact, validateTaskOptions,
  };
})(window);
