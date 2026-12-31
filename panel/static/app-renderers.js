/* 多平台自动签到总控台 · 纯视图与面板表单渲染模块（零外部依赖） */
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
  const {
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
  } = Hub.utils;

  // 签到结果状态框专用矢量图标（零表情符号、高对比度）
  const CSB_ICONS = {
    ok: '<svg class="csb-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
    fail: '<svg class="csb-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>',
    warn: '<svg class="csb-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.1" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>',
    idle: '<svg class="csb-ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
  };

  function renderCredHealthBadge(acc) {
    const h = String((acc && acc.health) || "healthy");
    const badgeCls = HEALTH_BADGE[h] || "badge-muted";
    const textMap = {
      healthy: "凭据正常",
      expiring: "即将到期",
      expired: "凭据失效",
      paused: "已暂停",
    };
    const tipMap = {
      healthy: "凭据状态：正常（仅表示登录令牌有效，今日签到结果请见下方状态框）",
      expiring: "凭据状态：登录令牌即将到期，建议提前续期避免签到中断",
      expired: "凭据状态：登录凭据已失效，请重新登录或授权覆盖",
      paused: "账号状态：已暂停自动签到，启用后将恢复调度",
    };
    const lbl = textMap[h] || (acc && acc.health_label) || "凭据正常";
    const tip = tipMap[h] || ("凭据状态：" + lbl);
    return '<span class="badge ' + badgeCls + '" title="' + escapeHtml(tip) + '"><span class="badge-dot"></span>' + escapeHtml(lbl) + "</span>";
  }

  function renderAccountRunningPill(acc, edition) {
    const runningTask = findRunningRunForAccount(acc, edition, state.activeRuns);
    if (!runningTask || !runningTask.run_id) return "";
    const rid = runningTask.run_id;
    const stopping = Boolean(runningTask.stopping);
    const label = (stopping ? "中止中 #" : "运行中 #") + rid;
    const tip = stopping
      ? ("任务 #" + rid + " 正在中止，点击查看实时日志")
      : ("任务 #" + rid + " 正在并发运行，点击直达实时日志");
    return (
      '<button type="button" class="card-running-pill' + (stopping ? " is-stopping" : "") + '" data-open-run="' + escapeHtml(rid) + '" title="' + escapeHtml(tip) + '">' +
      '  <span class="card-running-dot" aria-hidden="true"></span>' +
      "  <span>" + escapeHtml(label) + "</span>" +
      "</button>"
    );
  }

  function renderActiveRunChipsHtml(runs, opts) {
    const cfg = opts || {};
    const list = Array.isArray(runs) ? runs : [];
    const clickAttr = cfg.mode === "logs" ? "data-select-run" : "data-open-run";
    const activeViewId = Number(cfg.selectedRunId || 0);
    return list.map((r) => {
      const rid = Number(r.run_id);
      const ed = String(r.edition || "cn");
      const platShort = EDITION_LABEL[ed] || ed;
      const modeLbl = MODE_LABEL[r.mode] || r.mode || "签到";
      const rawTarget = r.target_masked || modeLbl;
      const shownTarget = maskPrivacyTarget(rawTarget);
      const stopping = Boolean(r.stopping);
      const isViewing = activeViewId > 0 && activeViewId === rid;
      const mainTitle =
        "任务 #" + rid + "（" + platShort + " · " + modeLbl + " · " + shownTarget + "）" +
        (stopping ? "正在中止" : "运行中，点击查看实时日志");
      const stopTitle = stopping ? ("任务 #" + rid + " 正在中止") : ("单独中止任务 #" + rid);
      return (
        '<div class="active-run-chip' + (isViewing ? " is-viewing" : "") + (stopping ? " is-stopping" : "") + '" data-active-chip-run="' + escapeHtml(rid) + '">' +
        '  <button type="button" class="active-run-chip-main" ' + clickAttr + '="' + escapeHtml(rid) + '" title="' + escapeHtml(mainTitle) + '">' +
        '    <span class="chip-pulse-dot" aria-hidden="true"></span>' +
        '    <span class="chip-run-id">#' + escapeHtml(rid) + "</span>" +
        '    <span class="chip-run-plat">' + escapeHtml(platShort) + "</span>" +
        '    <span class="chip-run-sep" aria-hidden="true">·</span>' +
        '    <span class="chip-run-target">' + escapeHtml(shownTarget) + "</span>" +
        "  </button>" +
        '  <button type="button" class="active-run-chip-stop" data-stop-run-id="' + escapeHtml(rid) + '" title="' + escapeHtml(stopTitle) + '" aria-label="' + escapeHtml(stopTitle) + '"' + (stopping ? " disabled" : "") + ">" + (stopping ? "…" : "×") + "</button>" +
        "</div>"
      );
    }).join("");
  }

  function renderLogsActiveRunsStrip() {
    const strip = $("logs-active-runs-strip");
    if (!strip) return;
    const runs = Array.isArray(state.activeRuns) ? state.activeRuns : [];
    if (!runs.length) {
      strip.classList.add("hidden");
      strip.innerHTML = "";
      return;
    }
    const allStopping = runs.every((r) => Boolean(r.stopping));
    const stopAllBtn = runs.length > 1
      ? ('<button type="button" class="btn btn-xs btn-danger-ghost logs-strip-stop-all" data-stop-all-runs="1" title="中止全部并发运行中的任务"' + (allStopping ? " disabled" : "") + ">" + (allStopping ? "全部中止中..." : "全部中止") + "</button>")
      : "";
    strip.innerHTML =
      '<div class="logs-strip-lead">' +
      '  <span class="pulse-dot" aria-hidden="true"></span>' +
      '  <span class="logs-strip-title">并发运行中（' + runs.length + "）</span>" +
      "</div>" +
      '<div class="active-runs-chips is-compact">' +
      renderActiveRunChipsHtml(runs, { mode: "logs", selectedRunId: state.selectedRunId }) +
      "</div>" +
      stopAllBtn;
    strip.classList.remove("hidden");
  }

  function renderOverviewCheckinSummary(accounts, edition) {
    const bar = $("overview-checkin-summary");
    const ed = String(edition || state.overviewEdition || "cn");
    const sum = summarizeCheckinStatuses(accounts);
    const retryableCount = countRetryableAccounts(accounts);
    const failFilterBtn = document.querySelector('#overview-account-filters [data-ov-filter="checkin_failed"]');
    if (failFilterBtn) {
      failFilterBtn.innerHTML = sum.fail > 0
        ? ('签到失败 <span class="seg-cnt is-fail-cnt">' + sum.fail + "</span>")
        : "签到失败";
    }
    if (!bar) return;
    if (!sum.total) {
      bar.classList.add("hidden");
      bar.innerHTML = "";
      return;
    }
    const isFailFilterActive = state.overviewAccountFilter === "checkin_failed";
    const failPart = sum.fail > 0
      ? (
        '<button type="button" class="csum-item is-fail is-clickable' + (isFailFilterActive ? " is-active" : "") + '" data-ov-quick-filter="checkin_failed" title="点击一键筛选当前平台签到失败/异常账号">' +
        '  <span class="csum-dot" aria-hidden="true"></span><span>失败/异常 <strong>' + sum.fail + "</strong></span>" +
        "</button>"
      )
      : (
        '<span class="csum-item is-muted" title="当前平台今日无签到失败或异常账号">' +
        '  <span class="csum-dot" aria-hidden="true"></span><span>失败/异常 <strong>0</strong></span>' +
        "</span>"
      );
    const retryBtnHtml = retryableCount > 0
      ? ('<button type="button" class="csum-retry-btn" data-ov-retry-unsuccessful="' + escapeHtml(ed) + '" title="跳过今日已签到与凭据失效账号，仅补签失败或尚未签到的账号">一键补签 (' + retryableCount + ")</button>")
      : "";
    bar.innerHTML =
      '<span class="csum-item is-ok" title="北京时间今日已完成签到"><span class="csum-dot" aria-hidden="true"></span><span>今日已签 <strong>' + sum.ok + "</strong></span></span>" +
      failPart +
      '<span class="csum-item is-idle" title="今日尚未执行签到"><span class="csum-dot" aria-hidden="true"></span><span>待签 <strong>' + sum.idle + "</strong></span></span>" +
      retryBtnHtml;
    bar.classList.remove("hidden");
  }

  function renderCheckinStatusBox(acc, edition) {
    const ed = String(edition || (acc && acc.edition) || "cn");
    const cs = resolveAccountCheckinStatus(acc);
    const tone = getCheckinStatusTone(cs);
    const toneCls = tone === "ok" ? "csb-ok" : (tone === "fail" ? "csb-fail" : (tone === "warn" ? "csb-warn" : "csb-idle"));
    const iconHtml = CSB_ICONS[tone] || CSB_ICONS.idle;
    const logBtnTitle = cs.run_id > 0
      ? ("查看任务 #" + cs.run_id + " 执行日志详情")
      : "跳转执行日志页查看该平台最近流水";
    const logBtnHtml =
      '<button type="button" class="csb-log-btn" data-open-run-log="' + escapeHtml(cs.run_id) + '" data-log-edition="' + escapeHtml(ed) + '" title="' + escapeHtml(logBtnTitle) + '">看日志 ↗</button>';
    const opNoteHtml = cs.last_op_note
      ? ('<div class="csb-note" title="' + escapeHtml(cs.last_op_note) + '">' + escapeHtml(cs.last_op_note) + "</div>")
      : "";

    if (tone === "ok") {
      const okSummary = cs.summary || "任务全部完成";
      return (
        '<div class="checkin-status-box ' + toneCls + '" data-checkin-state="' + escapeHtml(cs.state) + '">' +
        '  <div class="csb-head">' +
        '    <div class="csb-head-left">' + iconHtml + '<span class="csb-title">' + escapeHtml(cs.label || "今日已签到") + "</span></div>" +
        (cs.short_time ? ('    <div class="csb-head-right"><span class="csb-time" title="' + escapeHtml(cs.time || cs.short_time) + '">' + escapeHtml(cs.short_time) + "</span></div>") : "") +
        "  </div>" +
        '  <div class="csb-body csb-summary" title="' + escapeHtml(okSummary) + '">' + escapeHtml(okSummary) + "</div>" +
        opNoteHtml +
        "</div>"
      );
    }

    if (tone === "fail") {
      const rawReason = cs.reason || cs.summary || "执行过程中未成功完成，请点击右上角「看日志」定位具体报错";
      const hasPrefix = /^(失败原因|失效原因|中止原因|原因)[：:]/.test(rawReason);
      const prefix = cs.state === "auth_failed" ? "失效原因：" : (cs.state === "cancelled" ? "中止原因：" : "失败原因：");
      const fullReasonText = (hasPrefix ? "" : prefix) + rawReason;
      return (
        '<div class="checkin-status-box ' + toneCls + '" data-checkin-state="' + escapeHtml(cs.state) + '">' +
        '  <div class="csb-head">' +
        '    <div class="csb-head-left">' + iconHtml + '<span class="csb-title">' + escapeHtml(cs.label) + "</span></div>" +
        '    <div class="csb-head-right">' +
        (cs.short_time ? ('<span class="csb-time" title="' + escapeHtml(cs.time || cs.short_time) + '">' + escapeHtml(cs.short_time) + "</span>") : "") +
        logBtnHtml +
        "    </div>" +
        "  </div>" +
        '  <div class="csb-body csb-reason" title="' + escapeHtml(fullReasonText) + '">' +
        (hasPrefix ? "" : ('<span class="csb-reason-k">' + escapeHtml(prefix) + "</span>")) +
        "<span>" + escapeHtml(rawReason) + "</span>" +
        "  </div>" +
        opNoteHtml +
        "</div>"
      );
    }

    if (tone === "warn") {
      const rawReason = cs.reason || cs.summary || "暂未完成自动签到，请点击「看日志」查看详情";
      const hasPrefix = /^(原因说明|失败原因|提示|说明|原因)[：:]/.test(rawReason);
      const prefix = "原因说明：";
      const fullReasonText = (hasPrefix ? "" : prefix) + rawReason;
      const manualLinkHtml = acc && acc.needs_manual_action && acc.manual_action_url
        ? ('<div class="csb-manual-row"><a class="btn btn-xs btn-primary" href="' + escapeHtml(acc.manual_action_url) + '" target="_blank" rel="noopener noreferrer">前往官网领取 ↗</a></div>')
        : "";
      return (
        '<div class="checkin-status-box ' + toneCls + '" data-checkin-state="' + escapeHtml(cs.state) + '">' +
        '  <div class="csb-head">' +
        '    <div class="csb-head-left">' + iconHtml + '<span class="csb-title">' + escapeHtml(cs.label) + "</span></div>" +
        '    <div class="csb-head-right">' +
        (cs.short_time ? ('<span class="csb-time" title="' + escapeHtml(cs.time || cs.short_time) + '">' + escapeHtml(cs.short_time) + "</span>") : "") +
        logBtnHtml +
        "    </div>" +
        "  </div>" +
        '  <div class="csb-body csb-reason" title="' + escapeHtml(fullReasonText) + '">' +
        (hasPrefix ? "" : ('<span class="csb-reason-k">' + escapeHtml(prefix) + "</span>")) +
        "<span>" + escapeHtml(rawReason) + "</span>" +
        "  </div>" +
        manualLinkHtml +
        opNoteHtml +
        "</div>"
      );
    }

    // 中性待签到 / 尚未签到态（not_today / never）
    const idleTitle = cs.state === "never" && (!cs.label || cs.label === "尚未签到")
      ? "尚未执行签到"
      : (cs.label || "今日待签到");
    const idleTimeText = cs.short_time
      ? (cs.short_time.indexOf("上次") === 0 ? cs.short_time : ("上次 " + cs.short_time))
      : "";
    const defaultIdleBody = cs.state === "never"
      ? "点击下方签到按钮立即执行"
      : (cs.short_time ? ("今日尚未执行签到 · 上次成功（" + cs.short_time + "）") : "今日尚未执行签到，点击下方签到按钮立即执行");
    const idleBody = cs.summary || defaultIdleBody;
    const prevFailHtml = cs.reason
      ? (
        '<div class="csb-prev-fail" title="' + escapeHtml("上次失败原因：" + cs.reason) + '">' +
        '  <div class="csb-prev-fail-text"><span class="csb-reason-k">上次失败原因：</span><span>' + escapeHtml(cs.reason) + "</span></div>" +
        logBtnHtml +
        "</div>"
      )
      : "";

    return (
      '<div class="checkin-status-box ' + toneCls + '" data-checkin-state="' + escapeHtml(cs.state) + '">' +
      '  <div class="csb-head">' +
      '    <div class="csb-head-left">' + iconHtml + '<span class="csb-title">' + escapeHtml(idleTitle) + "</span></div>" +
      (idleTimeText ? ('    <div class="csb-head-right"><span class="csb-time" title="' + escapeHtml(cs.time || idleTimeText) + '">' + escapeHtml(idleTimeText) + "</span></div>") : "") +
      "  </div>" +
      '  <div class="csb-body csb-summary" title="' + escapeHtml(idleBody) + '">' + escapeHtml(idleBody) + "</div>" +
      prevFailHtml +
      opNoteHtml +
      "</div>"
    );
  }

  function renderManageCheckinStatusInline(acc, edition) {
    const ed = String(edition || (acc && acc.edition) || "cn");
    const cs = resolveAccountCheckinStatus(acc);
    const tone = getCheckinStatusTone(cs);
    const badgeCls = tone === "ok" ? "is-ok" : (tone === "fail" ? "is-fail" : (tone === "warn" ? "is-warn" : "is-idle"));
    const titleLabel = cs.state === "never" && (!cs.label || cs.label === "尚未签到") ? "尚未签到" : cs.label;
    let detailText = "";
    if (tone === "fail") {
      const r = cs.reason || cs.summary || "执行未成功，请查看日志";
      detailText = /^(失败原因|失效原因|中止原因|原因)[：:]/.test(r) ? r : ("失败原因：" + r);
    } else if (tone === "warn") {
      detailText = cs.reason || cs.summary || "待进一步处理";
    } else {
      detailText = cs.reason ? ("上次失败原因：" + cs.reason) : (cs.summary || "等待执行签到");
    }
    const showLogBtn = tone === "fail" || tone === "warn" || Boolean(cs.reason);
    const logBtnHtml = showLogBtn
      ? ('<button type="button" class="csb-log-btn cs-inline-log-btn" data-open-run-log="' + escapeHtml(cs.run_id) + '" data-log-edition="' + escapeHtml(ed) + '" title="' + escapeHtml(cs.run_id > 0 ? ("查看任务 #" + cs.run_id + " 日志") : "查看执行日志") + '">看日志 ↗</button>')
      : "";
    const timeHtml = cs.short_time
      ? ('<span class="cs-inline-time" title="' + escapeHtml(cs.time || cs.short_time) + '">' + escapeHtml(cs.short_time) + "</span>")
      : "";
    const noteHtml = cs.last_op_note
      ? ('<span class="cs-inline-note">· ' + escapeHtml(cs.last_op_note) + "</span>")
      : "";
    return (
      '<span class="cs-inline-wrap" title="' + escapeHtml(titleLabel + (detailText ? (" ｜ " + detailText) : "")) + '">' +
      '  <span class="cs-inline-badge ' + badgeCls + '">' + escapeHtml(titleLabel) + "</span>" +
      timeHtml +
      '  <span class="cs-inline-detail ' + badgeCls + '">' + escapeHtml(detailText) + "</span>" +
      noteHtml +
      logBtnHtml +
      "</span>"
    );
  }

  function renderDayTimeline(containerId, schedules) {
    const el = $(containerId);
    if (!el) return;
    const nowPct = (getBeijingDateParts().minuteOfDay / 1440) * 100;
    const nowAlignCls = nowPct <= 7 ? " align-left" : (nowPct >= 93 ? " align-right" : "");
    const rawItems = Array.isArray(schedules) ? schedules : [];

    // 过滤有效节点并按时间排序，采用三轨道贪心避让算法防密集叠压与边缘裁切
    const parsed = [];
    rawItems.forEach((s) => {
      const parts = String(s.time || "").split(":");
      if (parts.length !== 2) return;
      const hh = Number(parts[0]);
      const mm = Number(parts[1]);
      if (!Number.isInteger(hh) || !Number.isInteger(mm) || hh < 0 || hh > 23 || mm < 0 || mm > 59) return;
      const mins = hh * 60 + mm;
      const pct = Math.max(1.2, Math.min(98.8, (mins / 1440) * 100));
      parsed.push({ item: s, mins: mins, pct: pct });
    });
    parsed.sort((a, b) => a.mins - b.mins);

    const laneRight = [-999, -999, -999];
    let maxLaneUsed = 0;
    const tagHalfWidth = 6.2;
    const minGap = 1.4;

    const pinsHtml = parsed
      .map((entry) => {
        const s = entry.item;
        const pct = entry.pct;
        const alignCls = pct <= 9 ? " align-left" : (pct >= 91 ? " align-right" : "");
        const leftEdge = alignCls === " align-left" ? pct : (alignCls === " align-right" ? pct - tagHalfWidth * 2 : pct - tagHalfWidth);
        const rightEdge = alignCls === " align-left" ? pct + tagHalfWidth * 2 : (alignCls === " align-right" ? pct : pct + tagHalfWidth);

        let chosenLane = -1;
        for (let lane = 0; lane < laneRight.length; lane++) {
          if (leftEdge >= laneRight[lane] + minGap) {
            chosenLane = lane;
            break;
          }
        }
        if (chosenLane === -1) {
          // 极端密集时挑选最远（冲突最小）的轨道
          chosenLane = 0;
          for (let lane = 1; lane < laneRight.length; lane++) {
            if (laneRight[lane] < laneRight[chosenLane]) chosenLane = lane;
          }
        }
        laneRight[chosenLane] = Math.max(laneRight[chosenLane], rightEdge);
        if (chosenLane > maxLaneUsed) maxLaneUsed = chosenLane;

        const disCls = s.enabled === false ? " disabled" : "";
        const schedEd = String(s.edition || "cn").trim().toLowerCase();
        const intlCls = schedEd === "intl" ? " is-intl" : "";
        const lanePinCls = chosenLane === 1 ? " lane-1 is-staggered" : (chosenLane >= 2 ? " lane-2" : "");
        const laneTagCls = chosenLane === 1 ? " lane-1 is-staggered" : (chosenLane >= 2 ? " lane-2" : "");
        const edPrefix = "[" + (EDITION_LABEL[schedEd] || (schedEd === "intl" ? "国际版" : "国内版")) + "] ";
        const title = escapeHtml(edPrefix + (s.name || "定时") + " " + s.time + "（" + (MODE_LABEL[s.mode] || s.mode) + "）");
        return (
          '<div class="tl-pin' + disCls + intlCls + lanePinCls + '" style="left:' + pct.toFixed(2) + '%" title="' + title + '">' +
          '  <span class="tl-pin-tag' + alignCls + laneTagCls + '">' + escapeHtml(s.time) + "</span>" +
          "</div>"
        );
      })
      .join("");

    el.classList.remove("tl-lanes-1", "tl-lanes-2", "tl-lanes-3");
    el.classList.add("tl-lanes-" + (maxLaneUsed + 1));

    // 夜猫子窗口：00:00–08:00（0%..33.33%）与 23:00–24:00（95.83%..100%）
    el.innerHTML =
      '<div class="tl-rail">' +
      '  <div class="tl-night-band" style="left:0;width:33.33%" title="夜猫子窗口 00:00–08:00"></div>' +
      '  <div class="tl-night-band" style="left:95.83%;width:4.17%" title="夜猫子窗口 23:00–24:00"></div>' +
      '  <div class="tl-now-needle" style="left:' + nowPct.toFixed(2) + '%">' +
      '    <span class="tl-now-label' + nowAlignCls + '">此刻</span>' +
      "  </div>" +
      pinsHtml +
      "</div>" +
      '<div class="tl-ticks"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>24:00</span></div>';
  }

  // ---------------- 近 7 天签到执行趋势微柱图 ----------------

  function renderOverviewTrend(data) {
    const chart = $("overview-trend-chart");
    const chip = $("trend-summary-chip");
    const detailEl = $("trend-hover-detail");
    if (!chart) return;

    const items = normalizeDailyTrend(data && data.daily_trend, data && data.recent_runs);
    state.trendItems = items;
    const todayKey = getBeijingDateKey(0).date;
    const maxTotal = items.reduce((m, x) => Math.max(m, x.total), 0);
    const sumTotal = items.reduce((s, x) => s + x.total, 0);
    const sumOk = items.reduce((s, x) => s + x.success, 0);
    const okRate = sumTotal > 0 ? Math.round((sumOk / sumTotal) * 100) : 0;

    if (chip) {
      chip.textContent = sumTotal > 0 ? ("7 日 " + sumTotal + " 次 · 成功率 " + okRate + "%") : "7 日暂无记录";
    }
    if (detailEl) {
      detailEl.textContent = sumTotal > 0
        ? "按北京时间统计每日执行结果，悬停或点击柱条查看当日明细"
        : "近 7 天暂无已完成签到记录，触发运行后将在此呈现每日趋势";
    }

    chart.innerHTML = items
      .map((item, idx) => {
        const isToday = item.date === todayKey;
        const barH = maxTotal > 0 && item.total > 0 ? Math.max(18, Math.round((item.total / maxTotal) * 100)) : 0;
        let segsHtml = '<div class="trend-empty-bar"></div>';
        if (item.total > 0) {
          const makeSeg = (cnt, cls) => {
            if (!cnt) return "";
            const h = Math.max(6, Math.round((cnt / item.total) * barH));
            return '<span class="trend-seg ' + cls + '" style="height:' + h + '%"></span>';
          };
          segsHtml =
            makeSeg(item.success, "trend-seg-ok") +
            makeSeg(item.partial, "trend-seg-warn") +
            makeSeg(item.failed, "trend-seg-danger") +
            makeSeg(item.cancelled, "trend-seg-muted");
        }
        const tip = escapeHtml(formatTrendDayDetail(item));
        return (
          '<button type="button" class="trend-col' +
          (item.total > 0 ? " has-data" : "") +
          (isToday ? " is-today" : "") +
          '" data-trend-idx="' + idx + '" title="' + tip + '" aria-label="' + tip + '">' +
          '  <span class="trend-count">' + (item.total > 0 ? escapeHtml(item.total) : "·") + "</span>" +
          '  <div class="trend-bar-track">' + segsHtml + "</div>" +
          '  <span class="trend-date">' + escapeHtml(isToday ? "今日" : item.label) + "</span>" +
          "</button>"
        );
      })
      .join("");
  }

  // ---------------- 总览与账号渲染 ----------------

  function updatePlatformOptionsDirtyBadge(pid, opts) {
    const badgeEl = $("platform-options-badge");
    if (!badgeEl) return;
    const o = opts || (pid ? state.platformOptions[pid] : null) || {};
    const configuredFlags = [];
    if (o.proxy_configured) configuredFlags.push("已配代理");
    if (o.device_key_pem_configured) configuredFlags.push("已配设备密钥");
    if (o.machine_token_configured) configuredFlags.push("已配风控身份");
    const baseText = configuredFlags.length ? configuredFlags.join(" · ") : "默认配置";
    const isDirty = Boolean(state.platformOptionsDirty && pid && state.platformOptionsDirtyPid === pid);
    badgeEl.textContent = isDirty ? (baseText + " · 有未保存修改") : baseText;
    badgeEl.classList.toggle("is-dirty", isDirty);
  }

  function renderPlatformOptionsDrawer(pid, opts, options) {
    const drawer = $("platform-options-card");
    const fieldsEl = $("platform-options-fields");
    const titleEl = $("platform-options-title");
    if (!drawer || !fieldsEl) return;
    const force = Boolean(options && options.force);
    if (!isGenericPlatform(pid)) {
      drawer.classList.add("hidden");
      state.platformOptionsDirty = false;
      state.platformOptionsDirtyPid = "";
      state.platformOptionsRenderedPid = "";
      return;
    }
    drawer.classList.remove("hidden");
    const isSamePid = state.platformOptionsRenderedPid === pid;
    const isDirtyForPid = Boolean(state.platformOptionsDirty && state.platformOptionsDirtyPid === pid);
    // 非强制重建时，若焦点在抽屉输入元素内或存在未保存脏修改，绝不覆盖重建输入框
    if (!force && isSamePid && (isFocusInsidePlatformOptionsDrawer() || isDirtyForPid)) {
      updatePlatformOptionsDirtyBadge(pid, opts);
      return;
    }
    const meta = PLATFORM_UI_META[pid] || {};
    const o = opts || {};
    if (titleEl) titleEl.textContent = (meta.name || pid) + " · 运行与代理配置";
    if (force || !isSamePid) {
      state.platformOptionsDirty = false;
      state.platformOptionsDirtyPid = "";
    }
    updatePlatformOptionsDirtyBadge(pid, o);

    const rows = [];
    const addSecretInput = (key, label, placeholder, isTextarea) => {
      const cfgd = Boolean(o[key + "_configured"]);
      const prev = o[key + "_preview"] || "";
      const ctrl = isTextarea
        ? '<textarea rows="2" data-popt-key="' + key + '" placeholder="' + escapeHtml(cfgd ? ("已加密保存（" + prev + "），留空不修改") : placeholder) + '"></textarea>'
        : '<input type="password" autocomplete="off" data-popt-key="' + key + '" placeholder="' + escapeHtml(cfgd ? ("已保存：" + prev + "（留空保留）") : placeholder) + '">';
      rows.push(
        '<label class="field">' +
        "  <span>" + escapeHtml(label) + "</span>" +
        ctrl +
        (cfgd ? ('<label class="switch-inline"><input type="checkbox" data-popt-clear="' + key + '"><span>保存时清空已存值</span></label>') : "") +
        "</label>"
      );
    };
    const addTextInput = (key, label, placeholder) => {
      rows.push(
        '<label class="field"><span>' + escapeHtml(label) + '</span>' +
        '<input type="text" data-popt-key="' + key + '" value="' + escapeHtml(o[key] || "") + '" placeholder="' + escapeHtml(placeholder) + '">' +
        "</label>"
      );
    };
    const addCheck = (key, label) => {
      rows.push(
        '<label class="switch-inline"><input type="checkbox" data-popt-bool="' + key + '"' + (o[key] ? " checked" : "") + "><span>" + escapeHtml(label) + "</span></label>"
      );
    };

    if (pid === "raccoon") {
      addSecretInput("proxy", "独立代理地址（海外机房必填中国大陆代理，防 403 地区拦截）", "例如：http://127.0.0.1:7890 或 socks5h://user:pass@host:port");
      addCheck("skip_onboarding", "跳过首次电脑/手机端登录奖励探测");
      addCheck("skip_tasks", "跳过任务中心检查");
      addCheck("skip_winter", "跳过 21 天打卡挑战与转盘抽奖");
      addCheck("active_chat", "若存在 7 日活跃任务则发送最小对话");
    } else if (pid === "qoder_cn" || pid === "qoder_global") {
      addSecretInput("proxy", "独立代理地址（可选）", "例如：http://127.0.0.1:7890 或 socks5h://...");
      addTextInput("umid_path", "UMID / runtime-info 组件路径（可选）", "留空自动探测或按需提取");
      addSecretInput("machine_token", "Cosy-MachineToken（可选）", "留空走本机组件");
      addSecretInput("machine_code", "Cosy-MachineCode（可选）", "留空走本机组件");
      addTextInput("machine_type", "Cosy-MachineType（可选）", "例如：macos / windows / linux");
      addCheck("umid_no_install", "禁止自动从官方包提取 UMID 组件");
      addCheck("window_retry", "10:00–11:00 窗口未下发时自动重试");
    } else if (pid === "minimax") {
      rows.push(
        '<label class="field"><span>默认站点（新授权/未标站点账号）</span>' +
        '<select data-popt-key="default_site">' +
        '<option value="cn"' + ((o.default_site || "cn") !== "global" ? " selected" : "") + ">国内站（agent.minimax.cn）</option>" +
        '<option value="global"' + (o.default_site === "global" ? " selected" : "") + ">国际站（agent.minimax.io）</option>" +
        "</select></label>"
      );
      addSecretInput("proxy", "独立代理地址（可选）", "例如：http://127.0.0.1:7890");
      addTextInput("desktop_version", "桌面端模拟版本号", "默认 3.1.6");
    } else if (pid === "trae") {
      addTextInput("machine_id", "全局默认 machineId（账号未单独带时回落）", "从 trae_get_token.py --export-keys 获取");
      addTextInput("device_id", "全局默认登录设备号（16 位数字，可选）", "签到仍自动每轮更换临时设备号");
      addSecretInput("device_key_pem", "全局默认 ECDSA 私钥 PEM（可选）", "-----BEGIN EC PRIVATE KEY-----...", true);
      addSecretInput("device_pub_pem", "全局默认 ECDSA 公钥 PEM（可选）", "-----BEGIN PUBLIC KEY-----...", true);
      addCheck("verify_claim", "签到后用同设备号回查确认到账（推荐开启防假绿）");
      addCheck("jitter", "启动前随机错峰等待 0~20 秒");
      addCheck("circuit", "单号遇 9074 限流即熔断跳过其余账号");
    } else if (pid === "doubaowork") {
      addSecretInput("proxy", "独立代理地址（可选）", "例如：http://127.0.0.1:7890");
      addTextInput("device_id", "默认 device_id（Cookie 缺失时补充）", "可选");
      addTextInput("web_id", "默认 web_id（Cookie 缺失时补充）", "可选");
      addTextInput("fingerprint", "默认设备指纹 s_v_web_id（可选）", "可选");
      addCheck("send_agw_param", "启用 AgwCommonParam 通用参数");
      addCheck("skip_tasks", "仅执行每日签到，跳过探索任务中心");
    }
    rows.push(
      '<label class="field"><span>单次运行超时上限（分钟，3–120）</span>' +
      '<input type="number" min="3" max="120" data-popt-int="run_timeout_minutes" value="' + escapeHtml(o.run_timeout_minutes || 15) + '">' +
      "</label>"
    );
    fieldsEl.innerHTML = rows.join("");
    state.platformOptionsRenderedPid = pid;
  }

  function renderPlatformStrip(platforms) {
    const grid = $("overview-platform-strip");
    const sumEl = $("platform-strip-summary");
    if (!grid) return;
    const list = Array.isArray(platforms) && platforms.length ? platforms : ALL_PLATFORM_IDS.map((pid) => ({
      id: pid,
      name: (PLATFORM_UI_META[pid] && PLATFORM_UI_META[pid].name) || pid,
      short_name: (PLATFORM_UI_META[pid] && PLATFORM_UI_META[pid].shortName) || pid,
      domain: (PLATFORM_UI_META[pid] && PLATFORM_UI_META[pid].domain) || "",
      stats: { total_accounts: 0, healthy_accounts: 0, expired_accounts: 0, manual_action_accounts: 0 },
    }));
    let activePlatforms = 0;
    let totalAccs = 0;
    grid.innerHTML = list.map((p) => {
      const st = p.stats || {};
      const cnt = Number(st.total_accounts || 0);
      const exp = Number(st.expired_accounts || 0);
      const manual = Number(st.manual_action_accounts || 0);
      const cFail = Number(st.checkin_today_fail || 0);
      if (cnt > 0) activePlatforms += 1;
      totalAccs += cnt;
      let statusHtml = '<span class="plat-chip-status">待添加</span>';
      if (exp > 0) {
        statusHtml = '<span class="plat-chip-status is-danger">失效 ' + exp + "</span>";
      } else if (cFail > 0) {
        statusHtml = '<span class="plat-chip-status is-danger">签到异常 ' + cFail + "</span>";
      } else if (manual > 0) {
        statusHtml = '<span class="plat-chip-status is-warn">待人工 ' + manual + "</span>";
      } else if (cnt > 0) {
        statusHtml = '<span class="plat-chip-status is-ok">正常</span>';
      }
      const isActive = state.overviewEdition === p.id;
      return (
        '<button type="button" class="plat-chip-card' + (isActive ? " is-active" : "") + '" data-strip-platform="' + escapeHtml(p.id) + '" role="tab" aria-selected="' + (isActive ? "true" : "false") + '">' +
        '  <div class="plat-chip-top">' +
        '    <span class="plat-chip-name"><span class="plat-dot is-' + escapeHtml(p.id) + '"></span>' + escapeHtml(p.short_name || p.name) + "</span>" +
        '    <span class="plat-chip-cnt">' + cnt + "</span>" +
        "  </div>" +
        '  <div class="plat-chip-meta">' +
        '    <span class="plat-chip-domain">' + escapeHtml(p.domain || "") + "</span>" +
        statusHtml +
        "  </div>" +
        "</button>"
      );
    }).join("");
    if (sumEl) {
      sumEl.textContent = "已接入 " + activePlatforms + " / " + list.length + " 平台 · 共 " + totalAccs + " 账号";
    }
  }

  function renderMultiEnginesMatrix(engines) {
    const host = $("multi-engines-list");
    if (!host) return;
    const list = Array.isArray(engines) ? engines : [];
    if (!list.length) {
      host.innerHTML = '<div class="empty-box"><div>正在读取多平台引擎状态...</div></div>';
      return;
    }
    host.innerHTML = list.map((eng) => {
      const okTag = eng.exists
        ? '<span class="badge badge-ok">已就绪</span>'
        : '<span class="badge badge-danger">缺失文件</span>';
      return (
        '<div class="multi-engine-item" data-engine-group="' + escapeHtml(eng.id) + '">' +
        '  <div class="multi-engine-top">' +
        '    <span class="multi-engine-name">' + escapeHtml(eng.name) + "</span>" +
        okTag +
        "  </div>" +
        '  <div class="multi-engine-meta">' +
        "    <span>版本：" + escapeHtml(eng.version || "未知") + "</span>" +
        (eng.commit_sha ? ("<span>提交：" + escapeHtml(eng.commit_sha) + "</span>") : "") +
        "    <span>上游：" + escapeHtml(eng.upstream_repo || "") + "</span>" +
        (eng.synced_at ? ('<span class="multi-engine-sync">同步：' + escapeHtml(eng.synced_at) + "</span>") : "") +
        "  </div>" +
        '  <div class="multi-engine-msg hidden" data-engine-msg="' + escapeHtml(eng.id) + '"></div>' +
        '  <div class="multi-engine-actions">' +
        '    <span class="muted">脚本：' + escapeHtml((eng.files || []).join(" / ")) + "</span>" +
        '    <div class="btn-group">' +
        '      <button type="button" class="btn btn-xs btn-secondary" data-engine-check="' + escapeHtml(eng.id) + '">检查更新</button>' +
        '      <button type="button" class="btn btn-xs btn-primary" data-engine-update="' + escapeHtml(eng.id) + '">安全更新</button>' +
        "    </div>" +
        "  </div>" +
        "</div>"
      );
    }).join("");
  }

  function renderTopActiveBanner(active) {
    const norm = normalizeActiveRunState(active);
    state.activeRun = norm;
    state.activeRuns = norm.runs;

    const banner = $("active-run-banner");
    const textEl = $("active-run-text");
    const logBtn = $("btn-banner-log");
    const stopBtn = $("btn-banner-stop");
    const chipsBox = $("active-runs-chips");

    if (banner && norm.running && norm.runs.length > 0) {
      banner.classList.remove("hidden");
      const isMulti = norm.runs.length > 1;
      banner.classList.toggle("is-multi", isMulti);
      if (isMulti) {
        if (textEl) textEl.textContent = "并发运行中 " + norm.runs.length + " 项";
        const allStopping = norm.runs.every((r) => Boolean(r.stopping));
        if (stopBtn) {
          stopBtn.textContent = allStopping ? "全部中止中..." : "全部中止";
          stopBtn.disabled = allStopping;
          stopBtn.dataset.bannerStopAll = "1";
          delete stopBtn.dataset.bannerStopRunId;
        }
        if (logBtn) {
          const preferredId = norm.runs.some((r) => Number(r.run_id) === Number(state.selectedRunId))
            ? Number(state.selectedRunId)
            : norm.run_id;
          logBtn.onclick = () => {
            if (Hub.actions && typeof Hub.actions.openRunLog === "function") Hub.actions.openRunLog(preferredId, false);
          };
        }
        if (chipsBox) {
          chipsBox.innerHTML = renderActiveRunChipsHtml(norm.runs, {
            mode: "topbar",
            selectedRunId: state.tab === "logs" ? state.selectedRunId : 0,
          });
          chipsBox.classList.remove("hidden");
        }
      } else {
        const only = norm.runs[0];
        const edTag = only.edition && only.edition !== "cn"
          ? ((EDITION_LABEL[only.edition] || only.edition) + " · ")
          : "";
        if (textEl) {
          textEl.textContent =
            "任务 #" + only.run_id + "（" + edTag + (MODE_LABEL[only.mode] || only.mode) + "）" +
            (only.stopping ? "中止中" : "运行中");
        }
        if (stopBtn) {
          stopBtn.textContent = only.stopping ? "中止中..." : "中止";
          stopBtn.disabled = Boolean(only.stopping);
          delete stopBtn.dataset.bannerStopAll;
          stopBtn.dataset.bannerStopRunId = String(only.run_id);
        }
        if (logBtn) {
          logBtn.onclick = () => {
            if (Hub.actions && typeof Hub.actions.openRunLog === "function") Hub.actions.openRunLog(only.run_id, false);
          };
        }
        if (chipsBox) {
          chipsBox.classList.add("hidden");
          chipsBox.innerHTML = "";
        }
      }
    } else {
      if (banner) {
        banner.classList.add("hidden");
        banner.classList.remove("is-multi");
      }
      if (logBtn) logBtn.onclick = null;
      if (stopBtn) {
        stopBtn.textContent = "中止";
        stopBtn.disabled = false;
        delete stopBtn.dataset.bannerStopAll;
        delete stopBtn.dataset.bannerStopRunId;
      }
      if (chipsBox) {
        chipsBox.classList.add("hidden");
        chipsBox.innerHTML = "";
      }
    }

    renderLogsActiveRunsStrip();
  }

  function renderSidebarInfo(data) {
    const engCount = Array.isArray(data.engines) ? data.engines.filter((e) => e.exists).length : 1;
    $("sidebar-version").textContent = "面板 v" + data.version + " · " + engCount + " 大引擎";
    const navCnt = $("nav-badge-accounts");
    let totalNav = 0;
    if (Array.isArray(data.platforms) && data.platforms.length) {
      totalNav = data.platforms.reduce((acc, p) => acc + Number((p.stats && p.stats.total_accounts) || 0), 0);
    } else {
      const cnCnt = (data.stats && data.stats.total_accounts != null)
        ? data.stats.total_accounts
        : ((Array.isArray(data.accounts) && data.accounts.length) || 0);
      const intlCnt = (data.intl_stats && data.intl_stats.total_accounts != null)
        ? data.intl_stats.total_accounts
        : ((Array.isArray(data.intl_accounts) && data.intl_accounts.length) || 0);
      totalNav = cnCnt + intlCnt;
    }
    if (navCnt) navCnt.textContent = String(totalNav);

    const sch = data.scheduler || {};
    const queuedCnt = Math.max(0, Number(sch.queued_count) || 0);
    const queuedBadge = $("schedule-queued-badge");
    if (queuedBadge) {
      if (queuedCnt > 0) {
        queuedBadge.textContent = "排队中 " + queuedCnt + " 项";
        queuedBadge.classList.remove("hidden");
      } else {
        queuedBadge.classList.add("hidden");
      }
    }
    const queuedSuffix = queuedCnt > 0 ? (" · 排队 " + queuedCnt + " 项") : "";
    const dot = $("sidebar-next-badge");
    if (!sch.enabled) {
      $("sidebar-next-run").textContent = queuedCnt > 0 ? ("已暂停 · 排队 " + queuedCnt + " 项") : "已暂停调度";
      if (dot) dot.className = "dot-status dot-muted";
    } else if (sch.next_run) {
      const edKey = sch.next_run.edition || "cn";
      const edPre = edKey !== "cn" ? ("[" + (EDITION_LABEL[edKey] || edKey) + "] ") : "";
      $("sidebar-next-run").textContent = edPre + sch.next_run.time + " · " + formatCountdown(sch.next_run.in_seconds) + queuedSuffix;
      if (dot) dot.className = queuedCnt > 0 ? "dot-status dot-warn" : "dot-status dot-ok";
    } else if (queuedCnt > 0) {
      $("sidebar-next-run").textContent = "忙时排队等待 " + queuedCnt + " 项";
      if (dot) dot.className = "dot-status dot-warn";
    } else {
      $("sidebar-next-run").textContent = "未启用任何节点";
      if (dot) dot.className = "dot-status dot-muted";
    }
  }

  // ---------------- 左下角版本信息与双源上游自动检查 ----------------

  function renderVersionStatus(vc, fallbackOverview) {
    const card = $("sidebar-version-card");
    if (!card) return;
    const ov = fallbackOverview || state.overview || {};
    const snap = vc || state.versionCheck || {};
    const panelPart = snap.panel || {};
    const enginePart = snap.engine || {};
    const panelLocal = panelPart.local || ov.panel_meta || { version: ov.version || "1.4.0" };
    const panelRemote = panelPart.remote || {};
    const engLocal = enginePart.local || ov.engine || {};
    const engRemote = enginePart.remote || {};

    const checking = Boolean(state.versionChecking || snap.checking || snap.status === "checking");
    const panelVer = String(panelLocal.version || ov.version || "1.4.0").replace(/^v/i, "");
    const engVer = String(engLocal.script_version || engLocal.release_tag || "未知");

    const panelValEl = $("sidebar-ver-panel-val");
    const engValEl = $("sidebar-ver-engine-val");
    const panelTagEl = $("sidebar-ver-panel-tag");
    const engTagEl = $("sidebar-ver-engine-tag");
    const dotEl = $("sidebar-ver-dot");
    const footEl = $("sidebar-ver-foot");
    const refreshBtn = $("btn-sidebar-ver-check");

    if (panelValEl) panelValEl.textContent = "v" + panelVer;
    if (engValEl) engValEl.textContent = engVer;
    if (refreshBtn) refreshBtn.classList.toggle("is-spinning", checking);

    // 1. 当前面板状态胶囊
    if (panelTagEl) {
      if (checking) {
        panelTagEl.textContent = "检查中";
        panelTagEl.className = "ver-pill is-checking";
      } else if (panelPart.ok === true) {
        if (panelPart.has_update) {
          const remVer = String(panelRemote.version || "").replace(/^v/i, "");
          panelTagEl.textContent = remVer && remVer !== panelVer ? ("新 v" + remVer) : "有新版";
          panelTagEl.className = "ver-pill is-update";
        } else if (panelPart.update_kind === "ahead") {
          panelTagEl.textContent = "领先";
          panelTagEl.className = "ver-pill is-ok";
        } else {
          panelTagEl.textContent = "最新";
          panelTagEl.className = "ver-pill is-ok";
        }
      } else if (panelPart.ok === false) {
        panelTagEl.textContent = "受限";
        panelTagEl.className = "ver-pill is-err";
      } else {
        panelTagEl.textContent = "待检";
        panelTagEl.className = "ver-pill is-muted";
      }
    }

    // 2. 上游引擎状态胶囊
    if (engTagEl) {
      if (checking) {
        engTagEl.textContent = "检查中";
        engTagEl.className = "ver-pill is-checking";
      } else if (enginePart.ok === true) {
        if (enginePart.has_update) {
          const remLabel = engRemote.script_version || engRemote.release_tag || "";
          engTagEl.textContent = remLabel && remLabel !== engVer ? ("新 " + remLabel) : "可更新";
          engTagEl.className = "ver-pill is-update";
        } else {
          engTagEl.textContent = "最新";
          engTagEl.className = "ver-pill is-ok";
        }
      } else if (enginePart.ok === false) {
        engTagEl.textContent = "受限";
        engTagEl.className = "ver-pill is-err";
      } else {
        engTagEl.textContent = "待检";
        engTagEl.className = "ver-pill is-muted";
      }
    }

    const panelHasUpd = Boolean(panelPart.ok === true && panelPart.has_update);
    const engHasUpd = Boolean(enginePart.ok === true && enginePart.has_update);
    const anyUpd = !checking && (panelHasUpd || engHasUpd);
    const anyErr = !checking && (panelPart.ok === false || enginePart.ok === false);
    const bothOk = !checking && panelPart.ok === true && enginePart.ok === true;

    card.classList.toggle("has-update", anyUpd);
    if (dotEl) {
      if (checking) {
        dotEl.className = "dot-status dot-muted";
      } else if (anyUpd) {
        dotEl.className = "dot-status dot-warn";
      } else if (anyErr) {
        dotEl.className = "dot-status dot-danger";
      } else if (bothOk) {
        dotEl.className = "dot-status dot-ok";
      } else {
        dotEl.className = "dot-status dot-muted";
      }
    }

    if (footEl) {
      if (checking) {
        footEl.textContent = "正在自动核验面板与上游版本...";
      } else if (panelHasUpd && engHasUpd) {
        footEl.textContent = "面板与上游均有新版 · 点击查看";
      } else if (panelHasUpd) {
        footEl.textContent = "发现面板新版 · 点击查看升级";
      } else if (engHasUpd) {
        footEl.textContent = "发现上游引擎新版 · 点击更新";
      } else if (anyErr) {
        footEl.textContent = "自动检查暂受限 · 点击查看或重试";
      } else if (bothOk) {
        const hm = formatShortTimeHm(snap.checked_at);
        footEl.textContent = (hm ? (hm + " 已自动核验") : "均已是最新") + " · 点击看详情";
      } else {
        footEl.textContent = "点击立即检查版本与上游更新";
      }
    }

    if (state.activeModalId === "modal-version-info") {
      renderVersionModalBody();
    }
  }

  function renderVersionModalBody() {
    const host = $("modal-ver-body");
    const metaEl = $("modal-ver-checked-meta");
    if (!host) return;
    const ov = state.overview || {};
    const snap = state.versionCheck || {};
    const panelPart = snap.panel || {};
    const enginePart = snap.engine || {};
    const pLoc = panelPart.local || ov.panel_meta || { version: ov.version || "1.4.0" };
    const pRem = panelPart.remote || {};
    const eLoc = enginePart.local || ov.engine || {};
    const eRem = enginePart.remote || {};
    const checking = Boolean(state.versionChecking || snap.checking || snap.status === "checking");

    const pLocalVer = "v" + String(pLoc.version || ov.version || "1.4.0").replace(/^v/i, "");
    const pLocalText = pLoc.commit_sha ? (pLocalVer + " · " + pLoc.commit_sha) : pLocalVer;
    const pRemVerRaw = String(pRem.version || "").replace(/^v/i, "");
    const pRemText = panelPart.ok === true
      ? ((pRemVerRaw ? ("v" + pRemVerRaw) : (pRem.release_tag || "main")) + (pRem.commit_sha ? (" · " + pRem.commit_sha) : ""))
      : (checking ? "正在查询远端..." : "暂未获取");

    let pBadgeCls = "ver-pill is-muted";
    let pBadgeTxt = "等待检查";
    if (checking) {
      pBadgeCls = "ver-pill is-checking";
      pBadgeTxt = "检查中";
    } else if (panelPart.ok === true) {
      if (panelPart.has_update) {
        pBadgeCls = "ver-pill is-update";
        pBadgeTxt = "发现新版本";
      } else if (panelPart.update_kind === "ahead") {
        pBadgeCls = "ver-pill is-ok";
        pBadgeTxt = "本地领先";
      } else {
        pBadgeCls = "ver-pill is-ok";
        pBadgeTxt = "已是最新";
      }
    } else if (panelPart.ok === false) {
      pBadgeCls = "ver-pill is-err";
      pBadgeTxt = "检查受限";
    }

    const pNote = panelPart.ok === false
      ? '<div class="ver-commit-note is-err">' + escapeHtml(panelPart.message || "无法连接面板仓库") + "</div>"
      : (pRem.commit_message
        ? '<div class="ver-commit-note"><strong>最新提交：</strong>' + escapeHtml(pRem.commit_message) +
          (pRem.commit_date ? ('<span class="ver-commit-date muted">（' + escapeHtml(formatRemoteIsoDate(pRem.commit_date)) + "）</span>") : "") + "</div>"
        : '<div class="ver-commit-note muted">' + escapeHtml(panelPart.message || "点击下方「立即重新检查」获取远端面板最新提交") + "</div>");

    const eLocalMain = String(eLoc.script_version || "未知") + (eLoc.release_tag ? (" · " + eLoc.release_tag) : "") + (eLoc.commit_sha ? (" · " + eLoc.commit_sha) : "");
    const eLocalIntl = eLoc.intl_exists ? (eLoc.intl_version || "已就绪") : "未安装";
    const eRemParts = [];
    if (eRem.script_version) eRemParts.push(eRem.script_version);
    if (eRem.release_tag) eRemParts.push(eRem.release_tag);
    if (eRem.commit_sha) eRemParts.push(eRem.commit_sha);
    const eRemText = enginePart.ok === true
      ? (eRemParts.join(" · ") || "已获取")
      : (checking ? "正在查询上游..." : "暂未获取");

    let eBadgeCls = "ver-pill is-muted";
    let eBadgeTxt = "等待检查";
    if (checking) {
      eBadgeCls = "ver-pill is-checking";
      eBadgeTxt = "检查中";
    } else if (enginePart.ok === true) {
      if (enginePart.has_update) {
        eBadgeCls = "ver-pill is-update";
        eBadgeTxt = "发现新版本";
      } else {
        eBadgeCls = "ver-pill is-ok";
        eBadgeTxt = "已是最新";
      }
    } else if (enginePart.ok === false) {
      eBadgeCls = "ver-pill is-err";
      eBadgeTxt = "检查受限";
    }

    const eNote = enginePart.ok === false
      ? '<div class="ver-commit-note is-err">' + escapeHtml(enginePart.message || "无法连接上游引擎仓库") + "</div>"
      : (eRem.commit_message
        ? '<div class="ver-commit-note"><strong>上游提交：</strong>' + escapeHtml(eRem.commit_message) +
          (eRem.commit_date ? ('<span class="ver-commit-date muted">（' + escapeHtml(formatRemoteIsoDate(eRem.commit_date)) + "）</span>") : "") + "</div>"
        : '<div class="ver-commit-note muted">' + escapeHtml(enginePart.message || "点击下方「立即重新检查」获取上游双引擎最新状态") + "</div>");

    const upgradeCmd = "sudo wbcheckin --upgrade --yes";
    const panelRepoLabel = (pLoc.repo || "yys9253462-gif/checkin-hub") + " (" + (pLoc.ref || "main") + ")";
    const engRepoLabel = eLoc.upstream_repo || "L0NE-6/WorkBuddy-Daily";
    const upg = state.panelUpgrade || snap.panel_upgrade || ov.panel_upgrade || {};
    const upgCap = upg.capability || {};
    const canWebUpgrade = Boolean(upgCap.supported);
    const upgActive = Boolean(upg.active || state.panelUpgradeReconnects > 0);
    const panelHasUpd = Boolean(panelPart.ok === true && panelPart.has_update);
    const panelBtnCls = panelHasUpd ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm";
    const engBtnCls = enginePart.ok === true && enginePart.has_update ? "btn btn-primary btn-sm" : "btn btn-secondary btn-sm";
    const engBtnTxt = enginePart.ok === true && enginePart.has_update ? "立即安全更新到上游新版" : "重新同步上游双引擎";
    const panelUpgradeBtnTxt = upgActive
      ? (state.panelUpgradeReconnects > 0 ? "服务重启重连中..." : "面板升级进行中...")
      : (panelHasUpd ? "立即网页一键升级面板" : "重新同步并校准面板");

    const panelFootHtml = canWebUpgrade
      ? (
        '  <div class="ver-detail-foot">' +
        '    <button type="button" class="' + panelBtnCls + (upgActive ? " is-upgrading" : "") + '" data-ver-action="upgrade-panel"' + (upgActive ? " disabled" : "") + '>' + escapeHtml(panelUpgradeBtnTxt) + "</button>" +
        '    <div class="ver-cmd-inline-row">' +
        '      <span class="ver-cmd-inline-tip muted">独立脱钩热升 · 失败自动回滚 · 保高引擎</span>' +
        '      <button type="button" class="ver-link-btn" data-ver-action="copy-upgrade" title="复制服务器命令行备用">复制命令</button>' +
        "    </div>" +
        "  </div>"
      )
      : (
        '  <div class="ver-detail-foot">' +
        '    <code class="ver-cmd-line" title="服务器原地无损热升级命令">' + escapeHtml(upgradeCmd) + "</code>" +
        '    <button type="button" class="' + panelBtnCls + '" data-ver-action="copy-upgrade">复制服务器升级命令</button>' +
        (upgCap.reason ? ('<div class="ver-cap-hint muted">' + escapeHtml(upgCap.reason) + "</div>") : "") +
        "  </div>"
      );

    // 跨两列实时升级状态面板（仅在有升级活动或刚结束时展示，不破坏左右卡片对称高度）
    let upgradeProgressHtml = "";
    const upgState = String(upg.state || "idle");
    if (upgState !== "idle" || state.panelUpgradeReconnects > 0) {
      const stageOrder = ["downloading", "deps", "restarting", "verifying"];
      const stageLabels = ["拉取与语法门禁", "核验运行环境", "平滑重启服务", "健康探针核验"];
      const activeIdx = upgState === "starting" ? 0
        : (state.panelUpgradeReconnects > 0 ? 2 : stageOrder.indexOf(upgState));
      const allDone = upgState === "succeeded";
      const isErr = upgState === "failed" || upgState === "rolled_back";
      const panelCls = allDone ? " is-ok" : (upgState === "rolled_back" ? " is-warn" : (isErr ? " is-err" : " is-running"));
      const stageTitle = state.panelUpgradeReconnects > 0
        ? ("服务正在重启切换新版，自动重连中（第 " + state.panelUpgradeReconnects + " 次）...")
        : (upg.stage || (allDone ? "升级完成" : "升级进行中"));
      const stageDesc = state.panelUpgradeReconnects > 0
        ? "短暂断连约 2~5 秒属正常现象，请勿关闭窗口，服务恢复后将自动完成校验并刷新页面。"
        : (upg.message || "");
      const stepsHtml = stageLabels.map((lbl, idx) => {
        let sCls = "ver-step-item";
        if (allDone || (activeIdx >= 0 && idx < activeIdx)) sCls += " is-done";
        else if (!isErr && idx === activeIdx) sCls += " is-cur";
        return '<span class="' + sCls + '">' + (idx + 1) + ". " + escapeHtml(lbl) + "</span>";
      }).join("");
      const logLines = Array.isArray(upg.log_lines) ? upg.log_lines : [];
      const logToggleTxt = state.panelUpgradeLogOpen ? "收起升级日志" : ("查看升级日志" + (logLines.length ? ("（" + logLines.length + " 行）") : ""));
      upgradeProgressHtml =
        '<div class="ver-upgrade-panel' + panelCls + '">' +
        '  <div class="ver-upgrade-top">' +
        '    <div class="ver-upgrade-title-wrap">' +
        '      <strong class="ver-upgrade-stage">' + escapeHtml(stageTitle) + "</strong>" +
        (upg.updated_at ? ('<span class="ver-upgrade-ts muted">' + escapeHtml(upg.updated_at) + "</span>") : "") +
        "    </div>" +
        '    <div class="ver-upgrade-ops">' +
        (allDone ? '<button type="button" class="btn btn-xs btn-primary" data-ver-action="reload-after-upgrade">立即刷新页面</button>' : "") +
        (logLines.length ? ('<button type="button" class="btn btn-xs btn-ghost" data-ver-action="toggle-upgrade-log">' + escapeHtml(logToggleTxt) + "</button>") : "") +
        "    </div>" +
        "  </div>" +
        (stageDesc ? ('<div class="ver-upgrade-msg">' + escapeHtml(stageDesc) + "</div>") : "") +
        '  <div class="ver-upgrade-steps">' + stepsHtml + "</div>" +
        (state.panelUpgradeLogOpen && logLines.length
          ? ('<pre class="ver-upgrade-log">' + escapeHtml(logLines.join("\n")) + "</pre>")
          : "") +
        "</div>";
    }

    host.innerHTML =
      '<div class="ver-detail-card' + (panelHasUpd ? " is-update" : "") + '">' +
      '  <div class="ver-detail-head">' +
      '    <span class="ver-detail-title">当前管理面板</span>' +
      '    <span class="' + pBadgeCls + '">' + escapeHtml(pBadgeTxt) + "</span>" +
      "  </div>" +
      '  <div class="ver-detail-kv">' +
      '    <div class="ver-kv-row"><span class="ver-kv-k">当前运行</span><span class="ver-kv-v" title="' + escapeHtml(pLocalText) + '">' + escapeHtml(pLocalText) + "</span></div>" +
      '    <div class="ver-kv-row"><span class="ver-kv-k">远端最新</span><span class="ver-kv-v" title="' + escapeHtml(pRemText) + '">' + escapeHtml(pRemText) + "</span></div>" +
      '    <div class="ver-kv-row"><span class="ver-kv-k">源码仓库</span><span class="ver-kv-v" title="' + escapeHtml(panelRepoLabel) + '">' + escapeHtml(panelRepoLabel) + "</span></div>" +
      (pLoc.installed_at ? ('<div class="ver-kv-row"><span class="ver-kv-k">上次部署</span><span class="ver-kv-v">' + escapeHtml(pLoc.installed_at) + "</span></div>") : "") +
      "  </div>" +
      pNote +
      panelFootHtml +
      "</div>" +
      '<div class="ver-detail-card' + (enginePart.ok === true && enginePart.has_update ? " is-update" : "") + '">' +
      '  <div class="ver-detail-head">' +
      '    <span class="ver-detail-title">上游双签到引擎</span>' +
      '    <span class="' + eBadgeCls + '">' + escapeHtml(eBadgeTxt) + "</span>" +
      "  </div>" +
      '  <div class="ver-detail-kv">' +
      '    <div class="ver-kv-row"><span class="ver-kv-k">国内版引擎</span><span class="ver-kv-v" title="' + escapeHtml(eLocalMain) + '">' + escapeHtml(eLocalMain) + "</span></div>" +
      '    <div class="ver-kv-row"><span class="ver-kv-k">国际版引擎</span><span class="ver-kv-v" title="' + escapeHtml(eLocalIntl) + '">' + escapeHtml(eLocalIntl) + "</span></div>" +
      '    <div class="ver-kv-row"><span class="ver-kv-k">上游最新</span><span class="ver-kv-v" title="' + escapeHtml(eRemText) + '">' + escapeHtml(eRemText) + "</span></div>" +
      '    <div class="ver-kv-row"><span class="ver-kv-k">上游仓库</span><span class="ver-kv-v" title="' + escapeHtml(engRepoLabel) + '">' + escapeHtml(engRepoLabel) + "</span></div>" +
      "  </div>" +
      eNote +
      '  <div class="ver-detail-foot">' +
      '    <button type="button" class="' + engBtnCls + '" data-ver-action="update-engine">' + escapeHtml(engBtnTxt) + "</button>" +
      '    <div class="ver-cmd-inline-row"><span class="ver-cmd-inline-tip muted">仅热替换引擎脚本 · 免重启面板服务</span></div>' +
      "  </div>" +
      "</div>" +
      upgradeProgressHtml;

    if (metaEl) {
      if (checking) {
        metaEl.textContent = "正在连接远端核验版本，请稍候...";
      } else if (snap.checked_at) {
        const nextHint = snap.next_auto_check_at ? (" · 下次自动巡检 " + formatShortTimeHm(snap.next_auto_check_at)) : "";
        metaEl.textContent = "最近检查：" + snap.checked_at + nextHint;
      } else {
        metaEl.textContent = "每 " + (snap.auto_interval_min || 30) + " 分钟后台自动检查一次";
      }
    }
  }

  function renderExpiryAlertBanner(cnAccounts, intlAccounts) {
    const banner = $("expiry-alert-banner");
    if (!banner) return;
    const allTagged = (Array.isArray(cnAccounts) ? cnAccounts : []).map((a) => Object.assign({ _ed: "cn" }, a))
      .concat((Array.isArray(intlAccounts) ? intlAccounts : []).map((a) => Object.assign({ _ed: "intl" }, a)));
    const expiredList = allTagged.filter((a) => a.health === "expired");
    const expiringList = allTagged.filter((a) => a.health === "expiring");
    if (!expiredList.length && !expiringList.length) {
      banner.classList.add("hidden");
      return;
    }

    const isDanger = expiredList.length > 0;
    banner.className = "expiry-banner" + (isDanger ? " is-danger" : "");
    const titleParts = [];
    if (expiredList.length) titleParts.push(expiredList.length + " 个账号凭据已失效");
    if (expiringList.length) titleParts.push(expiringList.length + " 个账号令牌即将到期");
    $("expiry-banner-title").textContent = "凭据健康预警：" + titleParts.join("，");

    const sampleNames = expiredList.concat(expiringList).slice(0, 4).map((a, idx) => {
      const edPrefix = a._ed === "intl" ? "[国际] " : "";
      const rawName = a._ed === "intl" ? (a.display_name || a.masked_uid) : (a.remark ? (a.masked_phone + "（" + a.remark + "）") : a.masked_phone);
      const baseName = isPrivacyOn() ? maskPrivacyAccountSlot(idx, rawName) : rawName;
      const label = edPrefix + baseName;
      if (a.health === "expired") return label + "已失效";
      const rtDays = a.rt_meta && a.rt_meta.days_left != null ? Number(a.rt_meta.days_left) : null;
      const atDays = a.at_meta && a.at_meta.days_left != null ? Number(a.at_meta.days_left) : null;
      const rtLimit = a._ed === "intl" ? 14 : 7;
      if (rtDays != null && rtDays <= rtLimit) return label + "刷新令牌剩 " + Math.max(0, rtDays) + " 天";
      if (atDays != null && atDays <= 5) return label + "访问令牌剩 " + Math.max(0, atDays) + " 天";
      return label + "待续期";
    });
    const more = expiredList.length + expiringList.length > 4 ? " 等" : "";
    const firstAlert = expiredList[0] || expiringList[0];
    const targetEdition = firstAlert ? firstAlert._ed : "cn";
    const tip = isDanger
      ? (targetEdition === "intl"
        ? "国际版失效账号请通过「网页一键授权登录」重新接入；临期账号可一键续期。"
        : "失效账号请通过「短信验证码登录」或「网页授权登录」重新覆盖接入；临期账号可一键刷新续期。")
      : "建议点击右侧「刷新全部令牌」提前轮换刷新令牌，避免签到中断。";
    $("expiry-banner-desc").textContent = "涉及账号：" + sampleNames.join("、") + more + "。" + tip;

    const refreshBtn = $("btn-expiry-refresh-all");
    if (refreshBtn) {
      refreshBtn.dataset.targetEdition = targetEdition;
    }
    const inspectBtn = $("btn-expiry-inspect");
    if (inspectBtn) {
      inspectBtn.dataset.targetFilter = isDanger ? "expired" : "expiring";
      inspectBtn.dataset.targetEdition = targetEdition;
    }
  }

  function renderOverviewStats(data) {
    const platforms = Array.isArray(data.platforms) ? data.platforms : [];
    const accounts = Array.isArray(data.accounts) ? data.accounts : [];
    const intlAccounts = Array.isArray(data.intl_accounts) ? data.intl_accounts : [];
    let total = 0, enabled = 0, healthy = 0, expired = 0, expiring = 0, paused = 0;
    const platBriefs = [];
    if (platforms.length) {
      platforms.forEach((p) => {
        const s = p.stats || {};
        const c = Number(s.total_accounts || 0);
        total += c;
        enabled += Number(s.enabled_accounts || 0);
        healthy += Number(s.healthy_accounts || 0);
        expired += Number(s.expired_accounts || 0);
        expiring += Number(s.expiring_accounts || 0);
        paused += Number(s.paused_accounts || 0);
        if (c > 0) platBriefs.push((p.short_name || p.id) + " " + c);
      });
    } else {
      const st = data.stats || {};
      const ist = data.intl_stats || {};
      total = (st.total_accounts || accounts.length) + (ist.total_accounts || intlAccounts.length);
      enabled = (st.enabled_accounts || 0) + (ist.enabled_accounts || 0);
      healthy = (st.healthy_accounts || 0) + (ist.healthy_accounts || 0);
      expired = (st.expired_accounts || 0) + (ist.expired_accounts || 0);
      expiring = (st.expiring_accounts || 0) + (ist.expiring_accounts || 0);
      paused = (st.paused_accounts || 0) + (ist.paused_accounts || 0);
    }

    $("stat-accounts").textContent = total + " / " + enabled;
    if (total > 0) {
      const brief = platBriefs.slice(0, 3).join(" · ") + (platBriefs.length > 3 ? " 等" : "");
      $("stat-accounts-sub").textContent = brief + (paused > 0 ? "（暂停 " + paused + "）" : " · 全部启用中");
    } else {
      $("stat-accounts-sub").textContent = "支持 8 大平台扫码、授权与多格式凭据接入";
    }

    $("stat-health").textContent = healthy + " / " + total;
    const ratio = total > 0 ? Math.round((healthy / total) * 100) : 0;
    const bar = $("stat-health-bar");
    const iconBox = $("stat-health-icon");
    bar.style.width = ratio + "%";
    const barTone = expired > 0 ? " danger" : (expiring > 0 || (ratio < 100 && total > 0) ? " warn" : "");
    bar.className = "mini-progress-fill" + barTone;
    iconBox.className =
      "stat-icon " + (expired > 0 ? "stat-icon-danger" : (expiring > 0 ? "stat-icon-amber" : "stat-icon-emerald"));

    if (expired > 0) {
      $("stat-health-sub").textContent =
        "告警：" + expired + " 个失效" + (expiring > 0 ? "、" + expiring + " 个即将到期" : "") + "，请尽快处理";
    } else if (expiring > 0) {
      $("stat-health-sub").textContent = "提醒：有 " + expiring + " 个账号令牌即将到期，建议续期";
    } else if (total > 0) {
      $("stat-health-sub").textContent = "全平台凭据健康率 " + ratio + "%，状态良好";
    } else {
      $("stat-health-sub").textContent = "等待添加账号";
    }

    const sch = data.scheduler || {};
    const queuedCnt = Math.max(0, Number(sch.queued_count) || 0);
    const queuedText = queuedCnt > 0 ? (" · 忙时排队 " + queuedCnt + " 项") : "";
    if (!sch.enabled) {
      $("stat-next-time").textContent = "已暂停";
      $("stat-next-sub").textContent = queuedCnt > 0 ? ("排队等待 " + queuedCnt + " 项 · 可在「定时与策略」开启") : "可在「定时与策略」中开启";
    } else if (sch.next_run) {
      const edKey = sch.next_run.edition || "cn";
      const edTag = edKey !== "cn" ? ("[" + (EDITION_LABEL[edKey] || edKey) + "] ") : "";
      $("stat-next-time").textContent = sch.next_run.time;
      $("stat-next-sub").textContent = edTag + sch.next_run.name + " · " + formatCountdown(sch.next_run.in_seconds) + queuedText;
    } else if (queuedCnt > 0) {
      $("stat-next-time").textContent = "排队 " + queuedCnt + " 项";
      $("stat-next-sub").textContent = "定时计划正在等待前序同平台任务完成后自动补跑";
    } else {
      $("stat-next-time").textContent = "未设定";
      $("stat-next-sub").textContent = "暂无已启用计划";
    }

    const engList = Array.isArray(data.engines) ? data.engines : [];
    const readyEng = engList.filter((e) => e.exists).length;
    const eng = data.engine || {};
    $("stat-engine").textContent = engList.length
      ? (readyEng + " / " + engList.length + " 引擎就绪")
      : (eng.script_version || "未就绪");
    const subParts = [];
    if (data.rss_mb > 0) subParts.push("内存 " + data.rss_mb + " 兆");
    const diskText = formatDiskUsage(data.disk_usage_kb);
    if (diskText) subParts.push(diskText);
    const chCount = (data.notify_configured || []).length;
    subParts.push(chCount > 0 ? "已接 " + chCount + " 路推送" : "未配推送");
    $("stat-engine-sub").textContent = subParts.join(" · ");
  }

  function renderLifespanRow(label, meta, maxDays, warnThreshold) {
    const days = meta && meta.days_left != null ? Number(meta.days_left) : null;
    const expired = Boolean(meta && meta.expired);
    const threshold = warnThreshold || 5;
    let pct = 0;
    let cls = "";
    let text = "未知";
    if (days != null && Number.isFinite(days)) {
      if (expired || days <= 0) {
        pct = 4;
        cls = "danger";
        text = "已过期";
      } else {
        pct = Math.max(6, Math.min(100, Math.round((days / maxDays) * 100)));
        text = "剩 " + days + " 天";
        if (days <= threshold) cls = "warn";
      }
    }
    return (
      '<div class="lifespan-row">' +
      '  <span class="lifespan-k">' + escapeHtml(label) + "</span>" +
      '  <div class="mini-progress-track"><div class="mini-progress-fill ' + cls + '" style="width:' + pct + '%"></div></div>' +
      '  <span class="lifespan-v ' + cls + '">' + escapeHtml(text) + "</span>" +
      "</div>"
    );
  }

  function renderCardCreditExpiryPanel(acc) {
    const sm = (acc && acc.last_summary) || {};
    const ed = getCreditExpiryDetail(sm);
    const tip = escapeHtml(buildCreditExpiryTooltip(ed));
    if (!ed.has_data) {
      return (
        '<div class="credit-expiry-panel is-empty" title="' + tip + '">' +
        '  <span class="cep-empty">' + UI_ICONS.hourglass + '<span>点击「查资产」同步即将到期积分与时间</span></span>' +
        "</div>"
      );
    }
    if (ed.fallback_text || !ed.nearest_points) {
      const txt = ed.fallback_text || ed.raw || "暂无近期到期批次";
      return (
        '<div class="credit-expiry-panel is-normal" title="' + tip + '">' +
        '  <div class="cep-main"><span class="cep-lead">' + UI_ICONS.hourglass + "<span>" + escapeHtml(txt) + "</span></span></div>" +
        "</div>"
      );
    }

    const toneCls = ed.urgency === "today" ? "is-today" : (ed.urgency === "soon" ? "is-soon" : "is-normal");
    const leadVerb = ed.nearest_tag === "月包清零" ? "月包清零" : "最近到期";
    const fullDate = ed.nearest_full_date || ed.nearest_date || "";
    const whenTxt = ed.nearest_when ? (" · " + ed.nearest_when) : "";
    const subPills = [];

    if (ed.soon_points > 0 && Number(ed.soon_points) > Number(ed.nearest_points)) {
      const bStr = ed.soon_batches > 1 ? (" · " + ed.soon_batches + "批") : "";
      subPills.push(
        '<span class="cep-pill is-soon">' +
        escapeHtml((ed.soon_days || 7) + "天内共到期 " + formatNumber(ed.soon_points) + " 分" + bStr) +
        "</span>"
      );
    }
    if (ed.next_later_date && ed.next_later_points > 0 && ed.next_later_full_date !== ed.nearest_full_date) {
      subPills.push(
        '<span class="cep-pill">' +
        escapeHtml("下批 " + ed.next_later_date + " 到期 " + formatNumber(ed.next_later_points) + " 分") +
        "</span>"
      );
    }
    if (ed.monthly_date && ed.monthly_points > 0 && !(ed.nearest_tag === "月包清零" && ed.monthly_full_date === ed.nearest_full_date)) {
      subPills.push(
        '<span class="cep-pill is-monthly">' +
        escapeHtml(ed.monthly_date + " 月包清零 " + formatNumber(ed.monthly_points) + " 分") +
        "</span>"
      );
    }

    return (
      '<div class="credit-expiry-panel ' + toneCls + '" title="' + tip + '">' +
      '  <div class="cep-main">' +
      '    <span class="cep-lead">' + UI_ICONS.hourglass + "<span>" + escapeHtml(leadVerb) + " <strong>" + escapeHtml(formatNumber(ed.nearest_points)) + "</strong> 分</span></span>" +
      '    <span class="cep-date-badge">' + escapeHtml(fullDate + whenTxt) + "</span>" +
      "  </div>" +
      (subPills.length ? ('  <div class="cep-sub">' + subPills.join("") + "</div>") : "") +
      "</div>"
    );
  }

  function renderGenericOverviewAccounts(accounts, pid) {
    const grid = $("overview-accounts-grid");
    const sumChip = $("overview-total-credits");
    const expSumChip = $("overview-expiring-credits");
    const meta = PLATFORM_UI_META[pid] || {};
    if (expSumChip) expSumChip.classList.add("hidden");
    const totalCredits = accounts.reduce((acc, item) => (Number.isFinite(Number(item.last_credits)) ? acc + Number(item.last_credits) : acc), 0);
    if (sumChip) {
      if (totalCredits > 0) {
        sumChip.textContent = (meta.shortName || pid) + " 合计余额 " + formatNumber(totalCredits);
        sumChip.classList.remove("hidden");
      } else {
        sumChip.classList.add("hidden");
      }
    }
    renderOverviewCheckinSummary(accounts, pid);
    const filter = state.overviewAccountFilter || "all";
    const filtered = accounts.filter((a) => {
      const cs = resolveAccountCheckinStatus(a);
      if (filter === "checkin_failed") return isCheckinAbnormalState(cs.state);
      if (filter === "attention") {
        return a.health === "expired" || a.health === "expiring" || Boolean(a.needs_manual_action) || isCheckinAbnormalState(cs.state);
      }
      if (filter === "healthy") return a.health === "healthy";
      if (filter === "paused") return a.health === "paused";
      return true;
    });
    if (!filtered.length) {
      if (accounts.length) {
        const emptyText = filter === "checkin_failed"
          ? ("当前「" + escapeHtml(meta.name || pid) + "」暂无签到失败或异常账号。")
          : ("当前「" + escapeHtml(meta.name || pid) + "」暂无匹配筛选条件的账号。");
        grid.innerHTML =
          '<div class="empty-box" style="grid-column:1/-1">' +
          "  <div>" + emptyText + "</div>" +
          '  <button type="button" class="btn btn-xs btn-secondary" data-reset-ov-filter="1">显示全部账号</button>' +
          "</div>";
        return;
      }
      grid.innerHTML =
        '<div class="empty-box" style="grid-column:1/-1">' +
        "  <div>当前「" + escapeHtml(meta.name || pid) + "」暂无托管账号。</div>" +
        '  <div class="btn-group"><button type="button" class="btn btn-xs btn-primary" data-strip-goto-accounts="' + escapeHtml(pid) + '">前往该平台添加账号</button></div>' +
        "</div>";
      return;
    }
    const modes = EDITION_MODE_OPTIONS[pid] || [["full", "立即签到"]];
    const secondMode = modes[1] || null;
    grid.innerHTML = filtered.map((acc, idx) => {
      const cs = resolveAccountCheckinStatus(acc);
      const tone = getCheckinStatusTone(cs);
      const shownName = maskPrivacyAccountSlot(idx, acc.display_name || acc.id);
      const shownCredSub = isPrivacyOn() ? (meta.domain || "隐私模式已隐藏") : (acc.cred_summary || meta.domain || "");
      const creditsHtml = acc.last_credits != null
        ? ('<strong>' + escapeHtml(formatNumber(acc.last_credits)) + '</strong><span class="credit-unit">积分/额度</span>')
        : '<span class="muted">等待首次同步</span>';
      // 仅当状态框不是 warn（未内嵌官网领取按钮）时才补出独立人工领取提示
      const manualHtml = acc.needs_manual_action && acc.manual_action_url && tone !== "warn"
        ? ('<div class="raccoon-manual-notice"><span>今日每日积分未自动到账（可能需完成官网人机滑块）</span>' +
           '<a class="btn btn-xs btn-primary" href="' + escapeHtml(acc.manual_action_url) + '" target="_blank" rel="noopener noreferrer">前往官网领取</a></div>')
        : "";
      const badges = (acc.meta_badges || []).map((b) => '<span class="plat-meta-pill">' + escapeHtml(b) + "</span>").join("");
      const runningPillHtml = renderAccountRunningPill(acc, pid);
      const cardToneCls =
        (acc.health === "expired" ? " is-danger" : (acc.health === "expiring" ? " is-warn" : "")) +
        (isCheckinHardFailedState(cs.state) ? " is-checkin-failed" : (tone === "warn" ? " is-checkin-warn" : "")) +
        (runningPillHtml ? " is-account-running" : "");
      return (
        '<article class="account-card' + cardToneCls + '">' +
        '  <div class="account-card-top">' +
        '    <div class="account-id-block">' +
        '      <div class="phone-avatar"><span class="plat-dot is-' + escapeHtml(pid) + '"></span></div>' +
        '      <div class="account-id-copy">' +
        '        <div class="account-phone-row"><strong class="account-phone' + (isPrivacyOn() ? " privacy-masked" : "") + '">' + escapeHtml(shownName) + "</strong>" +
        "          " + runningPillHtml +
        "          " + renderCredHealthBadge(acc) + "</div>" +
        '        <div class="account-remark muted" title="' + escapeHtml(shownCredSub) + '">' + escapeHtml(shownCredSub) + "</div>" +
        "      </div>" +
        "    </div>" +
        "  </div>" +
        '  <div class="credit-hero-box"><div class="credit-num">' + creditsHtml + "</div>" +
        (acc.last_streak ? ('<span class="level-chip">' + escapeHtml(acc.last_streak) + "</span>") : "") +
        "  </div>" +
        (acc.last_expiry_text ? ('<div class="plat-meta-badges"><span class="plat-meta-pill">' + escapeHtml(acc.last_expiry_text) + "</span></div>") : "") +
        (badges ? ('<div class="plat-meta-badges">' + badges + "</div>") : "") +
        renderCheckinStatusBox(acc, pid) +
        manualHtml +
        '  <div class="account-card-actions">' +
        '    <button type="button" class="btn btn-xs btn-primary" data-acc-run="full" data-acc-id="' + escapeHtml(acc.id) + '" data-acc-edition="' + escapeHtml(pid) + '">' + escapeHtml(modes[0][1]) + "</button>" +
        (secondMode ? ('<button type="button" class="btn btn-xs btn-secondary" data-acc-run="' + escapeHtml(secondMode[0]) + '" data-acc-id="' + escapeHtml(acc.id) + '" data-acc-edition="' + escapeHtml(pid) + '">' + escapeHtml(secondMode[1]) + "</button>") : "") +
        (meta.supportsSingleRefresh ? ('<button type="button" class="btn btn-xs btn-ghost" data-acc-refresh="' + escapeHtml(acc.id) + '" data-acc-edition="' + escapeHtml(pid) + '">续期</button>') : "") +
        '    <button type="button" class="btn btn-xs btn-danger-ghost btn-card-delete" data-acc-delete="' + escapeHtml(acc.id) + '" data-acc-edition="' + escapeHtml(pid) + '" data-acc-masked="' + escapeHtml(shownName) + '" title="删除该账号">删除</button>' +
        "  </div>" +
        "</article>"
      );
    }).join("");
  }

  function renderOverviewAccounts(accounts, edition) {
    if (isGenericPlatform(edition)) {
      renderGenericOverviewAccounts(accounts, edition);
      return;
    }
    const ed = edition === "intl" ? "intl" : "cn";
    const isIntl = ed === "intl";
    const grid = $("overview-accounts-grid");
    const sumChip = $("overview-total-credits");
    const expSumChip = $("overview-expiring-credits");
    const totalCredits = accounts.reduce((acc, item) => {
      const n = item.last_summary && item.last_summary.credits_num;
      return Number.isFinite(Number(n)) ? acc + Number(n) : acc;
    }, 0);
    if (totalCredits > 0) {
      sumChip.textContent = (isIntl ? "国际版合计剩余 " : "合计剩余积分 ") + formatNumber(totalCredits);
      sumChip.classList.remove("hidden");
    } else {
      sumChip.classList.add("hidden");
    }

    if (expSumChip) {
      let soonTotal = 0;
      let hasToday = false;
      let earliestDate = "";
      let earliestAnyDate = "";
      let earliestAnyPts = 0;
      accounts.forEach((item) => {
        const edInfo = getCreditExpiryDetail(item && item.last_summary);
        if (!edInfo.has_data) return;
        if (Number(edInfo.soon_points) > 0) {
          soonTotal += Number(edInfo.soon_points);
        }
        if (edInfo.urgency === "today") hasToday = true;
        const nd = String(edInfo.nearest_full_date || "");
        if (nd && (edInfo.nearest_days_left == null || edInfo.nearest_days_left >= 0)) {
          if (Number(edInfo.soon_points) > 0 && (!earliestDate || nd < earliestDate)) {
            earliestDate = nd;
          }
          if (!earliestAnyDate || nd < earliestAnyDate) {
            earliestAnyDate = nd;
            earliestAnyPts = Number(edInfo.nearest_points) || 0;
          } else if (nd === earliestAnyDate) {
            earliestAnyPts += Number(edInfo.nearest_points) || 0;
          }
        }
      });
      if (soonTotal > 0) {
        expSumChip.className = "credit-exp-sum-chip" + (hasToday ? " is-today" : "");
        const dateSuffix = earliestDate ? (" · 最早 " + earliestDate) : "";
        expSumChip.innerHTML = UI_ICONS.hourglass + "<span>7 天内到期 " + escapeHtml(formatNumber(soonTotal)) + " 积分" + escapeHtml(dateSuffix) + "</span>";
      } else if (earliestAnyDate && earliestAnyPts > 0) {
        expSumChip.className = "credit-exp-sum-chip is-normal";
        expSumChip.innerHTML = UI_ICONS.hourglass + "<span>最近到期 " + escapeHtml(earliestAnyDate) + " · " + escapeHtml(formatNumber(earliestAnyPts)) + " 积分</span>";
      } else {
        expSumChip.classList.add("hidden");
      }
    }

    renderOverviewCheckinSummary(accounts, ed);

    if (!accounts.length) {
      grid.innerHTML = isIntl
        ? '<div class="empty-box"><div>还没有托管任何国际版账号，点击右上角「网页授权 / 添加国际版」即可一键接入（刷新令牌约 1 年长效）。</div></div>'
        : '<div class="empty-box"><div>还没有托管任何国内版账号，点击右上角「短信登录 / 添加账号」即可通过短信验证码一键接入。</div></div>';
      return;
    }

    const filter = state.overviewAccountFilter || "all";
    const filtered = accounts.filter((acc) => {
      const cs = resolveAccountCheckinStatus(acc);
      if (filter === "all") return true;
      if (filter === "checkin_failed") return isCheckinAbnormalState(cs.state);
      if (filter === "attention") {
        return acc.health === "expired" || acc.health === "expiring" || isCheckinAbnormalState(cs.state);
      }
      return acc.health === filter;
    });

    if (!filtered.length) {
      const emptyMsg = filter === "checkin_failed"
        ? "当前平台暂无签到失败或异常的账号。"
        : "当前筛选条件下没有匹配的账号卡片。";
      grid.innerHTML =
        '<div class="empty-box">' +
        "  <div>" + emptyMsg + "</div>" +
        '  <button type="button" class="btn btn-xs btn-secondary" data-reset-ov-filter="1">显示全部账号</button>' +
        "</div>";
      return;
    }

    grid.innerHTML = filtered
      .map((acc, idx) => {
        const sm = acc.last_summary || {};
        const cs = resolveAccountCheckinStatus(acc);
        const tone = getCheckinStatusTone(cs);
        const hasNum = sm.credits_num != null && Number.isFinite(Number(sm.credits_num));
        const creditsHtml = hasNum
          ? '<span class="credit-val">' + escapeHtml(formatNumber(sm.credits_num)) + '</span><span class="credit-unit">积分</span>'
          : '<span class="credit-val muted" style="font-size:16px">' + escapeHtml(sm.credits_text || "等待首次同步") + "</span>";
        const runningPillHtml = renderAccountRunningPill(acc, ed);
        const headBadgesHtml = runningPillHtml
          ? ('<div class="account-head-badges">' + runningPillHtml + renderCredHealthBadge(acc) + "</div>")
          : renderCredHealthBadge(acc);
        const cardStateCls =
          (acc.health === "expired" ? " is-expired" : (acc.health === "expiring" ? " is-expiring" : "")) +
          (isCheckinHardFailedState(cs.state) ? " is-checkin-failed" : (tone === "warn" ? " is-checkin-warn" : "")) +
          (runningPillHtml ? " is-account-running" : "") +
          (isIntl ? " is-intl-card" : "");

        if (isIntl) {
          const rawDispName = acc.display_name || acc.masked_uid || "国际账号";
          const dispName = isPrivacyOn() ? ("国际账号 #" + (idx + 1)) : rawDispName;
          const avatarTxt = isPrivacyOn() ? ("#" + (idx + 1)) : rawDispName.slice(0, 2).toUpperCase();
          const aStreak = sm.checkin_streak != null && sm.checkin_streak !== "?" ? "连登 " + sm.checkin_streak + " 天" : "连登 --";
          const todayChip = sm.report_ok === true
            ? "活跃已上报"
            : (sm.report_ok === false ? "活跃上报异常" : "活跃待同步");
          const keepChip = sm.keepalive_ok === true
            ? "保活正常"
            : (sm.web_ok === true ? "网页已点亮" : (sm.checkin_note ? sm.checkin_note.slice(0, 14) : "国际版"));
          const levelVal = sm.level && sm.level !== "?" ? "Lv." + sm.level : "国际版";
          const rawSubLine = acc.masked_uid + (acc.nickname && acc.remark && acc.nickname !== acc.remark ? (" · " + acc.nickname) : "");
          const subLine = isPrivacyOn() ? "隐私模式已隐藏标识" : rawSubLine;
          const isExpired = acc.health === "expired";
          const intlDeleteBtn =
            '      <button type="button" class="btn btn-xs btn-danger-ghost btn-card-delete" data-acc-delete="' + escapeHtml(acc.id) + '" data-acc-edition="intl" data-acc-masked="' + escapeHtml(dispName) + '" title="删除该账号">删除</button>';
          const intlFootBtns = (isExpired
            ? '      <button type="button" class="btn btn-xs btn-relogin-intl" data-acc-relogin="' + escapeHtml(acc.id) + '" data-acc-edition="intl">重新授权</button>' +
              '      <button type="button" class="btn btn-xs btn-secondary" data-acc-refresh="' + escapeHtml(acc.id) + '" data-acc-edition="intl">尝试续期</button>' +
              '      <button type="button" class="btn btn-xs btn-ghost" data-acc-run="query" data-acc-edition="intl" data-acc-id="' + escapeHtml(acc.id) + '">查资产</button>'
            : '      <button type="button" class="btn btn-xs btn-primary btn-intl-primary" data-acc-run="full" data-acc-edition="intl" data-acc-id="' + escapeHtml(acc.id) + '">活跃签到</button>' +
              '      <button type="button" class="btn btn-xs btn-secondary" data-acc-run="query" data-acc-edition="intl" data-acc-id="' + escapeHtml(acc.id) + '">查资产</button>' +
              '      <button type="button" class="btn btn-xs btn-ghost" data-acc-refresh="' + escapeHtml(acc.id) + '" data-acc-edition="intl">续期</button>') + intlDeleteBtn;
          return (
            '<article class="account-card' + cardStateCls + '">' +
            '  <div class="account-card-head">' +
            '    <div class="account-identity">' +
            '      <div class="account-avatar is-intl-avatar ' + escapeHtml(acc.health) + '">' + escapeHtml(avatarTxt) + "</div>" +
            '      <div class="account-identity-body">' +
            '        <div class="account-phone' + (isPrivacyOn() ? " privacy-masked" : "") + '" title="' + escapeHtml(dispName) + '">' + escapeHtml(dispName) + "</div>" +
            '        <div class="account-remark" title="' + escapeHtml(subLine) + '">' +
            UI_ICONS.globe +
            '          <span>' + escapeHtml(subLine) + "</span>" +
            "        </div>" +
            "      </div>" +
            "    </div>" +
            "    " + headBadgesHtml +
            "  </div>" +
            '  <div class="account-hero-credit">' +
            '    <div class="account-hero-credit-top">' +
            "      <div>" + creditsHtml + "</div>" +
            '      <span class="g-chip">' + UI_ICONS.globe + "<span>" + escapeHtml(levelVal) + "</span></span>" +
            "    </div>" +
            renderCardCreditExpiryPanel(acc) +
            "  </div>" +
            '  <div class="growth-chips">' +
            '    <span class="g-chip">' + escapeHtml(aStreak) + "</span>" +
            '    <span class="g-chip">' + escapeHtml(todayChip) + "</span>" +
            '    <span class="g-chip">' + escapeHtml(keepChip) + "</span>" +
            "  </div>" +
            '  <div class="lifespan-block">' +
            renderLifespanRow("访问令牌", acc.at_meta, 30, 5) +
            renderLifespanRow("刷新令牌", acc.rt_meta, 365, 14) +
            "  </div>" +
            renderCheckinStatusBox(acc, "intl") +
            '  <div class="account-card-foot">' +
            '    <div class="btn-group">' +
            intlFootBtns +
            "    </div>" +
            "  </div>" +
            "</article>"
          );
        }

        const cnPhoneShown = isPrivacyOn() ? ("国内账号 #" + (idx + 1)) : acc.masked_phone;
        const cnRemarkShown = isPrivacyOn() ? "隐私模式已隐藏" : (acc.remark || "未设备注");
        const avatarTxt = isPrivacyOn() ? ("#" + (idx + 1)) : (acc.masked_phone || "??").slice(-2);
        const levelVal = sm.level && sm.level !== "?" ? "Lv." + sm.level : "等级待查";
        const cStreak = sm.checkin_streak != null && sm.checkin_streak !== "?" ? "连签 " + sm.checkin_streak + " 天" : "连签 --";
        const aStreak = sm.active_streak != null && sm.active_streak !== "?" ? "活跃 " + sm.active_streak + " 天" : "活跃 --";
        const energy = sm.energy != null && sm.energy !== "?" ? "能量 " + sm.energy : "能量 --";

        const isExpired = acc.health === "expired";
        const cnDeleteBtn =
          '      <button type="button" class="btn btn-xs btn-danger-ghost btn-card-delete" data-acc-delete="' + escapeHtml(acc.id) + '" data-acc-edition="cn" data-acc-masked="' + escapeHtml(cnPhoneShown) + '" title="删除该账号">删除</button>';
        const cnFootBtns = (isExpired
          ? '      <button type="button" class="btn btn-xs btn-relogin" data-acc-relogin="' + escapeHtml(acc.id) + '" data-acc-edition="cn">重新登录</button>' +
            '      <button type="button" class="btn btn-xs btn-secondary" data-acc-refresh="' + escapeHtml(acc.id) + '" data-acc-edition="cn">尝试续期</button>' +
            '      <button type="button" class="btn btn-xs btn-ghost" data-acc-run="query" data-acc-edition="cn" data-acc-id="' + escapeHtml(acc.id) + '">查资产</button>'
          : '      <button type="button" class="btn btn-xs btn-primary" data-acc-run="full" data-acc-edition="cn" data-acc-id="' + escapeHtml(acc.id) + '">签到</button>' +
            '      <button type="button" class="btn btn-xs btn-secondary" data-acc-run="query" data-acc-edition="cn" data-acc-id="' + escapeHtml(acc.id) + '">查资产</button>' +
            '      <button type="button" class="btn btn-xs btn-ghost" data-acc-refresh="' + escapeHtml(acc.id) + '" data-acc-edition="cn">续期</button>') + cnDeleteBtn;

        return (
          '<article class="account-card' + cardStateCls + '">' +
          '  <div class="account-card-head">' +
          '    <div class="account-identity">' +
          '      <div class="account-avatar ' + escapeHtml(acc.health) + '">' + escapeHtml(avatarTxt) + "</div>" +
          '      <div class="account-identity-body">' +
          '        <div class="account-phone' + (isPrivacyOn() ? " privacy-masked" : "") + '">' + escapeHtml(cnPhoneShown) + "</div>" +
          '        <div class="account-remark" title="' + escapeHtml(cnRemarkShown) + '">' +
          UI_ICONS.tag +
          '          <span>' + escapeHtml(cnRemarkShown) + "</span>" +
          "        </div>" +
          "      </div>" +
          "    </div>" +
          "    " + headBadgesHtml +
          "  </div>" +
          '  <div class="account-hero-credit">' +
          '    <div class="account-hero-credit-top">' +
          "      <div>" + creditsHtml + "</div>" +
          '      <span class="g-chip">' + UI_ICONS.sparkle + "<span>" + escapeHtml(levelVal) + "</span></span>" +
          "    </div>" +
          renderCardCreditExpiryPanel(acc) +
          "  </div>" +
          '  <div class="growth-chips">' +
          '    <span class="g-chip">' + escapeHtml(cStreak) + "</span>" +
          '    <span class="g-chip">' + escapeHtml(aStreak) + "</span>" +
          '    <span class="g-chip">' + escapeHtml(energy) + "</span>" +
          "  </div>" +
          '  <div class="lifespan-block">' +
          renderLifespanRow("访问令牌", acc.at_meta, 28, 5) +
          renderLifespanRow("刷新令牌", acc.rt_meta, 30, 7) +
          "  </div>" +
          renderCheckinStatusBox(acc, "cn") +
          '  <div class="account-card-foot">' +
          '    <div class="btn-group">' +
          cnFootBtns +
          "    </div>" +
          "  </div>" +
          "</article>"
        );
      })
      .join("");
  }

  function renderOverviewRuns(runs) {
    const tbody = $("overview-runs-body");
    if (!runs.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="muted">尚无执行记录，点击上方按钮即可触发首次签到。</td></tr>';
      return;
    }
    tbody.innerHTML = runs
      .slice(0, 8)
      .map((r) => {
        const sm = STATUS_META[r.status] || [r.status, "badge-muted"];
        const safeId = escapeHtml(r.id);
        return (
          "<tr>" +
          "<td>" + renderEditionBadge(r.edition) + "#" + safeId + "</td>" +
          "<td>" + escapeHtml(r.started_at) + "</td>" +
          "<td>" + escapeHtml(TRIGGER_LABEL[r.trigger_type] || r.trigger_type) + "</td>" +
          "<td>" + escapeHtml(MODE_LABEL[r.mode] || r.mode) + "</td>" +
          "<td>" + escapeHtml(maskPrivacyTarget(r.target_masked)) + "</td>" +
          '<td><span class="badge ' + sm[1] + '">' + escapeHtml(sm[0]) + "</span> " +
          '<span class="muted">(' + escapeHtml(r.ok_accounts) + "/" + escapeHtml(r.total_accounts) + ")</span></td>" +
          "<td>" + escapeHtml(formatDuration(r.duration_sec)) + "</td>" +
          '<td><button type="button" class="btn btn-xs btn-ghost" data-open-run="' + safeId + '">查看</button></td>' +
          "</tr>"
        );
      })
      .join("");
  }

  function updateAccountFilterPills(accounts) {
    const counts = {
      all: accounts.length,
      healthy: 0,
      expiring: 0,
      expired: 0,
      paused: 0,
    };
    accounts.forEach((a) => {
      if (Object.prototype.hasOwnProperty.call(counts, a.health)) {
        counts[a.health] += 1;
      }
    });
    Object.keys(counts).forEach((key) => {
      const el = document.querySelector('[data-cnt-for="' + key + '"]');
      if (el) el.textContent = String(counts[key]);
    });
  }

  function updateBatchBar(visibleIds, edition) {
    const ed = edition || state.accountEdition;
    const selSet = getSelectedSetForEdition(ed);
    const bar = $("accounts-batch-bar");
    const checkAll = $("acc-select-all");
    const cntEl = $("acc-selected-count");
    const enableBtn = $("btn-batch-enable");
    const pauseBtn = $("btn-batch-pause");
    const exportBtn = $("btn-batch-export");
    const clearBtn = $("btn-batch-clear");
    if (!bar) return;

    const totalVisible = visibleIds.length;
    if (!totalVisible) {
      bar.classList.add("hidden");
      return;
    }
    bar.classList.remove("hidden");

    const selectedInVisible = visibleIds.filter((id) => selSet.has(id)).length;
    const totalSelected = selSet.size;
    bar.classList.toggle("has-selection", totalSelected > 0);
    bar.classList.toggle("is-intl", ed === "intl");
    if (checkAll) {
      checkAll.checked = totalVisible > 0 && selectedInVisible === totalVisible;
      checkAll.indeterminate = selectedInVisible > 0 && selectedInVisible < totalVisible;
      checkAll.disabled = state.batchBusy;
    }
    if (cntEl) cntEl.textContent = "已选 " + totalSelected + " 个账号";
    if (enableBtn) enableBtn.disabled = totalSelected === 0 || state.batchBusy;
    if (pauseBtn) pauseBtn.disabled = totalSelected === 0 || state.batchBusy;
    if (exportBtn) exportBtn.disabled = totalSelected === 0 || state.batchBusy;
    if (clearBtn) clearBtn.classList.toggle("hidden", totalSelected === 0);
  }

  // ---------------- 全格式导入与导出辅助逻辑 ----------------

  function resetImportPreview() {
    const box = $("import-preview-box");
    const fmtEl = $("import-preview-format");
    const list = $("import-preview-list");
    const errBox = $("import-preview-errors");
    if (box) {
      box.classList.add("hidden");
      box.classList.remove("is-partial-warn");
    }
    if (fmtEl) {
      fmtEl.classList.remove("tag-warn");
      fmtEl.classList.add("tag-accent");
    }
    if (list) list.innerHTML = "";
    if (errBox) {
      errBox.innerHTML = "";
      errBox.classList.add("hidden");
    }
  }

  function updateImportFileIndicator() {
    const metaEl = $("import-file-meta");
    const clearBtn = $("btn-import-clear-file");
    const rawVal = ($("import-raw") && $("import-raw").value) || "";
    if (state.importFilename) {
      if (metaEl) metaEl.textContent = "已载入文件：" + state.importFilename + "（" + rawVal.length + " 字符）";
      if (clearBtn) clearBtn.classList.remove("hidden");
    } else {
      if (metaEl) metaEl.textContent = "支持 .txt / .json / .csv / .tsv / .env / .yaml / .ini / .jsonl（上限 1.8 MB）";
      if (clearBtn) clearBtn.classList.toggle("hidden", !rawVal.trim());
    }
  }

  function renderImportPreview(data) {
    const box = $("import-preview-box");
    const fmtEl = $("import-preview-format");
    const statsEl = $("import-preview-stats");
    const listEl = $("import-preview-list");
    const errEl = $("import-preview-errors");
    if (!box || !listEl) return;

    const preview = Array.isArray(data.preview) ? data.preview : [];
    const errs = Array.isArray(data.errors) ? data.errors : [];
    const validCnt = Number(data.valid_count != null ? data.valid_count : preview.length);
    const isPartialWarn = Boolean(data.partial || (errs.length > 0 && validCnt > 0));
    box.classList.toggle("is-partial-warn", isPartialWarn);
    if (fmtEl) {
      fmtEl.textContent = (isPartialWarn ? "部分识别：" : "已识别：") + (data.detected_format || "自动识别");
      fmtEl.classList.toggle("tag-warn", isPartialWarn);
      fmtEl.classList.toggle("tag-accent", !isPartialWarn);
    }
    if (statsEl) {
      const parts = ["有效 " + validCnt + " 条"];
      if (data.create_count) parts.push("新增 " + data.create_count);
      if (data.update_count) parts.push("更新 " + data.update_count);
      if (data.skip_count) parts.push("跳过 " + data.skip_count);
      if (data.duplicate_count) parts.push("批内合并 " + data.duplicate_count);
      if (errs.length) parts.push("拦截 " + errs.length);
      statsEl.textContent = parts.join(" · ");
    }

    const actionBadge = {
      create: ["新增", "badge-ok"],
      update: ["覆盖更新", "badge-info"],
      skip: ["跳过已有", "badge-muted"],
    };
    listEl.innerHTML = preview.map((item) => {
      const meta = actionBadge[item.action] || ["导入", "badge-info"];
      let tokDesc = "";
      if (item.cred_type_label && String(item.cred_type_label).trim()) {
        tokDesc = String(item.cred_type_label).trim();
      } else if (item.has_at && item.has_rt) {
        tokDesc = "AT + RT";
      } else if (item.has_rt) {
        tokDesc = "仅 RT";
      } else if (item.has_at) {
        tokDesc = "仅 AT";
      } else {
        tokDesc = "有效凭据";
      }
      const expStr = item.rt_exp
        ? ("RT 至 " + String(item.rt_exp).slice(0, 10))
        : (item.at_exp ? ("AT 至 " + String(item.at_exp).slice(0, 10)) : "");
      const remarkHtml = item.remark ? '<span class="muted">· ' + escapeHtml(item.remark) + "</span>" : "";
      const stateHtml = item.enabled === false ? '<span class="badge badge-muted">导入为暂停</span>' : "";
      return (
        '<div class="import-preview-item">'
        + '<div class="import-preview-left">'
        + '<span class="import-preview-phone">' + escapeHtml(item.masked_phone) + "</span>"
        + '<span class="badge ' + meta[1] + '">' + meta[0] + "</span>"
        + stateHtml
        + remarkHtml
        + "</div>"
        + '<div class="import-preview-right">' + escapeHtml(tokDesc + (expStr ? " · " + expStr : "")) + "</div>"
        + "</div>"
      );
    }).join("");

    if (errEl) {
      if (errs.length) {
        const warnHead = isPartialWarn
          ? ('<div class="import-partial-warn-head">部分凭据未通过校验，共拦截 ' + errs.length + " 条异常项（其余有效项可正常导入）：</div>")
          : "";
        errEl.innerHTML = warnHead
          + errs.slice(0, 8).map((e) => "<div>× " + escapeHtml(e) + "</div>").join("")
          + (errs.length > 8 ? "<div>... 另有 " + (errs.length - 8) + " 条异常未展开</div>" : "");
        errEl.classList.remove("hidden");
      } else {
        errEl.innerHTML = "";
        errEl.classList.add("hidden");
      }
    }
    box.classList.remove("hidden");
  }

  function syncImportModalForEdition(edition) {
    const ed = String(edition || "cn");
    const titleEl = $("modal-import-title");
    const subEl = $("modal-import-subtitle");
    const chipsEl = $("import-format-chips");
    const rawEl = $("import-raw");
    if (isGenericPlatform(ed)) {
      const meta = PLATFORM_UI_META[ed] || {};
      if (titleEl) titleEl.textContent = "导入 " + (meta.name || ed) + " 账号凭据";
      if (subEl) subEl.textContent = "支持拖拽上传或直接粘贴，自动解析并存入 " + (meta.name || ed) + " 独立隔离保险库（0600）";
      if (chipsEl) {
        chipsEl.innerHTML = (meta.importChips || ["JSON 备份", "文本行"])
          .map((t) => '<span class="format-chip">' + escapeHtml(t) + "</span>")
          .join("");
      }
      if (rawEl) rawEl.placeholder = meta.importPlaceholder || "请粘贴凭据内容或上传文件";
      return;
    }
    const isIntl = ed === "intl";
    if (titleEl) titleEl.textContent = isIntl ? "全格式导入国际版凭据（workbuddy.ai）" : "全格式导入账号凭据";
    if (subEl) {
      subEl.textContent = isIntl
        ? "支持上传或粘贴国际版凭据，自动拦截国内版令牌防止串区"
        : "支持文件上传或直接粘贴，自动识别多种格式并拦截加密信封与异常令牌";
    }
    if (chipsEl) {
      chipsEl.innerHTML = isIntl
        ? [
            "备注|AT|uid|RT",
            "WORKBUDDY_INTL_TOKENS",
            "JSON / Agent2API / Magpie",
            "wb_intl_tokens.json",
            "CSV / Excel",
            "YAML 清单",
          ].map((t) => '<span class="format-chip">' + escapeHtml(t) + "</span>").join("")
        : [
            "手机号:AT:RT",
            "WORKBUDDY_REFRESH_TOKEN",
            "JSON / Agent2API / Magpie",
            "CSV / Excel",
            "TSV 制表符",
            "---- 四横杠",
            "| 竖线",
            "YAML / INI / JSONL",
          ].map((t) => '<span class="format-chip">' + escapeHtml(t) + "</span>").join("");
    }
    if (rawEl) {
      rawEl.placeholder = isIntl
        ? "可粘贴 备注|访问令牌|uid|刷新令牌、WORKBUDDY_INTL_TOKENS=\"...\"、国际版 JSON/CSV/YAML 或拖拽文件"
        : "可直接粘贴任意格式的凭据文本、JSON 备份、CSV/Excel 表格内容、环境变量行，或通过上方按钮导入本地文件";
    }
  }

  function renderExportFormatGrid() {
    const grid = $("export-format-grid");
    if (!grid) return;
    const ed = state.accountEdition || "cn";
    const defs = getActiveExportFormatDefs(ed);
    let currentFmt = ed === "intl" ? state.exportIntlFormat : (isGenericPlatform(ed) ? state.exportPlatformFormat[ed] : state.exportFormat);
    if (!defs.some((x) => x.id === currentFmt) && defs.length) {
      currentFmt = defs[0].id;
      if (isGenericPlatform(ed)) state.exportPlatformFormat[ed] = currentFmt;
    }
    grid.innerHTML = defs.map((f) => {
      const active = f.id === currentFmt;
      return (
        '<button type="button" class="export-fmt-card' + (active ? " is-active" : "") + '" data-export-fmt="' + f.id + '" role="radio" aria-checked="' + (active ? "true" : "false") + '">'
        + '<div class="export-fmt-top">'
        + '<span class="export-fmt-name">' + escapeHtml(f.name) + "</span>"
        + '<span class="export-fmt-ext">' + escapeHtml(f.ext) + "</span>"
        + "</div>"
        + '<div class="export-fmt-desc">' + escapeHtml(f.desc) + "</div>"
        + "</button>"
      );
    }).join("");
  }

  function syncExportFormatOptions(resetRemarkDefault) {
    const ed = state.accountEdition || "cn";
    const checksWrap = $("export-checks-wrap");
    const sampleEl = $("export-sample-code");
    const fmtHintEl = $("export-format-hint");
    if (isGenericPlatform(ed)) {
      if (checksWrap) checksWrap.classList.add("hidden");
      if (fmtHintEl) fmtHintEl.classList.add("hidden");
      const defs = getActiveExportFormatDefs(ed);
      const curFmt = state.exportPlatformFormat[ed] || (defs[0] && defs[0].id) || "json";
      const samples = (PLATFORM_UI_META[ed] && PLATFORM_UI_META[ed].exportSamples) || {};
      if (sampleEl) sampleEl.textContent = samples[curFmt] || "（脱敏结构预览）";
      return;
    }
    const isIntl = ed === "intl";
    if (isIntl) {
      if (checksWrap) checksWrap.classList.add("hidden");
      const defIntl = INTL_EXPORT_FORMAT_DEFS.find((x) => x.id === state.exportIntlFormat) || INTL_EXPORT_FORMAT_DEFS[0];
      if (sampleEl) sampleEl.textContent = buildIntlExportSample(defIntl.id);
      if (fmtHintEl) {
        if (defIntl.id === "magpie") {
          fmtHintEl.textContent = "Magpie 导入说明：在 Magpie 的「WorkBuddy AI（workbuddy-ai）」分组选择「从文件导入账号」即可批量导入；导入时 Magpie 会向官方续期一次刷新令牌，原面板持有的旧刷新令牌可能随之轮换失效。";
          fmtHintEl.classList.remove("hidden");
        } else {
          fmtHintEl.classList.add("hidden");
        }
      }
      return;
    }
    if (checksWrap) checksWrap.classList.remove("hidden");
    const def = EXPORT_FORMAT_DEFS.find((x) => x.id === state.exportFormat) || EXPORT_FORMAT_DEFS[0];
    const remarkCb = $("export-include-remark");
    const remarkWrap = $("export-remark-option-wrap");
    const remarkLbl = $("export-remark-option-label");
    const rtOnlyCb = $("export-rt-only");

    if (fmtHintEl) {
      if (def.id === "magpie") {
        fmtHintEl.textContent = "Magpie 导入说明：在 Magpie 的「WorkBuddy（workbuddy）」国内版分组选择「从文件导入账号」即可批量导入；导入时 Magpie 会立即向官方续期换发新刷新令牌，本面板内对应账号的旧刷新令牌将随即失效，请留意勿两边混用同一刷新令牌。";
        fmtHintEl.classList.remove("hidden");
      } else {
        fmtHintEl.classList.add("hidden");
      }
    }

    if (remarkCb && remarkWrap) {
      if (!def.allowRemark) {
        remarkCb.checked = false;
        remarkCb.disabled = true;
        remarkWrap.classList.add("is-disabled");
        if (remarkLbl) remarkLbl.textContent = "当前格式为上游纯净环境变量，自动省略备注以防解析冲突";
      } else {
        remarkCb.disabled = false;
        remarkWrap.classList.remove("is-disabled");
        if (resetRemarkDefault) {
          remarkCb.checked = Boolean(def.defaultRemark);
        }
        if (remarkLbl) {
          remarkLbl.textContent = def.id === "lines"
            ? "在行尾附带第 4 段备注（仅本面板导入可识别；给上游脚本用建议不勾）"
            : "保留账号备注信息";
        }
      }
    }
    if (sampleEl) {
      sampleEl.textContent = buildExportSample(
        def.id,
        Boolean(rtOnlyCb && rtOnlyCb.checked),
        Boolean(remarkCb && remarkCb.checked && def.allowRemark)
      );
    }
  }

  function updateExportScopeView() {
    const counts = getExportScopeCounts();
    const selBtn = $("btn-export-scope-selected");
    if (state.exportScope === "selected" && counts.selected === 0) {
      state.exportScope = "all";
    }
    document.querySelectorAll("#export-scope-group [data-export-scope]").forEach((btn) => {
      const sc = btn.dataset.exportScope;
      const cntEl = btn.querySelector("[data-exp-cnt]");
      if (cntEl) cntEl.textContent = String(counts[sc] || 0);
      const isActive = sc === state.exportScope;
      btn.classList.toggle("active", isActive);
      btn.setAttribute("aria-checked", isActive ? "true" : "false");
    });
    if (selBtn) selBtn.disabled = counts.selected === 0;

    const currentCnt = counts[state.exportScope] || 0;
    const hint = $("export-scope-hint");
    if (hint) {
      hint.textContent = currentCnt > 0
        ? ("预计导出 " + currentCnt + " 个账号")
        : "当前筛选范围暂无可导出账号";
    }
    const copyBtn = $("btn-export-copy");
    const dlBtn = $("btn-export-download");
    if (copyBtn) copyBtn.disabled = currentCnt === 0;
    if (dlBtn) dlBtn.disabled = currentCnt === 0;
  }

  function renderGenericAccountsManage(accounts, pid) {
    const selSet = getSelectedSetForEdition(pid);
    const wrap = $("accounts-manage-list");
    const summaryEl = $("accounts-filter-summary");
    const clearBtn = $("btn-clear-account-search");
    const meta = PLATFORM_UI_META[pid] || {};
    if (clearBtn) clearBtn.classList.toggle("hidden", !state.accountSearch);

    if (!accounts.length) {
      if (summaryEl) summaryEl.textContent = "";
      updateBatchBar([], pid);
      const hint = meta.hasInteractiveAuth
        ? ("请点击上方「" + meta.authLabel + "」或「导入 " + meta.shortName + " 凭据」接入账号。")
        : ("请点击上方「导入 " + meta.shortName + " 凭据」粘贴或上传凭据文件接入账号。");
      wrap.innerHTML = '<div class="empty-box"><div>当前 ' + escapeHtml(meta.name || pid) + " 保险库为空，" + escapeHtml(hint) + "</div></div>";
      return;
    }

    const kw = (state.accountSearch || "").trim().toLowerCase();
    const filter = state.accountFilter || "all";
    const filtered = sortAccounts(
      accounts.filter((acc) => {
        if (filter !== "all" && acc.health !== filter) return false;
        if (!kw) return true;
        const cs = resolveAccountCheckinStatus(acc);
        const hay = [acc.display_name, acc.label, acc.remark, acc.cred_summary, acc.last_run_message, acc.last_expiry_text, cs.label, cs.reason, cs.summary].join(" ").toLowerCase();
        return hay.indexOf(kw) !== -1;
      }),
      state.accountSort
    );
    if (summaryEl) {
      summaryEl.textContent = (kw || filter !== "all")
        ? ("显示 " + filtered.length + " / " + accounts.length + " 个账号")
        : ("共 " + accounts.length + " 个账号");
    }
    if (!filtered.length) {
      updateBatchBar([], pid);
      wrap.innerHTML = '<div class="empty-box"><div>未找到符合条件的账号。</div><button type="button" class="btn btn-xs btn-secondary" data-reset-acc-filter="1">清空筛选</button></div>';
      return;
    }

    updateBatchBar(filtered.map((a) => a.id), pid);
    const modes = EDITION_MODE_OPTIONS[pid] || [["full", "立即签到"]];
    const secondMode = modes[1] || null;

    wrap.innerHTML = filtered.map((acc, idx) => {
      const checked = selSet.has(acc.id);
      const cs = resolveAccountCheckinStatus(acc);
      const shownName = maskPrivacyAccountSlot(idx, acc.display_name || acc.id);
      const shownCredSummary = isPrivacyOn() ? "隐私模式已隐藏标识" : (acc.cred_summary || "");
      const creditsText = acc.last_credits != null ? (formatNumber(acc.last_credits) + " 积分/额度") : "等待首次同步";
      const badges = (acc.meta_badges || []).map((b) => '<span class="plat-meta-pill">' + escapeHtml(b) + "</span>").join("");
      const manualHtml = acc.needs_manual_action && acc.manual_action_url
        ? ('<div class="raccoon-manual-notice"><span>今日每日积分尚未自动发放（可能需人工前往官网完成滑块验证）</span>' +
           '<a class="btn btn-xs btn-primary" href="' + escapeHtml(acc.manual_action_url) + '" target="_blank" rel="noopener noreferrer">前往官网领取</a></div>')
        : "";
      const runningPillHtml = renderAccountRunningPill(acc, pid);
      const rowExtraCls =
        (checked ? " is-selected" : "") +
        (acc.health === "expired" ? " is-danger" : (acc.health === "expiring" ? " is-warn" : "")) +
        (isCheckinHardFailedState(cs.state) ? " is-checkin-failed" : "") +
        (runningPillHtml ? " is-account-running" : "");
      return (
        '<div class="account-manage-row' + rowExtraCls + '">' +
        '  <div class="acc-row-head">' +
        '    <div class="acc-row-identity">' +
        '      <input type="checkbox" class="acc-select-check" data-acc-select="' + escapeHtml(acc.id) + '"' + (checked ? " checked" : "") + ' aria-label="勾选账号 ' + escapeHtml(shownName) + '">' +
        '      <div class="phone-avatar"><span class="plat-dot is-' + escapeHtml(pid) + '"></span></div>' +
        '      <div class="acc-id-stack">' +
        '        <div class="acc-id-line">' +
        '          <strong class="account-phone' + (isPrivacyOn() ? " privacy-masked" : "") + '">' + escapeHtml(shownName) + "</strong>" +
        "          " + runningPillHtml +
        "          " + renderCredHealthBadge(acc) +
        '          <span class="credit-pill">' + escapeHtml(creditsText) + "</span>" +
        (acc.last_streak ? ('<span class="plat-meta-pill">' + escapeHtml(acc.last_streak) + "</span>") : "") +
        "        </div>" +
        '        <div class="plat-meta-badges">' + badges + (acc.last_expiry_text ? ('<span class="plat-meta-pill">' + escapeHtml(acc.last_expiry_text) + "</span>") : "") + "</div>" +
        "      </div>" +
        "    </div>" +
        '    <div class="account-actions-group">' +
        (acc.health === "expired" && meta.hasInteractiveAuth
          ? ('<button type="button" class="btn btn-xs btn-danger" data-acc-relogin="' + escapeHtml(acc.id) + '" data-acc-edition="' + escapeHtml(pid) + '">重新登录</button>')
          : "") +
        '      <button type="button" class="btn btn-xs btn-primary" data-acc-run="full" data-acc-id="' + escapeHtml(acc.id) + '" data-acc-edition="' + escapeHtml(pid) + '">' + escapeHtml(modes[0][1]) + "</button>" +
        (secondMode ? ('<button type="button" class="btn btn-xs btn-secondary" data-acc-run="' + escapeHtml(secondMode[0]) + '" data-acc-id="' + escapeHtml(acc.id) + '" data-acc-edition="' + escapeHtml(pid) + '">' + escapeHtml(secondMode[1]) + "</button>") : "") +
        (meta.supportsSingleRefresh ? ('<button type="button" class="btn btn-xs btn-secondary" data-acc-refresh="' + escapeHtml(acc.id) + '" data-acc-edition="' + escapeHtml(pid) + '">立即续期</button>') : "") +
        '      <button type="button" class="btn btn-xs btn-ghost" data-acc-remark="' + escapeHtml(acc.id) + '" data-acc-masked="' + escapeHtml(shownName) + '" data-cur-remark="' + escapeHtml(acc.remark || "") + '" data-acc-edition="' + escapeHtml(pid) + '">改备注</button>' +
        '      <button type="button" class="btn btn-xs btn-ghost" data-acc-toggle="' + escapeHtml(acc.id) + '" data-cur-enabled="' + (acc.enabled ? "1" : "0") + '" data-acc-edition="' + escapeHtml(pid) + '">' + (acc.enabled ? "暂停" : "启用") + "</button>" +
        '      <button type="button" class="btn btn-xs btn-danger" data-acc-delete="' + escapeHtml(acc.id) + '" data-acc-masked="' + escapeHtml(shownName) + '" data-acc-edition="' + escapeHtml(pid) + '">删除</button>' +
        "    </div>" +
        "  </div>" +
        manualHtml +
        '  <div class="acc-status-tail">' +
        renderManageCheckinStatusInline(acc, pid) +
        (shownCredSummary ? ('    <span class="acc-iss-hint">' + escapeHtml(shownCredSummary) + "</span>") : "") +
        "  </div>" +
        "</div>"
      );
    }).join("");
  }

  function renderAccountsManage(accounts, edition) {
    const ed = edition || state.accountEdition || "cn";
    if (isGenericPlatform(ed)) {
      renderGenericAccountsManage(accounts, ed);
      return;
    }
    const isIntl = ed === "intl";
    const selSet = getSelectedSetForEdition(ed);
    const wrap = $("accounts-manage-list");
    const summaryEl = $("accounts-filter-summary");
    const clearBtn = $("btn-clear-account-search");
    if (clearBtn) {
      clearBtn.classList.toggle("hidden", !state.accountSearch);
    }

    if (!accounts.length) {
      if (summaryEl) summaryEl.textContent = "";
      updateBatchBar([], ed);
      wrap.innerHTML = isIntl
        ? '<div class="empty-box"><div>当前国际版账号保险库为空，请使用「网页一键授权登录」或「导入国际版凭据」加入账号。</div></div>'
        : '<div class="empty-box"><div>当前账号保险库为空，请使用「短信验证码登录添加」或「导入凭据」加入账号。</div></div>';
      return;
    }

    const kw = (state.accountSearch || "").trim().toLowerCase();
    const filter = state.accountFilter || "all";
    const filtered = sortAccounts(
      accounts.filter((acc) => {
        if (filter !== "all" && acc.health !== filter) return false;
        if (!kw) return true;
        const cs = resolveAccountCheckinStatus(acc);
        const haystack = [
          acc.masked_phone,
          acc.masked_uid,
          acc.display_name,
          acc.nickname,
          acc.remark,
          acc.health_label,
          acc.last_message,
          cs.label,
          cs.reason,
          cs.summary,
          acc.at_meta && acc.at_meta.iss,
          acc.last_summary && acc.last_summary.credits_expiry,
          acc.last_summary && acc.last_summary.credits_expiry_detail && acc.last_summary.credits_expiry_detail.nearest_full_date,
        ]
          .join(" ")
          .toLowerCase();
        return haystack.indexOf(kw) !== -1;
      }),
      state.accountSort
    );

    if (summaryEl) {
      summaryEl.textContent = (kw || filter !== "all")
        ? "显示 " + filtered.length + " / " + accounts.length + " 个账号"
        : "共 " + accounts.length + " 个账号";
    }

    if (!filtered.length) {
      updateBatchBar([], ed);
      wrap.innerHTML =
        '<div class="empty-box">' +
        "  <div>当前搜索或状态筛选条件下未找到匹配账号。</div>" +
        '  <button type="button" class="btn btn-xs btn-secondary" data-reset-acc-filter="1">清空筛选条件</button>' +
        "</div>";
      return;
    }

    updateBatchBar(filtered.map((a) => String(a.id)), ed);

    const renderLedgerTokenCell = (label, iconSvg, meta, warnThreshold) => {
      const expStr = (meta && meta.exp_str) || "未知";
      const days = meta && meta.days_left != null ? Number(meta.days_left) : null;
      const expired = Boolean(meta && meta.expired);
      let toneCls = "";
      let mainText = expStr;
      let subBadge = "";
      if (days != null && Number.isFinite(days)) {
        if (expired || days <= 0) {
          toneCls = " is-danger";
          mainText = expStr !== "未知" && expStr.length >= 10 ? expStr.slice(5, 10) : "已过期";
          subBadge = '<span class="ledger-sub-pill is-danger">已过期</span>';
        } else {
          mainText = expStr.length >= 10 ? expStr.slice(5, 10) : expStr;
          const isWarn = days <= warnThreshold;
          if (isWarn) toneCls = " is-warn";
          subBadge = '<span class="ledger-sub-pill' + (isWarn ? " is-warn" : "") + '">剩 ' + escapeHtml(days) + " 天</span>";
        }
      }
      return (
        '<div class="acc-ledger-cell' + toneCls + '" title="' + escapeHtml(label + "：" + expStr) + '">' +
        '  <div class="acc-ledger-label">' + iconSvg + "<span>" + escapeHtml(label) + "</span></div>" +
        '  <div class="acc-ledger-val">' +
        '    <span class="ledger-main">' + escapeHtml(mainText) + "</span>" +
        subBadge +
        "  </div>" +
        "</div>"
      );
    };

    const renderLedgerCreditExpiryCell = (sm) => {
      const edInfo = getCreditExpiryDetail(sm);
      const tip = escapeHtml(buildCreditExpiryTooltip(edInfo));
      if (!edInfo.has_data) {
        return (
          '<div class="acc-ledger-cell is-expiry-cell" title="' + tip + '">' +
          '  <div class="acc-ledger-label">' + UI_ICONS.hourglass + "<span>积分到期</span></div>" +
          '  <div class="acc-ledger-val"><span class="ledger-main is-muted">待首次同步</span></div>' +
          "</div>"
        );
      }
      if (edInfo.fallback_text || !edInfo.nearest_points) {
        return (
          '<div class="acc-ledger-cell is-expiry-cell" title="' + tip + '">' +
          '  <div class="acc-ledger-label">' + UI_ICONS.hourglass + "<span>积分到期</span></div>" +
          '  <div class="acc-ledger-val"><span class="ledger-main">' + escapeHtml(edInfo.fallback_text || edInfo.raw || "暂无近期到期") + "</span></div>" +
          "</div>"
        );
      }
      const toneCls = edInfo.urgency === "today" ? " is-danger" : (edInfo.urgency === "soon" ? " is-warn" : "");
      const verb = edInfo.nearest_tag === "月包清零" ? "清零" : "到期";
      const shortDate = (edInfo.nearest_full_date && edInfo.nearest_full_date.length >= 10)
        ? edInfo.nearest_full_date.slice(5, 10)
        : (edInfo.nearest_date || "");
      const whenPrefix = edInfo.urgency === "today" ? "今天" : (edInfo.nearest_days_left === 1 ? "明天" : (shortDate + " "));
      const mainLabel = whenPrefix + verb + " " + formatNumber(edInfo.nearest_points) + " 分";
      let subHtml = "";
      if (edInfo.soon_points > 0 && Number(edInfo.soon_points) > Number(edInfo.nearest_points)) {
        subHtml = '<span class="ledger-sub-pill' + toneCls + '">' + (edInfo.soon_days || 7) + "天内 " + escapeHtml(formatNumber(edInfo.soon_points)) + " 分</span>";
      } else if (edInfo.nearest_when && edInfo.urgency !== "today" && edInfo.nearest_days_left !== 1) {
        subHtml = '<span class="ledger-sub-pill' + toneCls + '">' + escapeHtml(edInfo.nearest_when) + "</span>";
      }
      return (
        '<div class="acc-ledger-cell is-expiry-cell' + toneCls + '" title="' + tip + '">' +
        '  <div class="acc-ledger-label">' + UI_ICONS.hourglass + "<span>积分到期</span></div>" +
        '  <div class="acc-ledger-val">' +
        '    <span class="ledger-main' + toneCls + '">' + escapeHtml(mainLabel) + "</span>" +
        subHtml +
        "  </div>" +
        "</div>"
      );
    };

    wrap.innerHTML = filtered
      .map((acc, idx) => {
        const idStr = String(acc.id);
        const isSelected = selSet.has(idStr);
        const checked = isSelected ? " checked" : "";
        const cs = resolveAccountCheckinStatus(acc);
        const iss = (acc.at_meta && acc.at_meta.iss) || (isIntl ? "https://www.workbuddy.ai" : "未知签发域");
        const rawPrimaryTitle = isIntl ? (acc.display_name || acc.masked_uid) : acc.masked_phone;
        const primaryTitle = isPrivacyOn() ? ((isIntl ? "国际账号 #" : "国内账号 #") + (idx + 1)) : rawPrimaryTitle;
        const avatarTxt = isPrivacyOn()
          ? ("#" + (idx + 1))
          : (isIntl ? rawPrimaryTitle.slice(0, 2).toUpperCase() : (acc.masked_phone || "??").slice(-2));
        const sm = acc.last_summary || {};
        const hasCredits = sm.credits_num != null && Number.isFinite(Number(sm.credits_num));
        const levelSuffix = sm.level && sm.level !== "?" ? (" · Lv." + sm.level) : "";
        const creditPillHtml = hasCredits
          ? '<span class="credit-inline-pill">' + UI_ICONS.sparkle + "<span>" + escapeHtml(formatNumber(sm.credits_num) + " 积分" + levelSuffix) + "</span></span>"
          : "";
        const remarkLabel = isIntl
          ? (acc.remark || (acc.nickname ? ("昵称：" + acc.nickname) : ""))
          : acc.remark;
        const remarkChipHtml = isPrivacyOn()
          ? '<span class="acc-remark-muted">隐私已隐藏</span>'
          : (remarkLabel
            ? '<span class="remark-chip" title="' + escapeHtml(remarkLabel) + '">' + UI_ICONS.tag + "<span>" + escapeHtml(remarkLabel) + "</span></span>"
            : '<span class="acc-remark-muted">未设备注</span>');
        const uidChipHtml = isIntl
          ? '<span class="remark-chip" title="脱敏国际版标识">' + UI_ICONS.globe + "<span>" + escapeHtml(isPrivacyOn() ? "UID 已隐藏" : acc.masked_uid) + "</span></span>"
          : "";

        const streakBadges = [];
        if (isIntl) {
          if (sm.checkin_streak != null && sm.checkin_streak !== "?") {
            streakBadges.push('<span class="acc-streak-pill is-intl">连登 ' + escapeHtml(sm.checkin_streak) + " 天</span>");
          }
          if (sm.report_ok === true) {
            streakBadges.push('<span class="acc-streak-pill is-ok">活跃已上报</span>');
          }
        } else {
          if (sm.checkin_streak != null && sm.checkin_streak !== "?") {
            streakBadges.push('<span class="acc-streak-pill">连签 ' + escapeHtml(sm.checkin_streak) + " 天</span>");
          }
          if (sm.active_streak != null && sm.active_streak !== "?") {
            streakBadges.push('<span class="acc-streak-pill is-neutral">活跃 ' + escapeHtml(sm.active_streak) + " 天</span>");
          }
        }
        const statusMsg = cs.reason || cs.summary || acc.last_message || "等待首次执行同步";
        const updatedRaw = String(acc.updated || "未知");
        const updatedShort = updatedRaw.length >= 16 ? updatedRaw.slice(5, 16) : updatedRaw;

        const runningPillHtml = renderAccountRunningPill(acc, ed);
        const rowStateCls =
          (acc.health === "expired" ? " is-expired" : (acc.health === "expiring" ? " is-expiring" : "")) +
          (isCheckinHardFailedState(cs.state) ? " is-checkin-failed" : "") +
          (runningPillHtml ? " is-account-running" : "") +
          (isSelected ? " is-selected" : "") +
          (isIntl ? " is-intl-row" : "");
        const rtWarnDays = isIntl ? 14 : 7;

        const isExpiredRow = acc.health === "expired";
        const managePrimaryBtn = isExpiredRow
          ? (isIntl
            ? '<button type="button" class="btn btn-xs btn-relogin-intl" data-acc-relogin="' + escapeHtml(idStr) + '" data-acc-edition="intl">重新授权</button>'
            : '<button type="button" class="btn btn-xs btn-relogin" data-acc-relogin="' + escapeHtml(idStr) + '" data-acc-edition="cn">重新登录</button>')
          : '<button type="button" class="btn btn-xs btn-primary' + (isIntl ? " btn-intl-primary" : "") + '" data-acc-run="full" data-acc-edition="' + ed + '" data-acc-id="' + escapeHtml(idStr) + '">' + (isIntl ? "立即活跃" : "立即签到") + "</button>";

        return (
          '<div class="account-manage-row' + rowStateCls + '">' +
          '  <div class="acc-row-top">' +
          '    <div class="acc-row-lead">' +
          '      <input type="checkbox" class="acc-select-check" data-acc-select="' + escapeHtml(idStr) + '" aria-label="勾选账号 ' + escapeHtml(primaryTitle) + '"' + checked + ">" +
          '      <div class="account-avatar ' + (isIntl ? "is-intl-avatar " : "") + escapeHtml(acc.health) + '">' + escapeHtml(avatarTxt) + "</div>" +
          '      <div class="acc-row-title-block">' +
          '        <div class="account-title-row">' +
          '          <span class="account-phone">' + escapeHtml(primaryTitle) + "</span>" +
          "          " + runningPillHtml +
          "          " + renderCredHealthBadge(acc) +
          uidChipHtml +
          remarkChipHtml +
          creditPillHtml +
          "        </div>" +
          "      </div>" +
          "    </div>" +
          '    <div class="account-actions-group">' +
          "      " + managePrimaryBtn +
          '      <button type="button" class="btn btn-xs btn-secondary" data-acc-refresh="' + escapeHtml(idStr) + '" data-acc-edition="' + ed + '">' + (isExpiredRow ? "尝试续期" : "立即续期") + "</button>" +
          '      <span class="action-divider" aria-hidden="true"></span>' +
          '      <button type="button" class="btn btn-xs btn-ghost" data-acc-copy="' + escapeHtml(idStr) + '" data-acc-edition="' + ed + '">复制摘要</button>' +
          '      <button type="button" class="btn btn-xs btn-ghost" data-acc-remark="' + escapeHtml(idStr) + '" data-acc-edition="' + ed + '" data-cur-remark="' + escapeHtml(acc.remark || "") + '" data-acc-masked="' + escapeHtml(primaryTitle) + '">改备注</button>' +
          '      <button type="button" class="btn btn-xs btn-ghost" data-acc-toggle="' + escapeHtml(idStr) + '" data-acc-edition="' + ed + '" data-cur-enabled="' + (acc.enabled ? "1" : "0") + '">' +
          (acc.enabled ? "暂停" : "启用") + "</button>" +
          '      <button type="button" class="btn btn-xs btn-danger" data-acc-delete="' + escapeHtml(idStr) + '" data-acc-edition="' + ed + '" data-acc-masked="' + escapeHtml(primaryTitle) + '">删除</button>' +
          "    </div>" +
          "  </div>" +
          '  <div class="acc-ledger-bar">' +
          renderLedgerCreditExpiryCell(sm) +
          renderLedgerTokenCell("访问到期", UI_ICONS.key, acc.at_meta, 5) +
          renderLedgerTokenCell("刷新到期", UI_ICONS.shield, acc.rt_meta, rtWarnDays) +
          '    <div class="acc-ledger-cell" title="' + escapeHtml("最近轮换时间：" + updatedRaw) + '">' +
          '      <div class="acc-ledger-label">' + UI_ICONS.clock + "<span>最近轮换</span></div>" +
          '      <div class="acc-ledger-val"><span class="ledger-main">' + escapeHtml(updatedShort) + "</span></div>" +
          "    </div>" +
          "  </div>" +
          '  <div class="acc-row-foot" title="' + escapeHtml("签发域：" + iss + " ｜ " + cs.label + "：" + statusMsg) + '">' +
          '    <div class="acc-row-foot-left">' +
          streakBadges.join("") +
          renderManageCheckinStatusInline(acc, ed) +
          "    </div>" +
          '    <span class="acc-iss-hint">' + escapeHtml(iss.replace(/^https?:\/\//, "")) + "</span>" +
          "  </div>" +
          "</div>"
        );
      })
      .join("");
  }

  function renderTaskAliasCheatSheet() {
    const grid = $("task-alias-grid");
    if (!grid) return;
    grid.innerHTML = TASK_ALIAS_DEFS.map(([code, desc]) => {
      return (
        '<div class="task-alias-item">' +
        '  <div class="task-alias-info">' +
        '    <span class="task-alias-code">' + escapeHtml(code) + "</span>" +
        '    <span class="task-alias-desc">' + escapeHtml(desc) + "</span>" +
        "  </div>" +
        '  <div class="task-alias-btns">' +
        '    <button type="button" class="alias-mini-btn" data-alias-target="opt-tasks" data-alias-code="' + escapeHtml(code) + '" title="追加到白名单">+白</button>' +
        '    <button type="button" class="alias-mini-btn" data-alias-target="opt-skip-tasks" data-alias-code="' + escapeHtml(code) + '" title="追加到黑名单">+黑</button>' +
        "  </div>" +
        "</div>"
      );
    }).join("");
  }

  function updateNetworkNavBadge(net) {
    const badge = $("nav-badge-network");
    if (!badge) return;
    const proxied = Number((net && net.summary && net.summary.proxied_count) || 0);
    badge.textContent = String(proxied);
    badge.classList.toggle("hidden", proxied <= 0);
  }

  function renderNetworkView() {
    const net = state.network;
    if (!net) return;
    const profiles = Array.isArray(net.profiles) ? net.profiles : [];
    const routes = Array.isArray(net.routes) ? net.routes : [];
    const sum = net.summary || {};
    const routeNameMap = {};
    routes.forEach((r) => {
      routeNameMap[r.id] = r.short_name || r.name || r.id;
    });

    if ($("net-kpi-profiles")) $("net-kpi-profiles").textContent = (sum.profile_count || 0) + " 条";
    if ($("net-kpi-proxied")) $("net-kpi-proxied").textContent = (sum.proxied_count || 0) + " 项";
    if ($("net-kpi-proxied-sub")) {
      $("net-kpi-proxied-sub").textContent = sum.custom_count
        ? ("其中 " + sum.custom_count + " 项为独立自定义代理")
        : "全部经线路池统一托管";
    }
    if ($("net-kpi-direct")) $("net-kpi-direct").textContent = (sum.direct_count || 0) + " 项";

    const hp = state.networkHostProbe;
    if ($("net-kpi-host-exit") && $("net-kpi-host-loc")) {
      if (!hp) {
        $("net-kpi-host-exit").textContent = "点击探测";
        $("net-kpi-host-loc").textContent = "用于核对直连所处机房地区";
      } else if (hp.ok) {
        $("net-kpi-host-exit").textContent = hp.exit_ip || "可达";
        $("net-kpi-host-loc").textContent = (hp.location || "直连出口") + " · " + hp.latency_ms + " ms";
      } else {
        $("net-kpi-host-exit").textContent = "探测失败";
        $("net-kpi-host-loc").textContent = hp.message || "无法获取出口地址";
      }
    }

    const adoptBanner = $("net-adopt-banner");
    const adoptable = Array.isArray(sum.adoptable_targets) ? sum.adoptable_targets : [];
    if (adoptBanner) {
      if (adoptable.length > 0) {
        const names = adoptable.map((a) => a.name).join("、");
        if ($("net-adopt-desc")) {
          $("net-adopt-desc").textContent =
            "检测到 " + names + " 已配置独立代理，可一键无明文收编为可复用线路（自动关联全部相同代理目标）。";
        }
        adoptBanner.classList.remove("hidden");
      } else {
        adoptBanner.classList.add("hidden");
      }
    }

    const pGrid = $("net-profiles-grid");
    if (pGrid) {
      if (!profiles.length) {
        pGrid.innerHTML =
          '<div class="net-empty-box">' +
          "<div>尚未创建可复用代理线路。新建后可在下方总表一键分配给各平台，换代理时改一处全盘生效。</div>" +
          '<div class="btn-group">' +
          (adoptable.length
            ? '<button type="button" class="btn btn-sm btn-primary" data-net-action="adopt-open">一键收编现有独立代理</button>'
            : "") +
          '<button type="button" class="btn btn-sm btn-secondary" data-net-action="add-profile">+ 新建代理线路</button>' +
          "</div></div>";
      } else {
        pGrid.innerHTML = profiles
          .map((p) => {
            const regCls = p.region === "cn" ? "is-cn" : (p.region === "global" ? "is-global" : "");
            const regLbl = NET_REGION_LABELS[p.region] || "自定义";
            const bound = Array.isArray(p.bound_targets) ? p.bound_targets : [];
            const boundHtml = bound.length
              ? bound.map((tid) => '<span class="net-bound-chip">' + escapeHtml(routeNameMap[tid] || tid) + "</span>").join("")
              : '<span class="muted" style="font-size:12px;">暂未绑定平台，点击下方快捷套用或去分流总表选择</span>';
            const probe = state.networkProfileProbes[p.id];
            let probeHtml = "";
            if (probe) {
              const pOk = Boolean(probe.result && probe.result.ok);
              let txt = (probe.result && probe.result.message) || "";
              if (probe.raccoon_check) {
                txt += " ｜ 小浣熊：" + (probe.raccoon_check.ok ? "放行 200" : "受限 403/失败");
              }
              probeHtml = '<div class="net-probe-strip ' + (pOk ? "is-ok" : "is-err") + '">' + escapeHtml(txt) + "</div>";
            }
            return (
              '<div class="net-profile-card" data-profile-id="' + escapeHtml(p.id) + '">' +
              '  <div class="net-profile-head">' +
              '    <div class="net-profile-title-wrap">' +
              '      <div class="net-profile-title-row">' +
              '        <span class="net-profile-name">' + escapeHtml(p.name) + "</span>" +
              '        <span class="net-region-pill ' + regCls + '">' + escapeHtml(regLbl) + "</span>" +
              "      </div>" +
              '      <div class="net-profile-preview">' + escapeHtml(p.url_preview || "已加密保存") + "</div>" +
              (p.note ? ('<div class="net-profile-note">' + escapeHtml(p.note) + "</div>") : "") +
              "    </div>" +
              "  </div>" +
              '  <div class="net-bound-list">' + boundHtml + "</div>" +
              probeHtml +
              '  <div class="net-profile-actions">' +
              '    <button type="button" class="btn btn-xs btn-secondary" data-net-action="probe-profile" data-profile-id="' + escapeHtml(p.id) + '">一键测通</button>' +
              '    <button type="button" class="btn btn-xs btn-ghost" data-net-action="apply-cn" data-profile-id="' + escapeHtml(p.id) + '">套用国内</button>' +
              '    <button type="button" class="btn btn-xs btn-ghost" data-net-action="apply-global" data-profile-id="' + escapeHtml(p.id) + '">套用海外</button>' +
              '    <button type="button" class="btn btn-xs btn-ghost" data-net-action="edit-profile" data-profile-id="' + escapeHtml(p.id) + '">编辑</button>' +
              '    <button type="button" class="btn btn-xs btn-danger-ghost" data-net-action="delete-profile" data-profile-id="' + escapeHtml(p.id) + '">删除</button>' +
              "  </div>" +
              "</div>"
            );
          })
          .join("");
      }
    }

    const rList = $("net-routes-list");
    if (rList) {
      const filt = state.networkRouteFilter || "all";
      const shown = routes.filter((r) => filt === "all" || r.group === filt);
      rList.innerHTML = shown
        .map((r) => {
          const mode = r.mode || "direct";
          let badgeCls = "is-direct";
          let badgeText = "本机直连";
          if (mode === "profile") {
            badgeCls = "is-profile";
            badgeText = "线路：" + (r.profile_name || "已绑定");
          } else if (mode === "custom") {
            badgeCls = "is-custom";
            badgeText = "独立代理：" + (r.proxy_preview || "已配置");
          } else if (mode === "unsupported") {
            badgeCls = "is-unsupported";
            badgeText = "暂不支持代理";
          }

          let ctrlHtml = "";
          let actHtml = "";
          if (r.supports_proxy) {
            const selectedVal = mode === "profile" ? ("profile:" + r.profile_id) : mode;
            const optsHtml =
              '<option value="direct"' + (selectedVal === "direct" ? " selected" : "") + ">本机直连（不走代理）</option>" +
              profiles
                .map((p) => {
                  const v = "profile:" + p.id;
                  const regTag = NET_REGION_LABELS[p.region] || "";
                  return (
                    '<option value="' + escapeHtml(v) + '"' + (selectedVal === v ? " selected" : "") + ">" +
                    escapeHtml("线路：" + p.name + (regTag ? ("（" + regTag + "）") : "")) +
                    "</option>"
                  );
                })
                .join("") +
              '<option value="custom"' + (selectedVal === "custom" ? " selected" : "") + ">独立自定义代理</option>";
            const showCustom = selectedVal === "custom";
            const customPh = r.proxy_configured && mode === "custom"
              ? ("已存独立代理（" + (r.proxy_preview || "***") + "），留空保持不变，填新值覆盖")
              : "输入独立代理，例如 http://user:pass@127.0.0.1:7890";
            ctrlHtml =
              '<div class="net-route-controls">' +
              '  <select class="net-route-select" data-net-route-select="' + escapeHtml(r.id) + '" aria-label="' + escapeHtml(r.name + "网络模式") + '">' + optsHtml + "</select>" +
              '  <input type="password" autocomplete="off" class="net-route-custom-input' + (showCustom ? "" : " hidden") + '" data-net-route-custom="' + escapeHtml(r.id) + '" placeholder="' + escapeHtml(customPh) + '">' +
              "</div>";
            actHtml =
              '<div class="net-route-actions">' +
              '  <button type="button" class="btn btn-xs btn-primary" data-net-action="save-route" data-target="' + escapeHtml(r.id) + '">应用</button>' +
              '  <button type="button" class="btn btn-xs btn-secondary" data-net-action="probe-target" data-target="' + escapeHtml(r.id) + '">测接口</button>' +
              "</div>";
          } else {
            ctrlHtml = '<div class="muted" style="font-size:12.5px;">' + escapeHtml(r.recommend_label || "跟随本机网络") + "</div>";
            actHtml = '<div class="net-route-actions"><span class="micro-pill">只读说明</span></div>';
          }

          const tProbe = state.networkTargetProbes[r.id];
          const probeBar = tProbe
            ? '<div class="net-probe-strip ' + (tProbe.ok ? "is-ok" : "is-err") + '">' + escapeHtml(tProbe.message || "") + "</div>"
            : "";

          return (
            '<div class="net-route-row" data-route-target="' + escapeHtml(r.id) + '">' +
            '  <div class="net-route-main">' +
            '    <div class="net-route-info">' +
            '      <div class="net-route-name-line">' +
            '        <span class="net-route-name">' + escapeHtml(r.name) + "</span>" +
            '        <span class="net-route-domain">' + escapeHtml(r.domain) + "</span>" +
            '        <span class="net-mode-badge ' + badgeCls + '">' + escapeHtml(badgeText) + "</span>" +
            "      </div>" +
            '      <div class="net-route-desc">' + escapeHtml(r.desc || "") + "</div>" +
            "    </div>" +
            ctrlHtml +
            actHtml +
            "  </div>" +
            probeBar +
            "</div>"
          );
        })
        .join("");
    }
  }

  function setNetProfileSourceUI(sourceMode) {
    const mode = sourceMode === "adopt" ? "adopt" : "manual";
    state.netProfSource = mode;
    document.querySelectorAll("#net-prof-source-row [data-net-prof-source]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.netProfSource === mode);
    });
    if ($("net-prof-manual-wrap")) $("net-prof-manual-wrap").classList.toggle("hidden", mode === "adopt");
    if ($("net-prof-adopt-wrap")) $("net-prof-adopt-wrap").classList.toggle("hidden", mode !== "adopt");
    if ($("btn-net-prof-test")) $("btn-net-prof-test").classList.toggle("hidden", mode === "adopt");
  }

  function collectScheduleDraft() {
    const schedules = [];
    document.querySelectorAll("#schedule-rows .schedule-row").forEach((row) => {
      const edSel = row.querySelector(".sch-edition");
      schedules.push({
        id: row.dataset.sid || "",
        name: row.querySelector(".sch-name").value.trim() || "定时任务",
        edition: edSel ? (edSel.value || "cn") : "cn",
        time: row.querySelector(".sch-time").value,
        mode: row.querySelector(".sch-mode").value,
        enabled: row.querySelector(".sch-enabled").checked,
      });
    });
    return schedules;
  }

  function updateScheduleCountChip() {
    const count = document.querySelectorAll("#schedule-rows .schedule-row").length;
    const chip = $("schedule-count-chip");
    if (chip) chip.textContent = count + " / " + MAX_SCHEDULES + " 节点";
    const addBtn = $("btn-add-schedule");
    if (addBtn) addBtn.disabled = count >= MAX_SCHEDULES;
    const addIntlBtn = $("btn-add-intl-schedule");
    if (addIntlBtn) addIntlBtn.disabled = count >= MAX_SCHEDULES;
  }

  function refreshSchedulePreview() {
    updateScheduleCountChip();
    renderDayTimeline("schedule-timeline-preview", collectScheduleDraft());
  }

  function renderSchedulerForm(sch) {
    $("scheduler-enabled").checked = sch.enabled !== false;
    const queuedBadge = $("schedule-queued-badge");
    if (queuedBadge) {
      const ovSch = state.overview && state.overview.scheduler;
      const qCnt = Math.max(0, Number(sch.queued_count != null ? sch.queued_count : (ovSch && ovSch.queued_count)) || 0);
      if (qCnt > 0) {
        queuedBadge.textContent = "排队中 " + qCnt + " 项";
        queuedBadge.classList.remove("hidden");
      } else {
        queuedBadge.classList.add("hidden");
      }
    }
    const container = $("schedule-rows");
    const items = Array.isArray(sch.schedules) ? sch.schedules : [];
    container.innerHTML = "";
    items.forEach((item) => appendScheduleRow(item));
    refreshSchedulePreview();
  }

  function buildScheduleModeOptionsHtml(edition, selectedMode) {
    const ed = ALL_PLATFORM_IDS.indexOf(String(edition || "")) !== -1 ? String(edition) : "cn";
    const opts = EDITION_MODE_OPTIONS[ed] || EDITION_MODE_OPTIONS.cn;
    const valid = opts.some((pair) => pair[0] === selectedMode) ? selectedMode : opts[0][0];
    return opts
      .map((pair) => '<option value="' + pair[0] + '"' + (pair[0] === valid ? " selected" : "") + ">" + escapeHtml(pair[1]) + "</option>")
      .join("");
  }

  function appendScheduleRow(item) {
    const rawEd = String(item.edition || "cn");
    const ed = ALL_PLATFORM_IDS.indexOf(rawEd) !== -1 ? rawEd : "cn";
    const row = document.createElement("div");
    row.className = "schedule-row" + (ed !== "cn" ? " is-intl-row" : "");
    row.dataset.sid = item.id || "";
    const platOptionsHtml = ALL_PLATFORM_IDS.map((pid) => {
      const lbl = (PLATFORM_UI_META[pid] && PLATFORM_UI_META[pid].shortName) || pid;
      return '<option value="' + pid + '"' + (ed === pid ? " selected" : "") + ">" + escapeHtml(lbl) + "</option>";
    }).join("");
    row.innerHTML =
      '<input type="text" class="sch-name" maxlength="32" placeholder="计划名称" value="' + escapeHtml(item.name || ((EDITION_LABEL[ed] || "定时") + "自动签到")) + '">' +
      '<select class="sch-edition" aria-label="计划所属平台">' +
      platOptionsHtml +
      "</select>" +
      '<input type="time" class="sch-time" value="' + escapeHtml(item.time || (ed === "qoder_cn" || ed === "qoder_global" ? "10:15" : "08:30")) + '">' +
      '<select class="sch-mode" aria-label="执行模式">' +
      buildScheduleModeOptionsHtml(ed, item.mode || "full") +
      "</select>" +
      '<label class="toggle-switch"><input type="checkbox" class="sch-enabled"' + (item.enabled !== false ? " checked" : "") + '><span class="toggle-track"></span><span class="toggle-label">启用</span></label>' +
      '<button type="button" class="btn btn-xs btn-danger sch-del">删除</button>';
    const edSel = row.querySelector(".sch-edition");
    const modeSel = row.querySelector(".sch-mode");
    edSel.addEventListener("change", () => {
      const nextEd = ALL_PLATFORM_IDS.indexOf(edSel.value) !== -1 ? edSel.value : "cn";
      row.classList.toggle("is-intl-row", nextEd !== "cn");
      modeSel.innerHTML = buildScheduleModeOptionsHtml(nextEd, modeSel.value);
      refreshSchedulePreview();
    });
    row.querySelector(".sch-del").onclick = () => {
      row.remove();
      refreshSchedulePreview();
    };
    row.querySelector(".sch-time").addEventListener("change", refreshSchedulePreview);
    row.querySelector(".sch-enabled").addEventListener("change", refreshSchedulePreview);
    $("schedule-rows").appendChild(row);
  }

  function renderIntlOptionsForm(opts) {
    const o = opts || {};
    const statusEl = $("intl-proxy-status");
    if (statusEl) {
      statusEl.textContent = o.proxy_configured
        ? ("已配置代理：" + (o.proxy_preview || "已加密保存"))
        : "当前：直连模式";
    }
    if ($("intl-opt-proxy")) {
      $("intl-opt-proxy").value = "";
      $("intl-opt-proxy").placeholder = o.proxy_configured
        ? ("已存代理（" + (o.proxy_preview || "***") + "），留空保留原值，输入新地址覆盖")
        : "例如：http://127.0.0.1:7890 或 socks5h://user:pass@host:port";
    }
    if ($("intl-opt-clear-proxy")) $("intl-opt-clear-proxy").checked = false;
    if ($("intl-opt-timeout")) $("intl-opt-timeout").value = o.run_timeout_minutes != null ? o.run_timeout_minutes : 30;
    if ($("intl-opt-models")) $("intl-opt-models").value = o.models || "";
    if ($("intl-opt-no-keepalive")) $("intl-opt-no-keepalive").checked = Boolean(o.no_keepalive);
    if ($("intl-opt-no-tasks")) $("intl-opt-no-tasks").checked = Boolean(o.no_tasks);
  }

  function renderTaskOptionsForm(opts) {
    const o = opts || {};
    const statusEl = $("cn-proxy-status");
    if (statusEl) {
      statusEl.textContent = o.cn_proxy_configured
        ? ("已配置国内代理：" + (o.cn_proxy_preview || "已加密保存"))
        : "当前：直连模式";
    }
    if ($("opt-cn-proxy")) {
      $("opt-cn-proxy").value = "";
      $("opt-cn-proxy").placeholder = o.cn_proxy_configured
        ? ("已存国内版代理（" + (o.cn_proxy_preview || "***") + "），留空保留原值，输入新地址覆盖")
        : "例如：http://127.0.0.1:7890 或 socks5h://user:pass@host:port";
    }
    if ($("opt-clear-cn-proxy")) $("opt-clear-cn-proxy").checked = false;
    $("opt-tasks").value = o.tasks || "";
    $("opt-skip-tasks").value = o.skip_tasks || "";
    $("opt-mp-gap").value = o.mp_gap != null ? o.mp_gap : 45;
    $("opt-action-gap").value = o.action_gap != null ? o.action_gap : 1.5;
    $("opt-makeup-max").value = o.makeup_max_per_run != null ? o.makeup_max_per_run : 0;
    $("opt-timeout").value = o.run_timeout_minutes != null ? o.run_timeout_minutes : 45;
    $("opt-keep-runs").value = o.keep_runs != null ? o.keep_runs : 120;
    $("opt-activity-fallback").checked = o.activity_chat_fallback !== false;
    $("opt-activity-force").checked = Boolean(o.activity_force_chat);
    $("opt-no-desktop").checked = Boolean(o.no_desktop);
    if ($("opt-skip-campaign-app")) $("opt-skip-campaign-app").checked = Boolean(o.skip_campaign_app);
    if ($("opt-skip-campaign")) $("opt-skip-campaign").checked = Boolean(o.skip_campaign);
  }

  function setNotifyPolicyUI(policy) {
    $("notify-policy").value = policy || "fail";
    document.querySelectorAll("#notify-policy-segment .policy-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.policy === (policy || "fail"));
    });
  }

  function renderSingleNotifyField(fDef, fieldsMap) {
    const info = fieldsMap[fDef.key] || { configured: false, preview: "" };
    const inputType = fDef.secret ? "password" : "text";
    const initPressed = inputType === "text" ? "true" : "false";
    const initAriaLabel = inputType === "text" ? "隐藏内容" : "显示密钥";
    const placeholderText = info.configured
      ? "留空保持原配置，填入新值将覆盖"
      : (fDef.placeholder || "请输入配置内容");
    const previewHtml = info.configured
      ? '<span class="notify-preview-tag" title="' + escapeHtml("当前已存脱敏摘要：" + info.preview) + '">已存：' + escapeHtml(info.preview) + "</span>"
      : "";
    const reqTagHtml = fDef.reqText
      ? '<span class="notify-req-tag">· ' + escapeHtml(fDef.reqText) + "</span>"
      : "";

    let inputBlock = "";
    if (fDef.toggleable !== false) {
      inputBlock =
        '<div class="pwd-input-wrap">' +
        '  <input type="' + inputType + '" autocomplete="off" spellcheck="false" data-notify-input="' + escapeHtml(fDef.key) + '" placeholder="' + escapeHtml(placeholderText) + '">' +
        '  <button type="button" class="pwd-eye-btn" data-toggle-notify-eye="1" title="显示或隐藏输入内容" aria-label="' + initAriaLabel + '" aria-pressed="' + initPressed + '">' +
        UI_ICONS.eyeOpen +
        UI_ICONS.eyeOff +
        "  </button>" +
        "</div>";
    } else {
      inputBlock =
        '<input type="text" autocomplete="off" spellcheck="false" data-notify-input="' + escapeHtml(fDef.key) + '" placeholder="' + escapeHtml(placeholderText) + '">';
    }

    const clearHtml = info.configured
      ? '<div class="notify-clear-row">' +
        '  <label class="toggle-switch toggle-sm">' +
        '    <input type="checkbox" data-notify-clear="' + escapeHtml(fDef.key) + '">' +
        '    <span class="toggle-track"></span>' +
        '    <span class="toggle-label muted">保存时清空此项</span>' +
        "  </label>" +
        "</div>"
      : "";

    return (
      '<div class="notify-field-box">' +
      '  <div class="notify-field-head">' +
      '    <span>' + escapeHtml(fDef.label) + reqTagHtml + "</span>" +
      previewHtml +
      "  </div>" +
      inputBlock +
      clearHtml +
      "</div>"
    );
  }

  function renderNotifyForm(notify) {
    setNotifyPolicyUI(notify.policy || "fail");
    const grid = $("notify-fields-grid");
    const summaryEl = $("notify-enabled-summary");
    const fields = notify.fields || {};

    let configuredChannels = 0;
    let partialChannels = 0;

    const cardsHtml = NOTIFY_CHANNEL_DEFS.map((ch) => {
      const st = evaluateNotifyChannelStatus(ch, fields);
      if (st.state === "configured") configuredChannels += 1;
      else if (st.state === "partial") partialChannels += 1;

      const iconSvg = UI_ICONS[ch.icon] || UI_ICONS.chPushplus;
      const recTagHtml = ch.recommendTag
        ? '<span class="ch-recommend-tag">' + escapeHtml(ch.recommendTag) + "</span>"
        : "";
      const headHtml =
        '<div class="notify-ch-head">' +
        '  <div class="notify-ch-identity">' +
        '    <div class="ch-icon-box ' + escapeHtml(ch.tone || "") + '">' + iconSvg + "</div>" +
        '    <div class="ch-title-wrap">' +
        '      <div class="ch-title-line"><h4>' + escapeHtml(ch.title) + "</h4>" + recTagHtml + "</div>" +
        '      <p class="ch-desc">' + escapeHtml(ch.desc) + "</p>" +
        "    </div>" +
        "  </div>" +
        '  <div class="notify-ch-actions">' +
        '    <span class="badge ' + st.badgeCls + '"><span class="badge-dot"></span>' + escapeHtml(st.label) + "</span>" +
        '    <button type="button" class="btn btn-xs btn-secondary notify-single-test-btn" data-test-channel="' + escapeHtml(ch.key) + '">' +
        UI_ICONS.sendMini +
        '      <span>单独测试</span>' +
        "    </button>" +
        "  </div>" +
        "</div>";

      if (ch.featured && ch.key === "telegram") {
        const subConfiguredCnt = (ch.subFields || []).filter((f) => fields[f.key] && fields[f.key].configured).length;
        const subOpenAttr = subConfiguredCnt > 0 ? " open" : "";
        const subHintText = subConfiguredCnt > 0
          ? ("已启用 " + subConfiguredCnt + " 项网络加速配置")
          : "Cloudflare Worker 免代理直连 / 本地代理";

        return (
          '<article class="notify-channel-card is-featured' + st.cardCls + '" data-channel-card="' + escapeHtml(ch.key) + '">' +
          headHtml +
          '  <div class="notify-fields-2col">' +
          (ch.mainFields || []).map((f) => renderSingleNotifyField(f, fields)).join("") +
          "  </div>" +
          '  <details class="notify-sub-collapse"' + subOpenAttr + ">" +
          "    <summary>" +
          '      <span class="notify-sub-summary-left">' + UI_ICONS.globe + "<span>国内网络加速与代理（可选）</span></span>" +
          '      <span class="notify-sub-summary-right"><span>' + escapeHtml(subHintText) + "</span>" + UI_ICONS.chevronDown + "</span>" +
          "    </summary>" +
          '    <div class="notify-sub-body notify-fields-2col">' +
          (ch.subFields || []).map((f) => renderSingleNotifyField(f, fields)).join("") +
          "    </div>" +
          "  </details>" +
          '  <div class="notify-tg-guide" aria-label="电报机器人三步快速接入指引">' +
          '    <div class="tg-step-item"><span class="tg-step-num">1</span><span>私聊 <code>@BotFather</code> 发送 <code>/newbot</code> 创建机器人并复制令牌</span></div>' +
          '    <div class="tg-step-item"><span class="tg-step-num">2</span><span>先向机器人发条消息激活会话，再找 <code>@userinfobot</code> 获取数字会话 ID（话题填 <code>-100群号:话题ID</code>）</span></div>' +
          '    <div class="tg-step-item"><span class="tg-step-num">3</span><span>点击下方「保存推送配置」，或直接点右上角「单独测试」自动保存并校验送达</span></div>' +
          "  </div>" +
          "</article>"
        );
      }

      const fieldList = ch.fields || [];
      const fieldsWrapCls = fieldList.length >= 2 ? "notify-fields-2col" : "notify-fields-stack";
      return (
        '<article class="notify-channel-card' + st.cardCls + '" data-channel-card="' + escapeHtml(ch.key) + '">' +
        headHtml +
        '  <div class="' + fieldsWrapCls + '">' +
        fieldList.map((f) => renderSingleNotifyField(f, fields)).join("") +
        "  </div>" +
        "</article>"
      );
    }).join("");

    if (grid) grid.innerHTML = cardsHtml;
    if (summaryEl) {
      summaryEl.textContent =
        "已启用 " + configuredChannels + " / " + NOTIFY_CHANNEL_DEFS.length + " 个渠道" +
        (partialChannels > 0 ? ("（" + partialChannels + " 个待补全）") : "");
      summaryEl.classList.toggle("has-active", configuredChannels > 0);
    }
  }

  function collectNotifyFormPayload() {
    const policyVal = ($("notify-policy") && $("notify-policy").value) || "fail";
    const payload = { policy: policyVal, clear_fields: [] };
    let hasFieldInput = false;
    document.querySelectorAll("[data-notify-input]").forEach((el) => {
      const val = el.value.trim();
      if (val) {
        payload[el.dataset.notifyInput] = val;
        hasFieldInput = true;
      }
    });
    document.querySelectorAll("[data-notify-clear]").forEach((el) => {
      if (el.checked) {
        payload.clear_fields.push(el.dataset.notifyClear);
        hasFieldInput = true;
      }
    });
    const savedPolicy = (state.config && state.config.notify && state.config.notify.policy) || "fail";
    const hasPolicyChange = Boolean(state.config && state.config.notify && policyVal !== savedPolicy);
    return {
      payload,
      hasFieldInput,
      hasUnsavedChanges: hasFieldInput || hasPolicyChange,
    };
  }

  function renderNotifyTestResult(resData, autoSaved) {
    const box = $("notify-test-result");
    if (!box) return;
    const ok = Boolean(resData && resData.ok);
    const msg = (resData && resData.message) || (ok ? "测试通知已送达" : "推送测试未通过");
    const results = Array.isArray(resData && resData.results) ? resData.results : [];
    const autoSavedBadge = autoSaved
      ? '<span class="badge badge-ok"><span class="badge-dot"></span>已自动保存新配置</span>'
      : "";

    const listHtml = results.length
      ? '<div class="notify-result-list">' +
        results.map((item) => {
          const itemOk = Boolean(item.ok);
          return (
            '<div class="notify-result-item ' + (itemOk ? "is-item-ok" : "is-item-fail") + '">' +
            '  <div class="notify-res-left">' +
            '    <span class="notify-res-ico">' + (itemOk ? UI_ICONS.checkMini : UI_ICONS.xMini) + "</span>" +
            '    <strong>' + escapeHtml(item.channel || item.key || "通知渠道") + "</strong>" +
            '    <span class="badge ' + (itemOk ? "badge-ok" : "badge-danger") + '">' + (itemOk ? "已送达" : "未通过") + "</span>" +
            "  </div>" +
            '  <span class="notify-res-msg">' + escapeHtml(item.message || (itemOk ? "发送成功" : "投递失败")) + "</span>" +
            "</div>"
          );
        }).join("") +
        "</div>"
      : "";

    box.className = "notify-result-host";
    box.innerHTML =
      '<div class="notify-result-panel ' + (ok ? "is-ok" : "is-fail") + '">' +
      '  <div class="notify-result-head">' +
      '    <span class="notify-result-title">' + (ok ? UI_ICONS.checkCircle : UI_ICONS.xCircle) + "<span>" + escapeHtml(msg) + "</span></span>" +
      autoSavedBadge +
      "  </div>" +
      listHtml +
      "</div>";
    box.classList.remove("hidden");
  }

  function renderEngineInfo(eng) {
    const box = $("engine-info-box");
    const intlVer = eng.intl_exists ? (eng.intl_version || "已就绪") : "未安装";
    box.innerHTML =
      '<div class="metric-box"><div class="k">国内版引擎</div><div class="v">' + escapeHtml(eng.script_version || "未知") + "</div></div>" +
      '<div class="metric-box"><div class="k">国际版引擎</div><div class="v">' + escapeHtml(intlVer) + "</div></div>" +
      '<div class="metric-box"><div class="k">对应上游标签</div><div class="v">' + escapeHtml(eng.release_tag || "未知") + "</div></div>" +
      '<div class="metric-box"><div class="k">最近同步时间</div><div class="v">' + escapeHtml(eng.synced_at || "未知") + "</div></div>";
  }

  // ---------------- 语法高亮终端日志渲染（含关键词安全高亮与智能贴底） ----------------

  function updateLogFollowButton() {
    const followBtn = $("btn-log-follow");
    const con = $("log-viewer-console");
    if (!followBtn || !con) return;
    const needFollow = state.selectedRunWasRunning && !state.liveStickBottom && con.scrollHeight > con.clientHeight + 24;
    followBtn.classList.toggle("hidden", !needFollow);
  }

  function renderLogConsole(autoFollowBottom) {
    const el = $("log-viewer-console");
    const matchMeta = $("log-match-count");
    const clearBtn = $("btn-clear-log-search");
    if (clearBtn) clearBtn.classList.toggle("hidden", !state.logSearch);

    if (!state.liveLines.length) {
      if (matchMeta) matchMeta.textContent = "";
      el.innerHTML = '<div class="log-empty">等待日志输出或请选择左侧记录...</div>';
      updateLogFollowButton();
      return;
    }

    const kw = (state.logSearch || "").trim().toLowerCase();
    const filter = state.logFilter;
    const rows = [];

    for (let i = 0; i < state.liveLines.length; i++) {
      const text = state.liveLines[i];
      const cls = classifyLogLine(text);
      if (filter === "err" && cls !== "is-err" && cls !== "is-warn") continue;
      if (filter === "summary" && cls !== "is-head" && cls !== "is-ok" && cls !== "is-err") continue;
      if (kw && text.toLowerCase().indexOf(kw) === -1) continue;
      rows.push(
        '<div class="log-row ' + cls + '">' +
        '  <span class="log-ln">' + (i + 1) + "</span>" +
        '  <span class="log-txt">' + highlightLogText(text, kw) + "</span>" +
        "</div>"
      );
    }

    if (matchMeta) {
      if (kw || filter !== "all") {
        matchMeta.textContent = "命中 " + rows.length + " / " + state.liveLines.length + " 行";
      } else {
        matchMeta.textContent = "共 " + state.liveLines.length + " 行";
      }
    }

    if (!rows.length) {
      el.innerHTML = '<div class="log-empty">当前筛选条件下没有匹配的日志行。</div>';
      updateLogFollowButton();
      return;
    }

    const prevScrollTop = el.scrollTop;
    el.innerHTML = rows.join("");
    if (autoFollowBottom && state.liveStickBottom) {
      el.scrollTop = el.scrollHeight;
    } else if (!autoFollowBottom) {
      el.scrollTop = Math.min(prevScrollTop, Math.max(0, el.scrollHeight - el.clientHeight));
    }
    updateLogFollowButton();
  }

  Hub.renderers = {
    renderDayTimeline, renderOverviewTrend, updatePlatformOptionsDirtyBadge, renderPlatformOptionsDrawer, renderPlatformStrip, renderMultiEnginesMatrix,
    renderTopActiveBanner, renderLogsActiveRunsStrip, renderAccountRunningPill, renderSidebarInfo, renderVersionStatus, renderVersionModalBody, renderExpiryAlertBanner, renderOverviewStats,
    renderLifespanRow, renderCardCreditExpiryPanel, renderCredHealthBadge, renderOverviewCheckinSummary, renderCheckinStatusBox, renderManageCheckinStatusInline,
    renderGenericOverviewAccounts, renderOverviewAccounts, renderOverviewRuns, updateAccountFilterPills,
    updateBatchBar, resetImportPreview, updateImportFileIndicator, renderImportPreview, syncImportModalForEdition, renderExportFormatGrid,
    syncExportFormatOptions, updateExportScopeView, renderGenericAccountsManage, renderAccountsManage, renderTaskAliasCheatSheet, updateNetworkNavBadge,
    renderNetworkView, setNetProfileSourceUI, collectScheduleDraft, updateScheduleCountChip, refreshSchedulePreview, renderSchedulerForm,
    buildScheduleModeOptionsHtml, appendScheduleRow, renderIntlOptionsForm, renderTaskOptionsForm, setNotifyPolicyUI, renderSingleNotifyField,
    renderNotifyForm, collectNotifyFormPayload, renderNotifyTestResult, renderEngineInfo, updateLogFollowButton, renderLogConsole,
  };
})(window);
