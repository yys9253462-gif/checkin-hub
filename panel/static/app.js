/* 多平台自动签到总控台 · 核心状态机、异步交互流与事件总控入口（零外部依赖） */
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
    isFocusInsidePlatformOptionsDrawer, formatShortTimeHm, normalizeActiveRunState, formatRemoteIsoDate, getCreditExpiryDetail, buildCreditExpiryTooltip, getAccountSortName,
    getAccountCreditsNum, parseGenericExpiryDays, getAccountMinDaysLeft, sortAccounts, buildMaskedAccountSummary, getExportScopeCounts,
    buildIntlExportSample, buildExportSample, getActiveExportFormatDefs, evaluateNotifyChannelStatus, classifyLogLine, highlightLogText,
    formatRunMetaCompact, validateTaskOptions,
  } = Hub.utils;
  const {
    renderDayTimeline, renderOverviewTrend, updatePlatformOptionsDirtyBadge, renderPlatformOptionsDrawer, renderPlatformStrip, renderMultiEnginesMatrix,
    renderTopActiveBanner, renderLogsActiveRunsStrip, renderSidebarInfo, renderVersionStatus, renderVersionModalBody, renderExpiryAlertBanner, renderOverviewStats,
    renderLifespanRow, renderCardCreditExpiryPanel, renderGenericOverviewAccounts, renderOverviewAccounts, renderOverviewRuns, updateAccountFilterPills,
    updateBatchBar, resetImportPreview, updateImportFileIndicator, renderImportPreview, syncImportModalForEdition, renderExportFormatGrid,
    syncExportFormatOptions, updateExportScopeView, renderGenericAccountsManage, renderAccountsManage, renderTaskAliasCheatSheet, updateNetworkNavBadge,
    renderNetworkView, setNetProfileSourceUI, collectScheduleDraft, updateScheduleCountChip, refreshSchedulePreview, renderSchedulerForm,
    buildScheduleModeOptionsHtml, appendScheduleRow, renderIntlOptionsForm, renderTaskOptionsForm, setNotifyPolicyUI, renderSingleNotifyField,
    renderNotifyForm, collectNotifyFormPayload, renderNotifyTestResult, renderEngineInfo, updateLogFollowButton, renderLogConsole,
  } = Hub.renderers;

  function applyPrivacyMode(enabled, rerender) {
    const on = Boolean(enabled);
    state.privacyMode = on;
    document.documentElement.setAttribute("data-privacy", on ? "1" : "0");
    try {
      localStorage.setItem("wb_panel_privacy", on ? "1" : "0");
    } catch (_) {}
    const btn = $("btn-privacy-toggle");
    const lbl = $("privacy-toggle-text");
    if (btn) {
      btn.classList.toggle("is-active", on);
      btn.setAttribute("aria-pressed", on ? "true" : "false");
      btn.title = on
        ? "隐私模式已开启：全站账号已隐藏，点击恢复显示（快捷键 P）"
        : "开启后隐藏全站账号、邮箱、手机号与备注（快捷键 P）";
    }
    if (lbl) lbl.textContent = on ? "隐私已开" : "隐私模式";

    if (rerender) {
      if (state.activeRun) {
        renderTopActiveBanner(state.activeRun);
      }
      if (state.overview) {
        renderExpiryAlertBanner(state.overview.accounts || [], state.overview.intl_accounts || []);
        renderOverviewAccounts(getEditionAccounts(state.overviewEdition), state.overviewEdition);
        renderOverviewRuns(state.overview.recent_runs || []);
        renderAccountsManage(getEditionAccounts(state.accountEdition), state.accountEdition);
      }
      if (state.tab === "logs") {
        loadRunsList(true).catch(() => {});
      }
      if (state.tab === "network" && state.network) {
        renderNetworkView();
      }
    }
  }

  function togglePrivacyMode() {
    const next = !state.privacyMode;
    applyPrivacyMode(next, true);
    showToast(next ? "已开启隐私模式：全站账号信息已隐藏" : "已关闭隐私模式：账号信息已恢复显示");
  }

  function initPrivacyMode() {
    let saved = false;
    try {
      saved = localStorage.getItem("wb_panel_privacy") === "1";
    } catch (_) {}
    applyPrivacyMode(saved, false);
  }

  // ---------------- 弹窗与键盘焦点管理 ----------------

  function openModal(id, focusEl) {
    if (state.modalBusy) return;
    const modal = $(id);
    if (!modal) return;
    if (state.activeModalId && state.activeModalId !== id) {
      const prev = $(state.activeModalId);
      if (prev) prev.classList.add("hidden");
    }
    if (!state.activeModalId) {
      state.modalTriggerEl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }
    state.activeModalId = id;
    modal.classList.remove("hidden");
    document.body.classList.add("modal-open");
    modal.querySelectorAll(".btn-close, [data-close-modal]").forEach((btn) => {
      btn.disabled = false;
    });

    const target =
      focusEl ||
      getFocusableIn(modal).find((el) => !el.classList.contains("btn-close")) ||
      modal.querySelector(".btn-close") ||
      modal.querySelector(".modal-card");
    if (target && typeof target.focus === "function") {
      requestAnimationFrame(() => target.focus());
    }
  }

  function closeModal(id, force) {
    if (state.modalBusy && !force) return;
    const targetId = id || state.activeModalId;
    if (!targetId) return;
    const modal = $(targetId);
    if (modal) {
      modal.classList.add("hidden");
      modal.querySelectorAll(".btn-close, [data-close-modal]").forEach((btn) => {
        btn.disabled = false;
      });
    }
    if (targetId === "modal-confirm") {
      state.confirmCallback = null;
    } else if (targetId === "modal-remark") {
      state.remarkTargetId = null;
      state.remarkTargetEdition = "cn";
    } else if (targetId === "modal-intl-oauth") {
      stopIntlOauthPolling();
    } else if (targetId === "modal-sms") {
      stopCnOauthPolling();
    } else if (targetId === "modal-platform-auth") {
      stopPlatformAuthPolling();
    }
    if (state.activeModalId === targetId) {
      state.activeModalId = null;
    }
    const anyVisible = document.querySelector(".modal-backdrop:not(.hidden)");
    if (!anyVisible) {
      document.body.classList.remove("modal-open");
      const restore = state.modalTriggerEl;
      state.modalTriggerEl = null;
      if (restore && restore.isConnected && typeof restore.focus === "function") {
        restore.focus();
      }
    }
  }

  function closeAllModals(force) {
    if (state.modalBusy && !force) return;
    document.querySelectorAll(".modal-backdrop").forEach((m) => {
      m.classList.add("hidden");
      m.querySelectorAll(".btn-close, [data-close-modal]").forEach((btn) => {
        btn.disabled = false;
      });
    });
    state.activeModalId = null;
    state.confirmCallback = null;
    state.remarkTargetId = null;
    state.remarkTargetEdition = "cn";
    stopIntlOauthPolling();
    document.body.classList.remove("modal-open");
    const restore = state.modalTriggerEl;
    state.modalTriggerEl = null;
    if (restore && restore.isConnected && typeof restore.focus === "function") {
      restore.focus();
    }
  }

  function trapModalFocus(ev) {
    if (!state.activeModalId) return;
    const modal = $(state.activeModalId);
    if (!modal || modal.classList.contains("hidden")) return;
    const list = getFocusableIn(modal);
    if (!list.length) {
      // 提交中全部控件禁用时，将焦点牢牢锁在弹窗卡片容器内防止逃逸到背景页
      ev.preventDefault();
      const card = modal.querySelector(".modal-card");
      if (card && typeof card.focus === "function") card.focus();
      return;
    }
    const first = list[0];
    const last = list[list.length - 1];
    if (ev.shiftKey) {
      if (document.activeElement === first || !modal.contains(document.activeElement)) {
        ev.preventDefault();
        last.focus();
      }
    } else if (document.activeElement === last || !modal.contains(document.activeElement)) {
      ev.preventDefault();
      first.focus();
    }
  }

  function openConfirmModal(opts) {
    if (state.modalBusy) return;
    const cfg = opts || {};
    $("modal-confirm-title").textContent = cfg.title || "确认执行操作";
    $("modal-confirm-desc").textContent = cfg.desc || "";
    const extraEl = $("modal-confirm-extra");
    if (cfg.extra) {
      extraEl.textContent = cfg.extra;
      extraEl.classList.remove("hidden");
    } else {
      extraEl.textContent = "";
      extraEl.classList.add("hidden");
    }
    const iconEl = $("modal-confirm-icon");
    const tone = cfg.danger ? "is-danger" : (cfg.tone === "info" ? "is-info" : "is-warn");
    iconEl.className = "confirm-icon " + tone;

    const okBtn = $("btn-confirm-ok");
    okBtn.textContent = cfg.confirmText || "确认执行";
    okBtn.className = "btn " + (cfg.danger ? "btn-danger" : "btn-primary");
    $("btn-confirm-cancel").textContent = cfg.cancelText || "取消";

    state.confirmCallback = typeof cfg.onConfirm === "function" ? cfg.onConfirm : null;
    openModal("modal-confirm", okBtn);
  }

  function updateRemarkCounter() {
    const inp = $("remark-input");
    const cnt = $("remark-char-count");
    if (inp && cnt) {
      cnt.textContent = inp.value.length + " / 40";
    }
  }

  function openRemarkModal(accountId, maskedPhone, currentRemark, edition) {
    if (state.modalBusy) return;
    const rawEd = String(edition || "cn").trim().toLowerCase();
    const ed = (rawEd === "intl" || isGenericPlatform(rawEd)) ? rawEd : "cn";
    state.remarkTargetId = accountId;
    state.remarkTargetEdition = ed;
    const edPrefix = ed === "cn" ? "" : ("[" + (EDITION_LABEL[ed] || ed) + "] ");
    $("remark-account-label").textContent = "目标账号：" + edPrefix + (maskedPhone || "未知账号") + "（留空保存将清除备注）";
    const inp = $("remark-input");
    inp.value = currentRemark || "";
    updateRemarkCounter();
    $("remark-feedback").classList.add("hidden");
    openModal("modal-remark", inp);
    requestAnimationFrame(() => inp.select());
  }

  // ---------------- 接口请求封装 ----------------

  function enterLoginView(errMsg) {
    closeAllModals(true);
    stopTimers();
    state.modalBusy = false;
    state.batchBusy = false;
    state.selectedAccountIds.clear();
    $("app-view").classList.add("hidden");
    $("login-view").classList.remove("hidden");
    const errBox = $("login-error");
    if (errMsg) {
      errBox.textContent = errMsg;
      errBox.classList.remove("hidden");
    } else {
      errBox.classList.add("hidden");
    }
    const pwdInput = $("login-password");
    pwdInput.value = "";
    pwdInput.type = "password";
    const eyeBtn = $("btn-toggle-pwd");
    if (eyeBtn) {
      eyeBtn.setAttribute("aria-pressed", "false");
      eyeBtn.setAttribute("aria-label", "显示密码");
    }
    pwdInput.focus();
  }

  function enterAppView() {
    $("login-view").classList.add("hidden");
    $("app-view").classList.remove("hidden");
    startClock();
    startOverviewPolling();
    loadNetwork(true).catch(() => {});
    switchTab(state.tab);
  }

  function stopHeartbeatTimer() {
    if (state.liveHeartbeatTimer) {
      clearInterval(state.liveHeartbeatTimer);
      state.liveHeartbeatTimer = null;
    }
  }

  function hideLogHeartbeatBar() {
    stopHeartbeatTimer();
    state.liveHeartbeat = null;
    const bar = $("log-live-heartbeat");
    if (bar) {
      bar.classList.add("hidden");
      bar.classList.remove("is-waiting", "is-stopping");
    }
  }

  function renderLogHeartbeatBar() {
    const bar = $("log-live-heartbeat");
    const hb = state.liveHeartbeat;
    if (!bar || !hb || Number(hb.runId) !== Number(state.selectedRunId)) {
      if (bar) {
        bar.classList.add("hidden");
        bar.classList.remove("is-waiting", "is-stopping");
      }
      return;
    }
    const deltaSec = Math.max(0, Math.floor((Date.now() - Number(hb.syncedAtMs || Date.now())) / 1000));
    const elapsedNow = Math.max(0, Number(hb.elapsedSec || 0) + deltaSec);
    const idleNow = Math.max(0, Number(hb.idleSec || 0) + deltaSec);
    const isStopping = Boolean(hb.stopping);
    const isAlive = hb.processAlive !== false;
    const isWaiting = !isStopping && (!isAlive || idleNow >= 10);

    bar.classList.remove("hidden", "is-waiting", "is-stopping");
    if (isStopping) {
      bar.classList.add("is-stopping");
    } else if (isWaiting) {
      bar.classList.add("is-waiting");
    }

    const stateEl = $("log-hb-state");
    const elapsedEl = $("log-hb-elapsed");
    const idleEl = $("log-hb-idle");
    if (stateEl) {
      if (isStopping) {
        stateEl.textContent = "正在优雅中止";
      } else if (!isAlive) {
        stateEl.textContent = "进程收尾落盘中";
      } else if (idleNow >= 10) {
        stateEl.textContent = "后台进程存活 · 等待接口响应";
      } else {
        stateEl.textContent = "后台进程存活";
      }
    }
    if (elapsedEl) {
      elapsedEl.textContent = "已运行 " + formatDuration(elapsedNow);
    }
    if (idleEl) {
      if (isStopping) {
        idleEl.textContent = "已发送中止信号，等待子进程安全清理退出...";
      } else if (!isAlive) {
        idleEl.textContent = "子进程已退出，正在汇总账本并写入执行历史...";
      } else if (idleNow >= 10) {
        idleEl.textContent = "距上次输出已过 " + formatDuration(idleNow) + " · 后台正常等待接口或活动轮询落库，并非卡死";
      } else if (idleNow >= 2) {
        idleEl.textContent = "实时输出流畅 · 距上次输出 " + idleNow + " 秒";
      } else {
        idleEl.textContent = "实时输出流畅 · 刚刚收到新日志";
      }
    }
  }

  function stopLiveTimer() {
    if (state.liveTimer) {
      clearInterval(state.liveTimer);
      state.liveTimer = null;
    }
    stopHeartbeatTimer();
    state.livePolling = false;
  }

  function resetSmsTimer() {
    if (state.smsTimer) {
      clearInterval(state.smsTimer);
      state.smsTimer = null;
    }
    state.smsCountdown = 0;
    const btn = $("btn-send-sms");
    if (btn) {
      btn.disabled = false;
      btn.textContent = "发送验证码";
    }
  }

  function stopIntlOauthPolling() {
    if (state.intlOauthTimer) {
      clearInterval(state.intlOauthTimer);
      state.intlOauthTimer = null;
    }
    if (state.intlOauthTickTimer) {
      clearInterval(state.intlOauthTickTimer);
      state.intlOauthTickTimer = null;
    }
    state.intlOauthPolling = false;
    state.intlOauthState = "";
    state.intlOauthUrl = "";
    state.intlOauthDeadline = 0;
  }

  function stopPlatformAuthPolling() {
    if (state.platAuthTimer) {
      clearInterval(state.platAuthTimer);
      state.platAuthTimer = null;
    }
    if (state.platAuthTickTimer) {
      clearInterval(state.platAuthTickTimer);
      state.platAuthTickTimer = null;
    }
    state.platAuthPolling = false;
    state.platAuthId = "";
    state.platAuthUrl = "";
    state.platAuthDeadline = 0;
  }

  async function loadGenericPlatformAccounts(pid, silent) {
    if (!isGenericPlatform(pid)) return [];
    try {
      const res = await api("/api/platforms/" + encodeURIComponent(pid) + "/accounts");
      const list = (Array.isArray(res.accounts) ? res.accounts : []).map(normalizeGenericAccount);
      state.platformAccounts[pid] = list;
      if (res.options) state.platformOptions[pid] = res.options;
      const validIds = new Set(list.map((a) => a.id));
      const selSet = getSelectedSetForEdition(pid);
      selSet.forEach((id) => { if (!validIds.has(id)) selSet.delete(id); });
      const ovCntEl = $("ov-cnt-" + pid);
      if (ovCntEl) {
        ovCntEl.textContent = String(list.length);
        const tabBtn = ovCntEl.closest("[data-ov-edition]");
        if (tabBtn) {
          tabBtn.classList.toggle("has-accounts", list.length > 0);
          tabBtn.classList.toggle("is-empty-tab", list.length === 0);
        }
      }
      if ($("acc-tab-cnt-" + pid)) $("acc-tab-cnt-" + pid).textContent = String(list.length);
      if (state.overviewEdition === pid) {
        renderOverviewAccounts(list, pid);
      }
      if (state.accountEdition === pid) {
        updateAccountFilterPills(list);
        renderAccountsManage(list, pid);
        renderPlatformOptionsDrawer(pid, state.platformOptions[pid] || {});
      }
      return list;
    } catch (e) {
      if (!silent) showToast(e.message, true);
      return getEditionAccounts(pid);
    }
  }

  function stopVersionPollTimer() {
    if (state.versionPollTimer) {
      clearTimeout(state.versionPollTimer);
      state.versionPollTimer = null;
    }
    state.versionPollTries = 0;
  }

  function stopPanelUpgradePollTimer() {
    if (state.panelUpgradePollTimer) {
      clearTimeout(state.panelUpgradePollTimer);
      state.panelUpgradePollTimer = null;
    }
    if (state.panelUpgradeReloadTimer) {
      clearTimeout(state.panelUpgradeReloadTimer);
      state.panelUpgradeReloadTimer = null;
    }
    state.panelUpgradeReconnects = 0;
  }

  function stopTimers() {
    stopLiveTimer();
    stopPlatformAuthPolling();
    if (state.overviewTimer) { clearTimeout(state.overviewTimer); state.overviewTimer = null; }
    if (state.clockTimer) { clearInterval(state.clockTimer); state.clockTimer = null; }
    if (state.logSearchDebounce) { clearTimeout(state.logSearchDebounce); state.logSearchDebounce = null; }
    if (state.bannerHighlightTimer) { clearTimeout(state.bannerHighlightTimer); state.bannerHighlightTimer = null; }
    stopVersionPollTimer();
    stopPanelUpgradePollTimer();
    resetSmsTimer();
    stopIntlOauthPolling();
  }

  function startClock() {
    const tick = () => {
      const p = getBeijingDateParts();
      const el = $("live-beijing-clock");
      if (el) el.textContent = p.text;
      const dateEl = $("live-beijing-date");
      if (dateEl && dateEl.textContent !== p.dateText) dateEl.textContent = p.dateText;
      // 跨分钟自动刷新 24 小时时间轴的「此刻」指针位置
      if (p.minuteOfDay !== state.lastTimelineMinute) {
        state.lastTimelineMinute = p.minuteOfDay;
        if (state.tab === "overview" && state.overview && state.overview.scheduler) {
          renderDayTimeline("overview-timeline", state.overview.scheduler.schedules || []);
        } else if (state.tab === "schedule") {
          refreshSchedulePreview();
        }
      }
    };
    tick();
    if (state.clockTimer) clearInterval(state.clockTimer);
    state.clockTimer = setInterval(tick, 1000);
  }

  function shouldPauseBackgroundOverviewPoll() {
    if (document.hidden) return true;
    if ($("app-view").classList.contains("hidden")) return true;
    // 打开任意弹窗时暂停后台刷新，防止干扰操作
    if (state.activeModalId) return true;
    // 在账号页勾选批量操作、执行批量请求、搜索/排序输入或编辑扩展平台配置抽屉时跳过静默刷新，避免重建列表或冲刷未保存配置
    if (state.tab === "accounts") {
      const selSet = getSelectedSetForEdition(state.accountEdition);
      if (selSet.size > 0 || state.batchBusy) return true;
      const activeEl = document.activeElement;
      if (activeEl === $("account-search-input") || activeEl === $("account-sort-select")) return true;
      if (isFocusInsidePlatformOptionsDrawer()) return true;
      if (state.platformOptionsDirty && isGenericPlatform(state.accountEdition) && state.platformOptionsDirtyPid === state.accountEdition) {
        return true;
      }
    }
    return false;
  }

  function startOverviewPolling() {
    if (state.overviewTimer) {
      clearTimeout(state.overviewTimer);
      state.overviewTimer = null;
    }
    const scheduleNext = () => {
      const hasActive = Array.isArray(state.activeRuns) && state.activeRuns.length > 0;
      const delayMs = hasActive ? 3500 : 8000;
      state.overviewTimer = setTimeout(() => {
        state.overviewTimer = null;
        if (!shouldPauseBackgroundOverviewPoll() && (state.tab === "overview" || state.tab === "accounts")) {
          loadOverview(true).catch(() => {}).finally(() => {
            if (!$("app-view").classList.contains("hidden")) scheduleNext();
          });
          return;
        }
        if (!$("app-view").classList.contains("hidden")) scheduleNext();
      }, delayMs);
    };
    scheduleNext();
  }

  function flashActiveRunBanner() {
    const banner = $("active-run-banner");
    const chips = $("active-runs-chips");
    if (state.bannerHighlightTimer) {
      clearTimeout(state.bannerHighlightTimer);
      state.bannerHighlightTimer = null;
    }
    [banner, chips].forEach((el) => {
      if (!el || el.classList.contains("hidden")) return;
      el.classList.remove("is-highlight");
      void el.offsetWidth;
      el.classList.add("is-highlight");
    });
    state.bannerHighlightTimer = setTimeout(() => {
      state.bannerHighlightTimer = null;
      if (banner) banner.classList.remove("is-highlight");
      if (chips) chips.classList.remove("is-highlight");
    }, 950);
  }

  function applyOptimisticStartedRun(res, ed, mode, targetAccount, onlyUnsuccessful) {
    if (res && res.active_run && typeof res.active_run === "object") {
      renderTopActiveBanner(res.active_run);
      return;
    }
    const rid = Number(res && res.run_id);
    if (!Number.isFinite(rid) || rid <= 0) return;
    const existing = Array.isArray(state.activeRuns) ? state.activeRuns.slice() : [];
    const targetStr = String(targetAccount || "").trim();
    const accKeys = Array.isArray(res && res.account_keys)
      ? res.account_keys
      : (Array.isArray(res && res.account_ids) ? res.account_ids : (targetStr ? [targetStr] : []));
    let fallbackTarget = "全部账号";
    if (targetStr) {
      const list = getEditionAccounts(ed);
      const found = list.find((a) => String(a.id) === targetStr);
      fallbackTarget = found ? (found.display_name || found.masked_phone || found.remark || targetStr) : "单账号";
    } else if (onlyUnsuccessful) {
      fallbackTarget = "一键补签";
    }
    const entry = {
      run_id: Math.floor(rid),
      edition: ed,
      mode: mode,
      target_masked: String((res && res.target_masked) || fallbackTarget),
      target_account: targetStr,
      account_keys: accKeys,
      started_at: String((res && res.started_at) || ""),
      total_accounts: Number((res && res.total_accounts) || accKeys.length || 0),
      line_count: 0,
      stopping: false,
    };
    const nextRuns = [entry].concat(existing.filter((r) => Number(r.run_id) !== entry.run_id));
    renderTopActiveBanner({
      running: true,
      run_id: entry.run_id,
      active_count: nextRuns.length,
      edition: entry.edition,
      mode: entry.mode,
      target_masked: entry.target_masked,
      started_at: entry.started_at,
      line_count: 0,
      runs: nextRuns,
    });
  }

  function switchTab(tabName, options) {
    const opts = options || {};
    const prevTab = state.tab;
    state.tab = tabName;
    if (prevTab === "logs" && tabName !== "logs") {
      // 离开日志页立即暂停实时日志轮询，避免无谓后台拉取
      stopLiveTimer();
    }

    document.querySelectorAll(".nav-item").forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle("active", active);
      if (active) {
        btn.setAttribute("aria-current", "page");
      } else {
        btn.removeAttribute("aria-current");
      }
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("hidden", panel.id !== "tab-" + tabName);
    });
    const meta = PAGE_META[tabName] || ["自动签到面板", ""];
    $("page-title").textContent = meta[0];
    $("page-subtitle").textContent = meta[1];

    if (opts.skipFetch) return;

    if (tabName === "overview" || tabName === "accounts") {
      loadOverview(false).catch((e) => showToast(e.message, true));
    } else if (tabName === "schedule" || tabName === "system") {
      Promise.all([loadConfig(), loadOverview(true)]).catch((e) => showToast(e.message, true));
    } else if (tabName === "network") {
      loadNetwork(false).catch((e) => showToast(e.message, true));
    } else if (tabName === "logs") {
      loadRunsList(false).catch((e) => showToast(e.message, true));
    }
  }

  // ---------------- 24 小时调度轨道渲染（防边缘裁切 + 邻近防重叠） ----------------

  function setCmdEdition(edition) {
    const ed = ALL_PLATFORM_IDS.indexOf(String(edition || "")) !== -1 ? String(edition) : "cn";
    state.cmdEdition = ed;
    document.querySelectorAll("#cmd-edition-switch [data-cmd-edition]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.cmdEdition === ed);
    });
    document.querySelectorAll("#overview-platform-strip .plat-chip-card").forEach((card) => {
      card.classList.toggle("is-active", card.dataset.stripPlatform === ed);
    });

    const descEl = $("command-edition-desc");
    const fullBtn = $("btn-quick-full");
    const queryBtn = $("btn-quick-query");
    const refreshBtn = $("btn-quick-refresh");
    const extraBtn = $("btn-quick-extra");
    const fullLbl = $("quick-full-label");
    const queryLbl = $("quick-query-label");
    const refreshLbl = $("quick-refresh-label");
    const extraLbl = $("quick-extra-label");

    if (ed === "cn" || ed === "intl") {
      const isIntl = ed === "intl";
      if (descEl) {
        descEl.textContent = isIntl
          ? "国际版支持跨平台与不同账号并发执行（同账号防重入），每日活跃上报、积分查询与长效令牌自动写回国际版保险库。"
          : "支持跨平台与不同账号并发执行，同账号自动防重入保护，轮换后的刷新令牌原子写回本地保险库。";
      }
      if (fullBtn) { fullBtn.classList.remove("hidden"); fullBtn.dataset.quickRun = "full"; }
      if (queryBtn) { queryBtn.classList.remove("hidden"); queryBtn.dataset.quickRun = "query"; }
      if (refreshBtn) { refreshBtn.classList.remove("hidden"); refreshBtn.dataset.quickRun = "refresh"; }
      if (extraBtn) { extraBtn.classList.remove("hidden"); extraBtn.dataset.quickRun = isIntl ? "report_only" : "sign_retry"; }
      if (fullLbl) fullLbl.textContent = isIntl ? "国际版活跃与签到" : "立即全流程签到";
      if (queryLbl) queryLbl.textContent = isIntl ? "国际版仅查资产" : "仅查询资产";
      if (refreshLbl) refreshLbl.textContent = isIntl ? "国际版刷新令牌" : "刷新全部令牌";
      if (extraLbl) extraLbl.textContent = isIntl ? "仅活跃上报" : "补签重试";
      return;
    }

    const meta = PLATFORM_UI_META[ed] || {};
    const modes = EDITION_MODE_OPTIONS[ed] || [["full", "立即签到"]];
    if (descEl) descEl.textContent = meta.desc || "隔离保险库支持安全并发执行（同账号自动防冲突），自动解析日志与回写续期令牌。";
    const btns = [
      { el: fullBtn, lbl: fullLbl },
      { el: queryBtn, lbl: queryLbl },
      { el: refreshBtn, lbl: refreshLbl },
      { el: extraBtn, lbl: extraLbl },
    ];
    btns.forEach((slot, idx) => {
      if (!slot.el) return;
      if (idx < modes.length) {
        slot.el.classList.remove("hidden");
        slot.el.dataset.quickRun = modes[idx][0];
        if (slot.lbl) slot.lbl.textContent = (meta.shortName || ed) + " · " + modes[idx][1];
      } else {
        slot.el.classList.add("hidden");
      }
    });
  }

  function setOverviewEdition(edition) {
    const ed = ALL_PLATFORM_IDS.indexOf(String(edition || "")) !== -1 ? String(edition) : "cn";
    state.overviewEdition = ed;
    document.querySelectorAll("#overview-edition-switch [data-ov-edition]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.ovEdition === ed);
    });
    const addTxt = $("btn-goto-add-account-text");
    if (addTxt) {
      if (ed === "cn") addTxt.textContent = "短信登录 / 添加账号";
      else if (ed === "intl") addTxt.textContent = "网页授权 / 添加国际版";
      else addTxt.textContent = (PLATFORM_UI_META[ed] ? PLATFORM_UI_META[ed].shortName : ed) + " · 添加账号";
    }
    if (isGenericPlatform(ed)) {
      renderOverviewAccounts(getEditionAccounts(ed), ed);
      loadGenericPlatformAccounts(ed, true);
    } else {
      renderOverviewAccounts(getEditionAccounts(ed), ed);
    }
  }

  function setAccountEdition(edition) {
    const ed = ALL_PLATFORM_IDS.indexOf(String(edition || "")) !== -1 ? String(edition) : "cn";
    state.accountEdition = ed;
    const isCn = ed === "cn";
    const isIntl = ed === "intl";
    const isGen = isGenericPlatform(ed);
    const meta = PLATFORM_UI_META[ed] || PLATFORM_UI_META.cn;

    document.querySelectorAll("#accounts-edition-switch [data-acc-edition]").forEach((btn) => {
      const act = btn.dataset.accEdition === ed;
      btn.classList.toggle("active", act);
      btn.setAttribute("aria-selected", act ? "true" : "false");
    });
    const titleEl = $("accounts-vault-title");
    const descEl = $("accounts-vault-desc");
    if (titleEl) titleEl.textContent = meta.name + "账号保险库";
    if (descEl) descEl.textContent = meta.desc || "";

    const smsBtn = $("btn-open-sms-modal");
    const oauthBtn = $("btn-open-intl-oauth-modal");
    const platAuthBtn = $("btn-open-platform-auth");
    const platAuthLbl = $("btn-platform-auth-label");
    if (smsBtn) smsBtn.classList.toggle("hidden", !isCn);
    if (oauthBtn) oauthBtn.classList.toggle("hidden", !isIntl);
    if (platAuthBtn) {
      const showPlatAuth = isGen && Boolean(meta.hasInteractiveAuth);
      platAuthBtn.classList.toggle("hidden", !showPlatAuth);
      if (platAuthLbl && showPlatAuth) platAuthLbl.textContent = meta.authLabel || "扫码 / 授权登录";
    }
    const impBtn = $("btn-open-import-modal");
    if (impBtn) {
      impBtn.classList.toggle("btn-primary", isGen && !meta.hasInteractiveAuth);
      impBtn.classList.toggle("btn-secondary", !(isGen && !meta.hasInteractiveAuth));
    }

    const impLbl = $("btn-import-label");
    const expLbl = $("btn-export-label");
    if (impLbl) impLbl.textContent = isCn ? "导入凭据" : (isIntl ? "导入国际版凭据" : ("导入 " + meta.shortName + " 凭据"));
    if (expLbl) expLbl.textContent = isCn ? "导出凭据" : (isIntl ? "导出国际版凭据" : ("导出 " + meta.shortName + " 凭据"));
    const searchInp = $("account-search-input");
    if (searchInp) {
      searchInp.placeholder = isCn
        ? "搜索手机号、备注或签发域..."
        : (isIntl ? "搜索国际版昵称或备注..." : ("搜索 " + meta.shortName + " 备注或状态..."));
    }

    const switchingPlatform = state.platformOptionsRenderedPid !== ed;
    renderPlatformOptionsDrawer(ed, state.platformOptions[ed] || {}, { force: switchingPlatform });
    const list = getEditionAccounts(ed);
    updateAccountFilterPills(list);
    renderAccountsManage(list, ed);
    if (isGen) {
      loadGenericPlatformAccounts(ed, true);
    }
  }

  async function loadOverview(silent) {
    const seq = ++state.overviewReqSeq;
    const data = await api("/api/overview");
    if (seq !== state.overviewReqSeq) return;
    state.overview = data;
    const cnAccounts = Array.isArray(data.accounts) ? data.accounts : [];
    const intlAccounts = Array.isArray(data.intl_accounts) ? data.intl_accounts : [];
    const validCnIds = new Set(cnAccounts.map((a) => String(a.id)));
    state.selectedAccountIds.forEach((id) => {
      if (!validCnIds.has(id)) state.selectedAccountIds.delete(id);
    });
    const validIntlIds = new Set(intlAccounts.map((a) => String(a.id)));
    state.selectedIntlIds.forEach((id) => {
      if (!validIntlIds.has(id)) state.selectedIntlIds.delete(id);
    });
    const setOvTabCount = (pid, cnt) => {
      const n = Number(cnt) || 0;
      const el = $("ov-cnt-" + pid);
      if (!el) return;
      el.textContent = String(n);
      const tabBtn = el.closest("[data-ov-edition]");
      if (tabBtn) {
        tabBtn.classList.toggle("has-accounts", n > 0);
        tabBtn.classList.toggle("is-empty-tab", n === 0);
      }
    };
    setOvTabCount("cn", cnAccounts.length);
    setOvTabCount("intl", intlAccounts.length);
    if ($("acc-tab-cnt-cn")) $("acc-tab-cnt-cn").textContent = String(cnAccounts.length);
    if ($("acc-tab-cnt-intl")) $("acc-tab-cnt-intl").textContent = String(intlAccounts.length);

    if (Array.isArray(data.platforms)) {
      data.platforms.forEach((p) => {
        if (!isGenericPlatform(p.id)) return;
        const cnt = (p.stats && p.stats.total_accounts) || 0;
        setOvTabCount(p.id, cnt);
        if ($("acc-tab-cnt-" + p.id)) $("acc-tab-cnt-" + p.id).textContent = String(cnt);
        if (p.options) state.platformOptions[p.id] = p.options;
        if (Array.isArray(p.export_formats)) state.platformExportFormats[p.id] = p.export_formats;
      });
    }

    renderTopActiveBanner(data.active_run);
    renderSidebarInfo(data);
    renderPlatformStrip(data.platforms || []);
    if (data.panel_upgrade) {
      state.panelUpgrade = data.panel_upgrade;
      if (data.panel_upgrade.active) {
        schedulePanelUpgradePoll();
      }
    }
    if (data.version_check) {
      state.versionCheck = data.version_check;
      renderVersionStatus(data.version_check, data);
      scheduleVersionPollIfNeeded(data.version_check);
    } else {
      renderVersionStatus(null, data);
    }
    renderExpiryAlertBanner(cnAccounts, intlAccounts);
    renderOverviewStats(data);
    renderDayTimeline("overview-timeline", (data.scheduler && data.scheduler.schedules) || []);
    renderOverviewTrend(data);
    renderOverviewRuns(data.recent_runs || []);
    renderEngineInfo(data.engine || {});
    renderMultiEnginesMatrix(data.engines || []);

    if (isGenericPlatform(state.overviewEdition)) {
      loadGenericPlatformAccounts(state.overviewEdition, true);
    } else {
      renderOverviewAccounts(getEditionAccounts(state.overviewEdition), state.overviewEdition);
    }
    if (isGenericPlatform(state.accountEdition)) {
      if (state.accountEdition !== state.overviewEdition) {
        loadGenericPlatformAccounts(state.accountEdition, true);
      }
    } else {
      const activeManageList = getEditionAccounts(state.accountEdition);
      renderAccountsManage(activeManageList, state.accountEdition);
      updateAccountFilterPills(activeManageList);
    }
  }

  function scheduleVersionPollIfNeeded(vc) {
    if (!vc) return;
    const needPoll = vc.status === "checking" || (vc.status === "idle" && vc.auto_enabled);
    if (!needPoll) {
      stopVersionPollTimer();
      return;
    }
    if (state.versionPollTimer || state.versionPollTries >= 8) return;
    state.versionPollTimer = setTimeout(async () => {
      state.versionPollTimer = null;
      state.versionPollTries += 1;
      try {
        const nextSnap = await api("/api/version/status?trigger=1");
        state.versionCheck = nextSnap;
        if (nextSnap && nextSnap.panel_upgrade) {
          state.panelUpgrade = nextSnap.panel_upgrade;
        }
        renderVersionStatus(nextSnap);
        if (nextSnap.status === "ready") {
          stopVersionPollTimer();
        } else {
          scheduleVersionPollIfNeeded(nextSnap);
        }
      } catch (_) {
        stopVersionPollTimer();
      }
    }, 2400);
  }

  async function refreshVersionSnapshotSilent() {
    try {
      const snap = await api("/api/version/status");
      state.versionCheck = snap;
      if (snap && snap.panel_upgrade) {
        state.panelUpgrade = snap.panel_upgrade;
      }
      renderVersionStatus(snap);
    } catch (_) {
      // 静默同步失败不影响主流程
    }
  }

  function schedulePanelUpgradePoll(delayMs) {
    if (state.panelUpgradePollTimer) return;
    state.panelUpgradePollTimer = setTimeout(() => {
      state.panelUpgradePollTimer = null;
      pollPanelUpgradeStatus();
    }, delayMs || 1800);
  }

  async function pollPanelUpgradeStatus() {
    try {
      const res = await api("/api/panel/upgrade/status");
      state.panelUpgradeReconnects = 0;
      const upg = (res && res.upgrade) || null;
      if (upg) {
        state.panelUpgrade = upg;
      }
      if (state.activeModalId === "modal-version-info") {
        renderVersionModalBody();
      }
      if (upg && upg.active) {
        schedulePanelUpgradePoll(1800);
        return;
      }
      stopPanelUpgradePollTimer();
      if (upg && upg.state === "succeeded") {
        const verTag = upg.to_version ? (" v" + String(upg.to_version).replace(/^v/i, "")) : "";
        showToast("面板已成功热升级至" + (verTag || "最新版本") + "，正在刷新页面...");
        if (state.activeModalId === "modal-version-info") {
          renderVersionModalBody();
        }
        state.panelUpgradeReloadTimer = setTimeout(() => {
          window.location.reload();
        }, 2200);
      } else if (upg && upg.state === "rolled_back") {
        state.panelUpgradeLogOpen = true;
        showToast("新版未通过健康检查，已自动回滚至上一版本", true);
        if (state.activeModalId === "modal-version-info") {
          renderVersionModalBody();
        }
      } else if (upg && upg.state === "failed") {
        state.panelUpgradeLogOpen = true;
        showToast(upg.message || "面板升级未完成，请展开升级日志排查", true);
        if (state.activeModalId === "modal-version-info") {
          renderVersionModalBody();
        }
      }
    } catch (err) {
      // 重启切换新版本期间接口短暂不可达属于正常现象，静默自动重连
      if (err && err.status === 401) {
        stopPanelUpgradePollTimer();
        window.location.reload();
        return;
      }
      state.panelUpgradeReconnects += 1;
      if (state.activeModalId === "modal-version-info") {
        renderVersionModalBody();
      }
      if (state.panelUpgradeReconnects <= 45) {
        schedulePanelUpgradePoll(1800);
      } else {
        stopPanelUpgradePollTimer();
        showToast("重连超时，请刷新页面或检查服务器服务状态", true);
      }
    }
  }

  function promptSelfUpgradePanel() {
    const snap = state.versionCheck || {};
    const panelPart = snap.panel || {};
    const pLoc = panelPart.local || (state.overview && state.overview.panel_meta) || {};
    const pRem = panelPart.remote || {};
    const fromLabel = "v" + String(pLoc.version || "当前版").replace(/^v/i, "");
    const toVerRaw = String(pRem.version || "").replace(/^v/i, "");
    const targetLabel = toVerRaw ? ("v" + toVerRaw) : "远端最新提交";
    openConfirmModal({
      title: "网页端安全一键升级管理面板",
      desc: "确认将当前管理面板从 " + fromLabel + " 原地无损升级至 " + targetLabel + " 吗？",
      extra: "升级将在独立脱钩的系统单元中执行：完整保留全部账号、日志与代理配置，自动保护线上更高版本签到引擎不降级；重启切换约需 3~8 秒，若健康门禁未通过将自动回滚到当前版本。",
      confirmText: "立即安全升级",
      tone: "info",
      onConfirm: async () => {
        const res = await api("/api/panel/upgrade/start", { method: "POST", body: {} });
        if (res && res.upgrade) {
          state.panelUpgrade = res.upgrade;
        }
        state.panelUpgradeReconnects = 0;
        state.panelUpgradeLogOpen = false;
        showToast((res && res.message) || "已启动面板安全自升级，请稍候...");
        schedulePanelUpgradePoll(1400);
        // 等待确认弹窗解除 modalBusy 并关闭后，自动重新打开版本中心展示实时升级进度
        setTimeout(() => {
          openModal("modal-version-info");
          renderVersionModalBody();
        }, 60);
      },
    });
  }

  async function triggerManualVersionCheck(triggerBtn) {
    if (state.versionChecking) return;
    state.versionChecking = true;
    stopVersionPollTimer();
    renderVersionStatus(state.versionCheck);
    const run = async () => {
      try {
        const res = await api("/api/version/check", { method: "POST", body: { force: true } });
        state.versionCheck = res;
        if (res && res.panel_upgrade) {
          state.panelUpgrade = res.panel_upgrade;
        }
        state.versionChecking = false;
        renderVersionStatus(res);
        if (res.throttled) {
          showToast(res.message || "刚刚检查过版本，请稍后再试");
          return;
        }
        const pOk = res.panel && res.panel.ok;
        const eOk = res.engine && res.engine.ok;
        if (!pOk || !eOk) {
          const errMsg = (!pOk && res.panel && res.panel.message) || (!eOk && res.engine && res.engine.message) || "部分远端版本检查受限";
          showToast(errMsg, true);
        } else if (res.any_update) {
          const parts = [];
          if (res.panel.has_update) parts.push("面板有新版");
          if (res.engine.has_update) parts.push("上游引擎有新版");
          showToast("版本核验完成：" + parts.join("、"));
        } else {
          showToast("核验完成：当前面板与上游引擎均已是最新版本");
        }
      } catch (e) {
        state.versionChecking = false;
        renderVersionStatus(state.versionCheck);
        showToast(e.message || "检查版本更新失败", true);
      }
    };
    if (triggerBtn) {
      await withBusyButton(triggerBtn, "检查中...", run);
    } else {
      await run();
    }
  }

  function openVersionModal() {
    renderVersionModalBody();
    openModal("modal-version-info", $("btn-modal-ver-check"));
    api("/api/panel/upgrade/status").then((res) => {
      if (res && res.upgrade) {
        state.panelUpgrade = res.upgrade;
        if (state.activeModalId === "modal-version-info") {
          renderVersionModalBody();
        }
        if (res.upgrade.active) {
          schedulePanelUpgradePoll(1600);
        }
      }
    }).catch(() => {});
    if (!state.versionCheck || state.versionCheck.status === "idle") {
      triggerManualVersionCheck($("btn-modal-ver-check"));
    }
  }

  function promptUpdateUpstreamEngine() {
    openConfirmModal({
      title: "安全更新上游双区签到引擎",
      desc: "确认从上游公开仓库拉取最新国内版与国际版双签到脚本并校验替换吗？",
      extra: "更新前会自动执行语法编译与关键入口双重门禁校验，任一脚本失败均保留原版本并自动回滚。",
      confirmText: "确认拉取更新",
      tone: "info",
      onConfirm: async () => {
        const box = $("engine-update-msg");
        if (box) box.classList.add("hidden");
        try {
          const res = await api("/api/engine/update", { method: "POST", body: {} });
          if (box) {
            box.className = "alert alert-ok";
            box.textContent = res.message || "更新成功";
            box.classList.remove("hidden");
          }
          if (res.engine) renderEngineInfo(res.engine);
          showToast(res.message || "引擎更新成功");
          await refreshVersionSnapshotSilent();
          loadOverview(true).catch(() => {});
        } catch (e) {
          if (box) {
            box.className = "alert alert-danger";
            box.textContent = e.message;
            box.classList.remove("hidden");
          }
          throw e;
        }
      },
    });
  }

  function setAccountManageFilter(filterKey) {
    state.accountFilter = filterKey || "all";
    document.querySelectorAll("#account-status-filters .filter-pill").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.accFilter === state.accountFilter);
    });
    renderAccountsManage(getEditionAccounts(state.accountEdition), state.accountEdition);
  }

  function setOverviewAccountFilter(filterKey) {
    state.overviewAccountFilter = filterKey || "all";
    document.querySelectorAll("#overview-account-filters .seg-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.ovFilter === state.overviewAccountFilter);
    });
    renderOverviewAccounts(getEditionAccounts(state.overviewEdition), state.overviewEdition);
  }

  async function runImportPreview(btn) {
    const fb = $("import-feedback");
    const rawText = ($("import-raw") && $("import-raw").value) || "";
    if (fb) fb.classList.add("hidden");
    resetImportPreview();
    if (!rawText.trim()) {
      if (fb) {
        fb.className = "alert alert-danger";
        fb.textContent = "请先粘贴凭据内容或选择本地文件";
        fb.classList.remove("hidden");
      }
      if ($("import-raw")) $("import-raw").focus();
      return;
    }
    const importUrl = isGenericPlatform(state.accountEdition)
      ? ("/api/platforms/" + encodeURIComponent(state.accountEdition) + "/accounts/import")
      : (state.accountEdition === "intl" ? "/api/intl/accounts/import" : "/api/accounts/import");
    try {
      await withBusyButton(btn || $("btn-import-preview"), "识别预检中...", async () => {
        const res = await api(importUrl, {
          method: "POST",
          body: {
            raw_text: rawText,
            filename: state.importFilename || "",
            remark: ($("import-remark") && $("import-remark").value.trim()) || "",
            conflict_mode: ($("import-conflict-mode") && $("import-conflict-mode").value) || "merge",
            dry_run: true,
          },
        });
        renderImportPreview(res);
        const prevErrs = Array.isArray(res.errors) ? res.errors : [];
        if (res.partial || prevErrs.length > 0) {
          const prevWarnMsg = "预检发现 " + prevErrs.length + " 条异常项被拦截，其余 " + (res.valid_count || 0) + " 条有效项可正常导入";
          if (fb) {
            fb.className = "alert alert-warn";
            fb.textContent = prevWarnMsg;
            fb.classList.remove("hidden");
          }
          showToast(prevWarnMsg, "warn");
        }
      });
    } catch (e) {
      if (fb) {
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
      }
      if (e && e.data && Array.isArray(e.data.errors) && e.data.errors.length) {
        renderImportPreview({
          detected_format: e.data.detected_format || "未识别有效项",
          valid_count: 0,
          preview: [],
          errors: e.data.errors,
        });
      }
    }
  }

  function loadImportFile(file) {
    const fb = $("import-feedback");
    if (!file) return;
    if (fb) fb.classList.add("hidden");
    if (file.size > MAX_IMPORT_FILE_BYTES) {
      if (fb) {
        fb.className = "alert alert-danger";
        fb.textContent = "文件超过 1.8 MB 上限，请拆分后分批导入";
        fb.classList.remove("hidden");
      }
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      const content = typeof reader.result === "string" ? reader.result : "";
      if ($("import-raw")) $("import-raw").value = content;
      state.importFilename = file.name || "";
      updateImportFileIndicator();
      runImportPreview($("btn-import-preview"));
    };
    reader.onerror = () => {
      if (fb) {
        fb.className = "alert alert-danger";
        fb.textContent = "读取本地文件失败，请确认文件为纯文本编码";
        fb.classList.remove("hidden");
      }
    };
    reader.readAsText(file, "utf-8");
  }

  function openExportModal(preferredScope) {
    const ed = state.accountEdition || "cn";
    const isIntl = ed === "intl";
    const isGen = isGenericPlatform(ed);
    const meta = PLATFORM_UI_META[ed] || {};
    const accounts = getEditionAccounts(ed);
    if (!accounts.length) {
      showToast("当前" + (meta.name || "账号") + "保险库为空，暂无可导出的凭据", true);
      return;
    }
    const defs = getActiveExportFormatDefs(ed);
    const titleEl = $("modal-export-title");
    const subEl = $("modal-export-subtitle");
    if (titleEl) {
      titleEl.textContent = isGen
        ? ("导出 " + meta.name + " 凭据（" + defs.length + " 种格式）")
        : (isIntl
          ? ("导出国际版账号凭据（" + INTL_EXPORT_FORMAT_DEFS.length + " 种格式）")
          : ("导出账号凭据（" + EXPORT_FORMAT_DEFS.length + " 种格式）"));
    }
    if (subEl) {
      subEl.textContent = isGen
        ? ("仅导出 " + meta.name + " 隔离保险库，按需生成原生格式或跨机无损备份")
        : (isIntl
          ? "仅导出国际版独立保险库，兼容 Magpie、Agent2API 国际版、上游脚本与跨机无损恢复"
          : "按需生成标准文件或复制文本，适配 Magpie、Agent2API、跨机迁移与上游脚本");
    }
    const counts = getExportScopeCounts();
    if (preferredScope === "selected" && counts.selected > 0) {
      state.exportScope = "selected";
    } else if (!preferredScope) {
      state.exportScope = counts.selected > 0 ? "selected" : "all";
    } else {
      state.exportScope = preferredScope;
    }
    if ($("export-feedback")) $("export-feedback").classList.add("hidden");
    if ($("export-rt-only")) $("export-rt-only").checked = false;
    renderExportFormatGrid();
    updateExportScopeView();
    syncExportFormatOptions(true);
    openModal("modal-export", $("btn-export-download"));
  }

  async function runExportAction(mode, btn) {
    const fb = $("export-feedback");
    if (fb) fb.classList.add("hidden");
    const ed = state.accountEdition || "cn";
    const isIntl = ed === "intl";
    const isGen = isGenericPlatform(ed);
    const selSet = getSelectedSetForEdition(ed);
    const defs = getActiveExportFormatDefs(ed);
    const activeId = isIntl ? state.exportIntlFormat : (isGen ? state.exportPlatformFormat[ed] : state.exportFormat);
    const def = defs.find((x) => x.id === activeId) || defs[0];
    const exportUrl = isGen
      ? ("/api/platforms/" + encodeURIComponent(ed) + "/accounts/export")
      : (isIntl ? "/api/intl/accounts/export" : "/api/accounts/export");
    const payload = (isIntl || isGen)
      ? {
          format: def.id,
          scope: state.exportScope,
          account_ids: state.exportScope === "selected" ? Array.from(selSet) : [],
          download: mode === "download",
        }
      : {
          format: def.id,
          scope: state.exportScope,
          account_ids: state.exportScope === "selected" ? Array.from(selSet) : [],
          rt_only: Boolean($("export-rt-only") && $("export-rt-only").checked),
          include_remark: Boolean($("export-include-remark") && $("export-include-remark").checked && def.allowRemark),
          download: mode === "download",
        };

    const otherBtn = mode === "download" ? $("btn-export-copy") : $("btn-export-download");
    setModalBusy(true);
    if (otherBtn) otherBtn.disabled = true;
    try {
      await withBusyButton(btn, mode === "download" ? "生成文件中..." : "正在复制...", async () => {
        if (mode === "download") {
          const defaultFname = (isGen ? (ed + "-credentials") : (isIntl ? "workbuddy-intl-accounts" : "workbuddy-accounts")) + def.ext;
          const fname = await apiDownload(exportUrl, payload, defaultFname);
          showToast("已开始下载凭据文件：" + fname);
        } else {
          const res = await api(exportUrl, { method: "POST", body: payload });
          await copyTextSafe(res.content || "");
          showToast("已复制 " + res.count + " 个" + (PLATFORM_UI_META[ed] ? PLATFORM_UI_META[ed].shortName : "") + "账号凭据（" + def.name + "），请妥善保管");
        }
      });
      setModalBusy(false);
      updateExportScopeView();
    } catch (e) {
      setModalBusy(false);
      updateExportScopeView();
      if (fb) {
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
      }
    }
  }

  function appendTaskAliasToInput(inputId, code) {
    const inp = $(inputId);
    if (!inp) return;
    const parts = inp.value
      .split(/[,\uff0c\u3001\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    const exists = parts.some((p) => p.toLowerCase() === code.toLowerCase());
    if (exists) {
      showToast("列表中已包含「" + code + "」");
      return;
    }
    parts.push(code);
    inp.value = parts.join(",");
    showToast("已加入" + (inputId === "opt-tasks" ? "白名单" : "黑名单") + "：" + code);
  }

  // ---------------- 配置页渲染 ----------------

  async function loadConfig() {
    const res = await api("/api/config");
    state.config = res.config;
    renderSchedulerForm(res.config.scheduler || {});
    renderTaskOptionsForm(res.config.task_options || {});
    renderIntlOptionsForm(res.config.intl_options || {});
    renderNotifyForm(res.config.notify || {});
  }

  // ---------------- 网络与代理中心 ----------------

  async function loadNetwork(silent) {
    const res = await api("/api/network");
    state.network = res.network || null;
    updateNetworkNavBadge(state.network);
    if (!silent || state.tab === "network") {
      renderNetworkView();
    }
    return state.network;
  }

  function openNetworkProfileModal(profileObj, defaultAdopt) {
    const isEdit = Boolean(profileObj && profileObj.id);
    state.editingNetworkProfileId = isEdit ? profileObj.id : "";
    const fb = $("net-prof-feedback");
    if (fb) fb.classList.add("hidden");

    const adoptable = (state.network && state.network.summary && state.network.summary.adoptable_targets) || [];
    const srcRow = $("net-prof-source-row");
    const adoptSel = $("net-prof-adopt-target");
    if (adoptSel) {
      adoptSel.innerHTML = adoptable
        .map((a) => '<option value="' + escapeHtml(a.id) + '">' + escapeHtml(a.name + "（" + a.proxy_preview + "）") + "</option>")
        .join("");
    }

    if (isEdit) {
      if ($("modal-net-prof-title")) $("modal-net-prof-title").textContent = "编辑代理线路 · " + profileObj.name;
      if ($("net-prof-name")) $("net-prof-name").value = profileObj.name || "";
      if ($("net-prof-region")) $("net-prof-region").value = profileObj.region || "custom";
      if ($("net-prof-url")) {
        $("net-prof-url").value = "";
        $("net-prof-url").type = "password";
        $("net-prof-url").placeholder = "已保存（" + (profileObj.url_preview || "***") + "），留空保留原值，输入新地址覆盖";
      }
      if ($("net-prof-url-hint")) $("net-prof-url-hint").textContent = "留空保留原值；修改后自动同步全部已绑定平台";
      if ($("net-prof-note")) $("net-prof-note").value = profileObj.note || "";
      if (srcRow) srcRow.classList.add("hidden");
      setNetProfileSourceUI("manual");
    } else {
      if ($("modal-net-prof-title")) $("modal-net-prof-title").textContent = defaultAdopt ? "一键收编现有独立代理" : "新建可复用代理线路";
      if ($("net-prof-name")) $("net-prof-name").value = defaultAdopt ? "中国大陆国内出口" : "";
      if ($("net-prof-region")) $("net-prof-region").value = "cn";
      if ($("net-prof-url")) {
        $("net-prof-url").value = "";
        $("net-prof-url").type = "password";
        $("net-prof-url").placeholder = "http://user:pass@host:port 或 socks5h://host:port";
      }
      if ($("net-prof-url-hint")) $("net-prof-url-hint").textContent = "必填，如 http://user:pass@127.0.0.1:18443";
      if ($("net-prof-note")) $("net-prof-note").value = defaultAdopt ? "由已有独立代理无明文收编" : "";
      if (srcRow) srcRow.classList.toggle("hidden", adoptable.length === 0);
      setNetProfileSourceUI(defaultAdopt && adoptable.length > 0 ? "adopt" : "manual");
    }
    openModal("modal-network-profile", $("net-prof-name"));
  }

  async function runNotifyTest(targetChannel, triggerBtn) {
    if (state.notifyBusy) return;
    state.notifyBusy = true;
    const box = $("notify-test-result");
    const draft = collectNotifyFormPayload();
    let autoSaved = false;

    const setBtnBusy = (btn, busy, text) => {
      if (!btn || !btn.isConnected) return;
      if (busy) {
        btn.dataset.origHtml = btn.innerHTML;
        btn.disabled = true;
        btn.classList.add("is-loading");
        btn.textContent = text;
      } else {
        btn.classList.remove("is-loading");
        if (btn.dataset.origHtml) {
          btn.innerHTML = btn.dataset.origHtml;
          delete btn.dataset.origHtml;
        }
        btn.disabled = false;
      }
    };

    let activeBtn = triggerBtn;
    setBtnBusy(activeBtn, true, draft.hasFieldInput ? "保存并测试..." : "测试中...");

    try {
      if (draft.hasFieldInput || draft.hasUnsavedChanges) {
        if (draft.hasFieldInput) {
          showToast("检测到新填写的密钥尚未保存，正在先自动保存再发送测试...");
        }
        if (box) {
          box.className = "notify-result-host";
          box.innerHTML =
            '<div class="notify-result-panel">' +
            '  <div class="notify-result-head"><span class="notify-result-title"><span>正在先自动保存最新推送配置并连接渠道测试...</span></span></div>' +
            "</div>";
          box.classList.remove("hidden");
        }
        const saveRes = await api("/api/config/notify", { method: "PUT", body: draft.payload });
        autoSaved = draft.hasFieldInput;
        if (!state.config) state.config = {};
        state.config.notify = saveRes.notify || {};
        renderNotifyForm(saveRes.notify || {});
        loadOverview(true).catch(() => {});
        // 若原按钮属于被重建的渠道卡片，将加载态无缝衔接到新卡片对应按钮上
        if (targetChannel) {
          activeBtn = document.querySelector('[data-test-channel="' + targetChannel + '"]');
          setBtnBusy(activeBtn, true, "发送测试中...");
        }
      } else if (box) {
        box.classList.add("hidden");
      }

      const body = targetChannel ? { channel: targetChannel } : {};
      const res = await api("/api/notify/test", { method: "POST", body: body });
      renderNotifyTestResult(res, autoSaved);
      showToast(res.message || "测试通知已发送", !res.ok);
    } catch (e) {
      if (e && e.data && Array.isArray(e.data.results)) {
        renderNotifyTestResult(e.data, autoSaved);
      } else {
        renderNotifyTestResult({ ok: false, message: e.message || "推送测试失败", results: [] }, autoSaved);
      }
      showToast(e.message || "推送测试未通过", true);
    } finally {
      setBtnBusy(triggerBtn, false);
      if (activeBtn && activeBtn !== triggerBtn) setBtnBusy(activeBtn, false);
      state.notifyBusy = false;
    }
  }

  async function loadRunsList(skipAutoOpen) {
    const seq = ++state.runsReqSeq;
    const edQuery = state.runsEdition && state.runsEdition !== "all"
      ? ("&edition=" + encodeURIComponent(state.runsEdition))
      : "";
    const res = await api("/api/runs?limit=50" + edQuery);
    if (seq !== state.runsReqSeq) return;
    state.runs = res.runs || [];
    renderTopActiveBanner(res.active_run);
    const list = $("runs-sidebar-list");
    if (!state.runs.length) {
      state.selectedRunId = null;
      state.selectedRunWasRunning = false;
      state.liveLines = [];
      state.liveOffset = 0;
      $("btn-log-stop").classList.add("hidden");
      $("btn-delete-run").classList.add("hidden");
      $("log-viewer-title").textContent = "暂无执行记录";
      $("log-viewer-meta").textContent = "在总览页触发一次签到或查询后，即可在此查看实时日志";
      hideLogHeartbeatBar();
      renderLogConsole(false);
      list.innerHTML = '<div class="muted" style="font-size:12.5px">当前筛选条件下暂无运行记录。</div>';
      return;
    }
    list.innerHTML = state.runs
      .map((r) => {
        const sm = STATUS_META[r.status] || [r.status, "badge-muted"];
        const isAct = Number(state.selectedRunId) === Number(r.id);
        const safeId = escapeHtml(r.id);
        const activeMatch = r.status === "running"
          ? (state.activeRuns || []).find((a) => Number(a.run_id) === Number(r.id))
          : null;
        const shownDur = activeMatch && Number(activeMatch.elapsed_sec) > 0
          ? Number(activeMatch.elapsed_sec)
          : r.duration_sec;
        return (
          '<button type="button" class="run-item' + (isAct ? " active" : "") + '" data-select-run="' + safeId + '">' +
          '  <div class="run-item-top"><strong>' + renderEditionBadge(r.edition) + "#" + safeId + " · " + escapeHtml(MODE_LABEL[r.mode] || r.mode) + "</strong>" +
          '  <span class="badge ' + sm[1] + '">' + escapeHtml(sm[0]) + "</span></div>" +
          '  <div class="account-meta-line">' + escapeHtml(r.started_at) + " · " + escapeHtml(TRIGGER_LABEL[r.trigger_type] || r.trigger_type) + "</div>" +
          '  <div class="account-meta-line">' + escapeHtml(maskPrivacyTarget(r.target_masked)) + " · 成功 " + escapeHtml(r.ok_accounts) + "/" + escapeHtml(r.total_accounts) + " · " + escapeHtml(formatDuration(shownDur)) + "</div>" +
          "</button>"
        );
      })
      .join("");

    if (!skipAutoOpen && state.runs.length > 0) {
      const stillExists =
        state.selectedRunId != null &&
        state.runs.some((r) => Number(r.id) === Number(state.selectedRunId));
      const targetId = stillExists ? state.selectedRunId : state.runs[0].id;
      await openRunLog(targetId, true);
    }
  }

  async function openRunLog(runId, stayOnCurrentTab) {
    const numericId = Number(runId);
    if (!Number.isFinite(numericId) || numericId <= 0) return;

    if (!stayOnCurrentTab && state.tab !== "logs") {
      state.selectedRunId = numericId;
      switchTab("logs", { skipFetch: true });
      await loadRunsList(true);
      if (state.tab !== "logs" || state.selectedRunId !== numericId) return;
    }

    state.selectedRunId = numericId;
    state.selectedRunWasRunning = false;
    state.liveOffset = 0;
    state.liveLines = [];
    state.liveStickBottom = true;
    $("btn-delete-run").classList.add("hidden");
    hideLogHeartbeatBar();
    stopLiveTimer();
    const seq = ++state.liveReqSeq;

    document.querySelectorAll(".run-item").forEach((el) => {
      el.classList.toggle("active", Number(el.dataset.selectRun) === state.selectedRunId);
    });
    renderLogsActiveRunsStrip();
    if (state.activeRun) {
      renderTopActiveBanner(state.activeRun);
    }
    await pollSelectedRun(seq, true);
  }

  // 签到状态框「看日志 ↗」直达入口：带有效 run_id 直开该次详情，无 run_id 则切换至对应平台日志列表
  async function openCheckinRunLog(runId, edition) {
    const numericId = Number(runId);
    const ed = String(edition || "").trim().toLowerCase();
    const validEd = ALL_PLATFORM_IDS.indexOf(ed) !== -1 ? ed : "";

    const syncRunsEditionFilterUI = (targetEd) => {
      state.runsEdition = targetEd;
      document.querySelectorAll("#runs-edition-filters [data-runs-edition]").forEach((b) => {
        b.classList.toggle("active", b.dataset.runsEdition === targetEd);
      });
    };

    if (Number.isFinite(numericId) && numericId > 0) {
      if (state.runsEdition !== "all" && state.runsEdition !== validEd) {
        syncRunsEditionFilterUI("all");
      }
      try {
        await openRunLog(numericId, false);
      } catch (err) {
        if (err && err.status === 404) {
          showToast("历史日志 #" + numericId + " 已被清理，已为你展示最近执行流水", "warn");
          syncRunsEditionFilterUI(validEd || "all");
          await loadRunsList(false);
          return;
        }
        throw err;
      }
      return;
    }

    syncRunsEditionFilterUI(validEd || "all");
    if (state.tab !== "logs") {
      switchTab("logs");
    } else {
      await loadRunsList(false);
    }
  }

  async function pollSelectedRun(expectedSeq, isInitialLoad) {
    if (!state.selectedRunId) return;
    if (state.livePolling && !isInitialLoad) return;

    const reqSeq = expectedSeq != null ? expectedSeq : state.liveReqSeq;
    const reqRunId = state.selectedRunId;
    const reqOffset = state.liveOffset;
    state.livePolling = true;
    try {
      const res = await api("/api/runs/" + reqRunId + "/live?offset=" + reqOffset);
      // 丢弃切走任务或滞后返回的响应，杜绝跨任务日志串行污染
      if (reqSeq !== state.liveReqSeq || reqRunId !== state.selectedRunId) return;

      const hadRunning = state.selectedRunWasRunning;
      const isRunning = Boolean(res.running);
      state.selectedRunWasRunning = isRunning;

      if (Array.isArray(res.lines) && res.lines.length) {
        state.liveLines = state.liveLines.concat(res.lines);
      }
      if (typeof res.next_offset === "number" && res.next_offset >= state.liveOffset) {
        state.liveOffset = res.next_offset;
      }

      renderLogConsole(isRunning);
      if (isInitialLoad && !isRunning) {
        const con = $("log-viewer-console");
        if (con) con.scrollTop = 0;
      }

      if (isRunning) {
        const m = res.meta || {};
        const edKey = String(m.edition || "cn");
        const edLabel = edKey !== "cn" ? ((EDITION_LABEL[edKey] || edKey) + " · ") : "";
        $("log-viewer-title").textContent = "任务 #" + reqRunId + "（" + edLabel + "实时输出中）";
        const startRaw = String(m.started_at || "");
        const startShort = startRaw.length >= 19 ? startRaw.slice(5, 19) : startRaw;
        const metaEl = $("log-viewer-meta");
        metaEl.textContent = (MODE_LABEL[m.mode] || m.mode || "运行") + " · " + (startShort || "刚刚") + " 启动";
        metaEl.title = "版区：" + (EDITION_LABEL[edKey] || "国内版") + " ｜ 模式：" + (MODE_LABEL[m.mode] || m.mode || "") + " ｜ 启动于：" + (startRaw || "-");
        const logStopBtn = $("btn-log-stop");
        const curActiveObj = (state.activeRuns || []).find((x) => Number(x.run_id) === Number(reqRunId));
        const isStopping = Boolean((curActiveObj && curActiveObj.stopping) || m.stopping);
        const hbSrc = res.heartbeat || m;
        state.liveHeartbeat = {
          runId: reqRunId,
          syncedAtMs: Date.now(),
          elapsedSec: Math.max(0, Number(hbSrc.elapsed_sec != null ? hbSrc.elapsed_sec : (curActiveObj && curActiveObj.elapsed_sec) || 0)),
          idleSec: Math.max(0, Number(hbSrc.idle_sec != null ? hbSrc.idle_sec : (curActiveObj && curActiveObj.idle_sec) || 0)),
          processAlive: hbSrc.process_alive !== false,
          stopping: isStopping,
          lastOutputAt: String(hbSrc.last_output_at || ""),
        };
        renderLogHeartbeatBar();
        if (!state.liveHeartbeatTimer && state.tab === "logs") {
          state.liveHeartbeatTimer = setInterval(() => {
            if (document.hidden || state.tab !== "logs") return;
            renderLogHeartbeatBar();
          }, 1000);
        }
        if (logStopBtn) {
          logStopBtn.textContent = isStopping ? ("中止中 #" + reqRunId) : ("中止 #" + reqRunId);
          logStopBtn.disabled = isStopping;
          logStopBtn.classList.remove("hidden");
        }
        $("btn-delete-run").classList.add("hidden");
        if (!state.liveTimer && state.tab === "logs") {
          state.liveTimer = setInterval(() => {
            if (document.hidden || state.tab !== "logs") return;
            pollSelectedRun(state.liveReqSeq, false).catch(() => {});
          }, 1400);
        }
      } else {
        hideLogHeartbeatBar();
        const logStopBtn = $("btn-log-stop");
        if (logStopBtn) {
          logStopBtn.textContent = "中止任务";
          logStopBtn.disabled = false;
          logStopBtn.classList.add("hidden");
        }
        $("btn-delete-run").classList.remove("hidden");
        stopLiveTimer();
        const run = res.run || {};
        const sm = STATUS_META[run.status] || [run.status || "已结束", "badge-muted"];
        const runEd = String(run.edition || "cn");
        const edPrefix = runEd !== "cn" ? ("[" + (EDITION_LABEL[runEd] || runEd) + "] ") : "";
        $("log-viewer-title").textContent = edPrefix + "任务 #" + reqRunId + " · " + sm[0];
        const metaInfo = formatRunMetaCompact(run);
        const metaEl = $("log-viewer-meta");
        metaEl.textContent = metaInfo.compact;
        metaEl.title = metaInfo.full;
        updateLogFollowButton();

        // 仅在“运行中 → 刚结束”跃迁时刷新总览与历史列表，看历史记录不重复刷接口
        if (hadRunning) {
          loadOverview(true).catch(() => {});
          loadRunsList(true).catch(() => {});
        }
      }
    } finally {
      if (reqSeq === state.liveReqSeq) {
        state.livePolling = false;
      }
    }
  }

  // ---------------- 动作与事件绑定 ----------------

  async function triggerRun(mode, targetAccount, triggerBtn, edition, options) {
    const rawEd = String(edition || "cn").trim().toLowerCase();
    const ed = (rawEd === "intl" || isGenericPlatform(rawEd)) ? rawEd : "cn";
    const opts = options && typeof options === "object" ? options : {};
    const onlyUnsuccessful = opts.only_unsuccessful === true;
    const targetStr = String(targetAccount || "").trim();

    // 按「当前按钮与目标任务」独立防重入，绝不阻塞跨平台或不同单账号的连续并发点击
    const reqKey = ed + "::" + String(mode || "full") + "::" + (targetStr || (onlyUnsuccessful ? "__retry__" : "__all__"));
    if (state.startingRunKeys.has(reqKey)) return;
    if (triggerBtn && triggerBtn.disabled) return;

    const hadOtherActiveRuns = Array.isArray(state.activeRuns) && state.activeRuns.length > 0;
    const wasOnLogsTab = state.tab === "logs";
    const isSingleAccountClick = Boolean(targetStr);

    state.startingRunKeys.add(reqKey);
    try {
      await withBusyButton(triggerBtn, "启动中...", async () => {
        const reqBody = { mode: mode, target_account: targetStr, edition: ed };
        if (onlyUnsuccessful) {
          reqBody.only_unsuccessful = true;
        }
        const res = await api("/api/runs/start", {
          method: "POST",
          body: reqBody,
        });

        applyOptimisticStartedRun(res, ed, mode, targetStr, onlyUnsuccessful);
        // 立刻刷新当前视图的「运行中 #id」卡片/行标签，不等待慢轮询
        if (state.tab === "overview" && state.overview) {
          renderOverviewAccounts(getEditionAccounts(state.overviewEdition), state.overviewEdition);
        } else if (state.tab === "accounts" && state.overview) {
          renderAccountsManage(getEditionAccounts(state.accountEdition), state.accountEdition);
        }

        const hasMultipleActiveNow = Array.isArray(state.activeRuns) && state.activeRuns.length > 1;
        const shouldStayInPlace = !wasOnLogsTab && (isSingleAccountClick || hadOtherActiveRuns || hasMultipleActiveNow);
        if (shouldStayInPlace) {
          const platShort = EDITION_LABEL[ed] || ed;
          const runTag = res && res.run_id ? ("任务 #" + res.run_id) : "任务";
          const actionHint = onlyUnsuccessful ? "一键补签" : (MODE_LABEL[mode] || mode);
          showToast(runTag + "（" + platShort + " · " + actionHint + "）已并发启动，可在顶部进度条切换查看实时日志");
          flashActiveRunBanner();
          loadOverview(true).catch(() => {});
          startOverviewPolling();
          return;
        }

        showToast(res.message || ("任务 #" + res.run_id + " 已启动"));
        state.selectedRunId = res.run_id;
        // 如果当前日志筛选过滤掉了目标版区，自动切回全部以免看不到新日志
        if (state.runsEdition !== "all" && state.runsEdition !== ed) {
          state.runsEdition = "all";
          document.querySelectorAll("#runs-edition-filters [data-runs-edition]").forEach((b) => {
            b.classList.toggle("active", b.dataset.runsEdition === "all");
          });
        }
        if (!wasOnLogsTab) {
          switchTab("logs", { skipFetch: true });
        }
        flashActiveRunBanner();
        await loadRunsList(true);
        await openRunLog(res.run_id, true);
      });
    } catch (e) {
      showToast(e.message, true);
      if (e.status === 409) {
        // 冲突时静默刷新顶部多任务栏并轻脉冲提示，方便查看冲突任务或中止
        loadOverview(true).then(() => flashActiveRunBanner()).catch(() => {});
      }
    } finally {
      state.startingRunKeys.delete(reqKey);
    }
  }

  function formatAutoScheduleToast(res, fallbackMsg) {
    const baseMsg = String((res && res.message) || fallbackMsg || "操作成功");
    const created = res && Array.isArray(res.auto_schedules_created) ? res.auto_schedules_created : [];
    if (!created.length) {
      return { text: baseMsg, hasAutoSchedules: false };
    }
    if (/自动创建.*错峰|错峰定时/.test(baseMsg)) {
      return { text: baseMsg, hasAutoSchedules: true };
    }
    const times = created
      .map((item) => (typeof item === "string" ? item : (item && item.time ? String(item.time) : "")))
      .filter(Boolean);
    const timeDetail = times.length
      ? ("：" + times.slice(0, 3).join(" / ") + (times.length > 3 ? (" 等 " + times.length + " 档") : ""))
      : "";
    return {
      text: baseMsg + "（已自动创建错峰定时签到" + timeDetail + "）",
      hasAutoSchedules: true,
    };
  }

  function refreshAfterAutoSchedulesIfNeeded(hasAutoSchedules) {
    if (!hasAutoSchedules) return;
    loadOverview(true).catch(() => {});
    if (state.config) {
      loadConfig().catch(() => {});
    }
  }

  // ---------------- 国际版网页一键设备授权登录流 ----------------

  function resetIntlOauthModalUI() {
    stopIntlOauthPolling();
    const fb = $("intl-oauth-feedback");
    if (fb) fb.classList.add("hidden");
    const step1 = $("intl-oauth-step1");
    const step2 = $("intl-oauth-step2");
    if (step1) step1.classList.remove("hidden");
    if (step2) step2.classList.add("hidden");
    const link = $("intl-oauth-open-link");
    if (link) link.href = "#";
    const timerEl = $("intl-oauth-poll-timer");
    if (timerEl) timerEl.textContent = "10:00";
    const txtEl = $("intl-oauth-poll-text");
    if (txtEl) txtEl.textContent = "正在等待你在浏览器中完成授权确认...";
  }

  function stopCnOauthPolling() {
    if (state.cnOauthTimer) {
      clearInterval(state.cnOauthTimer);
      state.cnOauthTimer = null;
    }
    if (state.cnOauthTickTimer) {
      clearInterval(state.cnOauthTickTimer);
      state.cnOauthTickTimer = null;
    }
    state.cnOauthPolling = false;
    state.cnOauthState = "";
    state.cnOauthUrl = "";
    state.cnOauthDeadline = 0;
  }

  function setCnLoginModeUI(mode) {
    const m = mode === "sms" ? "sms" : "oauth";
    state.cnLoginMode = m;
    document.querySelectorAll("#cn-login-mode-tabs [data-cn-login-mode]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.cnLoginMode === m);
    });
    if ($("cn-oauth-pane")) $("cn-oauth-pane").classList.toggle("hidden", m !== "oauth");
    if ($("sms-login-form")) $("sms-login-form").classList.toggle("hidden", m !== "sms");
    const unlockBtn = $("btn-sms-unlock-phone");
    if (unlockBtn) {
      const hasLockedPhone = Boolean(state.smsReloginAccountId && /^1[3-9]\d{9}$/.test(normalizeCnPhone(state.smsReloginAccountId)));
      unlockBtn.classList.toggle("hidden", m !== "sms" || !hasLockedPhone);
    }
    if (m === "sms") {
      stopCnOauthPolling();
    }
  }

  function updateCnOauthCountdown() {
    const el = $("cn-oauth-poll-timer");
    if (!el || !state.cnOauthDeadline) return;
    const left = Math.max(0, Math.floor((state.cnOauthDeadline - Date.now()) / 1000));
    const mm = String(Math.floor(left / 60)).padStart(2, "0");
    const ss = String(left % 60).padStart(2, "0");
    el.textContent = mm + ":" + ss;
  }

  async function startCnOauthFlow(btn) {
    stopCnOauthPolling();
    const fb = $("cn-oauth-feedback");
    if (fb) fb.classList.add("hidden");
    await withBusyButton(btn || $("btn-cn-oauth-start"), "申请授权链接...", async () => {
      try {
        const res = await api("/api/accounts/oauth/start", { method: "POST", body: {} });
        state.cnOauthState = res.state || "";
        state.cnOauthUrl = res.auth_url || "";
        if ($("cn-oauth-open-link")) $("cn-oauth-open-link").href = state.cnOauthUrl || "#";
        if ($("cn-oauth-step1")) $("cn-oauth-step1").classList.add("hidden");
        if ($("cn-oauth-step2")) $("cn-oauth-step2").classList.remove("hidden");
        if ($("cn-oauth-poll-text")) $("cn-oauth-poll-text").textContent = "等待在浏览器中完成国内版登录并同意授权...";
        state.cnOauthDeadline = Date.now() + Number(res.expires_in || 300) * 1000;
        updateCnOauthCountdown();
        state.cnOauthTickTimer = setInterval(updateCnOauthCountdown, 1000);
        state.cnOauthTimer = setInterval(async () => {
          if (state.cnOauthPolling || !state.cnOauthState) return;
          if (Date.now() > state.cnOauthDeadline) {
            stopCnOauthPolling();
            if ($("cn-oauth-poll-text")) $("cn-oauth-poll-text").textContent = "授权已超时，请点击「重新生成」";
            return;
          }
          state.cnOauthPolling = true;
          try {
            const pr = await api("/api/accounts/oauth/poll", {
              method: "POST",
              body: {
                state: state.cnOauthState,
                remark: ($("cn-oauth-remark") && $("cn-oauth-remark").value.trim()) || "",
                target_phone: state.smsReloginAccountId || "",
              },
            });
            if (pr.status === "done") {
              stopCnOauthPolling();
              const toastInfo = formatAutoScheduleToast(pr, "国内版网页授权入库成功");
              showToast(toastInfo.text);
              closeModal("modal-sms", true);
              await loadOverview(false);
              refreshAfterAutoSchedulesIfNeeded(toastInfo.hasAutoSchedules);
            } else if ($("cn-oauth-poll-text") && pr.message) {
              $("cn-oauth-poll-text").textContent = pr.message;
            }
          } catch (err) {
            stopCnOauthPolling();
            if (fb) {
              fb.className = "alert alert-danger";
              fb.textContent = err.message;
              fb.classList.remove("hidden");
            }
          } finally {
            state.cnOauthPolling = false;
          }
        }, 2200);
      } catch (e) {
        if (fb) {
          fb.className = "alert alert-danger";
          fb.textContent = e.message;
          fb.classList.remove("hidden");
        }
      }
    });
  }

  function openSmsLoginModal(reloginAcc) {
    stopCnOauthPolling();
    const fb = $("sms-feedback");
    if (fb) fb.classList.add("hidden");
    const oauthFb = $("cn-oauth-feedback");
    if (oauthFb) oauthFb.classList.add("hidden");
    if ($("cn-oauth-step1")) $("cn-oauth-step1").classList.remove("hidden");
    if ($("cn-oauth-step2")) $("cn-oauth-step2").classList.add("hidden");
    const titleEl = $("modal-sms-title");
    const subEl = $("modal-sms-subtitle");
    const banner = $("sms-relogin-banner");
    const targetEl = $("sms-relogin-target");
    const phoneInp = $("sms-phone");
    const codeInp = $("sms-code");
    const remarkInp = $("sms-remark");
    const oauthRemarkInp = $("cn-oauth-remark");
    const submitBtn = $("btn-sms-submit");
    const unlockBtn = $("btn-sms-unlock-phone");

    const acc = reloginAcc && typeof reloginAcc === "object" ? reloginAcc : null;
    const isRelogin = Boolean(acc && acc.id);
    state.smsReloginAccountId = isRelogin ? String(acc.id) : "";

    if (codeInp) codeInp.value = "";
    if (isRelogin) {
      const normalized = normalizeCnPhone(acc.id);
      const isCnPhone = /^1[3-9]\d{9}$/.test(normalized);
      const label = acc.remark ? (acc.masked_phone + "（" + acc.remark + "）") : (acc.masked_phone || String(acc.id));
      if (titleEl) titleEl.textContent = "重新登录失效账号（国内版）";
      if (subEl) subEl.textContent = "推荐点击下方网页一键授权（微信扫码或网页登录，免 12155 风控），原备注与积分无损保留";
      if (banner) banner.classList.remove("hidden");
      if (targetEl) targetEl.textContent = "正在为失效账号 " + label + " 重新登录";
      if (phoneInp) {
        phoneInp.value = isCnPhone ? normalized : "";
        phoneInp.readOnly = isCnPhone;
        phoneInp.classList.toggle("is-locked-phone", isCnPhone);
      }
      if (unlockBtn) unlockBtn.classList.add("hidden");
      if (remarkInp) remarkInp.value = acc.remark || "";
      if (oauthRemarkInp) oauthRemarkInp.value = acc.remark || "";
      if (submitBtn) submitBtn.textContent = "验证并恢复账号凭据";
    } else {
      if (titleEl) titleEl.textContent = "国内版登录与授权（workbuddy.cn）";
      if (subEl) subEl.textContent = "推荐使用网页一键授权（微信扫码或官方网页登录，彻底告别机房 12155 短信风控）";
      if (banner) banner.classList.add("hidden");
      if (phoneInp) {
        phoneInp.readOnly = false;
        phoneInp.classList.remove("is-locked-phone");
        phoneInp.value = "";
      }
      if (unlockBtn) unlockBtn.classList.add("hidden");
      if (remarkInp) remarkInp.value = "";
      if (oauthRemarkInp) oauthRemarkInp.value = "";
      if (submitBtn) submitBtn.textContent = "提交登录并入库";
    }
    setCnLoginModeUI("oauth");
    openModal("modal-sms", $("btn-cn-oauth-start"));
  }

  function openIntlOauthModal(reloginAcc) {
    resetIntlOauthModalUI();
    const titleEl = $("modal-intl-oauth-title");
    const subEl = $("modal-intl-oauth-subtitle");
    const banner = $("intl-relogin-banner");
    const targetEl = $("intl-relogin-target");
    const remarkInp = $("intl-oauth-remark");

    const acc = reloginAcc && typeof reloginAcc === "object" ? reloginAcc : null;
    const isRelogin = Boolean(acc && acc.id);
    state.intlReloginAccountId = isRelogin ? String(acc.id) : "";

    if (isRelogin) {
      const disp = acc.display_name || acc.masked_uid || String(acc.id);
      if (titleEl) titleEl.textContent = "重新网页授权（国际版）";
      if (subEl) subEl.textContent = "重新生成官方设备授权链接并确认，自动覆盖旧凭据恢复正常托管";
      if (banner) banner.classList.remove("hidden");
      if (targetEl) targetEl.textContent = "正在为国际版账号 " + disp + " 重新授权";
      if (remarkInp) remarkInp.value = acc.remark || "";
    } else {
      if (titleEl) titleEl.textContent = "网页一键授权登录（国际版）";
      if (subEl) subEl.textContent = "生成官方设备授权链接，使用 Google / GitHub / X 确认后自动获取约 1 年长效刷新令牌";
      if (banner) banner.classList.add("hidden");
      if (remarkInp) remarkInp.value = "";
    }
    openModal("modal-intl-oauth", $("btn-intl-oauth-start"));
  }

  function updateIntlOauthCountdown() {
    const remainSec = Math.max(0, Math.floor((state.intlOauthDeadline - Date.now()) / 1000));
    const mm = String(Math.floor(remainSec / 60)).padStart(2, "0");
    const ss = String(remainSec % 60).padStart(2, "0");
    const timerEl = $("intl-oauth-poll-timer");
    if (timerEl) timerEl.textContent = mm + ":" + ss;
    if (remainSec <= 0 && state.intlOauthState) {
      stopIntlOauthPolling();
      const fb = $("intl-oauth-feedback");
      if (fb) {
        fb.className = "alert alert-danger";
        fb.textContent = "本次授权会话已超时，请点击「重新生成」获取新的官方授权链接";
        fb.classList.remove("hidden");
      }
      const txtEl = $("intl-oauth-poll-text");
      if (txtEl) txtEl.textContent = "授权会话已超时";
    }
  }

  async function pollIntlOauthOnce() {
    if (!state.intlOauthState || state.intlOauthPolling) return;
    if (state.activeModalId !== "modal-intl-oauth") {
      stopIntlOauthPolling();
      return;
    }
    const activeState = state.intlOauthState;
    state.intlOauthPolling = true;
    try {
      const remark = ($("intl-oauth-remark") && $("intl-oauth-remark").value.trim()) || "";
      const res = await api("/api/intl/auth/poll", {
        method: "POST",
        body: { state: activeState, remark: remark },
      });
      if (activeState !== state.intlOauthState) return;
      if (res.status === "done") {
        stopIntlOauthPolling();
        const toastInfo = formatAutoScheduleToast(res, "国际版账号授权成功并已加密入库");
        showToast(toastInfo.text);
        closeModal("modal-intl-oauth", true);
        setAccountEdition("intl");
        await loadOverview(false);
        refreshAfterAutoSchedulesIfNeeded(toastInfo.hasAutoSchedules);
        return;
      }
      if (res.status === "pending") {
        const txtEl = $("intl-oauth-poll-text");
        if (txtEl) txtEl.textContent = res.message || "等待在浏览器中点击确认授权...";
      }
    } catch (e) {
      if (activeState !== state.intlOauthState) return;
      stopIntlOauthPolling();
      const fb = $("intl-oauth-feedback");
      if (fb) {
        fb.className = "alert alert-danger";
        fb.textContent = e.message || "授权轮询失败，请重试";
        fb.classList.remove("hidden");
      }
      const txtEl = $("intl-oauth-poll-text");
      if (txtEl) txtEl.textContent = "授权已中止，请重新生成链接";
    } finally {
      state.intlOauthPolling = false;
    }
  }

  async function startIntlOauthFlow(btn) {
    const fb = $("intl-oauth-feedback");
    if (fb) fb.classList.add("hidden");
    stopIntlOauthPolling();
    try {
      await withBusyButton(btn || $("btn-intl-oauth-start"), "正在申请授权链接...", async () => {
        const res = await api("/api/intl/auth/start", { method: "POST", body: {} });
        const authUrl = (res && (res.auth_url || res.login_url)) || "";
        if (!res.ok || !res.state || !authUrl) {
          throw new Error((res && res.message) || "申请国际版授权会话失败");
        }
        state.intlOauthState = res.state;
        state.intlOauthUrl = authUrl;
        state.intlOauthDeadline = Date.now() + 10 * 60 * 1000;
        const link = $("intl-oauth-open-link");
        if (link) link.href = authUrl;
        if ($("intl-oauth-step1")) $("intl-oauth-step1").classList.add("hidden");
        if ($("intl-oauth-step2")) $("intl-oauth-step2").classList.remove("hidden");
        const txtEl = $("intl-oauth-poll-text");
        if (txtEl) txtEl.textContent = "已生成官方授权链接，等待浏览器确认授权...";
        updateIntlOauthCountdown();
        state.intlOauthTickTimer = setInterval(updateIntlOauthCountdown, 1000);
        state.intlOauthTimer = setInterval(() => {
          pollIntlOauthOnce().catch(() => {});
        }, 2500);
      });
    } catch (e) {
      if (fb) {
        fb.className = "alert alert-danger";
        fb.textContent = e.message || "无法连接国际版授权服务，请检查服务器网络或代理配置";
        fb.classList.remove("hidden");
      }
    }
  }

  async function stopActiveRun(triggerBtn, options) {
    const opts = options && typeof options === "object" ? options : {};
    const stopAll = opts.stopAll === true;
    const explicitRunId = Number(opts.runId);
    const body = {};
    let busyLabel = "中止中...";
    if (stopAll) {
      body.stop_all = true;
      busyLabel = "全部中止中...";
    } else if (Number.isFinite(explicitRunId) && explicitRunId > 0) {
      body.run_id = Math.floor(explicitRunId);
    } else if (Array.isArray(state.activeRuns) && state.activeRuns.length === 1) {
      body.run_id = Number(state.activeRuns[0].run_id);
    } else if (Array.isArray(state.activeRuns) && state.activeRuns.length > 1) {
      body.stop_all = true;
      busyLabel = "全部中止中...";
    }

    const isMiniChipStop = Boolean(triggerBtn && triggerBtn.classList && triggerBtn.classList.contains("active-run-chip-stop"));
    let stopRes = null;
    try {
      await withBusyButton(triggerBtn, isMiniChipStop ? "…" : busyLabel, async () => {
        stopRes = await api("/api/runs/stop", { method: "POST", body: body });
      });
    } catch (e) {
      showToast(e.message, true);
      return;
    }

    showToast((stopRes && stopRes.message) || (body.stop_all ? "已向全部运行中任务发送中止信号" : "已发送中止信号"));
    // 在 withBusyButton 恢复按钮之后再统一同步顶部横幅与日志页停止态，避免被 finally 还原覆盖
    if (stopRes && stopRes.active_run) {
      renderTopActiveBanner(stopRes.active_run);
    } else if (Array.isArray(state.activeRuns) && state.activeRuns.length) {
      const updated = state.activeRuns.map((r) => {
        if (body.stop_all || (body.run_id && Number(r.run_id) === Number(body.run_id))) {
          return Object.assign({}, r, { stopping: true });
        }
        return r;
      });
      renderTopActiveBanner(Object.assign({}, state.activeRun || {}, { runs: updated, active_count: updated.length, running: updated.length > 0 }));
    }
    if (
      state.tab === "logs" &&
      state.selectedRunId &&
      state.selectedRunWasRunning &&
      (body.stop_all || (body.run_id && Number(body.run_id) === Number(state.selectedRunId)))
    ) {
      const logStopBtn = $("btn-log-stop");
      if (logStopBtn) {
        logStopBtn.textContent = "中止中 #" + state.selectedRunId;
        logStopBtn.disabled = true;
      }
    }
    loadOverview(true).catch(() => {});
    if (state.tab === "logs") {
      loadRunsList(true).catch(() => {});
      if (state.selectedRunId && state.selectedRunWasRunning) {
        pollSelectedRun(state.liveReqSeq, false).catch(() => {});
      }
    }
  }

  function startSmsCooldown(sec) {
    const btn = $("btn-send-sms");
    state.smsCountdown = sec;
    if (state.smsTimer) clearInterval(state.smsTimer);
    btn.disabled = true;
    btn.textContent = sec + " 秒后重试";
    state.smsTimer = setInterval(() => {
      state.smsCountdown -= 1;
      if (state.smsCountdown <= 0) {
        resetSmsTimer();
      } else {
        btn.textContent = state.smsCountdown + " 秒后重试";
      }
    }, 1000);
  }

  function bindEvents() {
    $("btn-theme-toggle").onclick = toggleTheme;
    $("btn-login-theme").onclick = toggleTheme;

    const togglePasswordField = (inp, btn, hideLabel, showLabel) => {
      if (!inp || !btn) return;
      const toPlain = inp.type === "password";
      inp.type = toPlain ? "text" : "password";
      btn.setAttribute("aria-pressed", toPlain ? "true" : "false");
      btn.setAttribute("aria-label", toPlain ? (hideLabel || "隐藏密码") : (showLabel || "显示密码"));
    };

    $("btn-toggle-pwd").onclick = () => {
      togglePasswordField($("login-password"), $("btn-toggle-pwd"), "隐藏密码", "显示密码");
    };

    $("login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const btn = $("login-submit");
      const errBox = $("login-error");
      const pwdInput = $("login-password");
      errBox.classList.add("hidden");
      if (!pwdInput.value) {
        errBox.textContent = "请输入管理员密码";
        errBox.classList.remove("hidden");
        pwdInput.focus();
        return;
      }
      await withBusyButton(btn, "验证登录中...", async () => {
        try {
          await api("/api/auth/login", {
            method: "POST",
            body: { password: pwdInput.value },
          });
          showToast("已进入自动签到控制台");
          enterAppView();
        } catch (e) {
          errBox.textContent = e.message;
          errBox.classList.remove("hidden");
          pwdInput.focus();
          pwdInput.select();
        }
      });
    });

    $("btn-logout").onclick = async () => {
      await withBusyButton($("btn-logout"), "退出中...", async () => {
        try { await api("/api/auth/logout", { method: "POST", body: {} }); } catch (_) {}
        enterLoginView("");
      });
    };

    $("btn-logout-all").onclick = () => {
      openConfirmModal({
        title: "注销全部在线会话",
        desc: "确认立即注销所有浏览器与在线终端的登录状态吗？",
        extra: "执行后当前页面也会立即退出，需要重新输入管理员密码方可进入。",
        confirmText: "确认全部注销",
        danger: true,
        onConfirm: async () => {
          await api("/api/auth/logout-all", { method: "POST", body: {} });
          closeAllModals(true);
          enterLoginView("已注销全部在线会话，请重新登录");
        },
      });
    };

    // 统一确认弹窗提交
    $("btn-confirm-ok").onclick = async () => {
      if (state.modalBusy) return;
      const cb = state.confirmCallback;
      if (!cb) {
        closeModal("modal-confirm");
        return;
      }
      setModalBusy(true);
      const okBtn = $("btn-confirm-ok");
      const cancelBtn = $("btn-confirm-cancel");
      cancelBtn.disabled = true;
      try {
        await withBusyButton(okBtn, "处理中...", async () => {
          await cb();
        });
        setModalBusy(false);
        closeModal("modal-confirm", true);
      } catch (e) {
        setModalBusy(false);
        showToast(e.message, true);
      } finally {
        cancelBtn.disabled = false;
      }
    };

    // 统一修改备注弹窗交互
    $("remark-input").addEventListener("input", updateRemarkCounter);
    $("btn-remark-clear").onclick = () => {
      if (state.modalBusy) return;
      const inp = $("remark-input");
      inp.value = "";
      updateRemarkCounter();
      inp.focus();
    };
    $("remark-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (state.modalBusy || !state.remarkTargetId) return;
      const fb = $("remark-feedback");
      fb.classList.add("hidden");
      const newRemark = $("remark-input").value.trim();
      const basePath = getAccountApiBase(state.remarkTargetEdition);
      setModalBusy(true);
      try {
        await withBusyButton($("btn-remark-submit"), "保存中...", async () => {
          await api(basePath + encodeURIComponent(state.remarkTargetId), {
            method: "PATCH",
            body: { remark: newRemark },
          });
        });
        setModalBusy(false);
        closeModal("modal-remark", true);
        showToast(newRemark ? "账号备注已更新" : "账号备注已清除");
        await loadOverview(false);
        if (isGenericPlatform(state.remarkTargetEdition)) {
          await loadGenericPlatformAccounts(state.remarkTargetEdition, true);
        }
      } catch (e) {
        setModalBusy(false);
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
      }
    });

    document.querySelectorAll(".nav-item").forEach((btn) => {
      btn.onclick = () => switchTab(btn.dataset.tab);
    });

    // 双区切换：快捷指令台 / 总览资产 / 账号保险库 / 执行历史
    document.querySelectorAll("#cmd-edition-switch [data-cmd-edition]").forEach((btn) => {
      btn.onclick = () => setCmdEdition(btn.dataset.cmdEdition || "cn");
    });
    document.querySelectorAll("#overview-edition-switch [data-ov-edition]").forEach((btn) => {
      btn.onclick = () => setOverviewEdition(btn.dataset.ovEdition || "cn");
    });
    document.querySelectorAll("#accounts-edition-switch [data-acc-edition]").forEach((btn) => {
      btn.onclick = () => setAccountEdition(btn.dataset.accEdition || "cn");
    });
    document.querySelectorAll("#runs-edition-filters [data-runs-edition]").forEach((btn) => {
      btn.onclick = () => {
        const nextEd = btn.dataset.runsEdition || "all";
        if (nextEd === state.runsEdition) return;
        state.runsEdition = nextEd;
        document.querySelectorAll("#runs-edition-filters [data-runs-edition]").forEach((b) => {
          b.classList.toggle("active", b.dataset.runsEdition === nextEd);
        });
        loadRunsList(false).catch((e) => showToast(e.message, true));
      };
    });

    if ($("btn-privacy-toggle")) $("btn-privacy-toggle").onclick = togglePrivacyMode;
    $("btn-refresh-view").onclick = () => switchTab(state.tab);
    $("btn-banner-stop").onclick = () => {
      const btn = $("btn-banner-stop");
      if (btn && btn.dataset.bannerStopAll === "1") {
        stopActiveRun(btn, { stopAll: true });
      } else {
        const rid = Number(btn && btn.dataset.bannerStopRunId);
        stopActiveRun(btn, Number.isFinite(rid) && rid > 0 ? { runId: rid } : {});
      }
    };
    $("btn-log-stop").onclick = () => {
      const rid = Number(state.selectedRunId);
      stopActiveRun($("btn-log-stop"), Number.isFinite(rid) && rid > 0 ? { runId: rid } : {});
    };
    $("btn-goto-schedule").onclick = () => switchTab("schedule");
    $("btn-goto-add-account").onclick = () => {
      const targetEd = state.overviewEdition || "cn";
      setAccountEdition(targetEd);
      switchTab("accounts");
      if (targetEd === "intl") {
        openIntlOauthModal(null);
      } else if (targetEd === "cn") {
        openSmsLoginModal(null);
      } else if (PLATFORM_UI_META[targetEd] && PLATFORM_UI_META[targetEd].hasInteractiveAuth) {
        openPlatformAuthModal(targetEd);
      } else {
        syncImportModalForEdition(targetEd);
        $("import-feedback").classList.add("hidden");
        resetImportPreview();
        updateImportFileIndicator();
        openModal("modal-import", $("import-raw"));
      }
    };

    const stripEl = $("overview-platform-strip");
    if (stripEl) {
      stripEl.addEventListener("click", (ev) => {
        const card = ev.target && ev.target.closest("[data-strip-platform]");
        if (!card) return;
        const pid = card.dataset.stripPlatform;
        if (!pid) return;
        setCmdEdition(pid);
        setOverviewEdition(pid);
        renderPlatformStrip((state.overview && state.overview.platforms) || []);
      });
    }

    async function startRaccoonQrInModal() {
      stopPlatformAuthPolling();
      const fb = $("plat-auth-feedback");
      if (fb) fb.classList.add("hidden");
      if ($("plat-auth-qr-text")) $("plat-auth-qr-text").textContent = "正在生成登录二维码...";
      try {
        const res = await api("/api/platforms/raccoon/auth/start", { method: "POST", body: { method: "qr" } });
        state.platAuthId = res.auth_id || "";
        state.platAuthUrl = res.qr_url || "";
        if ($("plat-auth-qr-img")) $("plat-auth-qr-img").src = res.qr_data_uri || "";
        if ($("plat-auth-qr-text")) $("plat-auth-qr-text").textContent = "等待微信扫码确认...";
        state.platAuthDeadline = Date.now() + Number(res.expires_in || 300) * 1000;
        const pollOnce = async () => {
          if (state.platAuthPolling || !state.platAuthId) return;
          if (Date.now() > state.platAuthDeadline) {
            stopPlatformAuthPolling();
            if ($("plat-auth-qr-text")) $("plat-auth-qr-text").textContent = "二维码已超时，请点击「刷新二维码」";
            return;
          }
          state.platAuthPolling = true;
          try {
            const pr = await api("/api/platforms/raccoon/auth/poll", {
              method: "POST",
              body: { auth_id: state.platAuthId, remark: ($("plat-auth-remark") && $("plat-auth-remark").value.trim()) || "" },
            });
            if (pr.status === "done") {
              stopPlatformAuthPolling();
              const toastInfo = formatAutoScheduleToast(pr, "小浣熊扫码入库成功");
              showToast(toastInfo.text);
              closeModal("modal-platform-auth", true);
              await loadOverview(false);
              await loadGenericPlatformAccounts("raccoon", true);
              refreshAfterAutoSchedulesIfNeeded(toastInfo.hasAutoSchedules);
            } else if (pr.status === "expired") {
              stopPlatformAuthPolling();
              if ($("plat-auth-qr-text")) $("plat-auth-qr-text").textContent = pr.message || "二维码已过期，请刷新";
            } else if (pr.status === "error" || pr.ok === false) {
              stopPlatformAuthPolling();
              if ($("plat-auth-qr-text")) $("plat-auth-qr-text").textContent = "扫码轮询已中止（详见下方提示）";
              if (fb) {
                fb.className = "alert alert-danger";
                fb.textContent = pr.message || "商汤小浣熊扫码状态查询失败";
                fb.classList.remove("hidden");
              }
            } else if ($("plat-auth-qr-text")) {
              $("plat-auth-qr-text").textContent = pr.message || "等待微信扫码...";
            }
          } catch (err) {
            stopPlatformAuthPolling();
            if ($("plat-auth-qr-text")) $("plat-auth-qr-text").textContent = "扫码轮询已中止（详见下方提示）";
            if (fb) {
              fb.className = "alert alert-danger";
              fb.textContent = err.message;
              fb.classList.remove("hidden");
            }
          } finally {
            state.platAuthPolling = false;
          }
        };
        // 启动后立即探测一次：若海外机房出口 IP 被商汤 403 地区拦截，1 秒内立刻醒目提示
        setTimeout(pollOnce, 350);
        state.platAuthTimer = setInterval(pollOnce, 2200);
      } catch (e) {
        if (fb) {
          fb.className = "alert alert-danger";
          fb.textContent = e.message;
          fb.classList.remove("hidden");
        }
      }
    }

    async function startRaccoonWebInModal() {
      stopPlatformAuthPolling();
      const fb = $("plat-auth-feedback");
      if (fb) fb.classList.add("hidden");
      try {
        const res = await api("/api/platforms/raccoon/auth/start", { method: "POST", body: { method: "web" } });
        state.platAuthId = res.auth_id || "";
        state.platAuthUrl = res.authorize_url || "";
        if ($("plat-auth-web-link")) $("plat-auth-web-link").href = state.platAuthUrl || "#";
        if ($("plat-auth-web-callback")) $("plat-auth-web-callback").value = "";
      } catch (e) {
        if (fb) {
          fb.className = "alert alert-danger";
          fb.textContent = e.message;
          fb.classList.remove("hidden");
        }
      }
    }

    function updatePlatformOauthCountdown() {
      const el = $("plat-oauth-poll-timer");
      if (!el || !state.platAuthDeadline) return;
      const left = Math.max(0, Math.floor((state.platAuthDeadline - Date.now()) / 1000));
      const mm = String(Math.floor(left / 60)).padStart(2, "0");
      const ss = String(left % 60).padStart(2, "0");
      el.textContent = mm + ":" + ss;
    }

    async function startGenericOauthFlow(btn) {
      stopPlatformAuthPolling();
      const pid = state.platAuthPlatform;
      const fb = $("plat-auth-feedback");
      if (fb) fb.classList.add("hidden");
      const bodyPayload = pid === "minimax"
        ? { site: ($("plat-auth-site-select") && $("plat-auth-site-select").value) || "cn" }
        : {};
      await withBusyButton(btn || $("btn-plat-oauth-start"), "申请授权链接...", async () => {
        try {
          const res = await api("/api/platforms/" + encodeURIComponent(pid) + "/auth/start", {
            method: "POST",
            body: bodyPayload,
          });
          state.platAuthId = res.auth_id || "";
          state.platAuthUrl = res.authorize_url || "";
          if ($("plat-oauth-open-link")) $("plat-oauth-open-link").href = state.platAuthUrl || "#";
          if ($("plat-oauth-usercode-box")) {
            if (res.user_code) {
              $("plat-oauth-usercode").textContent = res.user_code;
              $("plat-oauth-usercode-box").classList.remove("hidden");
            } else {
              $("plat-oauth-usercode-box").classList.add("hidden");
            }
          }
          if ($("plat-oauth-step1")) $("plat-oauth-step1").classList.add("hidden");
          if ($("plat-oauth-step2")) $("plat-oauth-step2").classList.remove("hidden");
          if ($("plat-oauth-poll-text")) $("plat-oauth-poll-text").textContent = res.message || "等待在浏览器中点击确认授权...";
          state.platAuthDeadline = Date.now() + Number(res.expires_in || 300) * 1000;
          updatePlatformOauthCountdown();
          state.platAuthTickTimer = setInterval(updatePlatformOauthCountdown, 1000);
          const intervalMs = Math.max(2500, Number(res.interval || 3) * 1000);
          state.platAuthTimer = setInterval(async () => {
            if (state.platAuthPolling || !state.platAuthId) return;
            if (Date.now() > state.platAuthDeadline) {
              stopPlatformAuthPolling();
              if ($("plat-oauth-poll-text")) $("plat-oauth-poll-text").textContent = "授权已超时，请点击「重新生成」";
              return;
            }
            state.platAuthPolling = true;
            try {
              const pr = await api("/api/platforms/" + encodeURIComponent(pid) + "/auth/poll", {
                method: "POST",
                body: { auth_id: state.platAuthId, remark: ($("plat-auth-remark") && $("plat-auth-remark").value.trim()) || "" },
              });
              if (pr.status === "done") {
                stopPlatformAuthPolling();
                const toastInfo = formatAutoScheduleToast(pr, "授权入库成功");
                showToast(toastInfo.text);
                closeModal("modal-platform-auth", true);
                await loadOverview(false);
                await loadGenericPlatformAccounts(pid, true);
                refreshAfterAutoSchedulesIfNeeded(toastInfo.hasAutoSchedules);
              } else if ($("plat-oauth-poll-text")) {
                $("plat-oauth-poll-text").textContent = pr.message || "等待浏览器确认授权...";
              }
            } catch (err) {
              stopPlatformAuthPolling();
              if (fb) {
                fb.className = "alert alert-danger";
                fb.textContent = err.message;
                fb.classList.remove("hidden");
              }
            } finally {
              state.platAuthPolling = false;
            }
          }, intervalMs);
        } catch (e) {
          if (fb) {
            fb.className = "alert alert-danger";
            fb.textContent = e.message;
            fb.classList.remove("hidden");
          }
        }
      });
    }

    function openPlatformAuthModal(pid) {
      stopPlatformAuthPolling();
      state.platAuthPlatform = pid;
      const meta = PLATFORM_UI_META[pid] || {};
      if ($("modal-plat-auth-title")) $("modal-plat-auth-title").textContent = (meta.name || pid) + " · 在线登录授权";
      if ($("modal-plat-auth-subtitle")) $("modal-plat-auth-subtitle").textContent = "凭据自动以 0600 权限存入 " + (meta.name || pid) + " 独立隔离保险库";
      if ($("plat-auth-remark")) $("plat-auth-remark").value = "";
      if ($("plat-auth-feedback")) $("plat-auth-feedback").classList.add("hidden");
      if ($("plat-auth-mode-tabs")) $("plat-auth-mode-tabs").classList.toggle("hidden", pid !== "raccoon");
      if ($("plat-auth-site-wrap")) $("plat-auth-site-wrap").classList.toggle("hidden", pid !== "minimax");
      if ($("plat-auth-qr-pane")) $("plat-auth-qr-pane").classList.add("hidden");
      if ($("plat-auth-web-pane")) $("plat-auth-web-pane").classList.add("hidden");
      if ($("plat-auth-oauth-pane")) $("plat-auth-oauth-pane").classList.add("hidden");
      if ($("plat-oauth-step1")) $("plat-oauth-step1").classList.remove("hidden");
      if ($("plat-oauth-step2")) $("plat-oauth-step2").classList.add("hidden");

      if (pid === "raccoon") {
        state.platAuthMode = "qr";
        document.querySelectorAll("#plat-auth-mode-tabs [data-plat-auth-mode]").forEach((b) => {
          b.classList.toggle("active", b.dataset.platAuthMode === "qr");
        });
        if ($("plat-auth-qr-pane")) $("plat-auth-qr-pane").classList.remove("hidden");
        openModal("modal-platform-auth", $("plat-auth-remark"));
        startRaccoonQrInModal();
      } else {
        if ($("plat-auth-oauth-pane")) $("plat-auth-oauth-pane").classList.remove("hidden");
        if ($("plat-oauth-intro")) {
          $("plat-oauth-intro").textContent = pid === "minimax"
            ? "选择国内站或国际站后点击生成授权链接，在官方页核对确认码即可免抓包自动入库。"
            : ("点击下方按钮生成 " + (meta.name || pid) + " 官方设备授权链接，在浏览器确认后自动入库。");
        }
        openModal("modal-platform-auth", $("btn-plat-oauth-start"));
      }
    }

    if ($("btn-open-platform-auth")) {
      $("btn-open-platform-auth").onclick = () => openPlatformAuthModal(state.accountEdition);
    }
    document.querySelectorAll("#plat-auth-mode-tabs [data-plat-auth-mode]").forEach((btn) => {
      btn.onclick = () => {
        const mode = btn.dataset.platAuthMode || "qr";
        state.platAuthMode = mode;
        document.querySelectorAll("#plat-auth-mode-tabs [data-plat-auth-mode]").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        if ($("plat-auth-qr-pane")) $("plat-auth-qr-pane").classList.toggle("hidden", mode !== "qr");
        if ($("plat-auth-web-pane")) $("plat-auth-web-pane").classList.toggle("hidden", mode !== "web");
        if (mode === "qr") startRaccoonQrInModal();
        else startRaccoonWebInModal();
      };
    });
    if ($("btn-plat-qr-refresh")) $("btn-plat-qr-refresh").onclick = () => startRaccoonQrInModal();
    if ($("btn-plat-qr-copy-url")) {
      $("btn-plat-qr-copy-url").onclick = async () => {
        if (!state.platAuthUrl) return;
        try { await copyTextSafe(state.platAuthUrl); showToast("已复制微信扫码登录链接"); } catch (_) {}
      };
    }
    if ($("btn-plat-web-regen")) $("btn-plat-web-regen").onclick = () => startRaccoonWebInModal();
    if ($("btn-plat-web-submit")) {
      $("btn-plat-web-submit").onclick = async () => {
        const cbUrl = ($("plat-auth-web-callback") && $("plat-auth-web-callback").value.trim()) || "";
        const fb = $("plat-auth-feedback");
        if (fb) fb.classList.add("hidden");
        if (!cbUrl) {
          if (fb) { fb.className = "alert alert-danger"; fb.textContent = "请先粘贴完整的 office-raccoon://auth/callback?... 回调地址"; fb.classList.remove("hidden"); }
          return;
        }
        await withBusyButton($("btn-plat-web-submit"), "兑换中...", async () => {
          try {
            const res = await api("/api/platforms/raccoon/auth/exchange", {
              method: "POST",
              body: { auth_id: state.platAuthId, callback_url: cbUrl, remark: ($("plat-auth-remark") && $("plat-auth-remark").value.trim()) || "" },
            });
            const toastInfo = formatAutoScheduleToast(res, "兑换入库成功");
            showToast(toastInfo.text);
            closeModal("modal-platform-auth", true);
            await loadOverview(false);
            await loadGenericPlatformAccounts("raccoon", true);
            refreshAfterAutoSchedulesIfNeeded(toastInfo.hasAutoSchedules);
          } catch (e) {
            if (fb) { fb.className = "alert alert-danger"; fb.textContent = e.message; fb.classList.remove("hidden"); }
          }
        });
      };
    }
    if ($("btn-plat-oauth-start")) $("btn-plat-oauth-start").onclick = () => startGenericOauthFlow($("btn-plat-oauth-start"));
    if ($("btn-plat-oauth-regen")) $("btn-plat-oauth-regen").onclick = () => startGenericOauthFlow($("btn-plat-oauth-regen"));
    if ($("btn-plat-oauth-copy")) {
      $("btn-plat-oauth-copy").onclick = async () => {
        if (!state.platAuthUrl) return;
        try { await copyTextSafe(state.platAuthUrl); showToast("已复制官方设备授权链接"); } catch (_) {}
      };
    }

    if ($("platform-options-fields")) {
      const markPlatformOptionsDirty = (ev) => {
        const pid = state.accountEdition;
        if (!isGenericPlatform(pid)) return;
        const target = ev && ev.target;
        if (!target) return;
        const tag = String(target.tagName || "").toUpperCase();
        if (tag !== "INPUT" && tag !== "TEXTAREA" && tag !== "SELECT") return;
        state.platformOptionsDirty = true;
        state.platformOptionsDirtyPid = pid;
        updatePlatformOptionsDirtyBadge(pid, state.platformOptions[pid] || {});
      };
      $("platform-options-fields").addEventListener("input", markPlatformOptionsDirty);
      $("platform-options-fields").addEventListener("change", markPlatformOptionsDirty);
    }

    if ($("platform-options-form")) {
      $("platform-options-form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const pid = state.accountEdition;
        if (!isGenericPlatform(pid)) return;
        const payload = {};
        document.querySelectorAll("#platform-options-fields [data-popt-key]").forEach((el) => {
          payload[el.dataset.poptKey] = el.value.trim();
        });
        document.querySelectorAll("#platform-options-fields [data-popt-clear]").forEach((el) => {
          if (el.checked) payload["clear_" + el.dataset.poptClear] = true;
        });
        document.querySelectorAll("#platform-options-fields [data-popt-bool]").forEach((el) => {
          payload[el.dataset.poptBool] = Boolean(el.checked);
        });
        document.querySelectorAll("#platform-options-fields [data-popt-int]").forEach((el) => {
          payload[el.dataset.poptInt] = Number(el.value);
        });
        await withBusyButton($("btn-save-platform-options"), "保存中...", async () => {
          try {
            const res = await api("/api/platforms/" + encodeURIComponent(pid) + "/options", { method: "PUT", body: payload });
            state.platformOptions[pid] = res.options || {};
            state.platformOptionsDirty = false;
            state.platformOptionsDirtyPid = "";
            renderPlatformOptionsDrawer(pid, state.platformOptions[pid], { force: true });
            showToast(res.message || "平台策略已保存");
          } catch (e) {
            showToast(e.message, true);
          }
        });
      });
    }
    $("btn-goto-logs").onclick = () => switchTab("logs");
    $("btn-reload-runs").onclick = () => loadRunsList(false).catch((e) => showToast(e.message, true));

    // 近 7 天趋势柱图悬停/点击明细交互
    const trendChart = $("overview-trend-chart");
    if (trendChart) {
      const showDay = (target) => {
        const col = target && target.closest ? target.closest("[data-trend-idx]") : null;
        if (!col) return;
        const idx = Number(col.dataset.trendIdx);
        const item = state.trendItems[idx];
        if (!item) return;
        trendChart.querySelectorAll(".trend-col").forEach((c) => c.classList.toggle("active", c === col));
        const detailEl = $("trend-hover-detail");
        if (detailEl) detailEl.textContent = formatTrendDayDetail(item);
      };
      trendChart.addEventListener("mouseover", (ev) => showDay(ev.target));
      trendChart.addEventListener("focusin", (ev) => showDay(ev.target));
      trendChart.addEventListener("click", (ev) => showDay(ev.target));
    }

    // 账号排序与批量启停交互（按当前版区独立维护勾选集合）
    $("account-sort-select").addEventListener("change", (ev) => {
      state.accountSort = ev.target.value || "priority";
      renderAccountsManage(getEditionAccounts(state.accountEdition), state.accountEdition);
    });
    $("acc-select-all").addEventListener("change", (ev) => {
      const checked = Boolean(ev.target.checked);
      const selSet = getSelectedSetForEdition(state.accountEdition);
      document.querySelectorAll("#accounts-manage-list [data-acc-select]").forEach((cb) => {
        const id = String(cb.dataset.accSelect || "");
        if (!id) return;
        cb.checked = checked;
        if (checked) selSet.add(id);
        else selSet.delete(id);
      });
      const visibleIds = Array.from(document.querySelectorAll("#accounts-manage-list [data-acc-select]")).map(
        (cb) => String(cb.dataset.accSelect || "")
      );
      updateBatchBar(visibleIds, state.accountEdition);
    });
    $("accounts-manage-list").addEventListener("change", (ev) => {
      const cb = ev.target.closest("[data-acc-select]");
      if (!cb) return;
      const id = String(cb.dataset.accSelect || "");
      if (!id) return;
      const selSet = getSelectedSetForEdition(state.accountEdition);
      if (cb.checked) selSet.add(id);
      else selSet.delete(id);
      const visibleIds = Array.from(document.querySelectorAll("#accounts-manage-list [data-acc-select]")).map(
        (el) => String(el.dataset.accSelect || "")
      );
      updateBatchBar(visibleIds, state.accountEdition);
    });
    $("btn-batch-clear").onclick = () => {
      getSelectedSetForEdition(state.accountEdition).clear();
      renderAccountsManage(getEditionAccounts(state.accountEdition), state.accountEdition);
    };

    const runBatchToggle = async (targetEnabled, btn) => {
      if (state.batchBusy) return;
      const ed = state.accountEdition;
      const selSet = getSelectedSetForEdition(ed);
      const allAccounts = getEditionAccounts(ed);
      const basePath = getAccountApiBase(ed);
      const targets = allAccounts.filter(
        (a) => selSet.has(String(a.id)) && Boolean(a.enabled) !== targetEnabled
      );
      if (!targets.length) {
        showToast(targetEnabled ? "所选账号均已处于启用状态" : "所选账号均已处于暂停状态");
        return;
      }
      const otherBtn = targetEnabled ? $("btn-batch-pause") : $("btn-batch-enable");
      const exportBtn = $("btn-batch-export");
      const clearBtn = $("btn-batch-clear");
      const checkAll = $("acc-select-all");
      let okCnt = 0;
      let failCnt = 0;
      let authExpired = false;
      try {
        await withBusyButton(btn, targetEnabled ? "批量启用中..." : "批量暂停中...", async () => {
          state.batchBusy = true;
          if (otherBtn) otherBtn.disabled = true;
          if (exportBtn) exportBtn.disabled = true;
          if (clearBtn) clearBtn.disabled = true;
          if (checkAll) checkAll.disabled = true;
          document.querySelectorAll("#accounts-manage-list [data-acc-select]").forEach((el) => {
            el.disabled = true;
          });
          for (let i = 0; i < targets.length; i++) {
            try {
              await api(basePath + encodeURIComponent(targets[i].id), {
                method: "PATCH",
                body: { enabled: targetEnabled },
              });
              okCnt += 1;
            } catch (e) {
              if (e && e.status === 401) {
                authExpired = true;
                break;
              }
              failCnt += 1;
            }
          }
        });
        if (authExpired) return;
        selSet.clear();
        if (failCnt > 0) {
          showToast("已完成 " + okCnt + " 个账号，失败 " + failCnt + " 个", true);
        } else {
          showToast((targetEnabled ? "已批量启用 " : "已批量暂停 ") + okCnt + " 个账号");
        }
        await loadOverview(false);
      } finally {
        state.batchBusy = false;
        if (clearBtn) clearBtn.disabled = false;
        if (!authExpired) {
          renderAccountsManage(getEditionAccounts(state.accountEdition), state.accountEdition);
        }
      }
    };
    $("btn-batch-enable").onclick = () => runBatchToggle(true, $("btn-batch-enable"));
    $("btn-batch-pause").onclick = () => runBatchToggle(false, $("btn-batch-pause"));
    $("btn-batch-export").onclick = () => openExportModal("selected");

    // 令牌到期预警横幅快捷按钮（自动定向到告警所属版区）
    $("btn-expiry-refresh-all").onclick = () => {
      const targetEd = $("btn-expiry-refresh-all").dataset.targetEdition || "cn";
      triggerRun("refresh", "", $("btn-expiry-refresh-all"), targetEd);
    };
    $("btn-expiry-inspect").onclick = () => {
      const target = $("btn-expiry-inspect").dataset.targetFilter || "expiring";
      const targetEd = $("btn-expiry-inspect").dataset.targetEdition || "cn";
      state.accountSearch = "";
      const inp = $("account-search-input");
      if (inp) inp.value = "";
      setAccountEdition(targetEd);
      setAccountManageFilter(target);
      switchTab("accounts");
    };

    document.querySelectorAll("[data-quick-run]").forEach((btn) => {
      btn.onclick = () => triggerRun(btn.dataset.quickRun, "", btn, state.cmdEdition);
    });

    // 总览页账号筛选
    document.querySelectorAll("#overview-account-filters .seg-btn").forEach((btn) => {
      btn.onclick = () => setOverviewAccountFilter(btn.dataset.ovFilter || "all");
    });

    // 账号页搜索与状态筛选
    document.querySelectorAll("#account-status-filters .filter-pill").forEach((btn) => {
      btn.onclick = () => setAccountManageFilter(btn.dataset.accFilter || "all");
    });
    $("account-search-input").addEventListener("input", (ev) => {
      state.accountSearch = ev.target.value || "";
      renderAccountsManage(getEditionAccounts(state.accountEdition), state.accountEdition);
    });
    $("btn-clear-account-search").onclick = () => {
      state.accountSearch = "";
      $("account-search-input").value = "";
      renderAccountsManage(getEditionAccounts(state.accountEdition), state.accountEdition);
      $("account-search-input").focus();
    };

    $("btn-open-sms-modal").onclick = () => openSmsLoginModal(null);
    document.querySelectorAll("#cn-login-mode-tabs [data-cn-login-mode]").forEach((btn) => {
      btn.onclick = () => setCnLoginModeUI(btn.dataset.cnLoginMode || "oauth");
    });
    if ($("btn-cn-oauth-start")) $("btn-cn-oauth-start").onclick = () => startCnOauthFlow($("btn-cn-oauth-start"));
    if ($("btn-cn-oauth-regen")) $("btn-cn-oauth-regen").onclick = () => startCnOauthFlow($("btn-cn-oauth-regen"));
    if ($("btn-cn-oauth-copy")) {
      $("btn-cn-oauth-copy").onclick = async () => {
        if (!state.cnOauthUrl) return;
        try {
          await copyTextSafe(state.cnOauthUrl);
          showToast("已复制国内版官方授权链接");
        } catch (_) {}
      };
    }
    if ($("btn-sms-unlock-phone")) {
      $("btn-sms-unlock-phone").onclick = () => {
        const inp = $("sms-phone");
        if (!inp) return;
        inp.readOnly = false;
        inp.classList.remove("is-locked-phone");
        $("btn-sms-unlock-phone").classList.add("hidden");
        inp.focus();
        inp.select();
      };
    }
    if ($("btn-open-intl-oauth-modal")) {
      $("btn-open-intl-oauth-modal").onclick = () => openIntlOauthModal(null);
    }
    if ($("btn-intl-oauth-start")) {
      $("btn-intl-oauth-start").onclick = () => startIntlOauthFlow($("btn-intl-oauth-start"));
    }
    if ($("btn-intl-oauth-regen")) {
      $("btn-intl-oauth-regen").onclick = () => startIntlOauthFlow($("btn-intl-oauth-regen"));
    }
    if ($("btn-intl-oauth-copy")) {
      $("btn-intl-oauth-copy").onclick = async () => {
        if (!state.intlOauthUrl) {
          showToast("请先生成官方授权链接", true);
          return;
        }
        try {
          await copyTextSafe(state.intlOauthUrl);
          showToast("已复制国际版官方授权链接");
        } catch (_) {
          showToast("剪贴板受限，请直接点击「打开官方授权页」", true);
        }
      };
    }
    $("btn-open-import-modal").onclick = () => {
      syncImportModalForEdition(state.accountEdition);
      $("import-feedback").classList.add("hidden");
      resetImportPreview();
      updateImportFileIndicator();
      openModal("modal-import", $("import-raw"));
    };
    $("btn-open-export-modal").onclick = () => openExportModal();

    // 导入弹窗：文件选择、拖拽上传、清空与预检
    const dropzone = $("import-dropzone");
    const fileInput = $("import-file-input");
    if ($("btn-import-choose-file") && fileInput) {
      $("btn-import-choose-file").onclick = (ev) => {
        ev.stopPropagation();
        fileInput.click();
      };
    }
    if ($("btn-import-clear-file")) {
      $("btn-import-clear-file").onclick = (ev) => {
        ev.stopPropagation();
        state.importFilename = "";
        if ($("import-raw")) $("import-raw").value = "";
        if (fileInput) fileInput.value = "";
        if ($("import-feedback")) $("import-feedback").classList.add("hidden");
        resetImportPreview();
        updateImportFileIndicator();
      };
    }
    if (dropzone && fileInput) {
      dropzone.onclick = () => fileInput.click();
      dropzone.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          fileInput.click();
        }
      });
      dropzone.addEventListener("dragover", (ev) => {
        ev.preventDefault();
        dropzone.classList.add("is-dragover");
      });
      dropzone.addEventListener("dragleave", () => {
        dropzone.classList.remove("is-dragover");
      });
      dropzone.addEventListener("drop", (ev) => {
        ev.preventDefault();
        dropzone.classList.remove("is-dragover");
        const f = ev.dataTransfer && ev.dataTransfer.files && ev.dataTransfer.files[0];
        if (f) loadImportFile(f);
      });
      fileInput.addEventListener("change", () => {
        const f = fileInput.files && fileInput.files[0];
        if (f) loadImportFile(f);
      });
    }
    if ($("import-raw")) {
      $("import-raw").addEventListener("input", () => {
        resetImportPreview();
        updateImportFileIndicator();
      });
    }
    if ($("import-conflict-mode")) {
      $("import-conflict-mode").addEventListener("change", () => {
        if ($("import-preview-box") && !$("import-preview-box").classList.contains("hidden")) {
          runImportPreview($("btn-import-preview"));
        }
      });
    }
    if ($("btn-import-preview")) {
      $("btn-import-preview").onclick = () => runImportPreview($("btn-import-preview"));
    }

    // 导出弹窗：范围切换、格式切换、选项联动、复制与下载
    document.querySelectorAll("#export-scope-group [data-export-scope]").forEach((btn) => {
      btn.onclick = () => {
        if (btn.disabled) return;
        state.exportScope = btn.dataset.exportScope || "all";
        updateExportScopeView();
      };
    });
    if ($("export-format-grid")) {
      $("export-format-grid").addEventListener("click", (ev) => {
        const card = ev.target.closest("[data-export-fmt]");
        if (!card) return;
        const fmt = card.dataset.exportFmt;
        if (!fmt) return;
        if (state.accountEdition === "intl") {
          if (fmt === state.exportIntlFormat) return;
          state.exportIntlFormat = fmt;
        } else if (isGenericPlatform(state.accountEdition)) {
          if (fmt === state.exportPlatformFormat[state.accountEdition]) return;
          state.exportPlatformFormat[state.accountEdition] = fmt;
        } else {
          if (fmt === state.exportFormat) return;
          state.exportFormat = fmt;
        }
        renderExportFormatGrid();
        syncExportFormatOptions(true);
      });
    }
    if ($("export-rt-only")) {
      $("export-rt-only").addEventListener("change", () => syncExportFormatOptions(false));
    }
    if ($("export-include-remark")) {
      $("export-include-remark").addEventListener("change", () => syncExportFormatOptions(false));
    }
    if ($("btn-export-copy")) {
      $("btn-export-copy").onclick = () => runExportAction("copy", $("btn-export-copy"));
    }
    if ($("btn-export-download")) {
      $("btn-export-download").onclick = () => runExportAction("download", $("btn-export-download"));
    }

    document.querySelectorAll("[data-close-modal]").forEach((btn) => {
      btn.onclick = () => closeModal(btn.dataset.closeModal);
    });
    document.querySelectorAll(".modal-backdrop").forEach((bd) => {
      bd.addEventListener("click", (ev) => {
        if (ev.target === bd) closeModal(bd.id);
      });
    });

    // 全局键盘事件：弹窗焦点陷阱 + Escape + 视图快捷键
    document.addEventListener("keydown", (ev) => {
      if (ev.key === "Tab" && state.activeModalId) {
        trapModalFocus(ev);
        return;
      }
      if (ev.key === "Escape") {
        // 如果焦点在搜索框且有内容，优先一键清空搜索词
        const activeEl = document.activeElement;
        if (activeEl === $("log-search-input") && state.logSearch) {
          state.logSearch = "";
          activeEl.value = "";
          renderLogConsole(false);
          return;
        }
        if (activeEl === $("account-search-input") && state.accountSearch) {
          state.accountSearch = "";
          activeEl.value = "";
          renderAccountsManage(getEditionAccounts(state.accountEdition), state.accountEdition);
          return;
        }
        if (state.activeModalId) {
          closeModal(state.activeModalId);
        }
        return;
      }
      if (state.activeModalId) return;
      if ($("app-view").classList.contains("hidden")) return;
      const tag = (ev.target && ev.target.tagName || "").toUpperCase();
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || ev.ctrlKey || ev.metaKey || ev.altKey) return;
      if (ev.key >= "1" && ev.key <= "6") {
        switchTab(TAB_ORDER[Number(ev.key) - 1]);
      } else if (ev.key === "p" || ev.key === "P") {
        togglePrivacyMode();
      } else if (ev.key === "r" || ev.key === "R") {
        switchTab(state.tab);
        showToast("已刷新当前视图");
      }
    });

    // 页面切回前台时立即同步数据与时间轴指针（尊重弹窗与账号页操作守卫）
    document.addEventListener("visibilitychange", () => {
      if (document.hidden || $("app-view").classList.contains("hidden")) return;
      if (state.tab === "overview" || state.tab === "accounts") {
        if (!shouldPauseBackgroundOverviewPoll()) {
          loadOverview(true).catch(() => {});
        }
      } else if (state.tab === "logs" && state.selectedRunId && state.selectedRunWasRunning) {
        pollSelectedRun(state.liveReqSeq, false).catch(() => {});
      }
    });

    // 终端日志滚动追踪、过滤与搜索
    $("log-viewer-console").addEventListener("scroll", () => {
      const con = $("log-viewer-console");
      const gap = con.scrollHeight - con.scrollTop - con.clientHeight;
      state.liveStickBottom = gap <= 56;
      updateLogFollowButton();
    });
    $("btn-log-follow").onclick = () => {
      const con = $("log-viewer-console");
      state.liveStickBottom = true;
      con.scrollTop = con.scrollHeight;
      updateLogFollowButton();
    };

    document.querySelectorAll("#log-filter-pills .seg-btn").forEach((btn) => {
      btn.onclick = () => {
        state.logFilter = btn.dataset.logFilter || "all";
        document.querySelectorAll("#log-filter-pills .seg-btn").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        renderLogConsole(false);
      };
    });
    $("log-search-input").addEventListener("input", (ev) => {
      state.logSearch = ev.target.value || "";
      if (state.logSearchDebounce) clearTimeout(state.logSearchDebounce);
      state.logSearchDebounce = setTimeout(() => {
        state.logSearchDebounce = null;
        renderLogConsole(false);
      }, 100);
    });
    $("btn-clear-log-search").onclick = () => {
      if (state.logSearchDebounce) {
        clearTimeout(state.logSearchDebounce);
        state.logSearchDebounce = null;
      }
      state.logSearch = "";
      $("log-search-input").value = "";
      renderLogConsole(false);
      $("log-search-input").focus();
    };

    // 通知策略分段切换 + 输入与清空勾选防冲突联动
    document.querySelectorAll("#notify-policy-segment .policy-opt").forEach((btn) => {
      btn.onclick = () => setNotifyPolicyUI(btn.dataset.policy);
    });
    $("notify-fields-grid").addEventListener("input", (ev) => {
      const inp = ev.target.closest("[data-notify-input]");
      if (!inp || !inp.value.trim()) return;
      const box = inp.closest(".notify-field-box");
      const clr = box && box.querySelector("[data-notify-clear]");
      if (clr && clr.checked) clr.checked = false;
    });
    $("notify-fields-grid").addEventListener("change", (ev) => {
      const clr = ev.target.closest("[data-notify-clear]");
      if (!clr || !clr.checked) return;
      const box = clr.closest(".notify-field-box");
      const inp = box && box.querySelector("[data-notify-input]");
      if (inp) inp.value = "";
    });

    // 短信发码与登录（先清洗空格、横杠及 +86/0086/86 前缀，与后端 normalize_phone 对齐）
    $("btn-send-sms").onclick = async () => {
      const phone = normalizeCnPhone($("sms-phone").value);
      const fb = $("sms-feedback");
      fb.classList.add("hidden");
      if (!/^1[3-9]\d{9}$/.test(phone)) {
        fb.className = "alert alert-danger";
        fb.textContent = "请输入有效的 11 位中国大陆手机号（可带 +86 前缀）";
        fb.classList.remove("hidden");
        $("sms-phone").focus();
        return;
      }
      $("sms-phone").value = phone;
      $("btn-send-sms").disabled = true;
      $("btn-send-sms").textContent = "发送中...";
      try {
        const res = await api("/api/accounts/sms/send", { method: "POST", body: { phone: phone } });
        fb.className = "alert alert-ok";
        fb.textContent = res.message || "验证码已发送，请注意查收短信";
        fb.classList.remove("hidden");
        startSmsCooldown(60);
        $("sms-code").focus();
      } catch (e) {
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
        $("btn-send-sms").disabled = false;
        $("btn-send-sms").textContent = "发送验证码";
      }
    };

    $("sms-login-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fb = $("sms-feedback");
      const btn = $("btn-sms-submit");
      const phone = normalizeCnPhone($("sms-phone").value);
      const code = $("sms-code").value.trim();
      fb.classList.add("hidden");
      if (!/^1[3-9]\d{9}$/.test(phone)) {
        fb.className = "alert alert-danger";
        fb.textContent = "请输入有效的 11 位中国大陆手机号（可带 +86 前缀）";
        fb.classList.remove("hidden");
        $("sms-phone").focus();
        return;
      }
      $("sms-phone").value = phone;
      if (!code) {
        fb.className = "alert alert-danger";
        fb.textContent = "请输入收到的短信验证码";
        fb.classList.remove("hidden");
        $("sms-code").focus();
        return;
      }
      setModalBusy(true);
      let smsAutoSched = false;
      try {
        await withBusyButton(btn, "登录校验中...", async () => {
          const res = await api("/api/accounts/sms/login", {
            method: "POST",
            body: {
              phone: phone,
              sms_code: code,
              remark: $("sms-remark").value.trim(),
              verify_refresh: $("sms-verify-refresh").checked,
            },
          });
          const toastInfo = formatAutoScheduleToast(res, "账号已保存");
          smsAutoSched = toastInfo.hasAutoSchedules;
          showToast(toastInfo.text);
          $("sms-code").value = "";
        });
        setModalBusy(false);
        closeModal("modal-sms", true);
        await loadOverview(false);
        refreshAfterAutoSchedulesIfNeeded(smsAutoSched);
      } catch (e) {
        setModalBusy(false);
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
      }
    });

    $("import-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const fb = $("import-feedback");
      const rawText = $("import-raw").value;
      fb.classList.add("hidden");
      if (!rawText.trim()) {
        fb.className = "alert alert-danger";
        fb.textContent = "请至少粘贴凭据内容或选择一个本地凭据文件";
        fb.classList.remove("hidden");
        $("import-raw").focus();
        return;
      }
      setModalBusy(true);
      const importUrl = isGenericPlatform(state.accountEdition)
        ? ("/api/platforms/" + encodeURIComponent(state.accountEdition) + "/accounts/import")
        : (state.accountEdition === "intl" ? "/api/intl/accounts/import" : "/api/accounts/import");
      let partialImported = false;
      let importAutoSched = false;
      try {
        await withBusyButton($("btn-import-submit"), "校验导入中...", async () => {
          const res = await api(importUrl, {
            method: "POST",
            body: {
              raw_text: rawText,
              filename: state.importFilename || "",
              remark: $("import-remark").value.trim(),
              conflict_mode: ($("import-conflict-mode") && $("import-conflict-mode").value) || "merge",
              dry_run: false,
            },
          });
          const resErrs = Array.isArray(res.errors) ? res.errors : [];
          const errCnt = Number(res.error_count != null ? res.error_count : resErrs.length);
          const isPartial = Boolean(res.partial || errCnt > 0);
          const autoInfo = formatAutoScheduleToast(res, "导入成功");
          importAutoSched = autoInfo.hasAutoSchedules;
          if (isPartial) {
            partialImported = true;
            const autoSuffix = autoInfo.hasAutoSchedules ? "（已自动创建错峰定时签到）" : "";
            const warnMsg = "部分导入完成：" + (res.message || "有效凭据已导入") + "，但有 " + errCnt + " 条异常项被拦截" + autoSuffix;
            showToast(warnMsg, "warn");
            fb.className = "alert alert-warn";
            fb.textContent = warnMsg + "（有效账号已成功入库，请核对下方拦截原因后再关闭或补录）";
            fb.classList.remove("hidden");
            renderImportPreview({
              detected_format: res.detected_format || "部分导入完成",
              valid_count: Array.isArray(res.imported)
                ? res.imported.length
                : (Number(res.created_count || 0) + Number(res.updated_count || 0)),
              create_count: Number(res.created_count || 0),
              update_count: Number(res.updated_count || 0),
              skip_count: Number(res.skipped_count || 0),
              partial: true,
              preview: [],
              errors: resErrs,
            });
          } else {
            showToast(autoInfo.text);
            $("import-raw").value = "";
            $("import-remark").value = "";
            state.importFilename = "";
            if ($("import-file-input")) $("import-file-input").value = "";
            resetImportPreview();
            updateImportFileIndicator();
          }
        });
        setModalBusy(false);
        if (!partialImported) {
          closeModal("modal-import", true);
        }
        await loadOverview(false);
        refreshAfterAutoSchedulesIfNeeded(importAutoSched);
      } catch (e) {
        setModalBusy(false);
        fb.className = "alert alert-danger";
        fb.textContent = e.message;
        fb.classList.remove("hidden");
        if (e && e.data && Array.isArray(e.data.errors) && e.data.errors.length) {
          renderImportPreview({
            detected_format: e.data.detected_format || "校验失败",
            valid_count: 0,
            preview: [],
            errors: e.data.errors,
          });
        }
      }
    });

    // 委托处理动态列表操作
    document.body.addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button");
      if (!btn || btn.disabled) return;
      if (btn.dataset.togglePwdTarget) {
        const targetInp = $(btn.dataset.togglePwdTarget);
        togglePasswordField(targetInp, btn, "隐藏密码", "显示密码");
        return;
      }
      if (btn.dataset.toggleNotifyEye) {
        const wrap = btn.closest(".pwd-input-wrap");
        const targetInp = wrap && wrap.querySelector("input");
        togglePasswordField(targetInp, btn, "隐藏内容", "显示密钥");
        return;
      }
      if (btn.dataset.testChannel) {
        runNotifyTest(btn.dataset.testChannel, btn);
        return;
      }
      if (btn.dataset.resetOvFilter) {
        setOverviewAccountFilter("all");
        return;
      }
      if (btn.dataset.ovQuickFilter) {
        setOverviewAccountFilter(btn.dataset.ovQuickFilter);
        return;
      }
      if (btn.dataset.ovRetryUnsuccessful) {
        triggerRun("full", "", btn, btn.dataset.ovRetryUnsuccessful, { only_unsuccessful: true });
        return;
      }
      if (btn.dataset.stopRunId) {
        const stopId = Number(btn.dataset.stopRunId);
        if (Number.isFinite(stopId) && stopId > 0) {
          stopActiveRun(btn, { runId: stopId });
        }
        return;
      }
      if (btn.dataset.stopAllRuns) {
        stopActiveRun(btn, { stopAll: true });
        return;
      }
      if (btn.dataset.openRunLog !== undefined) {
        openCheckinRunLog(btn.dataset.openRunLog, btn.dataset.logEdition || "").catch((e) => showToast(e.message, true));
        return;
      }
      if (btn.dataset.resetAccFilter) {
        state.accountSearch = "";
        const inp = $("account-search-input");
        if (inp) inp.value = "";
        setAccountManageFilter("all");
        return;
      }
      if (btn.dataset.stripGotoAccounts) {
        setAccountEdition(btn.dataset.stripGotoAccounts);
        switchTab("accounts");
        return;
      }
      if (btn.dataset.engineCheck) {
        const gid = btn.dataset.engineCheck;
        const msgEl = document.querySelector('[data-engine-msg="' + gid + '"]');
        await withBusyButton(btn, "检查中...", async () => {
          try {
            const res = await api("/api/engines/" + encodeURIComponent(gid) + "/check-update", { method: "POST", body: {} });
            const rem = res.remote || {};
            if (msgEl) {
              msgEl.className = "multi-engine-msg is-ok";
              msgEl.textContent = res.has_update
                ? ("发现新版本：" + (rem.release_tag || rem.commit_sha || "") + "（" + (rem.commit_message || "") + "）")
                : ("已是上游最新提交（" + (rem.release_tag || rem.commit_sha || "") + "）");
              msgEl.classList.remove("hidden");
            }
          } catch (e) {
            if (msgEl) {
              msgEl.className = "multi-engine-msg is-danger";
              msgEl.textContent = e.message;
              msgEl.classList.remove("hidden");
            }
          }
        });
        return;
      }
      if (btn.dataset.engineUpdate) {
        const gid = btn.dataset.engineUpdate;
        const msgEl = document.querySelector('[data-engine-msg="' + gid + '"]');
        openConfirmModal({
          title: "安全更新上游平台引擎",
          desc: "确认从上游 MIT 仓库拉取最新脚本并经语法编译门禁原子替换吗？",
          extra: "如拉取异常或语法校验未通过，将自动完整回滚保留当前版本。",
          confirmText: "确认安全更新",
          tone: "info",
          onConfirm: async () => {
            const res = await api("/api/engines/" + encodeURIComponent(gid) + "/update", { method: "POST", body: {} });
            showToast(res.message || "引擎已更新");
            if (msgEl) {
              msgEl.className = "multi-engine-msg is-ok";
              msgEl.textContent = res.message || "已同步至上游最新版";
              msgEl.classList.remove("hidden");
            }
            await loadOverview(true);
          },
        });
        return;
      }
      if (btn.dataset.accRelogin) {
        const relEd = btn.dataset.accEdition || "cn";
        const accList = getEditionAccounts(relEd);
        const targetAcc = accList.find((a) => String(a.id) === String(btn.dataset.accRelogin)) || { id: btn.dataset.accRelogin };
        if (relEd === "intl") {
          openIntlOauthModal(targetAcc);
        } else if (relEd === "cn") {
          openSmsLoginModal(targetAcc);
        } else {
          openPlatformAuthModal(relEd);
        }
        return;
      }
      if (btn.dataset.accRun) {
        triggerRun(btn.dataset.accRun, btn.dataset.accId, btn, btn.dataset.accEdition || "cn");
        return;
      }
      if (btn.dataset.openRun) {
        openRunLog(Number(btn.dataset.openRun), false).catch((e) => showToast(e.message, true));
        return;
      }
      if (btn.dataset.selectRun) {
        openRunLog(Number(btn.dataset.selectRun), true).catch((e) => showToast(e.message, true));
        return;
      }
      if (btn.dataset.accRefresh) {
        const refEd = btn.dataset.accEdition || "cn";
        const refBase = getAccountApiBase(refEd);
        await withBusyButton(btn, "续期中...", async () => {
          try {
            const res = await api(refBase + encodeURIComponent(btn.dataset.accRefresh) + "/refresh", { method: "POST", body: {} });
            showToast(res.message || "令牌已续期");
            await loadOverview(false);
            if (isGenericPlatform(refEd)) {
              await loadGenericPlatformAccounts(refEd, true);
            }
          } catch (e) {
            showToast(e.message, true);
          }
        });
        return;
      }
      if (btn.dataset.accToggle) {
        const togEd = btn.dataset.accEdition || "cn";
        const togBase = getAccountApiBase(togEd);
        const nextEnabled = btn.dataset.curEnabled !== "1";
        await withBusyButton(btn, nextEnabled ? "启用中..." : "暂停中...", async () => {
          try {
            await api(togBase + encodeURIComponent(btn.dataset.accToggle), {
              method: "PATCH",
              body: { enabled: nextEnabled },
            });
            showToast(nextEnabled ? "账号已启用" : "账号已暂停");
            await loadOverview(false);
            if (isGenericPlatform(togEd)) {
              await loadGenericPlatformAccounts(togEd, true);
            }
          } catch (e) {
            showToast(e.message, true);
          }
        });
        return;
      }
      if (btn.dataset.aliasTarget && btn.dataset.aliasCode) {
        appendTaskAliasToInput(btn.dataset.aliasTarget, btn.dataset.aliasCode);
        return;
      }
      if (btn.dataset.accCopy) {
        const copyEd = btn.dataset.accEdition === "intl" ? "intl" : "cn";
        const accList = getEditionAccounts(copyEd);
        const targetAcc = accList.find((a) => String(a.id) === String(btn.dataset.accCopy));
        if (!targetAcc) {
          showToast("未找到该账号信息", true);
          return;
        }
        try {
          await copyTextSafe(buildMaskedAccountSummary(targetAcc));
          showToast("已复制脱敏账号状态摘要（不含任何令牌原文）");
        } catch (_) {
          showToast("浏览器限制了剪贴板权限，请检查环境", true);
        }
        return;
      }
      if (btn.dataset.accRemark) {
        openRemarkModal(
          btn.dataset.accRemark,
          btn.dataset.accMasked || "",
          btn.dataset.curRemark || "",
          btn.dataset.accEdition || "cn"
        );
        return;
      }
      if (btn.dataset.accDelete) {
        const accId = btn.dataset.accDelete;
        const delEd = btn.dataset.accEdition || "cn";
        const delBase = getAccountApiBase(delEd);
        const pName = (PLATFORM_UI_META[delEd] && PLATFORM_UI_META[delEd].name) || "托管";
        const masked = btn.dataset.accMasked || "该账号";
        openConfirmModal({
          title: "删除 " + pName + " 账号",
          desc: "确认从本地隔离保险库中永久删除 " + pName + " 账号 " + masked + " 吗？",
          extra: "删除后将立即移除该账号的全部凭据，如需恢复需重新登录授权或重新导入。",
          confirmText: "确认删除",
          danger: true,
          onConfirm: async () => {
            await api(delBase + encodeURIComponent(accId), { method: "DELETE" });
            showToast(pName + " 账号已删除");
            await loadOverview(false);
            if (isGenericPlatform(delEd)) {
              await loadGenericPlatformAccounts(delEd, true);
            }
          },
        });
      }
    });

    if ($("btn-add-platform-schedule")) {
      $("btn-add-platform-schedule").onclick = () => {
        const count = document.querySelectorAll("#schedule-rows .schedule-row").length;
        if (count >= MAX_SCHEDULES) {
          showToast("最多支持配置 " + MAX_SCHEDULES + " 个定时节点", true);
          return;
        }
        const pid = ($("schedule-add-platform-select") && $("schedule-add-platform-select").value) || "raccoon";
        const defTimes = { raccoon: "08:10", qoder_cn: "10:15", qoder_global: "10:20", minimax: "08:40", trae: "00:23", doubaowork: "09:10" };
        appendScheduleRow({
          name: (EDITION_LABEL[pid] || pid) + "自动签到",
          edition: pid,
          time: defTimes[pid] || "09:00",
          mode: "full",
          enabled: true,
        });
        refreshSchedulePreview();
      };
    }

    // 定时计划保存与恢复推荐三档
    $("btn-add-schedule").onclick = () => {
      const count = document.querySelectorAll("#schedule-rows .schedule-row").length;
      if (count >= MAX_SCHEDULES) {
        showToast("最多支持配置 " + MAX_SCHEDULES + " 个定时节点", true);
        return;
      }
      appendScheduleRow({ name: "国内版自定义节点", edition: "cn", time: "09:00", mode: "full", enabled: true });
      refreshSchedulePreview();
    };
    if ($("btn-add-intl-schedule")) {
      $("btn-add-intl-schedule").onclick = () => {
        const count = document.querySelectorAll("#schedule-rows .schedule-row").length;
        if (count >= MAX_SCHEDULES) {
          showToast("最多支持配置 " + MAX_SCHEDULES + " 个定时节点", true);
          return;
        }
        appendScheduleRow({ name: "国际版每日活跃", edition: "intl", time: "08:30", mode: "full", enabled: true });
        refreshSchedulePreview();
      };
    }

    if ($("btn-auto-arrange-schedules")) {
      $("btn-auto-arrange-schedules").onclick = async () => {
        await withBusyButton($("btn-auto-arrange-schedules"), "错峰编排中...", async () => {
          try {
            const res = await api("/api/scheduler/auto-arrange", { method: "POST", body: {} });
            if (res && res.scheduler) {
              if (!state.config) state.config = {};
              state.config.scheduler = res.scheduler;
              renderSchedulerForm(res.scheduler);
            } else {
              await loadConfig();
            }
            const detailMsg = (res && res.message) || "已完成全平台定时补全与错峰排班";
            showToast(detailMsg);
            await loadOverview(true);
          } catch (e) {
            showToast(e.message || "自动补全与错峰编排失败", true);
          }
        });
      };
    }

    $("btn-reset-recommended-schedules").onclick = () => {
      const applyRecommended = () => {
        $("scheduler-enabled").checked = true;
        renderSchedulerForm({ enabled: true, schedules: RECOMMENDED_SCHEDULES });
        showToast("已载入推荐三档（07:00 / 12:00 / 23:30），点击「保存定时计划」后生效");
      };
      const curCount = document.querySelectorAll("#schedule-rows .schedule-row").length;
      if (!curCount) {
        applyRecommended();
        return;
      }
      openConfirmModal({
        title: "恢复推荐定时三档",
        desc: "将当前编辑区的定时节点替换为推荐三档（07:00 早间签到、12:00 午间补漏、23:30 夜猫子窗口）吗？",
        extra: "该操作仅更新当前表单草稿，需点击「保存定时计划」才会正式写入服务器配置。",
        confirmText: "载入推荐三档",
        tone: "info",
        onConfirm: async () => {
          applyRecommended();
        },
      });
    };

    $("btn-save-scheduler").onclick = async () => {
      const draft = collectScheduleDraft();
      if (draft.length > MAX_SCHEDULES) {
        showToast("最多支持配置 " + MAX_SCHEDULES + " 个定时节点", true);
        return;
      }
      const timeRe = /^([01]\d|2[0-3]):([0-5]\d)$/;
      const enabledTimes = new Set();
      for (let i = 0; i < draft.length; i++) {
        if (!timeRe.test(draft[i].time)) {
          showToast("第 " + (i + 1) + " 条计划时间无效，请选择合法的 24 小时制时间", true);
          return;
        }
        if (draft[i].enabled) {
          if (enabledTimes.has(draft[i].time)) {
            showToast("存在重复的启用时间点（" + draft[i].time + "），同一分钟仅支持配置一条启用计划", true);
            return;
          }
          enabledTimes.add(draft[i].time);
        }
      }

      await withBusyButton($("btn-save-scheduler"), "保存中...", async () => {
        try {
          const res = await api("/api/config/scheduler", {
            method: "PUT",
            body: { enabled: $("scheduler-enabled").checked, schedules: draft },
          });
          showToast(res.message || "定时计划已保存");
          if (res.scheduler) renderSchedulerForm(res.scheduler);
          await loadOverview(true);
        } catch (e) {
          showToast(e.message, true);
        }
      });
    };

    // 任务策略保存（含国内版专属代理输入框与清空开关互斥）
    if ($("opt-cn-proxy") && $("opt-clear-cn-proxy")) {
      $("opt-cn-proxy").addEventListener("input", () => {
        if ($("opt-cn-proxy").value.trim() && $("opt-clear-cn-proxy").checked) {
          $("opt-clear-cn-proxy").checked = false;
        }
      });
      $("opt-clear-cn-proxy").addEventListener("change", () => {
        if ($("opt-clear-cn-proxy").checked) {
          $("opt-cn-proxy").value = "";
        }
      });
    }
    $("task-options-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const check = validateTaskOptions();
      if (!check.ok) {
        showToast(check.message, true);
        return;
      }
      await withBusyButton($("btn-save-task-options"), "保存中...", async () => {
        try {
          const res = await api("/api/config/task-options", {
            method: "PUT",
            body: check.payload,
          });
          showToast(res.message || "任务策略已保存");
          if (res.task_options) renderTaskOptionsForm(res.task_options);
        } catch (e) {
          showToast(e.message, true);
        }
      });
    });

    // 国际版执行与代理策略保存 + 连通性探测
    if ($("intl-opt-proxy") && $("intl-opt-clear-proxy")) {
      $("intl-opt-proxy").addEventListener("input", () => {
        if ($("intl-opt-proxy").value.trim() && $("intl-opt-clear-proxy").checked) {
          $("intl-opt-clear-proxy").checked = false;
        }
      });
      $("intl-opt-clear-proxy").addEventListener("change", () => {
        if ($("intl-opt-clear-proxy").checked) {
          $("intl-opt-proxy").value = "";
        }
      });
    }
    if ($("intl-options-form")) {
      $("intl-options-form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const timeoutMin = Number($("intl-opt-timeout").value);
        if (!Number.isInteger(timeoutMin) || timeoutMin < 5 || timeoutMin > 120) {
          showToast("国际版单次超时上限必须为 5 至 120 之间的整数分钟", true);
          return;
        }
        const payload = {
          proxy: ($("intl-opt-proxy") && $("intl-opt-proxy").value.trim()) || "",
          clear_proxy: Boolean($("intl-opt-clear-proxy") && $("intl-opt-clear-proxy").checked),
          models: ($("intl-opt-models") && $("intl-opt-models").value.trim()) || "",
          no_keepalive: Boolean($("intl-opt-no-keepalive") && $("intl-opt-no-keepalive").checked),
          no_tasks: Boolean($("intl-opt-no-tasks") && $("intl-opt-no-tasks").checked),
          run_timeout_minutes: timeoutMin,
        };
        await withBusyButton($("btn-save-intl-options"), "保存中...", async () => {
          try {
            const res = await api("/api/config/intl-options", { method: "PUT", body: payload });
            showToast(res.message || "国际版策略已保存");
            if (res.intl_options) renderIntlOptionsForm(res.intl_options);
          } catch (e) {
            showToast(e.message, true);
          }
        });
      });
    }
    if ($("btn-probe-intl")) {
      $("btn-probe-intl").onclick = async () => {
        const resBox = $("intl-probe-result");
        if (resBox) resBox.classList.add("hidden");
        const inputProxy = ($("intl-opt-proxy") && $("intl-opt-proxy").value.trim()) || "";
        const forceDirect = Boolean($("intl-opt-clear-proxy") && $("intl-opt-clear-proxy").checked && !inputProxy);
        await withBusyButton($("btn-probe-intl"), "探测连通中...", async () => {
          try {
            const res = await api("/api/intl/probe", {
              method: "POST",
              body: { proxy: inputProxy, force_direct: forceDirect },
            });
            if (resBox) {
              resBox.className = "alert alert-ok";
              resBox.textContent = res.message || "国际版连通性正常";
              resBox.classList.remove("hidden");
            }
            showToast(res.message || "国际版连通性正常");
          } catch (e) {
            if (resBox) {
              resBox.className = "alert alert-danger";
              resBox.textContent = e.message || "连接国际版接口失败，建议配置可用代理后重试";
              resBox.classList.remove("hidden");
            }
            showToast(e.message || "国际版连通性探测失败", true);
          }
        });
      };
    }

    // 通知配置保存与测试
    $("notify-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      if (state.notifyBusy) return;
      const draft = collectNotifyFormPayload();
      await withBusyButton($("btn-save-notify"), "保存中...", async () => {
        try {
          const res = await api("/api/config/notify", { method: "PUT", body: draft.payload });
          showToast(res.message || "推送配置已保存");
          if (!state.config) state.config = {};
          state.config.notify = res.notify || {};
          renderNotifyForm(res.notify || {});
          loadOverview(true).catch(() => {});
        } catch (e) {
          showToast(e.message, true);
        }
      });
    });

    $("btn-test-notify").onclick = () => runNotifyTest("", $("btn-test-notify"));

    // 上游引擎检查与更新
    $("btn-check-engine").onclick = async () => {
      const box = $("engine-update-msg");
      box.classList.add("hidden");
      await withBusyButton($("btn-check-engine"), "检查中...", async () => {
        try {
          const res = await api("/api/engine/check-update", { method: "POST", body: {} });
          const rem = res.remote || {};
          const remVerTxt = rem.script_version
            ? (rem.script_version + (rem.release_tag ? (" / " + rem.release_tag) : ""))
            : (rem.release_tag || rem.commit_sha);
          box.className = "alert alert-ok";
          box.textContent = res.has_update
            ? "发现上游新版本：" + remVerTxt + "（" + (rem.commit_message || "") + "）"
            : "本地引擎已是上游最新提交（" + (rem.script_version || rem.commit_sha || "") + "）";
          box.classList.remove("hidden");
          refreshVersionSnapshotSilent();
        } catch (e) {
          box.className = "alert alert-danger";
          box.textContent = e.message;
          box.classList.remove("hidden");
        }
      });
    };

    $("btn-update-engine").onclick = () => promptUpdateUpstreamEngine();

    // 左下角版本信息卡片与更新详情弹窗交互
    const verCard = $("sidebar-version-card");
    if (verCard) {
      verCard.addEventListener("click", (ev) => {
        if (ev.target && ev.target.closest("#btn-sidebar-ver-check")) return;
        openVersionModal();
      });
      verCard.addEventListener("keydown", (ev) => {
        if (ev.target && ev.target.closest("#btn-sidebar-ver-check")) return;
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          openVersionModal();
        }
      });
    }
    const verQuickBtn = $("btn-sidebar-ver-check");
    if (verQuickBtn) {
      verQuickBtn.addEventListener("click", (ev) => {
        ev.stopPropagation();
        triggerManualVersionCheck(null);
      });
    }
    const modalVerCheckBtn = $("btn-modal-ver-check");
    if (modalVerCheckBtn) {
      modalVerCheckBtn.addEventListener("click", () => {
        triggerManualVersionCheck(modalVerCheckBtn);
      });
    }
    const modalVerBody = $("modal-ver-body");
    if (modalVerBody) {
      modalVerBody.addEventListener("click", async (ev) => {
        const actBtn = ev.target && ev.target.closest("[data-ver-action]");
        if (!actBtn) return;
        const act = actBtn.dataset.verAction;
        if (act === "copy-upgrade") {
          try {
            await copyTextSafe("sudo wbcheckin --upgrade --yes");
            showToast("已复制服务器原地无损热升级命令");
          } catch (_) {
            showToast("复制失败，请手动复制升级命令", true);
          }
        } else if (act === "upgrade-panel") {
          closeModal("modal-version-info");
          promptSelfUpgradePanel();
        } else if (act === "toggle-upgrade-log") {
          state.panelUpgradeLogOpen = !state.panelUpgradeLogOpen;
          renderVersionModalBody();
        } else if (act === "reload-after-upgrade") {
          window.location.reload();
        } else if (act === "update-engine") {
          closeModal("modal-version-info");
          promptUpdateUpstreamEngine();
        }
      });
    }

    // 修改密码
    $("password-form").addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const op = $("pwd-old").value;
      const np = $("pwd-new").value;
      const cp = $("pwd-confirm").value;
      if (!op) {
        showToast("请输入当前密码", true);
        $("pwd-old").focus();
        return;
      }
      if (np.length < 8) {
        showToast("新密码长度至少需要 8 位", true);
        $("pwd-new").focus();
        return;
      }
      if (np === op) {
        showToast("新密码不能与当前密码相同", true);
        $("pwd-new").focus();
        return;
      }
      if (np !== cp) {
        showToast("两次输入的新密码不一致", true);
        $("pwd-confirm").focus();
        return;
      }
      await withBusyButton($("btn-save-password"), "更新密码中...", async () => {
        try {
          await api("/api/auth/password", {
            method: "POST",
            body: { old_password: op, new_password: np },
          });
          ["pwd-old", "pwd-new", "pwd-confirm"].forEach((pid) => {
            const el = $(pid);
            if (el) {
              el.value = "";
              el.type = "password";
            }
            const eye = document.querySelector('[data-toggle-pwd-target="' + pid + '"]');
            if (eye) {
              eye.setAttribute("aria-pressed", "false");
              eye.setAttribute("aria-label", "显示密码");
            }
          });
          enterLoginView("密码修改成功，请使用新密码重新登录");
        } catch (e) {
          showToast(e.message, true);
        }
      });
    });

    // 导出脱敏日志（纯前端 Blob 下载，零外链且离线可用）
    $("btn-export-log").onclick = () => {
      if (!state.selectedRunId || !state.liveLines.length) {
        showToast("当前没有可导出的日志内容", true);
        return;
      }
      try {
        const header = [
          "# WorkBuddy 自动签到管理面板 · 脱敏运行日志导出",
          "# 任务编号：#" + state.selectedRunId,
          "# 导出时间（北京时间）：" + getBeijingDateKey(0).date + " " + getBeijingDateParts().text,
          "# 总行数：" + state.liveLines.length,
          "------------------------------------------------------------",
          "",
        ].join("\n");
        const content = header + state.liveLines.join("\n") + "\n";
        const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");
        link.href = url;
        link.download = "workbuddy-run-" + state.selectedRunId + "-" + getBeijingDateKey(0).date.replace(/-/g, "") + ".txt";
        document.body.appendChild(link);
        link.click();
        document.body.removeChild(link);
        setTimeout(() => URL.revokeObjectURL(url), 1000);
        showToast("已导出脱敏日志（共 " + state.liveLines.length + " 行）");
      } catch (_) {
        showToast("导出日志文件失败，请改用「复制全文」", true);
      }
    };

    // 删除单条已完成执行记录（兼容后端新接口，老版本优雅降级提示）
    $("btn-delete-run").onclick = () => {
      if (!state.selectedRunId) return;
      if (state.selectedRunWasRunning) {
        showToast("运行中的任务不可删除，请先中止或等待结束", true);
        return;
      }
      const delId = state.selectedRunId;
      openConfirmModal({
        title: "删除执行日志记录",
        desc: "确认永久删除任务 #" + delId + " 的运行记录与日志正文吗？",
        extra: "删除后不可恢复；该操作不影响账号保险库与已同步的积分资产。",
        confirmText: "确认删除",
        danger: true,
        onConfirm: async () => {
          try {
            const res = await api("/api/runs/" + encodeURIComponent(delId), { method: "DELETE" });
            showToast(res.message || "已删除任务 #" + delId);
            state.selectedRunId = null;
            state.liveLines = [];
            state.liveOffset = 0;
            await loadRunsList(false);
            loadOverview(true).catch(() => {});
          } catch (e) {
            if (e.status === 405) {
              throw new Error("当前服务端版本暂不支持删除单条运行记录");
            }
            throw e;
          }
        },
      });
    };

    // 清空已完成历史日志
    $("btn-clear-runs").onclick = () => {
      const completedCount = state.runs.filter((r) => r.status !== "running").length;
      if (!completedCount) {
        showToast("当前没有可清空的已完成历史记录");
        return;
      }
      openConfirmModal({
        title: "清空已完成的历史日志",
        desc: "确认清空全部已结束的运行历史与日志正文吗？",
        extra: "正在运行中的任务会被保留；账号数据、定时计划与推送配置均不受影响。",
        confirmText: "确认清空历史",
        danger: true,
        onConfirm: async () => {
          try {
            const res = await api("/api/runs/clear", { method: "POST", body: {} });
            showToast(res.message || "已完成历史日志已清空");
            state.selectedRunId = null;
            state.liveLines = [];
            state.liveOffset = 0;
            await loadRunsList(false);
            loadOverview(true).catch(() => {});
          } catch (e) {
            if (e.status === 404 || e.status === 405) {
              throw new Error("当前服务端版本暂不支持一键清空历史记录");
            }
            throw e;
          }
        },
      });
    };

    // 网络与代理中心事件绑定（直达跳转、线路池管理、分流总表切换与实时探针）
    document.addEventListener("click", (ev) => {
      const gotoNet = ev.target && ev.target.closest ? ev.target.closest("[data-goto-network]") : null;
      if (gotoNet) {
        switchTab("network");
      }
    });

    if ($("btn-net-refresh")) {
      $("btn-net-refresh").onclick = () => {
        withBusyButton($("btn-net-refresh"), "刷新中...", async () => {
          await loadNetwork(false);
          showToast("网络与代理状态已刷新");
        });
      };
    }
    if ($("btn-net-add-profile")) {
      $("btn-net-add-profile").onclick = () => openNetworkProfileModal(null, false);
    }
    if ($("btn-net-adopt-existing")) {
      $("btn-net-adopt-existing").onclick = () => openNetworkProfileModal(null, true);
    }
    if ($("btn-net-probe-host")) {
      $("btn-net-probe-host").onclick = () => {
        withBusyButton($("btn-net-probe-host"), "探测中...", async () => {
          try {
            const res = await api("/api/network/probe", { method: "POST", body: { mode: "direct" } });
            state.networkHostProbe = res.result || null;
            renderNetworkView();
            showToast((res.result && res.result.message) || "本机出口探测完成", !(res.result && res.result.ok));
          } catch (e) {
            showToast(e.message, true);
          }
        });
      };
    }
    if ($("btn-net-all-direct")) {
      $("btn-net-all-direct").onclick = () => {
        openConfirmModal({
          title: "全部恢复为本机直连",
          desc: "确认清除所有签到平台与电报推送通道的代理绑定，全部切换回服务器直连模式吗？",
          extra: "线路池内已保存的命名线路不会被删除，之后仍可随时一键重新套用。",
          confirmText: "确认全部直连",
          danger: true,
          onConfirm: async () => {
            const res = await api("/api/network/apply-group", { method: "POST", body: { group: "all", profile_id: "" } });
            state.network = res.network;
            updateNetworkNavBadge(state.network);
            renderNetworkView();
            showToast(res.message || "已全部恢复本机直连");
          },
        });
      };
    }
    document.querySelectorAll("#net-route-filter-pills [data-net-filter]").forEach((btn) => {
      btn.onclick = () => {
        state.networkRouteFilter = btn.dataset.netFilter || "all";
        document.querySelectorAll("#net-route-filter-pills [data-net-filter]").forEach((b) => {
          b.classList.toggle("active", b === btn);
        });
        renderNetworkView();
      };
    });
    document.querySelectorAll("#net-prof-source-row [data-net-prof-source]").forEach((btn) => {
      btn.onclick = () => setNetProfileSourceUI(btn.dataset.netProfSource || "manual");
    });

    if ($("net-profiles-grid")) {
      $("net-profiles-grid").addEventListener("click", (ev) => {
        const btn = ev.target && ev.target.closest ? ev.target.closest("[data-net-action]") : null;
        if (!btn) return;
        const act = btn.dataset.netAction;
        const pid = btn.dataset.profileId || "";
        const profiles = (state.network && state.network.profiles) || [];
        const prof = profiles.find((x) => x.id === pid);

        if (act === "add-profile") {
          openNetworkProfileModal(null, false);
          return;
        }
        if (act === "adopt-open") {
          openNetworkProfileModal(null, true);
          return;
        }
        if (act === "edit-profile" && prof) {
          openNetworkProfileModal(prof, false);
          return;
        }
        if (act === "delete-profile" && prof) {
          const boundCnt = (prof.bound_targets || []).length;
          openConfirmModal({
            title: "删除代理线路「" + prof.name + "」",
            desc: boundCnt
              ? ("该线路当前绑定了 " + boundCnt + " 个平台/通道，删除后它们将自动切换回本机直连模式。")
              : "确认从线路池永久移除该代理线路吗？",
            confirmText: "确认删除",
            danger: true,
            onConfirm: async () => {
              const res = await api("/api/network/profiles/" + encodeURIComponent(pid), { method: "DELETE" });
              delete state.networkProfileProbes[pid];
              state.network = res.network;
              updateNetworkNavBadge(state.network);
              renderNetworkView();
              showToast(res.message || "线路已删除");
            },
          });
          return;
        }
        if (act === "probe-profile" && pid) {
          withBusyButton(btn, "测通中...", async () => {
            try {
              const res = await api("/api/network/probe", { method: "POST", body: { profile_id: pid } });
              state.networkProfileProbes[pid] = res;
              renderNetworkView();
              showToast((res.result && res.result.message) || "探测完成", !(res.result && res.result.ok));
            } catch (e) {
              showToast(e.message, true);
            }
          });
          return;
        }
        if ((act === "apply-cn" || act === "apply-global") && prof) {
          const grp = act === "apply-cn" ? "cn_platforms" : "global_platforms";
          const grpLabel = act === "apply-cn" ? "全部国内平台（国内版 / 小浣熊 / Qoder 国内 / MiniMax / 豆包工作）" : "全部海外平台与电报通知（国际版 / Qoder 国际 / 电报）";
          openConfirmModal({
            title: "批量套用线路「" + prof.name + "」",
            desc: "确认将此代理线路一键套用到 " + grpLabel + " 吗？",
            confirmText: "立即批量套用",
            onConfirm: async () => {
              const res = await api("/api/network/apply-group", {
                method: "POST",
                body: { group: grp, profile_id: pid },
              });
              state.network = res.network;
              updateNetworkNavBadge(state.network);
              renderNetworkView();
              showToast(res.message || "批量套用成功");
            },
          });
        }
      });
    }

    if ($("net-routes-list")) {
      $("net-routes-list").addEventListener("change", (ev) => {
        const sel = ev.target && ev.target.closest ? ev.target.closest("[data-net-route-select]") : null;
        if (!sel) return;
        const tid = sel.dataset.netRouteSelect;
        const row = sel.closest(".net-route-row");
        const inp = row && row.querySelector('[data-net-route-custom="' + tid + '"]');
        if (inp) {
          inp.classList.toggle("hidden", sel.value !== "custom");
        }
      });
      $("net-routes-list").addEventListener("click", (ev) => {
        const btn = ev.target && ev.target.closest ? ev.target.closest("[data-net-action]") : null;
        if (!btn) return;
        const act = btn.dataset.netAction;
        const tid = btn.dataset.target || "";
        const row = btn.closest(".net-route-row");
        if (!tid || !row) return;

        if (act === "save-route") {
          const sel = row.querySelector('[data-net-route-select="' + tid + '"]');
          const inp = row.querySelector('[data-net-route-custom="' + tid + '"]');
          const val = sel ? sel.value : "direct";
          const body = { target: tid, mode: "direct" };
          if (val.startsWith("profile:")) {
            body.mode = "profile";
            body.profile_id = val.slice("profile:".length);
          } else if (val === "custom") {
            body.mode = "custom";
            body.proxy = inp ? inp.value.trim() : "";
          }
          withBusyButton(btn, "应用中...", async () => {
            try {
              const res = await api("/api/network/routes", { method: "PUT", body });
              state.network = res.network;
              delete state.networkTargetProbes[tid];
              updateNetworkNavBadge(state.network);
              renderNetworkView();
              showToast(res.message || "网络路由已保存");
            } catch (e) {
              showToast(e.message, true);
            }
          });
          return;
        }
        if (act === "probe-target") {
          withBusyButton(btn, "探测中...", async () => {
            try {
              const res = await api("/api/network/probe", { method: "POST", body: { target: tid } });
              state.networkTargetProbes[tid] = res.result || null;
              renderNetworkView();
              showToast((res.result && res.result.message) || "接口探测完成", !(res.result && res.result.ok));
            } catch (e) {
              showToast(e.message, true);
            }
          });
        }
      });
    }

    if ($("btn-net-prof-test")) {
      $("btn-net-prof-test").onclick = () => {
        const fb = $("net-prof-feedback");
        const rawUrl = ($("net-prof-url") && $("net-prof-url").value.trim()) || "";
        const body = rawUrl
          ? { proxy: rawUrl }
          : (state.editingNetworkProfileId ? { profile_id: state.editingNetworkProfileId } : null);
        if (!body) {
          if (fb) {
            fb.className = "alert alert-danger";
            fb.textContent = "请先填入代理地址再测试连通性";
            fb.classList.remove("hidden");
          }
          return;
        }
        withBusyButton($("btn-net-prof-test"), "测通中...", async () => {
          try {
            const res = await api("/api/network/probe", { method: "POST", body });
            const ok = Boolean(res.result && res.result.ok);
            if (fb) {
              fb.className = "alert " + (ok ? "alert-ok" : "alert-danger");
              fb.textContent = (res.result && res.result.message) || "探测完成";
              fb.classList.remove("hidden");
            }
          } catch (e) {
            if (fb) {
              fb.className = "alert alert-danger";
              fb.textContent = e.message;
              fb.classList.remove("hidden");
            }
          }
        });
      };
    }

    if ($("net-profile-form")) {
      $("net-profile-form").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const fb = $("net-prof-feedback");
        if (fb) fb.classList.add("hidden");
        const name = ($("net-prof-name") && $("net-prof-name").value.trim()) || "";
        const region = ($("net-prof-region") && $("net-prof-region").value) || "cn";
        const note = ($("net-prof-note") && $("net-prof-note").value.trim()) || "";
        if (!name) {
          if (fb) { fb.className = "alert alert-danger"; fb.textContent = "请输入代理线路名称"; fb.classList.remove("hidden"); }
          return;
        }
        const isEdit = Boolean(state.editingNetworkProfileId);
        const body = { name, region, note };
        if (isEdit) {
          const urlVal = ($("net-prof-url") && $("net-prof-url").value.trim()) || "";
          if (urlVal) body.url = urlVal;
        } else if (state.netProfSource === "adopt") {
          body.adopt_from_target = ($("net-prof-adopt-target") && $("net-prof-adopt-target").value) || "";
          body.auto_bind_matching = true;
        } else {
          body.url = ($("net-prof-url") && $("net-prof-url").value.trim()) || "";
        }
        await withBusyButton($("btn-net-prof-submit"), "保存中...", async () => {
          try {
            const res = isEdit
              ? await api("/api/network/profiles/" + encodeURIComponent(state.editingNetworkProfileId), { method: "PUT", body })
              : await api("/api/network/profiles", { method: "POST", body });
            state.network = res.network;
            updateNetworkNavBadge(state.network);
            renderNetworkView();
            closeModal("modal-network-profile", true);
            showToast(res.message || "代理线路已保存");
          } catch (e) {
            if (fb) {
              fb.className = "alert alert-danger";
              fb.textContent = e.message;
              fb.classList.remove("hidden");
            }
          }
        });
      });
    }

    // 复制全文日志（含纯 HTTP 降级支持）
    $("btn-copy-log").onclick = async () => {
      const text = state.liveLines.join("\n");
      if (!text) {
        showToast("当前没有可复制的日志", true);
        return;
      }
      try {
        await copyTextSafe(text);
        showToast("已复制完整运行日志（共 " + state.liveLines.length + " 行）");
      } catch (_) {
        showToast("浏览器限制了剪贴板权限，请手动选中复制", true);
      }
    };
  }

  async function boot() {
    initTheme();
    initPrivacyMode();
    renderTaskAliasCheatSheet();
    bindEvents();
    try {
      const st = await api("/api/auth/status");
      if (st.authenticated) {
        enterAppView();
      } else {
        enterLoginView("");
      }
    } catch (e) {
      enterLoginView(e.message);
    }
  }

  // 注册供基础工具层与视图层按需触发的延迟动作钩子
  Hub.actions = Object.assign(Hub.actions || {}, {
    enterLoginView,
    openRunLog,
    openCheckinRunLog,
  });

  document.addEventListener("DOMContentLoaded", boot);
})(window);
