/* 多平台自动签到总控台 · 平台元数据、常量字典与共享状态模块（零外部依赖） */
(function (global) {
  "use strict";

  const Hub = (global.CheckinHub = global.CheckinHub || {});

  const PAGE_META = {
    overview: ["总览仪表盘", "8 平台托管态势全景、北京时间调度轨道与最新执行流水"],
    accounts: ["账号与凭据", "8 平台物理隔离保险库、微信扫码与设备授权、多格式导入导出"],
    schedule: ["定时与策略", "可视化 24 小时跨平台定时编排、任务与运行策略调优"],
    network: ["网络与代理中心", "可复用代理线路池、8 平台与电报统一分流路由与实时接口探针"],
    logs: ["执行日志", "语法高亮脱敏日志终端、全平台历史筛选与运行中实时追踪"],
    system: ["推送与系统", "7 通道多端通知推送、6 大开源上游引擎矩阵与访问安全"],
  };

  const TAB_ORDER = ["overview", "accounts", "schedule", "network", "logs", "system"];

  const MAX_SCHEDULES = 48;

  const GENERIC_PLATFORM_IDS = ["raccoon", "qoder_cn", "qoder_global", "minimax", "trae", "doubaowork"];

  const ALL_PLATFORM_IDS = ["cn", "intl"].concat(GENERIC_PLATFORM_IDS);

  function isGenericPlatform(ed) {
    return GENERIC_PLATFORM_IDS.indexOf(String(ed || "")) !== -1;
  }

  const PLATFORM_UI_META = {
    cn: {
      name: "WorkBuddy 国内版",
      shortName: "WB 国内",
      domain: "workbuddy.cn",
      authLabel: "短信验证码登录添加",
      desc: "workbuddy.cn · 凭据仅落盘于服务器受限目录（权限 0600），日常列表全程脱敏展示。",
    },
    intl: {
      name: "WorkBuddy 国际版",
      shortName: "WB 国际",
      domain: "workbuddy.ai",
      authLabel: "网页一键授权登录",
      desc: "workbuddy.ai · 独立物理隔离存储（权限 0600），与国内版防串区，支持约 1 年长效刷新令牌。",
    },
    raccoon: {
      name: "商汤小浣熊",
      shortName: "小浣熊",
      domain: "xiaohuanxiong.com",
      authLabel: "微信扫码 / 网页登录",
      hasInteractiveAuth: true,
      supportsSingleRefresh: true,
      desc: "xiaohuanxiong.com · 微信扫码/桌面 auth.json 接入、约 30 天滚动续期、余额账单核对与 21 天打卡（滑块项合规提示前往官网手动领）。",
      importChips: ["桌面 auth.json", "Agent2API JSON", "备注|AT|RT|组织", "RACCOON_TOKENS", "完整备份 JSON"],
      importPlaceholder: "可直接拖拽或粘贴桌面 auth.json、Agent2API 批量 JSON、备注|access_token|refresh_token 或 RACCOON_TOKENS=...",
      exportSamples: {
        lines: "小浣熊主号|eyJ...访问令牌...|rt_...刷新令牌...",
        env: "RACCOON_TOKENS=小浣熊主号|eyJ...访问令牌...|rt_...刷新令牌...",
        json: '{\n  "platform": "raccoon",\n  "accounts": [{"remark": "主号", "credentials": {"access_token": "eyJ...", "refresh_token": "rt_..."}}]\n}',
        auth_json: '{\n  "access_token": "eyJ...",\n  "refresh_token": "rt_...",\n  "officeIdentity": "personal"\n}',
        agent2api: '{\n  "version": 2,\n  "accounts": [{"id": "raccoon-u01", "provider": "raccoon", "name": "小浣熊主号", "accessToken": "eyJ...", "refreshToken": "rt_..."}]\n}',
        magpie: '[\n  {"id": "rc_xxxx", "provider": "raccoon", "access_token": "eyJ...", "refresh_token": "rt_..."}\n]',
      },
    },
    qoder_cn: {
      name: "Qoder 国内版",
      shortName: "Qoder 国内",
      domain: "qoder.com.cn",
      authLabel: "网页一键设备授权",
      hasInteractiveAuth: true,
      supportsSingleRefresh: true,
      desc: "qoder.com.cn · 中国版隔离保险库，支持网页设备授权、每日 10:00 后额度领取、任务中心与自动续期。",
      importChips: ["备注|dt-AT|drt-RT", "Agent2API JSON", "Magpie JSON", "QODER_TOKENS", "完整备份 JSON"],
      importPlaceholder: "粘贴 备注|dt-xxxx|drt-xxxx、Agent2API / Magpie JSON、QODER_TOKENS=... 或 qoder_tokens.json",
      exportSamples: {
        lines: "国内主号|dt-xxxx...访问令牌|drt-xxxx...刷新令牌",
        env: "QODER_TOKENS=国内主号|dt-xxxx...|drt-xxxx...",
        json: '{\n  "platform": "qoder_cn",\n  "accounts": [{"remark": "国内主号", "credentials": {"access_token": "dt-...", "refresh_token": "drt-..."}}]\n}',
        agent2api: '{\n  "version": 2,\n  "accounts": [{"id": "qoder-u01", "provider": "qoder", "edition": "cn", "name": "国内主号", "accessToken": "dt-...", "refreshToken": "drt-..."}]\n}',
        magpie: '[\n  {"type": "oauth", "provider": "qoder-cn", "domain": "qoder.com.cn", "access": "dt-...", "refresh": "drt-...", "accountId": "国内主号"}\n]',
      },
    },
    qoder_global: {
      name: "Qoder 国际版",
      shortName: "Qoder 国际",
      domain: "qoder.com",
      authLabel: "网页一键设备授权",
      hasInteractiveAuth: true,
      supportsSingleRefresh: true,
      desc: "qoder.com · 国际版硬隔离保险库，支持网页设备授权、设备三件套配置与独立代理，严防与国内版串区。",
      importChips: ["备注|dt-AT|drt-RT|uid", "Agent2API JSON", "Magpie JSON", "QODER_GLOBAL_TOKENS", "完整备份 JSON"],
      importPlaceholder: "粘贴 备注|dt-xxxx|drt-xxxx|uid、Agent2API / Magpie JSON 或 QODER_GLOBAL_TOKENS=...",
      exportSamples: {
        lines: "国际主号|dt-xxxx...访问令牌|drt-xxxx...刷新令牌|uid_123",
        env: "QODER_GLOBAL_TOKENS=国际主号|dt-xxxx...|drt-xxxx...|uid_123",
        json: '{\n  "platform": "qoder_global",\n  "accounts": [{"remark": "国际主号", "credentials": {"access_token": "dt-...", "refresh_token": "drt-...", "uid": "uid_123"}}]\n}',
        agent2api: '{\n  "version": 2,\n  "accounts": [{"id": "qoder-intl-u01", "provider": "qoder-intl", "edition": "intl", "userId": "uid_123", "accessToken": "dt-...", "refreshToken": "drt-..."}]\n}',
        magpie: '[\n  {"type": "oauth", "provider": "qoder", "domain": "qoder.com", "access": "dt-...", "refresh": "drt-...", "uid": "uid_123", "accountId": "国际主号"}\n]',
      },
    },
    minimax: {
      name: "MiniMax 编程版",
      shortName: "MiniMax",
      domain: "agent.minimax.cn",
      authLabel: "网页设备授权登录",
      hasInteractiveAuth: true,
      supportsSingleRefresh: true,
      desc: "agent.minimax.cn / .io · 支持设备流授权或桌面 auth.json 导入，采用目录锁互斥轮换续期，每日 400/1000 积分。",
      importChips: ["桌面 auth.json", "Agent2API JSON", "Magpie JSON", "备注|mmoat_AT|RT|cn", "完整备份 JSON"],
      importPlaceholder: "上传或粘贴桌面 ~/.minimax/auth/.../auth.json、Agent2API / Magpie JSON 或 备注|mmoat_xxx|rt_xxx|cn",
      exportSamples: {
        json: '{\n  "platform": "minimax",\n  "accounts": [{"remark": "编程主号", "site": "cn", "credentials": {"access_token": "mmoat_...", "refresh_token": "rt_..."}}]\n}',
        auth_json: '{\n  "schemaVersion": 1,\n  "records": {"com.minimax.mcode.oauth.prod.cn\\u0000...": {"accessToken": "mmoat_...", "refreshToken": "rt_..."}}\n}',
        agent2api: '{\n  "version": 2,\n  "accounts": [\n    {"id": "minimax-code-u01", "provider": "minimax-code", "site": "cn", "name": "编程主号", "accessToken": "mmoat_...", "refreshToken": "rt_..."}\n  ]\n}',
        magpie: '[\n  {\n    "type": "oauth", "provider": "minimax-code", "site": "cn", "domain": "agent.minimax.cn",\n    "access": "mmoat_...", "refresh": "rt_...", "accountId": "编程主号"\n  }\n]',
        lines: "编程主号|mmoat_...访问令牌|rt_...刷新令牌|cn",
      },
    },
    trae: {
      name: "Trae 自动签到",
      shortName: "Trae",
      domain: "trae.cn",
      authLabel: "导入账号与设备密钥",
      hasInteractiveAuth: false,
      supportsSingleRefresh: false,
      desc: "trae.cn · 支持 TRAE_ACCOUNTS JSON 与 ECDSA 设备证明密钥导入、每轮临时设备号抗 9074 限流、只读积分与到期包监控。",
      importChips: ["TRAE_ACCOUNTS JSON", "Agent2API JSON", "Magpie JSON", "备注|RT|AT|uid", "完整备份 JSON"],
      importPlaceholder: '粘贴 TRAE_ACCOUNTS JSON、Agent2API / Magpie JSON 或 备注|RT|AT|uid',
      exportSamples: {
        trae_accounts: '[\n  {"name": "Trae主号", "refreshToken": "rt_...", "uid": "u_...", "deviceId": "1234567890123456"}\n]',
        env: 'TRAE_ACCOUNTS=[{"name":"Trae主号","refreshToken":"rt_..."}]',
        agent2api: '{\n  "version": 2,\n  "accounts": [{"id": "trae-u01", "provider": "trae", "edition": "cn", "name": "Trae主号", "accessToken": "eyJ...", "refreshToken": "rt_...", "deviceId": "1234567890123456"}]\n}',
        magpie: '[\n  {"type": "oauth", "provider": "trae-cn", "domain": "trae.cn", "access": "eyJ...", "refresh": "rt_...", "accountId": "Trae主号", "deviceId": "1234567890123456"}\n]',
        json: '{\n  "platform": "trae",\n  "accounts": [{"remark": "Trae主号", "credentials": {"refreshToken": "rt_..."}}]\n}',
      },
    },
    doubaowork: {
      name: "豆包工作",
      shortName: "豆包工作",
      domain: "doubao.com",
      authLabel: "导入会话 Cookie",
      hasInteractiveAuth: false,
      supportsSingleRefresh: false,
      desc: "doubao.com · 基于会话 Cookie 的纯接口每日奖励与探索任务巡检（严禁启用无头浏览器，保持零容器轻量架构）。",
      importChips: ["备注|sessionid=...", "Agent2API JSON", "DOUBAOWORK_COOKIES", "纯 Cookie 文本", "完整备份 JSON"],
      importPlaceholder: "粘贴 备注|sessionid=...; sessionid_ss=...、Agent2API 批量 JSON 或 DOUBAOWORK_COOKIES=...",
      exportSamples: {
        lines: "豆包主号|sessionid=***; sessionid_ss=***",
        env: 'DOUBAOWORK_COOKIES="豆包主号|sessionid=***; sessionid_ss=***"',
        agent2api: '{\n  "version": 2,\n  "accounts": [{"id": "doubaowork-db01", "provider": "doubaowork", "name": "豆包主号", "cookie": "sessionid=***; sessionid_ss=***"}]\n}',
        json: '{\n  "platform": "doubaowork",\n  "accounts": [{"remark": "豆包主号", "credentials": {"cookie": "sessionid=***"}}]\n}',
      },
    },
  };

  const EDITION_LABEL = {
    cn: "WB 国内",
    intl: "WB 国际",
    raccoon: "小浣熊",
    qoder_cn: "Qoder 国内",
    qoder_global: "Qoder 国际",
    minimax: "MiniMax",
    trae: "Trae",
    doubaowork: "豆包工作",
  };

  const MODE_LABEL = {
    full: "全流程签到",
    query: "仅查询资产",
    refresh: "刷新令牌",
    sign_retry: "补签重试",
    report_only: "仅活跃上报",
  };

  const EDITION_MODE_OPTIONS = {
    cn: [
      ["full", "全流程签到"],
      ["query", "仅查询资产"],
      ["refresh", "刷新全部令牌"],
      ["sign_retry", "仅补签重试"],
    ],
    intl: [
      ["full", "活跃与签到"],
      ["query", "仅查询资产"],
      ["refresh", "刷新全部令牌"],
      ["report_only", "仅活跃上报"],
    ],
    raccoon: [
      ["full", "每日签到与任务"],
      ["query", "仅查余额与账单"],
    ],
    qoder_cn: [
      ["full", "每日额度领取"],
      ["refresh", "仅续期令牌"],
    ],
    qoder_global: [
      ["full", "每日额度领取"],
      ["refresh", "仅续期令牌"],
    ],
    minimax: [
      ["full", "自动每日签到"],
      ["query", "仅查签到与积分"],
    ],
    trae: [
      ["full", "抗限流每日签到"],
      ["query", "只读积分与到期监控"],
    ],
    doubaowork: [
      ["full", "纯接口每日签到"],
      ["query", "仅查活动与任务"],
    ],
  };

  const TRIGGER_LABEL = {
    manual: "手动触发",
    schedule: "定时触发",
    auto_retry: "故障自动补签",
  };

  const STATUS_META = {
    success: ["全部成功", "badge-ok"],
    partial: ["部分失败", "badge-warn"],
    failed: ["执行失败", "badge-danger"],
    running: ["运行中", "badge-info"],
    cancelled: ["已中止", "badge-muted"],
  };

  const HEALTH_BADGE = {
    healthy: "badge-ok",
    expiring: "badge-warn",
    expired: "badge-danger",
    paused: "badge-muted",
  };

  const WEEKDAY_CN = ["周日", "周一", "周二", "周三", "周四", "周五", "周六"];

  // 纯矢量线性与双色调几何图标库（严禁使用表情符号充当界面图标）
  const UI_ICONS = {
    eyeOpen: '<svg class="ico ico-eye-open" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/></svg>',
    eyeOff: '<svg class="ico ico-eye-off" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9.88 9.88a3 3 0 1 0 4.24 4.24"/><path d="M10.73 5.08A10.43 10.43 0 0 1 12 5c6.5 0 10 7 10 7a13.16 13.16 0 0 1-1.67 2.68"/><path d="M6.61 6.61A13.53 13.53 0 0 0 2 12s3.5 7 10 7a9.74 9.74 0 0 0 5.39-1.61"/><line x1="2" y1="2" x2="22" y2="22"/></svg>',
    sendMini: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/></svg>',
    checkCircle: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>',
    xCircle: '<svg class="ico" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>',
    checkMini: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>',
    xMini: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>',
    tag: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20.59 13.41 13.42 20.58a2 2 0 0 1-2.83 0L2 12V2h10l8.59 8.59a2 2 0 0 1 0 2.82Z"/><line x1="7" y1="7" x2="7.01" y2="7"/></svg>',
    sparkle: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>',
    key: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>',
    shield: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10Z"/><path d="m9 12 2 2 4-4"/></svg>',
    clock: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>',
    hourglass: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 22h14"/><path d="M5 2h14"/><path d="M17 22v-4.172a2 2 0 0 0-.586-1.414L12 12l-4.414 4.414A2 2 0 0 0 7 17.828V22"/><path d="M7 2v4.172a2 2 0 0 0 .586 1.414L12 12l4.414-4.414A2 2 0 0 0 17 6.172V2"/></svg>',
    pulse: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12"/></svg>',
    globe: '<svg class="ico-mini" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.85" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10Z"/></svg>',
    chevronDown: '<svg class="notify-sub-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="6 9 12 15 18 9"/></svg>',
    chTelegram: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21.5 3.5 2.7 10.8c-.8.3-.8 1.4.1 1.7l4.7 1.5 1.8 5.4c.3.8 1.3 1 1.9.4l2.7-2.6 4.8 3.5c.7.5 1.7.1 1.9-.8L22.8 4.8c.2-.9-.5-1.6-1.3-1.3Z"/><path d="m7.5 14 10.5-7.2"/></svg>',
    chWecom: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 9a2 2 0 0 1-2 2H6l-4 4V4c0-1.1.9-2 2-2h8a2 2 0 0 1 2 2v5Z"/><path d="M18 9h2a2 2 0 0 1 2 2v11l-4-4h-6a2 2 0 0 1-2-2v-1"/></svg>',
    chDingtalk: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>',
    chPushplus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="4" width="20" height="16" rx="2.5"/><path d="m22 7-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7"/></svg>',
    chWxpusher: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="3" width="16" height="18" rx="2.5"/><path d="M8 8h8M8 12h8M8 16h5"/></svg>',
    chBark: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9"/><path d="M10.3 21a1.94 1.94 0 0 0 3.4 0"/></svg>',
    chServerchan: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2" y="3" width="20" height="7" rx="2"/><rect x="2" y="14" width="20" height="7" rx="2"/><line x1="6" y1="6.5" x2="6.01" y2="6.5"/><line x1="6" y1="17.5" x2="6.01" y2="17.5"/></svg>',
  };

  // 分组式 7 大推送渠道结构化定义（与后端 storage.py / runner.py 契约严格锁定）
  const NOTIFY_CHANNEL_DEFS = [
    {
      key: "telegram",
      title: "Telegram 机器人（电报通知）",
      recommendTag: "面板原生直推",
      desc: "签到异常告警与每日积分连签战报直推私聊、群组超级话题或频道",
      icon: "chTelegram",
      tone: "tone-sky",
      featured: true,
      requiredKeys: ["telegram_bot_token", "telegram_chat_id"],
      allKeys: ["telegram_bot_token", "telegram_chat_id", "telegram_api_base", "telegram_proxy"],
      mainFields: [
        {
          key: "telegram_bot_token",
          label: "机器人令牌（Bot Token）",
          reqText: "必填",
          secret: true,
          toggleable: true,
          placeholder: "粘贴 @BotFather 签发的机器人令牌，如 123456:AAH...",
        },
        {
          key: "telegram_chat_id",
          label: "接收会话编号（Chat ID）",
          reqText: "必填",
          secret: false,
          toggleable: true,
          placeholder: "私聊数字 ID、-100 群组 ID 或 @频道，多个用逗号分隔",
        },
      ],
      subFields: [
        {
          key: "telegram_api_base",
          label: "自定义接口反代地址",
          reqText: "可选",
          secret: false,
          toggleable: false,
          placeholder: "如 https://tg-api.你的域名.com（免代理直连）",
        },
        {
          key: "telegram_proxy",
          label: "HTTP / SOCKS5 代理地址",
          reqText: "可选",
          secret: true,
          toggleable: true,
          placeholder: "如 http://127.0.0.1:7890 或 socks5h://127.0.0.1:1080",
        },
      ],
    },
    {
      key: "wecom",
      title: "企业微信群机器人",
      desc: "通过企微内部群 Webhook 实时推送签到状态与故障告警",
      icon: "chWecom",
      tone: "tone-sky",
      requiredKeys: ["wecom_webhook"],
      fields: [
        {
          key: "wecom_webhook",
          label: "企业微信机器人回调地址",
          reqText: "必填",
          secret: true,
          toggleable: true,
          placeholder: "填写企微群机器人完整 Webhook 回调地址",
        },
      ],
    },
    {
      key: "dingtalk",
      title: "钉钉群机器人",
      desc: "钉钉群自定义机器人回调通知，支持可选 SEC 加签安全校验",
      icon: "chDingtalk",
      tone: "tone-sky",
      requiredKeys: ["dingtalk_webhook"],
      fields: [
        {
          key: "dingtalk_webhook",
          label: "钉钉机器人回调地址",
          reqText: "必填",
          secret: true,
          toggleable: true,
          placeholder: "填写钉钉机器人 Webhook 回调地址",
        },
        {
          key: "dingtalk_secret",
          label: "钉钉机器人加签密钥",
          reqText: "可选",
          secret: true,
          toggleable: true,
          placeholder: "开启加签安全设置时填写（SEC...）",
        },
      ],
    },
    {
      key: "pushplus",
      title: "微信 PushPlus",
      desc: "免建群一对一或一对多微信公众号消息直达推送",
      icon: "chPushplus",
      tone: "tone-emerald",
      requiredKeys: ["pushplus_token"],
      fields: [
        {
          key: "pushplus_token",
          label: "PushPlus 推送令牌",
          reqText: "必填",
          secret: true,
          toggleable: true,
          placeholder: "粘贴 PushPlus 个人或群组推送令牌",
        },
      ],
    },
    {
      key: "wxpusher",
      title: "微信 WxPusher",
      desc: "应用级微信服务号实时消息投递，支持逗号分隔多接收者",
      icon: "chWxpusher",
      tone: "tone-emerald",
      requiredKeys: ["wxpusher_app_token", "wxpusher_uid"],
      fields: [
        {
          key: "wxpusher_app_token",
          label: "应用令牌（AppToken）",
          reqText: "必填",
          secret: true,
          toggleable: true,
          placeholder: "填写 AT_ 开头的应用令牌",
        },
        {
          key: "wxpusher_uid",
          label: "接收者编号（UID）",
          reqText: "必填",
          secret: false,
          toggleable: true,
          placeholder: "UID_...，多个编号可用逗号分隔",
        },
      ],
    },
    {
      key: "bark",
      title: "苹果端 Bark",
      desc: "iOS / macOS 设备系统级原生即时通知推送",
      icon: "chBark",
      tone: "tone-amber",
      requiredKeys: ["bark_url"],
      fields: [
        {
          key: "bark_url",
          label: "Bark 推送地址",
          reqText: "必填",
          secret: true,
          toggleable: true,
          placeholder: "例如：https://api.day.app/你的密钥",
        },
      ],
    },
    {
      key: "serverchan",
      title: "Server 酱",
      desc: "Turbo 版微信服务号与多通道轻量告警转发服务",
      icon: "chServerchan",
      tone: "tone-emerald",
      requiredKeys: ["serverchan_sendkey"],
      fields: [
        {
          key: "serverchan_sendkey",
          label: "SendKey 发送密钥",
          reqText: "必填",
          secret: true,
          toggleable: true,
          placeholder: "填写 SCT 开头的发送密钥",
        },
      ],
    },
  ];

  // 与后端默认三档对齐的推荐调度方案（北京时间）
  const RECOMMENDED_SCHEDULES = [
    { id: "sch-morning", name: "早间签到", time: "07:00", mode: "full", enabled: true },
    { id: "sch-noon", name: "午间补漏", time: "12:00", mode: "full", enabled: true },
    { id: "sch-night", name: "夜猫子窗口", time: "23:30", mode: "full", enabled: true },
  ];

  // 上游国内版引擎真实支持的常用子任务别名速查清单
  const TASK_ALIAS_DEFS = [
    ["checkin", "每日签到与连签奖励"],
    ["travel", "成长伙伴旅行领奖与出发"],
    ["chat_5", "AI 对话 5 次活跃任务"],
    ["lottery", "成长中心幸运抽奖"],
    ["redeem", "连续登录积分兑换"],
    ["gift", "活动礼包补偿领取"],
    ["makeup", "断签日历自动补签"],
    ["badges", "成长徽章检查与领取"],
    ["blindbox", "旅行盲盒开启"],
    ["buddy_info", "伙伴信息同步检查"],
    ["desktop", "桌面端成长指纹任务"],
    ["campaign", "小程序活动任务（星巴克/记者节等）"],
  ];

  const HEALTH_PRIORITY = {
    expired: 0,
    expiring: 1,
    healthy: 2,
    paused: 3,
  };

  // 全格式凭证导出配置（与后端 CREDENTIAL_EXPORT_FORMATS 严格一致）
  const EXPORT_FORMAT_DEFS = [
    {
      id: "lines",
      name: "标准冒号行",
      ext: ".txt",
      desc: "手机号:AT:RT，上游脚本与面板通用",
      defaultRemark: false,
      allowRemark: true,
    },
    {
      id: "env",
      name: "环境变量单行",
      ext: ".env",
      desc: "单行 @ 拼接，适配上游环境变量",
      defaultRemark: false,
      allowRemark: false,
    },
    {
      id: "json",
      name: "完整备份 JSON",
      ext: ".json",
      desc: "跨机无损迁移首选，含备注与启停状态",
      defaultRemark: true,
      allowRemark: true,
    },
    {
      id: "agent2api",
      name: "Agent2API 批量",
      ext: ".json",
      desc: "直导 Agent2API 网关（含 id/uid/驼峰令牌）",
      defaultRemark: true,
      allowRemark: true,
    },
    {
      id: "magpie",
      name: "Magpie 专用",
      ext: ".json",
      desc: "直导 Magpie 国内版（workbuddy · 防串区）",
      defaultRemark: true,
      allowRemark: true,
    },
    {
      id: "vault",
      name: "上游引擎字典",
      ext: ".json",
      desc: "兼容 wb_refresh_tokens.json 字典结构",
      defaultRemark: true,
      allowRemark: true,
    },
    {
      id: "csv",
      name: "Excel 表格 CSV",
      ext: ".csv",
      desc: "带 UTF-8 签名，Excel 打开中文不乱码",
      defaultRemark: true,
      allowRemark: true,
    },
    {
      id: "tsv",
      name: "制表符 TSV",
      ext: ".tsv",
      desc: "Tab 分列，适合直接粘贴到在线表格",
      defaultRemark: true,
      allowRemark: true,
    },
    {
      id: "dash4",
      name: "四横杠分隔",
      ext: ".txt",
      desc: "手机号----AT----RT----备注 通用格式",
      defaultRemark: true,
      allowRemark: true,
    },
    {
      id: "pipe",
      name: "竖线分隔",
      ext: ".txt",
      desc: "手机号|AT|RT|备注 简洁脚本格式",
      defaultRemark: true,
      allowRemark: true,
    },
    {
      id: "yaml",
      name: "结构化 YAML",
      ext: ".yaml",
      desc: "易读易审阅的清单配置，保留备注状态",
      defaultRemark: true,
      allowRemark: true,
    },
  ];

  // 国际版导出格式定义（与后端 storage.INTL_EXPORT_FORMATS 严格对齐）
  const INTL_EXPORT_FORMAT_DEFS = [
    {
      id: "intl_lines",
      name: "国际版竖线行",
      ext: ".txt",
      desc: "备注|AT|uid|RT，上游国际版原生推荐格式",
    },
    {
      id: "intl_env",
      name: "国际版环境变量",
      ext: ".env",
      desc: "WORKBUDDY_INTL_TOKENS=& 拼接，直填青龙",
    },
    {
      id: "json",
      name: "完整备份 JSON",
      ext: ".json",
      desc: "含昵称、备注与启停状态，跨机迁移首选",
    },
    {
      id: "agent2api",
      name: "Agent2API 国际版",
      ext: ".json",
      desc: "直导 Agent2API 国际版组（workbuddy-intl）",
    },
    {
      id: "magpie",
      name: "Magpie 国际版专用",
      ext: ".json",
      desc: "直导 Magpie 国际版（workbuddy-ai · 防串区）",
    },
    {
      id: "intl_vault",
      name: "上游国际版字典",
      ext: ".json",
      desc: "兼容 wb_intl_tokens.json 令牌池结构",
    },
    {
      id: "csv",
      name: "表格 CSV",
      ext: ".csv",
      desc: "带 UTF-8 签名，Excel / WPS 打开不乱码",
    },
    {
      id: "yaml",
      name: "结构化 YAML",
      ext: ".yaml",
      desc: "易读易审阅的国际版账号清单",
    },
  ];

  const MAX_IMPORT_FILE_BYTES = Math.floor(1.8 * 1024 * 1024);

  const state = {
    tab: "overview",
    overview: null,
    config: null,
    privacyMode: false,
    network: null,
    networkRouteFilter: "all",
    networkProfileProbes: {},
    networkTargetProbes: {},
    networkHostProbe: null,
    editingNetworkProfileId: "",
    netProfSource: "manual",
    cnLoginMode: "oauth",
    cnOauthState: "",
    cnOauthUrl: "",
    cnOauthTimer: null,
    cnOauthTickTimer: null,
    cnOauthDeadline: 0,
    cnOauthPolling: false,
    runs: [],
    cmdEdition: "cn",
    overviewEdition: "cn",
    accountEdition: "cn",
    runsEdition: "all",
    selectedRunId: null,
    selectedRunWasRunning: false,
    liveOffset: 0,
    liveLines: [],
    liveStickBottom: true,
    livePolling: false,
    liveReqSeq: 0,
    overviewReqSeq: 0,
    runsReqSeq: 0,
    startingRun: false,
    startingRunKeys: new Set(),
    activeRun: null,
    activeRuns: [],
    bannerHighlightTimer: null,
    logFilter: "all",
    logSearch: "",
    logSearchDebounce: null,
    overviewAccountFilter: "all",
    accountFilter: "all",
    accountSearch: "",
    accountSort: "priority",
    selectedAccountIds: new Set(),
    selectedIntlIds: new Set(),
    selectedPlatformIds: {},
    platformAccounts: {},
    platformOptions: {},
    platformOptionsDirty: false,
    platformOptionsDirtyPid: "",
    platformOptionsRenderedPid: "",
    platformExportFormats: {},
    exportPlatformFormat: {},
    platAuthPlatform: "",
    platAuthMode: "qr",
    platAuthId: "",
    platAuthUrl: "",
    platAuthTimer: null,
    platAuthTickTimer: null,
    platAuthDeadline: 0,
    platAuthPolling: false,
    batchBusy: false,
    importFilename: "",
    exportScope: "all",
    exportFormat: "lines",
    exportIntlFormat: "intl_lines",
    trendItems: [],
    liveTimer: null,
    liveHeartbeatTimer: null,
    liveHeartbeat: null,
    overviewTimer: null,
    clockTimer: null,
    smsCountdown: 0,
    smsTimer: null,
    intlOauthState: "",
    intlOauthUrl: "",
    intlOauthTimer: null,
    intlOauthTickTimer: null,
    intlOauthDeadline: 0,
    intlOauthPolling: false,
    lastTimelineMinute: -1,
    activeModalId: null,
    modalBusy: false,
    modalTriggerEl: null,
    confirmCallback: null,
    remarkTargetId: null,
    remarkTargetEdition: "cn",
    notifyBusy: false,
    versionCheck: null,
    versionChecking: false,
    versionPollTimer: null,
    versionPollTries: 0,
    panelUpgrade: null,
    panelUpgradePollTimer: null,
    panelUpgradeReconnects: 0,
    panelUpgradeLogOpen: false,
    panelUpgradeReloadTimer: null,
    smsReloginAccountId: "",
    intlReloginAccountId: "",
  };

  const NET_REGION_LABELS = {
    cn: "中国大陆",
    global: "海外节点",
    custom: "自定义",
  };

  Hub.config = {
    PAGE_META, TAB_ORDER, MAX_SCHEDULES, GENERIC_PLATFORM_IDS, ALL_PLATFORM_IDS, isGenericPlatform,
    PLATFORM_UI_META, EDITION_LABEL, MODE_LABEL, EDITION_MODE_OPTIONS, TRIGGER_LABEL, STATUS_META,
    HEALTH_BADGE, WEEKDAY_CN, UI_ICONS, NOTIFY_CHANNEL_DEFS, RECOMMENDED_SCHEDULES, TASK_ALIAS_DEFS,
    HEALTH_PRIORITY, EXPORT_FORMAT_DEFS, INTL_EXPORT_FORMAT_DEFS, MAX_IMPORT_FILE_BYTES, NET_REGION_LABELS,
  };
  Hub.state = state;
  Hub.actions = Hub.actions || {};
})(window);
