/* WorkBuddy 自动签到管理面板 · 精密交互与视觉增强脚本（零外部依赖） */
(function () {
  "use strict";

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

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function showToast(msg, isError) {
    const root = $("toast-root");
    if (!root) return;
    const node = document.createElement("div");
    node.className = "toast " + (isError ? "err" : "ok");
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
    setTimeout(() => {
      if (node.parentNode) node.parentNode.removeChild(node);
    }, 3000);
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
    if (!raw || raw.indexOf("全部") !== -1 || raw === "单账号") return raw;
    return "指定账号（已隐藏）";
  }

  function maskPrivacyAccountSlot(idx, fallbackLabel) {
    if (!state.privacyMode) return String(fallbackLabel || "");
    return "隐私账号 #" + String(Number(idx) + 1);
  }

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
      enterLoginView("登录态已过期，请重新输入管理员密码");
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
      enterLoginView("登录态已过期，请重新输入管理员密码");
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

  function stopLiveTimer() {
    if (state.liveTimer) {
      clearInterval(state.liveTimer);
      state.liveTimer = null;
    }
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
      if ($("ov-cnt-" + pid)) $("ov-cnt-" + pid).textContent = String(list.length);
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
    if (state.overviewTimer) { clearInterval(state.overviewTimer); state.overviewTimer = null; }
    if (state.clockTimer) { clearInterval(state.clockTimer); state.clockTimer = null; }
    if (state.logSearchDebounce) { clearTimeout(state.logSearchDebounce); state.logSearchDebounce = null; }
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
    // 在账号页勾选批量操作、执行批量请求或搜索输入时跳过静默刷新，避免重建列表打断交互
    if (state.tab === "accounts") {
      const selSet = getSelectedSetForEdition(state.accountEdition);
      if (selSet.size > 0 || state.batchBusy) return true;
      const activeEl = document.activeElement;
      if (activeEl === $("account-search-input") || activeEl === $("account-sort-select")) return true;
    }
    return false;
  }

  function startOverviewPolling() {
    if (state.overviewTimer) clearInterval(state.overviewTimer);
    state.overviewTimer = setInterval(() => {
      if (shouldPauseBackgroundOverviewPoll()) return;
      if (state.tab === "overview" || state.tab === "accounts") {
        loadOverview(true).catch(() => {});
      }
    }, 8000);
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

  function formatDiskUsage(kb) {
    const n = Number(kb);
    if (!Number.isFinite(n) || n <= 0) return "";
    if (n >= 1024) return "存储 " + (n / 1024).toFixed(1) + " 兆";
    return "存储 " + Math.round(n) + " 千字节";
  }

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
          ? "国际版单实例互斥执行，每日活跃上报、积分查询与长效令牌自动写回国际版保险库。"
          : "单实例互斥执行，轮换后的刷新令牌自动原子写回本地保险库。";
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
    if (descEl) descEl.textContent = meta.desc || "隔离保险库单实例运行，自动解析日志与回写续期令牌。";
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

  function renderPlatformOptionsDrawer(pid, opts) {
    const drawer = $("platform-options-card");
    const fieldsEl = $("platform-options-fields");
    const titleEl = $("platform-options-title");
    const badgeEl = $("platform-options-badge");
    if (!drawer || !fieldsEl) return;
    if (!isGenericPlatform(pid)) {
      drawer.classList.add("hidden");
      return;
    }
    drawer.classList.remove("hidden");
    const meta = PLATFORM_UI_META[pid] || {};
    const o = opts || {};
    if (titleEl) titleEl.textContent = (meta.name || pid) + " · 运行与代理配置";
    const configuredFlags = [];
    if (o.proxy_configured) configuredFlags.push("已配代理");
    if (o.device_key_pem_configured) configuredFlags.push("已配设备密钥");
    if (o.machine_token_configured) configuredFlags.push("已配风控身份");
    if (badgeEl) badgeEl.textContent = configuredFlags.length ? configuredFlags.join(" · ") : "默认配置";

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

    renderPlatformOptionsDrawer(ed, state.platformOptions[ed] || {});
    const list = getEditionAccounts(ed);
    updateAccountFilterPills(list);
    renderAccountsManage(list, ed);
    if (isGen) {
      loadGenericPlatformAccounts(ed, true);
    }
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
      if (cnt > 0) activePlatforms += 1;
      totalAccs += cnt;
      let statusHtml = '<span class="plat-chip-status">待添加</span>';
      if (exp > 0) {
        statusHtml = '<span class="plat-chip-status is-danger">失效 ' + exp + "</span>";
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
    if ($("ov-cnt-cn")) $("ov-cnt-cn").textContent = String(cnAccounts.length);
    if ($("ov-cnt-intl")) $("ov-cnt-intl").textContent = String(intlAccounts.length);
    if ($("acc-tab-cnt-cn")) $("acc-tab-cnt-cn").textContent = String(cnAccounts.length);
    if ($("acc-tab-cnt-intl")) $("acc-tab-cnt-intl").textContent = String(intlAccounts.length);

    if (Array.isArray(data.platforms)) {
      data.platforms.forEach((p) => {
        if (!isGenericPlatform(p.id)) return;
        const cnt = (p.stats && p.stats.total_accounts) || 0;
        if ($("ov-cnt-" + p.id)) $("ov-cnt-" + p.id).textContent = String(cnt);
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

  function renderTopActiveBanner(active) {
    const banner = $("active-run-banner");
    if (active && active.running) {
      banner.classList.remove("hidden");
      const edTag = active.edition && active.edition !== "cn"
        ? ((EDITION_LABEL[active.edition] || active.edition) + " · ")
        : "";
      $("active-run-text").textContent =
        "任务 #" + active.run_id + "（" + edTag + (MODE_LABEL[active.mode] || active.mode) + "）运行中";
      $("btn-banner-log").onclick = () => openRunLog(active.run_id, false);
    } else {
      banner.classList.add("hidden");
      $("btn-banner-log").onclick = null;
    }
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
    const dot = $("sidebar-next-badge");
    if (!sch.enabled) {
      $("sidebar-next-run").textContent = "已暂停调度";
      if (dot) dot.className = "dot-status dot-muted";
    } else if (sch.next_run) {
      const edKey = sch.next_run.edition || "cn";
      const edPre = edKey !== "cn" ? ("[" + (EDITION_LABEL[edKey] || edKey) + "] ") : "";
      $("sidebar-next-run").textContent = edPre + sch.next_run.time + " · " + formatCountdown(sch.next_run.in_seconds);
      if (dot) dot.className = "dot-status dot-ok";
    } else {
      $("sidebar-next-run").textContent = "未启用任何节点";
      if (dot) dot.className = "dot-status dot-muted";
    }
  }

  // ---------------- 左下角版本信息与双源上游自动检查 ----------------

  function formatShortTimeHm(raw) {
    const text = String(raw || "").trim();
    if (!text) return "";
    const m = text.match(/(\d{2}:\d{2})(?::\d{2})?/);
    return m ? m[1] : text.slice(0, 16);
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
    if (!sch.enabled) {
      $("stat-next-time").textContent = "已暂停";
      $("stat-next-sub").textContent = "可在「定时与策略」中开启";
    } else if (sch.next_run) {
      const edKey = sch.next_run.edition || "cn";
      const edTag = edKey !== "cn" ? ("[" + (EDITION_LABEL[edKey] || edKey) + "] ") : "";
      $("stat-next-time").textContent = sch.next_run.time;
      $("stat-next-sub").textContent = edTag + sch.next_run.name + " · " + formatCountdown(sch.next_run.in_seconds);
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
    const filter = state.overviewAccountFilter || "all";
    const filtered = accounts.filter((a) => {
      if (filter === "attention") return a.health === "expired" || a.health === "expiring" || a.needs_manual_action;
      if (filter === "healthy") return a.health === "healthy";
      if (filter === "paused") return a.health === "paused";
      return true;
    });
    if (!filtered.length) {
      grid.innerHTML =
        '<div class="empty-box" style="grid-column:1/-1">' +
        "  <div>当前「" + escapeHtml(meta.name || pid) + "」暂无" + (accounts.length ? "匹配筛选条件的" : "托管") + "账号。</div>" +
        '  <div class="btn-group"><button type="button" class="btn btn-xs btn-primary" data-strip-goto-accounts="' + escapeHtml(pid) + '">前往该平台添加账号</button></div>' +
        "</div>";
      return;
    }
    const modes = EDITION_MODE_OPTIONS[pid] || [["full", "立即签到"]];
    const secondMode = modes[1] || null;
    grid.innerHTML = filtered.map((acc, idx) => {
      const hCls = HEALTH_BADGE[acc.health] || "badge-ok";
      const shownName = maskPrivacyAccountSlot(idx, acc.display_name || acc.id);
      const shownCredSub = isPrivacyOn() ? (meta.domain || "隐私模式已隐藏") : (acc.cred_summary || meta.domain || "");
      const creditsHtml = acc.last_credits != null
        ? ('<strong>' + escapeHtml(formatNumber(acc.last_credits)) + '</strong><span class="credit-unit">积分/额度</span>')
        : '<span class="muted">等待首次同步</span>';
      const manualHtml = acc.needs_manual_action && acc.manual_action_url
        ? ('<div class="raccoon-manual-notice"><span>今日每日积分未自动到账（可能需完成官网人机滑块）</span>' +
           '<a class="btn btn-xs btn-primary" href="' + escapeHtml(acc.manual_action_url) + '" target="_blank" rel="noopener noreferrer">前往官网领取</a></div>')
        : "";
      const badges = (acc.meta_badges || []).map((b) => '<span class="plat-meta-pill">' + escapeHtml(b) + "</span>").join("");
      return (
        '<article class="account-card' + (acc.health === "expired" ? " is-danger" : (acc.health === "expiring" ? " is-warn" : "")) + '">' +
        '  <div class="account-card-top">' +
        '    <div class="account-id-block">' +
        '      <div class="phone-avatar"><span class="plat-dot is-' + escapeHtml(pid) + '"></span></div>' +
        '      <div class="account-id-copy">' +
        '        <div class="account-phone-row"><strong class="account-phone' + (isPrivacyOn() ? " privacy-masked" : "") + '">' + escapeHtml(shownName) + "</strong>" +
        '          <span class="badge ' + hCls + '">' + escapeHtml(acc.health_label) + "</span></div>" +
        '        <div class="account-remark muted" title="' + escapeHtml(shownCredSub) + '">' + escapeHtml(shownCredSub) + "</div>" +
        "      </div>" +
        "    </div>" +
        "  </div>" +
        '  <div class="credit-hero-box"><div class="credit-num">' + creditsHtml + "</div>" +
        (acc.last_streak ? ('<span class="level-chip">' + escapeHtml(acc.last_streak) + "</span>") : "") +
        "  </div>" +
        (acc.last_expiry_text ? ('<div class="plat-meta-badges"><span class="plat-meta-pill">' + escapeHtml(acc.last_expiry_text) + "</span></div>") : "") +
        (badges ? ('<div class="plat-meta-badges">' + badges + "</div>") : "") +
        manualHtml +
        '  <div class="account-last-msg muted">' + escapeHtml(acc.last_run_message || "尚无执行记录") + "</div>" +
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

    if (!accounts.length) {
      grid.innerHTML = isIntl
        ? '<div class="empty-box"><div>还没有托管任何国际版账号，点击右上角「网页授权 / 添加国际版」即可一键接入（刷新令牌约 1 年长效）。</div></div>'
        : '<div class="empty-box"><div>还没有托管任何国内版账号，点击右上角「短信登录 / 添加账号」即可通过短信验证码一键接入。</div></div>';
      return;
    }

    const filter = state.overviewAccountFilter || "all";
    const filtered = accounts.filter((acc) => {
      if (filter === "all") return true;
      if (filter === "attention") return acc.health === "expired" || acc.health === "expiring";
      return acc.health === filter;
    });

    if (!filtered.length) {
      grid.innerHTML =
        '<div class="empty-box">' +
        "  <div>当前筛选条件下没有匹配的账号卡片。</div>" +
        '  <button type="button" class="btn btn-xs btn-secondary" data-reset-ov-filter="1">显示全部账号</button>' +
        "</div>";
      return;
    }

    grid.innerHTML = filtered
      .map((acc, idx) => {
        const sm = acc.last_summary || {};
        const badgeCls = HEALTH_BADGE[acc.health] || "badge-muted";
        const hasNum = sm.credits_num != null && Number.isFinite(Number(sm.credits_num));
        const creditsHtml = hasNum
          ? '<span class="credit-val">' + escapeHtml(formatNumber(sm.credits_num)) + '</span><span class="credit-unit">积分</span>'
          : '<span class="credit-val muted" style="font-size:16px">' + escapeHtml(sm.credits_text || "等待首次同步") + "</span>";
        const cardStateCls =
          (acc.health === "expired" ? " is-expired" : (acc.health === "expiring" ? " is-expiring" : "")) +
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
            '    <span class="badge ' + badgeCls + '"><span class="badge-dot"></span>' + escapeHtml(acc.health_label) + "</span>" +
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
            '  <div class="account-card-foot">' +
            '    <span class="account-meta-line">' + escapeHtml(acc.last_message || "尚未执行") + "</span>" +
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
          '    <span class="badge ' + badgeCls + '"><span class="badge-dot"></span>' + escapeHtml(acc.health_label) + "</span>" +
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
          '  <div class="account-card-foot">' +
          '    <span class="account-meta-line">' + escapeHtml(acc.last_message || "尚未执行") + "</span>" +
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
    return vals.length ? Math.min.apply(null, vals) : 9999;
  }

  function sortAccounts(list, mode) {
    const arr = list.slice();
    if (mode === "credit_expiry_asc") {
      arr.sort((a, b) => {
        const ea = getCreditExpiryDetail(a && a.last_summary);
        const eb = getCreditExpiryDetail(b && b.last_summary);
        const da = ea.has_data && ea.nearest_days_left != null ? Number(ea.nearest_days_left) : 99999;
        const db = eb.has_data && eb.nearest_days_left != null ? Number(eb.nearest_days_left) : 99999;
        if (da !== db) return da - db;
        const sa = Number(ea.soon_points || ea.nearest_points || 0);
        const sb = Number(eb.soon_points || eb.nearest_points || 0);
        if (sb !== sa) return sb - sa;
        return String(a.masked_phone || "").localeCompare(String(b.masked_phone || ""));
      });
      return arr;
    }
    if (mode === "credits_desc") {
      arr.sort((a, b) => {
        const ca = a.last_summary && a.last_summary.credits_num != null && Number.isFinite(Number(a.last_summary.credits_num))
          ? Number(a.last_summary.credits_num) : -1;
        const cb = b.last_summary && b.last_summary.credits_num != null && Number.isFinite(Number(b.last_summary.credits_num))
          ? Number(b.last_summary.credits_num) : -1;
        if (cb !== ca) return cb - ca;
        return String(a.masked_phone || "").localeCompare(String(b.masked_phone || ""));
      });
      return arr;
    }
    if (mode === "expiry_asc") {
      arr.sort((a, b) => {
        const da = getAccountMinDaysLeft(a);
        const db = getAccountMinDaysLeft(b);
        if (da !== db) return da - db;
        return String(a.masked_phone || "").localeCompare(String(b.masked_phone || ""));
      });
      return arr;
    }
    // 默认智能排序：凭据失效与即将到期置顶，其次按到期升序
    arr.sort((a, b) => {
      const pa = Object.prototype.hasOwnProperty.call(HEALTH_PRIORITY, a.health) ? HEALTH_PRIORITY[a.health] : 9;
      const pb = Object.prototype.hasOwnProperty.call(HEALTH_PRIORITY, b.health) ? HEALTH_PRIORITY[b.health] : 9;
      if (pa !== pb) return pa - pb;
      const da = getAccountMinDaysLeft(a);
      const db = getAccountMinDaysLeft(b);
      if (da !== db) return da - db;
      return String(a.masked_phone || "").localeCompare(String(b.masked_phone || ""));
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
    const lines = [
      acc.edition === "intl" ? "WorkBuddy 国际版账号脱敏摘要" : "WorkBuddy 账号脱敏摘要",
      "账号：" + (acc.edition === "intl" ? ((acc.display_name || acc.masked_uid) + "（" + acc.masked_uid + "）") : ((acc.masked_phone || "未知") + (acc.remark ? "（" + acc.remark + "）" : ""))),
      "状态：" + (acc.health_label || "未知") + "（" + (acc.enabled ? "已启用" : "已暂停") + "）",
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
    const list = $("import-preview-list");
    const errBox = $("import-preview-errors");
    if (box) box.classList.add("hidden");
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
    if (fmtEl) fmtEl.textContent = "已识别：" + (data.detected_format || "自动识别");
    if (statsEl) {
      const parts = ["有效 " + (data.valid_count || preview.length) + " 条"];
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
      const tokDesc = (item.has_at && item.has_rt)
        ? "AT + RT"
        : (item.has_rt ? "仅 RT" : "仅 AT");
      const expStr = item.rt_exp ? ("RT 至 " + item.rt_exp.slice(0, 10)) : (item.at_exp ? ("AT 至 " + item.at_exp.slice(0, 10)) : "");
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
        errEl.innerHTML = errs.slice(0, 8).map((e) => "<div>× " + escapeHtml(e) + "</div>").join("")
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
    const filtered = accounts.filter((acc) => {
      if (filter !== "all" && acc.health !== filter) return false;
      if (!kw) return true;
      const hay = [acc.display_name, acc.label, acc.remark, acc.cred_summary, acc.last_run_message, acc.last_expiry_text].join(" ").toLowerCase();
      return hay.indexOf(kw) !== -1;
    });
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
      const hCls = HEALTH_BADGE[acc.health] || "badge-ok";
      const shownName = maskPrivacyAccountSlot(idx, acc.display_name || acc.id);
      const shownCredSummary = isPrivacyOn() ? "隐私模式已隐藏标识" : (acc.cred_summary || "");
      const creditsText = acc.last_credits != null ? (formatNumber(acc.last_credits) + " 积分/额度") : "等待首次同步";
      const badges = (acc.meta_badges || []).map((b) => '<span class="plat-meta-pill">' + escapeHtml(b) + "</span>").join("");
      const manualHtml = acc.needs_manual_action && acc.manual_action_url
        ? ('<div class="raccoon-manual-notice"><span>今日每日积分尚未自动发放（可能需人工前往官网完成滑块验证）</span>' +
           '<a class="btn btn-xs btn-primary" href="' + escapeHtml(acc.manual_action_url) + '" target="_blank" rel="noopener noreferrer">前往官网领取</a></div>')
        : "";
      return (
        '<div class="account-manage-row' + (checked ? " is-selected" : "") + (acc.health === "expired" ? " is-danger" : (acc.health === "expiring" ? " is-warn" : "")) + '">' +
        '  <div class="acc-row-head">' +
        '    <div class="acc-row-identity">' +
        '      <input type="checkbox" class="acc-select-check" data-acc-select="' + escapeHtml(acc.id) + '"' + (checked ? " checked" : "") + ' aria-label="勾选账号 ' + escapeHtml(shownName) + '">' +
        '      <div class="phone-avatar"><span class="plat-dot is-' + escapeHtml(pid) + '"></span></div>' +
        '      <div class="acc-id-stack">' +
        '        <div class="acc-id-line">' +
        '          <strong class="account-phone' + (isPrivacyOn() ? " privacy-masked" : "") + '">' + escapeHtml(shownName) + "</strong>" +
        '          <span class="badge ' + hCls + '">' + escapeHtml(acc.health_label) + "</span>" +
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
        '  <div class="acc-status-tail muted">' +
        "    <span>" + escapeHtml(shownCredSummary) + "</span>" +
        "    <span> · " + escapeHtml(acc.last_run_message || "尚无执行记录") + "</span>" +
        (acc.last_run_at ? ("<span>（" + escapeHtml(acc.last_run_at) + "）</span>") : "") +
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
        const haystack = [
          acc.masked_phone,
          acc.masked_uid,
          acc.display_name,
          acc.nickname,
          acc.remark,
          acc.health_label,
          acc.last_message,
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
        const badgeCls = HEALTH_BADGE[acc.health] || "badge-muted";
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
        const statusMsg = acc.last_message || "等待首次执行同步";
        const updatedRaw = String(acc.updated || "未知");
        const updatedShort = updatedRaw.length >= 16 ? updatedRaw.slice(5, 16) : updatedRaw;

        const rowStateCls =
          (acc.health === "expired" ? " is-expired" : (acc.health === "expiring" ? " is-expiring" : "")) +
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
          '          <span class="badge ' + badgeCls + '"><span class="badge-dot"></span>' + escapeHtml(acc.health_label) + "</span>" +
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
          '  <div class="acc-row-foot" title="' + escapeHtml("签发域：" + iss + " ｜ " + statusMsg) + '">' +
          '    <div class="acc-row-foot-left">' +
          streakBadges.join("") +
          '      <span class="acc-status-text">' + UI_ICONS.pulse + "<span>" + escapeHtml(statusMsg) + "</span></span>" +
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

  const NET_REGION_LABELS = {
    cn: "中国大陆",
    global: "海外节点",
    custom: "自定义",
  };

  function updateNetworkNavBadge(net) {
    const badge = $("nav-badge-network");
    if (!badge) return;
    const proxied = Number((net && net.summary && net.summary.proxied_count) || 0);
    badge.textContent = String(proxied);
    badge.classList.toggle("hidden", proxied <= 0);
  }

  async function loadNetwork(silent) {
    const res = await api("/api/network");
    state.network = res.network || null;
    updateNetworkNavBadge(state.network);
    if (!silent || state.tab === "network") {
      renderNetworkView();
    }
    return state.network;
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
  }

  function setNotifyPolicyUI(policy) {
    $("notify-policy").value = policy || "fail";
    document.querySelectorAll("#notify-policy-segment .policy-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.policy === (policy || "fail"));
    });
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
      renderLogConsole(false);
      list.innerHTML = '<div class="muted" style="font-size:12.5px">当前筛选条件下暂无运行记录。</div>';
      return;
    }
    list.innerHTML = state.runs
      .map((r) => {
        const sm = STATUS_META[r.status] || [r.status, "badge-muted"];
        const isAct = Number(state.selectedRunId) === Number(r.id);
        const safeId = escapeHtml(r.id);
        return (
          '<button type="button" class="run-item' + (isAct ? " active" : "") + '" data-select-run="' + safeId + '">' +
          '  <div class="run-item-top"><strong>' + renderEditionBadge(r.edition) + "#" + safeId + " · " + escapeHtml(MODE_LABEL[r.mode] || r.mode) + "</strong>" +
          '  <span class="badge ' + sm[1] + '">' + escapeHtml(sm[0]) + "</span></div>" +
          '  <div class="account-meta-line">' + escapeHtml(r.started_at) + " · " + escapeHtml(TRIGGER_LABEL[r.trigger_type] || r.trigger_type) + "</div>" +
          '  <div class="account-meta-line">' + escapeHtml(maskPrivacyTarget(r.target_masked)) + " · 成功 " + escapeHtml(r.ok_accounts) + "/" + escapeHtml(r.total_accounts) + " · " + escapeHtml(formatDuration(r.duration_sec)) + "</div>" +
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
    stopLiveTimer();
    const seq = ++state.liveReqSeq;

    document.querySelectorAll(".run-item").forEach((el) => {
      el.classList.toggle("active", Number(el.dataset.selectRun) === state.selectedRunId);
    });
    await pollSelectedRun(seq, true);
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
        const edLabel = m.edition === "intl" ? "国际版 · " : "";
        $("log-viewer-title").textContent = "任务 #" + reqRunId + "（" + edLabel + "实时输出中）";
        const startRaw = String(m.started_at || "");
        const startShort = startRaw.length >= 19 ? startRaw.slice(5, 19) : startRaw;
        const metaEl = $("log-viewer-meta");
        metaEl.textContent = (MODE_LABEL[m.mode] || m.mode || "运行") + " · " + (startShort || "刚刚") + " 启动";
        metaEl.title = "版区：" + (EDITION_LABEL[m.edition] || "国内版") + " ｜ 模式：" + (MODE_LABEL[m.mode] || m.mode || "") + " ｜ 启动于：" + (startRaw || "-");
        $("btn-log-stop").classList.remove("hidden");
        $("btn-delete-run").classList.add("hidden");
        if (!state.liveTimer && state.tab === "logs") {
          state.liveTimer = setInterval(() => {
            if (document.hidden || state.tab !== "logs") return;
            pollSelectedRun(state.liveReqSeq, false).catch(() => {});
          }, 1400);
        }
      } else {
        $("btn-log-stop").classList.add("hidden");
        $("btn-delete-run").classList.remove("hidden");
        stopLiveTimer();
        const run = res.run || {};
        const sm = STATUS_META[run.status] || [run.status || "已结束", "badge-muted"];
        const edPrefix = run.edition === "intl" ? "[国际版] " : "";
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

  async function triggerRun(mode, targetAccount, triggerBtn, edition) {
    if (state.startingRun) return;
    const rawEd = String(edition || "cn").trim().toLowerCase();
    const ed = (rawEd === "intl" || isGenericPlatform(rawEd)) ? rawEd : "cn";
    state.startingRun = true;
    try {
      await withBusyButton(triggerBtn, "启动中...", async () => {
        const res = await api("/api/runs/start", {
          method: "POST",
          body: { mode: mode, target_account: targetAccount || "", edition: ed },
        });
        showToast(res.message || "任务已启动");
        state.selectedRunId = res.run_id;
        // 如果当前日志筛选过滤掉了目标版区，自动切回全部以免看不到新日志
        if (state.runsEdition !== "all" && state.runsEdition !== ed) {
          state.runsEdition = "all";
          document.querySelectorAll("#runs-edition-filters [data-runs-edition]").forEach((b) => {
            b.classList.toggle("active", b.dataset.runsEdition === "all");
          });
        }
        switchTab("logs", { skipFetch: true });
        await loadRunsList(true);
        await openRunLog(res.run_id, true);
      });
    } catch (e) {
      showToast(e.message, true);
      if (e.status === 409 && e.data && e.data.active_run_id) {
        // 冲突时刷新顶部运行状态条，方便用户直接跳去查看正在运行的任务
        loadOverview(true).catch(() => {});
      }
    } finally {
      state.startingRun = false;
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
              showToast(pr.message || "国内版网页授权入库成功");
              closeModal("modal-sms", true);
              await loadOverview(false);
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
        showToast(res.message || "国际版账号授权成功并已加密入库");
        closeModal("modal-intl-oauth", true);
        setAccountEdition("intl");
        await loadOverview(false);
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

  async function stopActiveRun(triggerBtn) {
    try {
      await withBusyButton(triggerBtn, "中止中...", async () => {
        const res = await api("/api/runs/stop", { method: "POST", body: {} });
        showToast(res.message || "已发送中止信号");
        loadOverview(true).catch(() => {});
      });
    } catch (e) {
      showToast(e.message, true);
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
      },
    };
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
    $("btn-banner-stop").onclick = () => stopActiveRun($("btn-banner-stop"));
    $("btn-log-stop").onclick = () => stopActiveRun($("btn-log-stop"));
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
              showToast(pr.message || "小浣熊扫码入库成功");
              closeModal("modal-platform-auth", true);
              await loadOverview(false);
              await loadGenericPlatformAccounts("raccoon", true);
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
                showToast(pr.message || "授权入库成功");
                closeModal("modal-platform-auth", true);
                await loadOverview(false);
                await loadGenericPlatformAccounts(pid, true);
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
            showToast(res.message || "兑换入库成功");
            closeModal("modal-platform-auth", true);
            await loadOverview(false);
            await loadGenericPlatformAccounts("raccoon", true);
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
            renderPlatformOptionsDrawer(pid, state.platformOptions[pid]);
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
          showToast(res.message || "账号已保存");
          $("sms-code").value = "";
        });
        setModalBusy(false);
        closeModal("modal-sms", true);
        await loadOverview(false);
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
          showToast(res.message || "导入成功");
          $("import-raw").value = "";
          $("import-remark").value = "";
          state.importFilename = "";
          if ($("import-file-input")) $("import-file-input").value = "";
          resetImportPreview();
          updateImportFileIndicator();
        });
        setModalBusy(false);
        closeModal("modal-import", true);
        await loadOverview(false);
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

  document.addEventListener("DOMContentLoaded", boot);
})();
