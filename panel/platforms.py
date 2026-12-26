# -*- coding: utf-8 -*-
"""多平台签到插件底座：统一平台注册表、隔离凭据保险库、多格式导入导出与严格日志解析。"""

import base64
import copy
import datetime
import hashlib
import json
import os
import re
import secrets
import threading
import urllib.parse
from pathlib import Path

from .storage import (
    CONTROL_CHAR_RE,
    TZ_SHANGHAI,
    _atomic_write_json,
    _parse_int_in_range,
    _validate_proxy_url,
    clean_points_number,
    decode_jwt_payload,
    mask_secret_preview,
    now_str,
)

# 全部支持平台按界面展示顺序排列（前两项为既有 WorkBuddy 双区，100% 保留原有存储与路由）
PLATFORM_ORDER = (
    "cn",
    "intl",
    "raccoon",
    "qoder_cn",
    "qoder_global",
    "minimax",
    "trae",
    "doubaowork",
)

# 通过通用多平台隔离保险库管理的 6 个新增平台
GENERIC_PLATFORM_IDS = (
    "raccoon",
    "qoder_cn",
    "qoder_global",
    "minimax",
    "trae",
    "doubaowork",
)

ALL_PLATFORM_IDS = set(PLATFORM_ORDER)

# 商汤小浣熊官方每日积分页面（仅用于合规提示人工点击，严禁绕过任何验证）
RACCOON_OFFICIAL_HOME_URL = "https://xiaohuanxiong.com/work/home"

# 8 大平台统一元数据注册表
PLATFORM_REGISTRY = {
    "cn": {
        "id": "cn",
        "name": "WorkBuddy 国内版",
        "short_name": "WB 国内",
        "domain": "workbuddy.cn",
        "accent": "emerald",
        "accent_hex": "#059669",
        "legacy": True,
        "engine_group": "workbuddy",
        "upstream_repo": "L0NE-6/WorkBuddy-Daily",
        "upstream_files": ["workbuddy_daily.py"],
        "modes": [
            {"id": "full", "label": "全流程签到", "primary": True},
            {"id": "query", "label": "仅查询资产", "primary": False},
            {"id": "refresh", "label": "刷新令牌", "primary": False},
            {"id": "sign_retry", "label": "补签重试", "primary": False},
        ],
        "auth_methods": ["sms", "import"],
        "supports_proxy": False,
        "supports_single_refresh": True,
        "description": "腾讯 WorkBuddy 国内版自动签到、夜猫子任务、积分到期监测与 Magpie/Agent2API 凭据导出",
    },
    "intl": {
        "id": "intl",
        "name": "WorkBuddy 国际版",
        "short_name": "WB 国际",
        "domain": "workbuddy.ai",
        "accent": "sky",
        "accent_hex": "#0284c7",
        "legacy": True,
        "engine_group": "workbuddy",
        "upstream_repo": "L0NE-6/WorkBuddy-Daily",
        "upstream_files": ["workbuddy_intl_daily.py"],
        "modes": [
            {"id": "full", "label": "国际版活跃签到", "primary": True},
            {"id": "query", "label": "仅查询资产", "primary": False},
            {"id": "refresh", "label": "刷新令牌", "primary": False},
            {"id": "report_only", "label": "仅活跃上报", "primary": False},
        ],
        "auth_methods": ["intl_oauth", "import"],
        "supports_proxy": True,
        "supports_single_refresh": True,
        "description": "WorkBuddy 国际版网页设备授权、每日活跃上报、免费额度保活与代理独立配置",
    },
    "raccoon": {
        "id": "raccoon",
        "name": "商汤小浣熊",
        "short_name": "小浣熊",
        "domain": "xiaohuanxiong.com",
        "accent": "amber",
        "accent_hex": "#d97706",
        "legacy": False,
        "engine_group": "raccoon",
        "upstream_repo": "L0NE-6/Raccoon-Daily",
        "upstream_files": ["raccoon_daily.py", "raccoon_login.py"],
        "modes": [
            {"id": "full", "label": "每日签到与任务", "primary": True},
            {"id": "query", "label": "仅查余额与账单", "primary": False},
        ],
        "auth_methods": ["raccoon_qr", "raccoon_web", "import"],
        "supports_proxy": True,
        "supports_single_refresh": True,
        "official_url": RACCOON_OFFICIAL_HOME_URL,
        "description": "微信扫码 / 桌面 auth.json 接入、约 30 天滚动续期、余额账单核对、首登双端奖励与 21 天打卡转盘（每日滑块项合规提示人工前往官网领取）",
    },
    "qoder_cn": {
        "id": "qoder_cn",
        "name": "Qoder 国内版",
        "short_name": "Qoder 国内",
        "domain": "qoder.com.cn",
        "accent": "violet",
        "accent_hex": "#7c3aed",
        "legacy": False,
        "engine_group": "qoder",
        "upstream_repo": "L0NE-6/Qoder-Daily",
        "upstream_files": ["qoder_daily.py", "qoder_login.py"],
        "modes": [
            {"id": "full", "label": "每日额度领取", "primary": True},
            {"id": "refresh", "label": "仅续期令牌", "primary": False},
        ],
        "auth_methods": ["qoder_oauth", "import"],
        "supports_proxy": True,
        "supports_single_refresh": True,
        "description": "Qoder 中国版网页一键设备授权、活动窗口每日 Credits 领取、任务中心与自动轮换续期",
    },
    "qoder_global": {
        "id": "qoder_global",
        "name": "Qoder 国际版",
        "short_name": "Qoder 国际",
        "domain": "qoder.com",
        "accent": "indigo",
        "accent_hex": "#4f46e5",
        "legacy": False,
        "engine_group": "qoder",
        "upstream_repo": "L0NE-6/Qoder-Daily",
        "upstream_files": ["qoder_daily.py", "qoder_login.py"],
        "modes": [
            {"id": "full", "label": "每日额度领取", "primary": True},
            {"id": "refresh", "label": "仅续期令牌", "primary": False},
        ],
        "auth_methods": ["qoder_oauth", "import"],
        "supports_proxy": True,
        "supports_single_refresh": True,
        "description": "Qoder 国际版独立区隔离保险库、网页一键授权、设备身份三件套与独立代理支持",
    },
    "minimax": {
        "id": "minimax",
        "name": "MiniMax 编程版",
        "short_name": "MiniMax",
        "domain": "agent.minimax.cn",
        "accent": "rose",
        "accent_hex": "#e11d48",
        "legacy": False,
        "engine_group": "minimax",
        "upstream_repo": "L0NE-6/MiniMax-Daily",
        "upstream_files": ["minimax_daily.py"],
        "modes": [
            {"id": "full", "label": "自动每日签到", "primary": True},
            {"id": "query", "label": "仅查签到与积分", "primary": False},
        ],
        "auth_methods": ["minimax_oauth", "import"],
        "supports_proxy": True,
        "supports_single_refresh": True,
        "description": "MiniMax Code 网页设备授权或桌面 auth.json 导入、目录互斥锁安全续期、每日 400/1000 积分领取（支持国内/国际站点）",
    },
    "trae": {
        "id": "trae",
        "name": "Trae 自动签到",
        "short_name": "Trae",
        "domain": "trae.cn",
        "accent": "teal",
        "accent_hex": "#0d9488",
        "legacy": False,
        "engine_group": "trae",
        "upstream_repo": "L0NE-6/Trae-AutoCheckin",
        "upstream_files": ["trae_checkin.py", "trae_credit_monitor.py"],
        "modes": [
            {"id": "full", "label": "抗限流每日签到", "primary": True},
            {"id": "query", "label": "只读积分与到期监控", "primary": False},
        ],
        "auth_methods": ["import"],
        "supports_proxy": False,
        "supports_single_refresh": False,
        "description": "支持 TRAE_ACCOUNTS JSON 与 ECDSA 设备证明密钥导入、每轮临时设备号抗 9074 限流、只读积分与最早到期包监控",
    },
    "doubaowork": {
        "id": "doubaowork",
        "name": "豆包工作",
        "short_name": "豆包工作",
        "domain": "doubao.com",
        "accent": "cyan",
        "accent_hex": "#0891b2",
        "legacy": False,
        "engine_group": "doubaowork",
        "upstream_repo": "L0NE-6/DoubaoWork-Daily",
        "upstream_files": ["doubaowork_daily.py"],
        "modes": [
            {"id": "full", "label": "纯接口每日签到", "primary": True},
            {"id": "query", "label": "仅查活动与任务", "primary": False},
        ],
        "auth_methods": ["import"],
        "supports_proxy": True,
        "supports_single_refresh": False,
        "description": "基于会话 Cookie 的纯接口轻量化每日奖励与任务中心巡检（零浏览器依赖，支持独立代理与设备字段）",
    },
}

# 上游引擎矩阵（共 6 个 MIT 上游仓库，供系统页统一版本核验与原子热更新）
UPSTREAM_ENGINE_GROUPS = {
    "workbuddy": {
        "id": "workbuddy",
        "name": "WorkBuddy 双区引擎",
        "platforms": ["cn", "intl"],
        "repo": "L0NE-6/WorkBuddy-Daily",
        "subdir": "",
        "files": ["workbuddy_daily.py", "workbuddy_intl_daily.py"],
        "primary_file": "workbuddy_daily.py",
    },
    "raccoon": {
        "id": "raccoon",
        "name": "商汤小浣熊引擎",
        "platforms": ["raccoon"],
        "repo": "L0NE-6/Raccoon-Daily",
        "subdir": "platforms/raccoon",
        "files": ["raccoon_daily.py", "raccoon_login.py"],
        "primary_file": "raccoon_daily.py",
    },
    "qoder": {
        "id": "qoder",
        "name": "Qoder 双区引擎",
        "platforms": ["qoder_cn", "qoder_global"],
        "repo": "L0NE-6/Qoder-Daily",
        "subdir": "platforms/qoder",
        "files": ["qoder_daily.py", "qoder_login.py"],
        "primary_file": "qoder_daily.py",
    },
    "minimax": {
        "id": "minimax",
        "name": "MiniMax 编程版引擎",
        "platforms": ["minimax"],
        "repo": "L0NE-6/MiniMax-Daily",
        "subdir": "platforms/minimax",
        "files": ["minimax_daily.py"],
        "primary_file": "minimax_daily.py",
    },
    "trae": {
        "id": "trae",
        "name": "Trae 签到与监控引擎",
        "platforms": ["trae"],
        "repo": "L0NE-6/Trae-AutoCheckin",
        "subdir": "platforms/trae",
        "files": ["trae_checkin.py", "trae_credit_monitor.py"],
        "primary_file": "trae_checkin.py",
    },
    "doubaowork": {
        "id": "doubaowork",
        "name": "豆包工作纯接口引擎",
        "platforms": ["doubaowork"],
        "repo": "L0NE-6/DoubaoWork-Daily",
        "subdir": "platforms/doubaowork",
        "files": ["doubaowork_daily.py"],
        "primary_file": "doubaowork_daily.py",
    },
}

# 各新平台默认选项（存于 data/platforms/<pid>/options.json，含敏感字段如代理与私钥）
DEFAULT_PLATFORM_OPTIONS = {
    "raccoon": {
        "proxy": "",
        "skip_onboarding": False,
        "skip_tasks": False,
        "skip_winter": False,
        "active_chat": False,
        "run_timeout_minutes": 15,
    },
    "qoder_cn": {
        "proxy": "",
        "machine_token": "",
        "machine_code": "",
        "machine_type": "",
        "umid_path": "",
        "umid_no_install": False,
        "window_retry": False,
        "run_timeout_minutes": 15,
    },
    "qoder_global": {
        "proxy": "",
        "machine_token": "",
        "machine_code": "",
        "machine_type": "",
        "umid_path": "",
        "umid_no_install": False,
        "window_retry": False,
        "run_timeout_minutes": 15,
    },
    "minimax": {
        "default_site": "cn",
        "proxy": "",
        "desktop_version": "3.1.6",
        "run_timeout_minutes": 15,
    },
    "trae": {
        "device_key_pem": "",
        "device_pub_pem": "",
        "machine_id": "",
        "device_id": "",
        "jitter": False,
        "verify_claim": True,
        "circuit": False,
        "run_timeout_minutes": 20,
    },
    "doubaowork": {
        "proxy": "",
        "device_id": "",
        "web_id": "",
        "fingerprint": "",
        "send_agw_param": False,
        "skip_tasks": False,
        "run_timeout_minutes": 15,
    },
}

PLATFORM_SECRET_OPTION_FIELDS = {
    "proxy",
    "machine_token",
    "machine_code",
    "device_key_pem",
    "device_pub_pem",
}

# 各新平台支持的导出格式元信息
PLATFORM_EXPORT_FORMATS = {
    "raccoon": {
        "lines": {
            "label": "上游竖线行",
            "ext": "txt",
            "mime": "text/plain; charset=utf-8",
            "desc": "备注|AT|RT|组织，上游 raccoon_daily.py 原生推荐格式",
        },
        "env": {
            "label": "环境变量单行",
            "ext": "env",
            "mime": "text/plain; charset=utf-8",
            "desc": "RACCOON_TOKENS 以 & 拼接，直填青龙 / 自动化变量",
        },
        "json": {
            "label": "完整备份 JSON",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "保留备注、组织身份与启停状态，跨机无损恢复首选",
        },
        "auth_json": {
            "label": "桌面端 auth.json",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "兼容官方小浣熊桌面客户端 auth.json 字段结构",
        },
        "agent2api": {
            "label": "Agent2API 批量导入",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Agent2API 小浣熊插件（version=2 + provider=raccoon）",
        },
        "magpie": {
            "label": "通用反代令牌数组",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "标准令牌数组（含 access_token / office_identity；注：Magpie 暂未内置小浣熊）",
        },
    },
    "qoder_cn": {
        "lines": {
            "label": "上游竖线行",
            "ext": "txt",
            "mime": "text/plain; charset=utf-8",
            "desc": "备注|AT|RT，上游 qoder_daily.py 中国版原生格式",
        },
        "env": {
            "label": "环境变量单行",
            "ext": "env",
            "mime": "text/plain; charset=utf-8",
            "desc": "QODER_TOKENS 以 & 拼接，直填青龙环境变量",
        },
        "json": {
            "label": "完整备份 JSON",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "保留备注、用户标识与启停状态，跨机无损迁移",
        },
        "agent2api": {
            "label": "Agent2API 中国版",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Agent2API Qoder 中国版组（provider=qoder，不串国际区）",
        },
        "magpie": {
            "label": "Magpie 专用导入",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Magpie 插件 opencode-qoder-auth 中国版（qoder-cn / qoder.com.cn）",
        },
    },
    "qoder_global": {
        "lines": {
            "label": "上游竖线行",
            "ext": "txt",
            "mime": "text/plain; charset=utf-8",
            "desc": "备注|AT|RT|uid，上游 qoder_daily.py 国际版原生格式",
        },
        "env": {
            "label": "环境变量单行",
            "ext": "env",
            "mime": "text/plain; charset=utf-8",
            "desc": "QODER_GLOBAL_TOKENS 以 & 拼接，直填青龙环境变量",
        },
        "json": {
            "label": "完整备份 JSON",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "保留备注、用户标识与启停状态，跨机无损迁移",
        },
        "agent2api": {
            "label": "Agent2API 国际版",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Agent2API Qoder 国际版组（provider=qoder-intl，防串区）",
        },
        "magpie": {
            "label": "Magpie 专用导入",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Magpie 插件 opencode-qoder-auth 国际版（qoder / qoder.com）",
        },
    },
    "minimax": {
        "json": {
            "label": "完整备份 JSON",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "包含站点（国内/国际）、令牌、到期时间与代际号，无损迁移",
        },
        "auth_json": {
            "label": "桌面端 auth.json",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "兼容 MiniMax Code 桌面客户端 Shared MCode OAuth 结构",
        },
        "agent2api": {
            "label": "Agent2API 批量导入",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Agent2API（按站点自动区分 minimax-code / minimax-code-global）",
        },
        "magpie": {
            "label": "Magpie 专用导入",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Magpie 内置 MiniMax Code（自动带国内/国际域名防串区）",
        },
        "lines": {
            "label": "竖线文本行",
            "ext": "txt",
            "mime": "text/plain; charset=utf-8",
            "desc": "备注|AT|RT|站点，简洁单行格式便于快速粘贴回导",
        },
    },
    "trae": {
        "trae_accounts": {
            "label": "TRAE_ACCOUNTS 数组",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "与上游 trae_checkin.py / trae_credit_monitor.py 完全兼容",
        },
        "env": {
            "label": "环境变量单行",
            "ext": "env",
            "mime": "text/plain; charset=utf-8",
            "desc": "TRAE_ACCOUNTS 压缩单行 JSON，直填青龙环境变量",
        },
        "agent2api": {
            "label": "Agent2API 批量导入",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Agent2API Trae 国内版（含令牌、设备号与设备证明密钥）",
        },
        "magpie": {
            "label": "Magpie 专用导入",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Magpie 内置 Trae 国内版（trae-cn，含 OAuth 令牌与设备标识）",
        },
        "json": {
            "label": "完整备份 JSON",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "包含设备公私钥 PEM、设备号、备注与启停状态，无损迁移",
        },
    },
    "doubaowork": {
        "lines": {
            "label": "上游竖线行",
            "ext": "txt",
            "mime": "text/plain; charset=utf-8",
            "desc": "备注|Cookie，上游 doubaowork_daily.py 原生推荐格式",
        },
        "env": {
            "label": "环境变量赋值",
            "ext": "env",
            "mime": "text/plain; charset=utf-8",
            "desc": "DOUBAOWORK_COOKIES 多行赋值形式，直填青龙",
        },
        "agent2api": {
            "label": "Agent2API 批量导入",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "直导 Agent2API 豆包工作插件（provider=doubaowork；注：Magpie 暂未内置）",
        },
        "json": {
            "label": "完整备份 JSON",
            "ext": "json",
            "mime": "application/json; charset=utf-8",
            "desc": "保留备注、设备号字段与启停状态，跨机无损迁移",
        },
    },
}


def is_valid_platform(platform_id: str) -> bool:
    return str(platform_id or "").strip().lower() in PLATFORM_REGISTRY


def is_generic_platform(platform_id: str) -> bool:
    return str(platform_id or "").strip().lower() in GENERIC_PLATFORM_IDS


def get_platform_meta(platform_id: str) -> dict:
    pid = str(platform_id or "").strip().lower()
    if pid not in PLATFORM_REGISTRY:
        raise ValueError(f"不支持的平台标识：{platform_id}")
    return copy.deepcopy(PLATFORM_REGISTRY[pid])


def get_platform_valid_modes(platform_id: str) -> set:
    meta = get_platform_meta(platform_id)
    return {m["id"] for m in meta["modes"]}


def get_platform_export_formats(platform_id: str) -> list:
    pid = str(platform_id or "").strip().lower()
    table = PLATFORM_EXPORT_FORMATS.get(pid) or {}
    return [
        {"id": k, "label": v["label"], "ext": v["ext"], "desc": v["desc"]}
        for k, v in table.items()
    ]


def _clean_text(val, max_len: int = 120) -> str:
    return CONTROL_CHAR_RE.sub("", str(val or "").strip())[:max_len]


def _clean_pem(val: str) -> str:
    text = str(val or "").replace("\\n", "\n").replace("\r\n", "\n").replace("\r", "\n").strip()
    return text[:4096]


def _strip_bearer(val: str) -> str:
    text = str(val or "").strip()
    if text.lower().startswith("bearer "):
        text = text[7:].strip()
    return text


def _mask_token_id(prefix: str, secret_seed: str) -> str:
    digest = hashlib.sha256(str(secret_seed or "").encode("utf-8")).hexdigest()[:12]
    return f"{prefix}_{digest}"


def _mask_identifier(val: str) -> str:
    text = _clean_text(val, 64)
    if not text:
        return "未命名"
    if "@" in text:
        local, dom = text.split("@", 1)
        if len(local) <= 2:
            return f"{local[:1]}***@{dom}"
        return f"{local[:2]}***{local[-1:]}@{dom}"
    if len(text) <= 8:
        return text[:2] + "****" + text[-2:] if len(text) > 4 else text
    return text[:4] + "****" + text[-4:]


def _jwt_exp_info(token: str) -> dict:
    """安全解析 JWT 到期时间（非 JWT 返回空元信息，不抛错）。"""
    raw = _strip_bearer(token)
    if not raw or raw.count(".") < 2:
        return {"present": bool(raw), "exp_ts": 0, "exp_str": "", "days_left": None}
    payload = decode_jwt_payload(raw)
    exp = payload.get("exp")
    try:
        exp_ts = int(float(exp)) if exp else 0
    except (TypeError, ValueError):
        exp_ts = 0
    if exp_ts <= 0:
        return {"present": True, "exp_ts": 0, "exp_str": "", "days_left": None}
    now_ts = int(datetime.datetime.now(TZ_SHANGHAI).timestamp())
    exp_str = datetime.datetime.fromtimestamp(exp_ts, TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M")
    days_left = round((exp_ts - now_ts) / 86400.0, 1)
    return {"present": True, "exp_ts": exp_ts, "exp_str": exp_str, "days_left": days_left}


def _strip_env_prefix(line: str, expected_keys: tuple) -> str:
    s = line.strip()
    m = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", s)
    if m and (not expected_keys or m.group(1).upper() in expected_keys):
        val = m.group(2).strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        return val.strip()
    return s


def _cookie_pairs(raw_cookie: str) -> dict:
    pairs = {}
    for seg in str(raw_cookie or "").split(";"):
        if "=" not in seg:
            continue
        k, v = seg.split("=", 1)
        k = k.strip()
        v = v.strip()
        if k and v:
            pairs[k] = v
    return pairs


def _sanitize_cookie_string(raw_cookie: str) -> str:
    text = str(raw_cookie or "").strip()
    if text.lower().startswith("cookie:"):
        text = text[7:].strip()
    text = text.replace("\r", "").replace("\n", "; ")
    return text.strip()


def _normalize_platform_entry(pid: str, item: dict) -> dict:
    """将各平台单条解析对象标准化为统一保险库条目输入结构（兼容 Agent2API 与 Magpie 回导），失败抛 ValueError。"""
    remark = _clean_text(
        item.get("remark")
        or item.get("note")
        or item.get("name")
        or item.get("nickname")
        or item.get("accountId")
        or "",
        48,
    )
    enabled = item.get("enabled")
    if enabled is not None:
        enabled = bool(enabled)

    if pid == "raccoon":
        token = _strip_bearer(item.get("access_token") or item.get("accessToken") or item.get("access") or item.get("token") or "")
        refresh = _strip_bearer(item.get("refresh_token") or item.get("refreshToken") or item.get("refresh") or "")
        org = _clean_text(item.get("office_identity") or item.get("officeIdentity") or "", 64)
        if org == "personal":
            org = ""
        if not token and not refresh:
            raise ValueError("缺少访问令牌（access_token）或刷新令牌（refresh_token）")
        if CONTROL_CHAR_RE.search(token) or CONTROL_CHAR_RE.search(refresh):
            raise ValueError("令牌中包含非法控制字符")
        jwt_sub = ""
        if token and token.count(".") >= 2:
            p = decode_jwt_payload(token)
            jwt_sub = str(p.get("sub") or p.get("user_id") or p.get("uid") or "").strip()
        acc_id = _clean_text(item.get("account_id") or "", 64)
        if not acc_id:
            seed = jwt_sub or (f"{org}:{refresh[:32]}" if refresh else token[:32])
            acc_id = _mask_token_id("rc", seed)
        label = remark or (_mask_identifier(jwt_sub) if jwt_sub else f"小浣熊 {acc_id[-6:]}")
        return {
            "account_id": acc_id,
            "label": label,
            "remark": remark,
            "enabled": enabled,
            "credentials": {
                "access_token": token,
                "refresh_token": refresh,
                "office_identity": org,
                "user_sub": jwt_sub,
            },
        }

    if pid in ("qoder_cn", "qoder_global"):
        access = _strip_bearer(item.get("access_token") or item.get("accessToken") or item.get("access") or item.get("token") or "")
        refresh = _strip_bearer(item.get("refresh_token") or item.get("refreshToken") or item.get("refresh") or "")
        uid = _clean_text(item.get("uid") or item.get("user_id") or item.get("userId") or "", 64)
        if not access:
            raise ValueError("缺少 Qoder 访问令牌（access_token）")
        if CONTROL_CHAR_RE.search(access) or CONTROL_CHAR_RE.search(refresh):
            raise ValueError("令牌中包含非法控制字符")
        acc_id = _clean_text(item.get("account_id") or "", 64)
        prefix = "qdc" if pid == "qoder_cn" else "qdg"
        if not acc_id:
            acc_id = _mask_token_id(prefix, uid or refresh or access)
        region_tag = "国内号" if pid == "qoder_cn" else "国际号"
        label = remark or (_mask_identifier(uid) if uid else f"Qoder {region_tag} {acc_id[-6:]}")
        return {
            "account_id": acc_id,
            "label": label,
            "remark": remark,
            "enabled": enabled,
            "credentials": {
                "access_token": access,
                "refresh_token": refresh,
                "uid": uid,
            },
        }

    if pid == "minimax":
        access = _strip_bearer(item.get("access_token") or item.get("accessToken") or item.get("access") or "")
        refresh = _strip_bearer(item.get("refresh_token") or item.get("refreshToken") or item.get("refresh") or "")
        raw_provider = str(item.get("provider") or "").strip().lower()
        raw_domain = str(item.get("domain") or "").strip().lower()
        raw_site = str(item.get("site") or item.get("region") or item.get("edition") or "").strip().lower()
        if not raw_site:
            if "global" in raw_provider or "minimax.io" in raw_domain:
                raw_site = "global"
            else:
                raw_site = "cn"
        site = "global" if raw_site in ("global", "intl", "en", "io") else "cn"
        exp_ms = item.get("expires_at_ms") or item.get("expiresAtMs") or item.get("expiresAt") or item.get("expires") or 0
        try:
            exp_ms = int(float(exp_ms))
            if 0 < exp_ms < 10_000_000_000:
                exp_ms *= 1000
        except (TypeError, ValueError):
            exp_ms = 0
        gen = item.get("generation") or 1
        try:
            gen = max(1, int(gen))
        except (TypeError, ValueError):
            gen = 1
        real_uid = _clean_text(item.get("real_user_id") or item.get("userId") or item.get("uid") or "", 64)
        record_key = _clean_text(item.get("record_key") or "", 180)
        if not access and not refresh:
            raise ValueError("缺少 MiniMax 访问令牌或刷新令牌（auth.json 内未找到 records 凭据）")
        if CONTROL_CHAR_RE.search(access) or CONTROL_CHAR_RE.search(refresh):
            raise ValueError("令牌中包含非法控制字符")
        acc_id = _clean_text(item.get("account_id") or "", 64)
        if not acc_id:
            acc_id = _mask_token_id("mm", f"{site}:{real_uid or record_key or refresh or access}")
        site_cn = "国际" if site == "global" else "国内"
        label = remark or (f"MiniMax({site_cn}) {acc_id[-6:]}")
        return {
            "account_id": acc_id,
            "label": label,
            "remark": remark,
            "enabled": enabled,
            "site": site,
            "credentials": {
                "access_token": access,
                "refresh_token": refresh,
                "expires_at_ms": exp_ms,
                "generation": gen,
                "site": site,
                "real_user_id": real_uid,
                "record_key": record_key,
            },
        }

    if pid == "trae":
        rt = _clean_text(item.get("refreshToken") or item.get("refresh_token") or item.get("refresh") or "", 1024)
        at = _clean_text(item.get("accessToken") or item.get("access_token") or item.get("access") or "", 2048)
        icube = _clean_text(item.get("icubeAuth") or item.get("icube_auth") or "", 4096)
        uid = _clean_text(item.get("uid") or item.get("userId") or item.get("user_id") or "", 64)
        device_id = _clean_text(item.get("deviceId") or item.get("device_id") or "", 64)
        real_device_id = _clean_text(item.get("realDeviceId") or item.get("real_device_id") or "", 64)
        machine_id = _clean_text(item.get("machineId") or item.get("machine_id") or "", 128)
        key_pem = _clean_pem(item.get("deviceKeyPem") or item.get("device_key_pem") or "")
        pub_pem = _clean_pem(item.get("devicePubPem") or item.get("device_pub_pem") or "")
        if not (rt or at or icube):
            raise ValueError("Trae 账号须至少包含 refreshToken、accessToken 或 icubeAuth 之一")
        acc_id = _clean_text(item.get("account_id") or "", 64)
        if not acc_id:
            acc_id = _mask_token_id("tr", uid or rt or at or icube)
        label = remark or (_mask_identifier(uid) if uid else f"Trae {acc_id[-6:]}")
        return {
            "account_id": acc_id,
            "label": label,
            "remark": remark,
            "enabled": enabled,
            "credentials": {
                "refreshToken": rt,
                "accessToken": at,
                "icubeAuth": icube,
                "uid": uid,
                "deviceId": device_id,
                "realDeviceId": real_device_id,
                "machineId": machine_id,
                "deviceKeyPem": key_pem,
                "devicePubPem": pub_pem,
            },
        }

    if pid == "doubaowork":
        cookie = _sanitize_cookie_string(item.get("cookie") or item.get("cookies") or "")
        if not cookie:
            raise ValueError("缺少豆包工作会话 Cookie（须含 sessionid）")
        pairs = _cookie_pairs(cookie)
        if not pairs:
            raise ValueError("Cookie 格式无效，应为 key=value; key2=value2 形式")
        has_sid = bool(pairs.get("sessionid") or pairs.get("sessionid_ss") or pairs.get("sid_tt"))
        if not has_sid:
            raise ValueError("Cookie 中未检测到 sessionid / sessionid_ss 会话字段，请复制完整登录 Cookie")
        uid_hint = _clean_text(
            item.get("uid") or pairs.get("uid_tt") or pairs.get("uid_tt_ss") or "",
            64,
        )
        device_id = _clean_text(item.get("device_id") or item.get("deviceId") or "", 64)
        web_id = _clean_text(item.get("web_id") or item.get("webId") or "", 64)
        acc_id = _clean_text(item.get("account_id") or "", 64)
        if not acc_id:
            seed = uid_hint or pairs.get("sessionid") or pairs.get("sessionid_ss") or cookie
            acc_id = _mask_token_id("db", seed)
        label = remark or (f"豆包 {acc_id[-6:]}")
        return {
            "account_id": acc_id,
            "label": label,
            "remark": remark,
            "enabled": enabled,
            "credentials": {
                "cookie": cookie,
                "device_id": device_id,
                "web_id": web_id,
                "cookie_keys": sorted(list(pairs.keys()))[:16],
            },
        }

    raise ValueError(f"不支持的平台：{pid}")


def parse_platform_import_payload(
    platform_id: str,
    raw_text: str,
    default_remark: str = "",
    filename: str = "",
) -> dict:
    """多格式智能解析 6 大新平台的凭据文本或上传文件，返回统一预览/导入结果。"""
    pid = str(platform_id or "").strip().lower()
    if not is_generic_platform(pid):
        raise ValueError(f"不支持的通用平台：{platform_id}")

    text = str(raw_text or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not text:
        return {"detected_format": "空内容", "items": [], "errors": ["请先粘贴凭据内容或上传凭据文件"], "duplicate_count": 0}

    def_remark = _clean_text(default_remark, 48)
    raw_objs = []
    errors = []
    detected_format = "标准文本行"

    # 1. JSON 优先识别（含桌面 auth.json / TRAE_ACCOUNTS / TRAE_CONFIG / 完整备份 JSON / Magpie JSON）
    json_candidate = text
    if pid == "trae":
        stripped_env = _strip_env_prefix(text, ("TRAE_ACCOUNTS", "TRAE_CONFIG"))
        if stripped_env != text:
            json_candidate = stripped_env
    if json_candidate.startswith(("{", "[")):
        try:
            parsed_json = json.loads(json_candidate)
        except Exception as exc:
            return {
                "detected_format": "JSON（格式有误）",
                "items": [],
                "errors": [f"JSON 解析失败：{exc}"],
                "duplicate_count": 0,
            }
        if isinstance(parsed_json, dict):
            # MiniMax 桌面 auth.json: {"schemaVersion": 1, "records": {"...": {accessToken, refreshToken, ...}}}
            if pid == "minimax" and isinstance(parsed_json.get("records"), dict):
                detected_format = "MiniMax 桌面 auth.json"
                for rec_k, rec_v in parsed_json["records"].items():
                    if not isinstance(rec_v, dict):
                        continue
                    site_guess = "global" if ".en\0" in str(rec_k) or ".global" in str(rec_k) else "cn"
                    obj = dict(rec_v)
                    obj.setdefault("record_key", str(rec_k))
                    obj.setdefault("site", site_guess)
                    raw_objs.append(obj)
            # 本面板完整备份 JSON 或 Agent2API 批量导入 JSON（version=2 + accounts 扁平数组）
            elif isinstance(parsed_json.get("accounts"), list):
                is_a2a = parsed_json.get("version") == 2 or any(
                    isinstance(e, dict) and e.get("provider") and not isinstance(e.get("credentials"), dict)
                    for e in parsed_json["accounts"]
                )
                detected_format = "Agent2API 批量导入 JSON" if is_a2a else "完整备份 JSON / 账号列表"
                for entry in parsed_json["accounts"]:
                    if isinstance(entry, dict):
                        if isinstance(entry.get("credentials"), dict):
                            flat = dict(entry["credentials"])
                            for k in ("account_id", "remark", "note", "name", "enabled", "site", "uid", "provider"):
                                if k in entry and k not in flat:
                                    flat[k] = entry[k]
                        else:
                            flat = dict(entry)
                        raw_objs.append(flat)
            elif pid in ("qoder_cn", "qoder_global") and any(
                isinstance(v, dict) and (v.get("access") or v.get("access_token"))
                for v in parsed_json.values()
            ):
                detected_format = "上游 qoder_tokens.json"
                for k, v in parsed_json.items():
                    if isinstance(v, dict):
                        obj = dict(v)
                        obj.setdefault("access_token", obj.get("access") or "")
                        obj.setdefault("refresh_token", obj.get("refresh") or "")
                        obj.setdefault("remark", str(k)[:32])
                        raw_objs.append(obj)
            else:
                detected_format = "桌面 auth.json / 单账号 JSON"
                raw_objs.append(parsed_json)
        elif isinstance(parsed_json, list):
            detected_format = "TRAE_ACCOUNTS JSON 数组" if pid == "trae" else "JSON 账号数组"
            for entry in parsed_json:
                if isinstance(entry, dict):
                    if isinstance(entry.get("records"), dict) and pid == "minimax":
                        for rec_k, rec_v in entry["records"].items():
                            if isinstance(rec_v, dict):
                                obj = dict(rec_v)
                                obj.setdefault("record_key", str(rec_k))
                                raw_objs.append(obj)
                    else:
                        flat = dict(entry.get("credentials") or {}) if isinstance(entry.get("credentials"), dict) else dict(entry)
                        for k in ("account_id", "remark", "note", "name", "enabled", "site", "uid"):
                            if k in entry and k not in flat:
                                flat[k] = entry[k]
                        raw_objs.append(flat)
                else:
                    errors.append("JSON 数组中包含非对象项，已跳过")
    else:
        # 2. 逐行 / 环境变量解析
        env_keys_map = {
            "raccoon": ("RACCOON_TOKENS",),
            "qoder_cn": ("QODER_TOKENS",),
            "qoder_global": ("QODER_GLOBAL_TOKENS",),
            "minimax": ("MINIMAX_TOKENS",),
            "trae": ("TRAE_REFRESH_TOKEN", "TRAE_ACCOUNTS"),
            "doubaowork": ("DOUBAOWORK_COOKIES", "DOUBAOWORK_COOKIE"),
        }
        body = _strip_env_prefix(text, env_keys_map.get(pid, ()))
        if body != text:
            detected_format = "环境变量赋值格式"

        # 豆包 Cookie 自身可能含 &，绝不能按 & 拆分；小浣熊与 Qoder 上游支持换行或 & 拆分
        if pid in ("raccoon", "qoder_cn", "qoder_global"):
            chunks = [c.strip() for c in re.split(r"[\n&]+", body) if c.strip() and not c.strip().startswith("#")]
        else:
            chunks = [c.strip() for c in body.splitlines() if c.strip() and not c.strip().startswith("#")]

        for idx, line in enumerate(chunks, 1):
            line = _strip_env_prefix(line, env_keys_map.get(pid, ()))
            if not line:
                continue
            if pid == "raccoon":
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 4:
                    raw_objs.append({"remark": parts[0], "access_token": parts[1], "refresh_token": parts[2], "office_identity": parts[3]})
                elif len(parts) == 3:
                    raw_objs.append({"remark": parts[0], "access_token": parts[1], "refresh_token": parts[2]})
                elif len(parts) == 2:
                    if parts[0].startswith("eyJ") and parts[1].startswith("eyJ"):
                        raw_objs.append({"access_token": parts[0], "refresh_token": parts[1]})
                    else:
                        raw_objs.append({"remark": parts[0], "access_token": parts[1]})
                else:
                    raw_objs.append({"access_token": parts[0]})
            elif pid in ("qoder_cn", "qoder_global"):
                parts = [p.strip() for p in line.split("|")]
                def _looks_q_tok(s: str) -> bool:
                    return s.startswith(("dt-", "drt-", "jt-", "jrt-", "eyJ")) or s.count(".") >= 2 or len(s) > 60
                if len(parts) >= 4:
                    raw_objs.append({"remark": parts[0], "access_token": parts[1], "refresh_token": parts[2], "uid": parts[3]})
                elif len(parts) == 3:
                    raw_objs.append({"remark": parts[0], "access_token": parts[1], "refresh_token": parts[2]})
                elif len(parts) == 2:
                    if _looks_q_tok(parts[0]) and _looks_q_tok(parts[1]):
                        raw_objs.append({"access_token": parts[0], "refresh_token": parts[1]})
                    elif _looks_q_tok(parts[1]):
                        raw_objs.append({"remark": parts[0], "access_token": parts[1]})
                    else:
                        raw_objs.append({"access_token": parts[0], "refresh_token": parts[1]})
                else:
                    raw_objs.append({"access_token": parts[0]})
            elif pid == "minimax":
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 4:
                    raw_objs.append({"remark": parts[0], "access_token": parts[1], "refresh_token": parts[2], "site": parts[3]})
                elif len(parts) == 3:
                    raw_objs.append({"remark": parts[0], "access_token": parts[1], "refresh_token": parts[2]})
                elif len(parts) == 2:
                    raw_objs.append({"access_token": parts[0], "refresh_token": parts[1]})
                else:
                    raw_objs.append({"access_token": parts[0]})
            elif pid == "trae":
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 4:
                    raw_objs.append({"remark": parts[0], "refreshToken": parts[1], "accessToken": parts[2], "uid": parts[3]})
                elif len(parts) == 3:
                    raw_objs.append({"remark": parts[0], "refreshToken": parts[1], "accessToken": parts[2]})
                elif len(parts) == 2:
                    raw_objs.append({"remark": parts[0], "refreshToken": parts[1]})
                else:
                    raw_objs.append({"refreshToken": parts[0]})
            elif pid == "doubaowork":
                if "|" in line:
                    left, right = line.split("|", 1)
                    if "=" in right:
                        raw_objs.append({"remark": left.strip(), "cookie": right.strip()})
                    else:
                        raw_objs.append({"cookie": line})
                else:
                    raw_objs.append({"cookie": line})

    # 标准化校验与批内去重
    valid_map = {}
    order = []
    duplicate_count = 0
    for idx, raw_item in enumerate(raw_objs, 1):
        try:
            norm = _normalize_platform_entry(pid, raw_item)
        except ValueError as exc:
            errors.append(f"第 {idx} 项：{exc}")
            continue
        if len(raw_objs) == 1 and def_remark and not norm["remark"]:
            norm["remark"] = def_remark
            norm["label"] = def_remark
        aid = norm["account_id"]
        if aid in valid_map:
            duplicate_count += 1
        else:
            order.append(aid)
        valid_map[aid] = norm

    return {
        "detected_format": detected_format,
        "items": [valid_map[k] for k in order],
        "errors": errors,
        "duplicate_count": duplicate_count,
    }


def build_public_platform_account(pid: str, account_id: str, entry: dict) -> dict:
    """将通用平台保险库单条记录转换为彻底脱敏的前端视图对象（严禁返回任何明文令牌/Cookie/私钥）。"""
    creds = entry.get("credentials") if isinstance(entry.get("credentials"), dict) else {}
    enabled = bool(entry.get("enabled", True))
    last_status = str(entry.get("last_run_status") or "").strip().lower()
    remark = str(entry.get("remark") or "").strip()
    label = str(entry.get("label") or "").strip() or remark or account_id

    meta_badges = []
    at_exp_str = ""
    at_days_left = None
    has_refresh = False
    cred_summary = ""

    if pid == "raccoon":
        at_info = _jwt_exp_info(creds.get("access_token", ""))
        at_exp_str = at_info["exp_str"]
        at_days_left = at_info["days_left"]
        has_refresh = bool(creds.get("refresh_token"))
        org = str(creds.get("office_identity") or "").strip()
        meta_badges.append("已配 30 天续期" if has_refresh else "仅短效令牌")
        if org:
            meta_badges.append(f"组织：{org[:12]}")
        cred_summary = "访问令牌 + 滚动刷新令牌" if has_refresh else "仅访问令牌（约 2~3 小时）"
    elif pid in ("qoder_cn", "qoder_global"):
        has_refresh = bool(creds.get("refresh_token"))
        uid = str(creds.get("uid") or "").strip()
        meta_badges.append("支持自动续期" if has_refresh else "无刷新令牌")
        if uid:
            meta_badges.append(f"用户 {_mask_identifier(uid)}")
        cred_summary = "设备令牌 + 刷新令牌" if has_refresh else "仅设备访问令牌"
    elif pid == "minimax":
        site = str(creds.get("site") or entry.get("site") or "cn").strip().lower()
        has_refresh = bool(creds.get("refresh_token"))
        exp_ms = int(creds.get("expires_at_ms") or 0)
        if exp_ms > 0:
            exp_dt = datetime.datetime.fromtimestamp(exp_ms / 1000.0, TZ_SHANGHAI)
            at_exp_str = exp_dt.strftime("%Y-%m-%d %H:%M")
            now_ts = datetime.datetime.now(TZ_SHANGHAI).timestamp()
            at_days_left = round((exp_ms / 1000.0 - now_ts) / 86400.0, 2)
        meta_badges.append("国际站 .io" if site == "global" else "国内站 .cn")
        meta_badges.append("轮换续期就绪" if has_refresh else "仅访问令牌")
        cred_summary = "Shared MCode OAuth（目录锁防覆盖）"
    elif pid == "trae":
        has_refresh = bool(creds.get("refreshToken"))
        has_keys = bool(creds.get("deviceKeyPem") and creds.get("devicePubPem"))
        meta_badges.append("含设备证明密钥" if has_keys else "使用全局/无设备密钥")
        if creds.get("uid"):
            meta_badges.append(f"编号 {_mask_identifier(creds.get('uid'))}")
        cred_summary = "轮换刷新令牌 + ECDSA P-256" if has_keys else "轮换刷新令牌"
    elif pid == "doubaowork":
        keys = creds.get("cookie_keys") if isinstance(creds.get("cookie_keys"), list) else []
        if not keys and creds.get("cookie"):
            keys = sorted(list(_cookie_pairs(creds.get("cookie")).keys()))
        meta_badges.append(f"会话字段 {len(keys)} 项")
        if creds.get("device_id"):
            meta_badges.append("已配设备号")
        cred_summary = "网页/桌面会话 Cookie（纯接口模式）"

    # 健康度统一映射：healthy / expiring / expired / paused
    if not enabled:
        health = "paused"
    elif last_status == "auth_failed":
        health = "expired"
    elif pid == "raccoon" and (not has_refresh) and at_days_left is not None and at_days_left <= 0:
        health = "expired"
    elif pid in ("qoder_cn", "qoder_global", "raccoon", "minimax") and (not has_refresh) and last_status in ("", "error"):
        health = "expiring"
    else:
        health = "healthy"

    return {
        "platform": pid,
        "account_id": account_id,
        "display_name": remark or label,
        "label": label,
        "remark": remark,
        "enabled": enabled,
        "source": str(entry.get("source") or "import"),
        "site": str(creds.get("site") or entry.get("site") or ""),
        "health": health,
        "has_refresh": has_refresh,
        "at_exp": at_exp_str,
        "at_days_left": at_days_left,
        "meta_badges": meta_badges,
        "cred_summary": cred_summary,
        "created_at": str(entry.get("created_at") or ""),
        "updated_at": str(entry.get("updated_at") or ""),
        "last_run_at": str(entry.get("last_run_at") or ""),
        "last_run_status": last_status,
        "last_run_message": str(entry.get("last_run_message") or ""),
        "last_credits": entry.get("last_credits"),
        "last_credits_text": str(entry.get("last_credits_text") or ""),
        "last_streak": str(entry.get("last_streak") or ""),
        "last_expiry_text": str(entry.get("last_expiry_text") or ""),
        "needs_manual_action": bool(entry.get("needs_manual_action", False)),
        "manual_action_url": str(entry.get("manual_action_url") or ""),
    }


def export_platform_credentials(pid: str, vault: dict, fmt: str, scope: str = "all", account_ids=None) -> dict:
    """按选定格式导出指定新平台账号明文凭据（仅主动点击导出时按需生成）。"""
    formats = PLATFORM_EXPORT_FORMATS.get(pid) or {}
    if fmt not in formats:
        raise ValueError(f"平台「{pid}」不支持导出格式：{fmt}")

    selected = []
    id_filter = set(str(x) for x in (account_ids or [])) if isinstance(account_ids, list) else None
    for aid, ent in sorted(vault.items()):
        if not isinstance(ent, dict):
            continue
        pub = build_public_platform_account(pid, aid, ent)
        if scope == "selected":
            if not id_filter or aid not in id_filter:
                continue
        elif scope == "enabled":
            if not pub["enabled"]:
                continue
        elif scope == "healthy":
            if pub["health"] != "healthy":
                continue
        selected.append((aid, ent, pub))

    if not selected:
        raise ValueError("当前筛选范围内没有可导出的账号")

    fmt_meta = formats[fmt]
    ts_tag = datetime.datetime.now(TZ_SHANGHAI).strftime("%Y%m%d-%H%M%S")
    filename = f"{pid}-credentials-{fmt}-{ts_tag}.{fmt_meta['ext']}"

    if fmt == "json":
        payload = {
            "platform": pid,
            "exported_at": now_str(),
            "count": len(selected),
            "accounts": [
                {
                    "account_id": aid,
                    "label": ent.get("label", ""),
                    "remark": ent.get("remark", ""),
                    "enabled": bool(ent.get("enabled", True)),
                    "site": ent.get("site", ""),
                    "credentials": ent.get("credentials") or {},
                }
                for aid, ent, _ in selected
            ],
        }
        content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    elif pid == "raccoon":
        if fmt == "lines":
            rows = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                parts = [pub["display_name"].replace("|", " "), c.get("access_token", "")]
                if c.get("refresh_token") or c.get("office_identity"):
                    parts.append(c.get("refresh_token", ""))
                if c.get("office_identity"):
                    parts.append(c.get("office_identity", ""))
                rows.append("|".join(parts))
            content = "\n".join(rows) + "\n"
        elif fmt == "env":
            rows = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                parts = [pub["display_name"].replace("|", " "), c.get("access_token", "")]
                if c.get("refresh_token") or c.get("office_identity"):
                    parts.append(c.get("refresh_token", ""))
                if c.get("office_identity"):
                    parts.append(c.get("office_identity", ""))
                rows.append("|".join(parts))
            content = "RACCOON_TOKENS=" + "&".join(rows) + "\n"
        elif fmt == "auth_json":
            arr = []
            for _, ent, pub in selected:
                c = ent.get("credentials") or {}
                obj = {
                    "access_token": c.get("access_token", ""),
                    "refresh_token": c.get("refresh_token", ""),
                    "officeIdentity": c.get("office_identity", "") or "personal",
                    "remark": pub["display_name"],
                }
                arr.append(obj)
            content = json.dumps(arr[0] if len(arr) == 1 else arr, ensure_ascii=False, indent=2) + "\n"
        elif fmt == "agent2api":
            a2a_accounts = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                at_tok = c.get("access_token", "")
                rt_tok = c.get("refresh_token", "")
                at_info = _jwt_exp_info(at_tok) if at_tok else {}
                rt_info = _jwt_exp_info(rt_tok) if rt_tok else {}
                uid_val = str(c.get("user_sub") or "").strip() or aid
                a2a_accounts.append({
                    "id": f"raccoon-{uid_val}",
                    "provider": "raccoon",
                    "edition": "cn",
                    "uid": uid_val,
                    "userId": uid_val,
                    "name": pub["display_name"],
                    "accessToken": at_tok,
                    "refreshToken": rt_tok,
                    "expiresAt": int(at_info["exp_ts"]) * 1000 if at_info.get("exp_ts") else None,
                    "refreshExpiresAt": int(rt_info["exp_ts"]) * 1000 if rt_info.get("exp_ts") else None,
                    "officeIdentity": c.get("office_identity", "") or "",
                    "enabled": bool(ent.get("enabled", True)),
                    "proxy": None,
                })
            payload = {
                "version": 2,
                "exportedAt": int(datetime.datetime.now(TZ_SHANGHAI).timestamp() * 1000),
                "accounts": a2a_accounts,
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        elif fmt == "magpie":
            arr = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                arr.append({
                    "id": aid,
                    "provider": "raccoon",
                    "name": pub["display_name"],
                    "access_token": c.get("access_token", ""),
                    "refresh_token": c.get("refresh_token", ""),
                    "office_identity": c.get("office_identity", ""),
                })
            content = json.dumps(arr, ensure_ascii=False, indent=2) + "\n"
        else:
            raise ValueError(f"不支持的格式：{fmt}")
    elif pid in ("qoder_cn", "qoder_global"):
        is_global = pid == "qoder_global"
        if fmt == "agent2api":
            a2a_provider = "qoder-intl" if is_global else "qoder"
            a2a_edition = "intl" if is_global else "cn"
            a2a_accounts = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                at_tok = c.get("access_token", "")
                rt_tok = c.get("refresh_token", "")
                at_info = _jwt_exp_info(at_tok) if at_tok else {}
                rt_info = _jwt_exp_info(rt_tok) if rt_tok else {}
                uid_val = str(c.get("uid") or "").strip() or aid
                a2a_accounts.append({
                    "id": f"{a2a_provider}-{uid_val}",
                    "provider": a2a_provider,
                    "edition": a2a_edition,
                    "uid": uid_val,
                    "userId": uid_val,
                    "name": pub["display_name"],
                    "accessToken": at_tok,
                    "refreshToken": rt_tok,
                    "expiresAt": int(at_info["exp_ts"]) * 1000 if at_info.get("exp_ts") else None,
                    "refreshExpiresAt": int(rt_info["exp_ts"]) * 1000 if rt_info.get("exp_ts") else None,
                    "enabled": bool(ent.get("enabled", True)),
                    "proxy": None,
                })
            payload = {
                "version": 2,
                "exportedAt": int(datetime.datetime.now(TZ_SHANGHAI).timestamp() * 1000),
                "accounts": a2a_accounts,
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        elif fmt == "magpie":
            mp_provider = "qoder" if is_global else "qoder-cn"
            mp_domain = "qoder.com" if is_global else "qoder.com.cn"
            entries = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                at_tok = c.get("access_token", "")
                rt_tok = c.get("refresh_token", "")
                at_info = _jwt_exp_info(at_tok) if at_tok else {}
                rt_info = _jwt_exp_info(rt_tok) if rt_tok else {}
                uid_val = str(c.get("uid") or "").strip()
                item = {
                    "type": "oauth",
                    "provider": mp_provider,
                    "domain": mp_domain,
                    "access": at_tok,
                    "refresh": rt_tok,
                    "expires": int(at_info["exp_ts"]) * 1000 if at_info.get("exp_ts") else 0,
                    "refreshExpiresAt": int(rt_info["exp_ts"]) * 1000 if rt_info.get("exp_ts") else 0,
                    "tokenType": "Bearer",
                    "accountId": pub["display_name"],
                    "nickname": pub["display_name"],
                }
                if uid_val:
                    item["uid"] = uid_val
                entries.append(item)
            content = json.dumps(entries, ensure_ascii=False, indent=2) + "\n"
        else:
            rows = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                parts = [pub["display_name"].replace("|", " "), c.get("access_token", ""), c.get("refresh_token", "")]
                if is_global and c.get("uid"):
                    parts.append(c.get("uid", ""))
                rows.append("|".join(parts))
            if fmt == "lines":
                content = "\n".join(rows) + "\n"
            elif fmt == "env":
                var_name = "QODER_GLOBAL_TOKENS" if is_global else "QODER_TOKENS"
                content = f"{var_name}=" + "&".join(rows) + "\n"
            else:
                raise ValueError(f"不支持的格式：{fmt}")
    elif pid == "minimax":
        if fmt == "auth_json":
            arr = []
            for aid, ent, _ in selected:
                c = ent.get("credentials") or {}
                site = str(c.get("site") or "cn")
                auth_region = "en" if site == "global" else "cn"
                rec_key = c.get("record_key") or f"com.minimax.mcode.oauth.prod.{auth_region}\0{aid}"
                arr.append({
                    "schemaVersion": 1,
                    "records": {
                        rec_key: {
                            "accessToken": c.get("access_token", ""),
                            "refreshToken": c.get("refresh_token", ""),
                            "tokenType": "Bearer",
                            "clientId": "mcode-public",
                            "scopes": ["agent.default"],
                            "audience": "agent-backend",
                            "expiresAtMs": float(c.get("expires_at_ms") or 0),
                            "generation": int(c.get("generation") or 1),
                            "schemaVersion": 1,
                        }
                    },
                })
            content = json.dumps(arr[0] if len(arr) == 1 else arr, ensure_ascii=False, indent=2) + "\n"
        elif fmt == "agent2api":
            a2a_accounts = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                site = "global" if str(c.get("site") or ent.get("site") or "cn").strip().lower() == "global" else "cn"
                a2a_provider = "minimax-code-global" if site == "global" else "minimax-code"
                uid_val = str(c.get("real_user_id") or "").strip() or aid
                exp_ms = int(float(c.get("expires_at_ms") or 0))
                a2a_accounts.append({
                    "id": f"{a2a_provider}-{uid_val}",
                    "provider": a2a_provider,
                    "edition": site,
                    "site": site,
                    "uid": uid_val,
                    "userId": uid_val,
                    "name": pub["display_name"],
                    "accessToken": c.get("access_token", ""),
                    "refreshToken": c.get("refresh_token", ""),
                    "expiresAt": exp_ms if exp_ms > 0 else None,
                    "enabled": bool(ent.get("enabled", True)),
                    "proxy": None,
                })
            payload = {
                "version": 2,
                "exportedAt": int(datetime.datetime.now(TZ_SHANGHAI).timestamp() * 1000),
                "accounts": a2a_accounts,
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        elif fmt == "magpie":
            entries = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                site = "global" if str(c.get("site") or ent.get("site") or "cn").strip().lower() == "global" else "cn"
                mp_provider = "minimax-code-global" if site == "global" else "minimax-code"
                mp_domain = "agent.minimax.io" if site == "global" else "agent.minimax.cn"
                uid_val = str(c.get("real_user_id") or "").strip()
                exp_ms = int(float(c.get("expires_at_ms") or 0))
                item = {
                    "type": "oauth",
                    "provider": mp_provider,
                    "site": site,
                    "domain": mp_domain,
                    "access": c.get("access_token", ""),
                    "refresh": c.get("refresh_token", ""),
                    "expires": exp_ms,
                    "tokenType": "Bearer",
                    "accountId": pub["display_name"],
                    "nickname": pub["display_name"],
                }
                if uid_val:
                    item["uid"] = uid_val
                entries.append(item)
            content = json.dumps(entries, ensure_ascii=False, indent=2) + "\n"
        elif fmt == "lines":
            rows = []
            for _, ent, pub in selected:
                c = ent.get("credentials") or {}
                rows.append("|".join([
                    pub["display_name"].replace("|", " "),
                    c.get("access_token", ""),
                    c.get("refresh_token", ""),
                    str(c.get("site") or "cn"),
                ]))
            content = "\n".join(rows) + "\n"
        else:
            raise ValueError(f"不支持的格式：{fmt}")
    elif pid == "trae":
        if fmt == "agent2api":
            a2a_accounts = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                at_tok = c.get("accessToken", "")
                rt_tok = c.get("refreshToken", "")
                at_info = _jwt_exp_info(at_tok) if at_tok else {}
                uid_val = str(c.get("uid") or "").strip() or aid
                rec = {
                    "id": f"trae-{uid_val}",
                    "provider": "trae",
                    "edition": "cn",
                    "uid": uid_val,
                    "userId": uid_val,
                    "name": pub["display_name"],
                    "accessToken": at_tok,
                    "refreshToken": rt_tok,
                    "expiresAt": int(at_info["exp_ts"]) * 1000 if at_info.get("exp_ts") else None,
                    "enabled": bool(ent.get("enabled", True)),
                    "proxy": None,
                }
                for opt_k in ("icubeAuth", "deviceId", "realDeviceId", "machineId", "deviceKeyPem", "devicePubPem"):
                    if c.get(opt_k):
                        rec[opt_k] = c[opt_k]
                a2a_accounts.append(rec)
            payload = {
                "version": 2,
                "exportedAt": int(datetime.datetime.now(TZ_SHANGHAI).timestamp() * 1000),
                "accounts": a2a_accounts,
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        elif fmt == "magpie":
            entries = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                at_tok = c.get("accessToken", "")
                rt_tok = c.get("refreshToken", "")
                at_info = _jwt_exp_info(at_tok) if at_tok else {}
                uid_val = str(c.get("uid") or "").strip()
                item = {
                    "type": "oauth",
                    "provider": "trae-cn",
                    "domain": "trae.cn",
                    "access": at_tok,
                    "refresh": rt_tok,
                    "expires": int(at_info["exp_ts"]) * 1000 if at_info.get("exp_ts") else 0,
                    "tokenType": "Bearer",
                    "accountId": pub["display_name"],
                    "nickname": pub["display_name"],
                }
                if uid_val:
                    item["uid"] = uid_val
                for opt_k in ("deviceId", "realDeviceId", "machineId", "deviceKeyPem", "devicePubPem", "icubeAuth"):
                    if c.get(opt_k):
                        item[opt_k] = c[opt_k]
                entries.append(item)
            content = json.dumps(entries, ensure_ascii=False, indent=2) + "\n"
        else:
            arr = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                item = {"name": pub["display_name"]}
                for k in (
                    "refreshToken",
                    "accessToken",
                    "icubeAuth",
                    "uid",
                    "deviceId",
                    "realDeviceId",
                    "machineId",
                    "deviceKeyPem",
                    "devicePubPem",
                ):
                    if c.get(k):
                        item[k] = c[k]
                arr.append(item)
            if fmt == "trae_accounts":
                content = json.dumps(arr, ensure_ascii=False, indent=2) + "\n"
            elif fmt == "env":
                content = "TRAE_ACCOUNTS=" + json.dumps(arr, ensure_ascii=False, separators=(",", ":")) + "\n"
            else:
                raise ValueError(f"不支持的格式：{fmt}")
    elif pid == "doubaowork":
        if fmt == "agent2api":
            a2a_accounts = []
            for aid, ent, pub in selected:
                c = ent.get("credentials") or {}
                rec = {
                    "id": f"doubaowork-{aid}",
                    "provider": "doubaowork",
                    "edition": "cn",
                    "name": pub["display_name"],
                    "cookie": c.get("cookie", ""),
                    "enabled": bool(ent.get("enabled", True)),
                    "proxy": None,
                }
                if c.get("device_id"):
                    rec["deviceId"] = c["device_id"]
                if c.get("web_id"):
                    rec["webId"] = c["web_id"]
                a2a_accounts.append(rec)
            payload = {
                "version": 2,
                "exportedAt": int(datetime.datetime.now(TZ_SHANGHAI).timestamp() * 1000),
                "accounts": a2a_accounts,
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        else:
            rows = []
            for _, ent, pub in selected:
                c = ent.get("credentials") or {}
                rows.append(f"{pub['display_name'].replace('|', ' ')}|{c.get('cookie', '')}")
            if fmt == "lines":
                content = "\n".join(rows) + "\n"
            elif fmt == "env":
                content = "DOUBAOWORK_COOKIES=" + json.dumps("\n".join(rows), ensure_ascii=False) + "\n"
            else:
                raise ValueError(f"不支持的格式：{fmt}")
    else:
        raise ValueError(f"不支持的导出组合：{pid}/{fmt}")

    return {
        "format": fmt,
        "format_label": fmt_meta["label"],
        "filename": filename,
        "mime": fmt_meta["mime"],
        "count": len(selected),
        "content": content,
        "download_bytes": content.encode("utf-8"),
    }


class PlatformVaultStore:
    """管理 6 个新增平台的物理隔离目录：data/platforms/<pid>/{vault.json, options.json, state/}。"""

    def __init__(self, data_dir: Path, lock: threading.RLock):
        self.root_dir = Path(data_dir).resolve() / "platforms"
        self._lock = lock

    def platform_dir(self, pid: str) -> Path:
        if not is_generic_platform(pid):
            raise ValueError(f"不支持的通用平台：{pid}")
        d = self.root_dir / pid
        d.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(d), 0o700)
        except OSError:
            pass
        return d

    def state_dir(self, pid: str) -> Path:
        sd = self.platform_dir(pid) / "state"
        sd.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(sd), 0o700)
        except OSError:
            pass
        return sd

    def vault_path(self, pid: str) -> Path:
        return self.platform_dir(pid) / "vault.json"

    def options_path(self, pid: str) -> Path:
        return self.platform_dir(pid) / "options.json"

    def load_vault(self, pid: str) -> dict:
        with self._lock:
            vp = self.vault_path(pid)
            if not vp.exists():
                return {}
            try:
                data = json.loads(vp.read_text(encoding="utf-8"))
                return data if isinstance(data, dict) else {}
            except Exception:
                return {}

    def save_vault(self, pid: str, vault: dict) -> None:
        with self._lock:
            _atomic_write_json(self.vault_path(pid), vault, 0o600)

    def load_options(self, pid: str) -> dict:
        base = copy.deepcopy(DEFAULT_PLATFORM_OPTIONS.get(pid) or {})
        with self._lock:
            op = self.options_path(pid)
            if op.exists():
                try:
                    raw = json.loads(op.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        base.update(raw)
                except Exception:
                    pass
        return base

    def get_public_options(self, pid: str) -> dict:
        opts = self.load_options(pid)
        pub = {}
        for k, v in opts.items():
            if k in PLATFORM_SECRET_OPTION_FIELDS:
                val_str = str(v or "").strip()
                pub[f"{k}_configured"] = bool(val_str)
                pub[f"{k}_preview"] = mask_secret_preview(val_str) if val_str else ""
            else:
                pub[k] = v
        return pub

    def update_options(self, pid: str, data: dict) -> dict:
        if not isinstance(data, dict):
            raise ValueError("平台配置参数须为对象")
        defaults = DEFAULT_PLATFORM_OPTIONS.get(pid) or {}
        with self._lock:
            cur = self.load_options(pid)
            for k, default_v in defaults.items():
                if k in PLATFORM_SECRET_OPTION_FIELDS:
                    clear_flag = bool(data.get(f"clear_{k}", False))
                    if clear_flag:
                        cur[k] = ""
                    elif k in data:
                        raw_s = _clean_pem(data.get(k)) if k.endswith("_pem") else _clean_text(data.get(k), 512)
                        if raw_s:
                            if k == "proxy":
                                _validate_proxy_url(raw_s, f"{PLATFORM_REGISTRY[pid]['name']}代理地址")
                            cur[k] = raw_s
                elif k in data:
                    if isinstance(default_v, bool):
                        cur[k] = bool(data[k])
                    elif isinstance(default_v, int):
                        cur[k] = _parse_int_in_range(data[k], default_v, 3, 120, k)
                    else:
                        val = _clean_text(data[k], 256)
                        if k == "default_site":
                            val = "global" if val.lower() in ("global", "intl", "en", "io") else "cn"
                        cur[k] = val
            _atomic_write_json(self.options_path(pid), cur, 0o600)
            return self.get_public_options(pid)

    def list_accounts_public(self, pid: str) -> list:
        vault = self.load_vault(pid)
        items = [
            build_public_platform_account(pid, aid, ent)
            for aid, ent in vault.items()
            if isinstance(ent, dict)
        ]
        health_order = {"expired": 0, "expiring": 1, "healthy": 2, "paused": 3}
        items.sort(key=lambda x: (health_order.get(x["health"], 9), x["display_name"], x["account_id"]))
        return items

    def upsert_account(self, pid: str, normalized_item: dict, source: str = "import", explicit_enabled=None) -> dict:
        aid = str(normalized_item["account_id"]).strip()
        if not aid:
            raise ValueError("账号主键不能为空")
        ts = now_str()
        with self._lock:
            vault = self.load_vault(pid)
            old = vault.get(aid) if isinstance(vault.get(aid), dict) else {}
            old_creds = old.get("credentials") if isinstance(old.get("credentials"), dict) else {}
            new_creds = dict(old_creds)
            for ck, cv in (normalized_item.get("credentials") or {}).items():
                if cv not in ("", None):
                    new_creds[ck] = cv
            if explicit_enabled is not None:
                final_enabled = bool(explicit_enabled)
            elif normalized_item.get("enabled") is not None:
                final_enabled = bool(normalized_item["enabled"])
            elif old:
                final_enabled = bool(old.get("enabled", True))
            else:
                final_enabled = True

            remark = normalized_item.get("remark") or old.get("remark", "")
            label = normalized_item.get("label") or old.get("label") or remark or aid

            entry = {
                "account_id": aid,
                "label": label,
                "remark": remark,
                "enabled": final_enabled,
                "source": source or old.get("source") or "import",
                "site": normalized_item.get("site") or new_creds.get("site") or old.get("site", ""),
                "credentials": new_creds,
                "created_at": old.get("created_at") or ts,
                "updated_at": ts,
                "last_run_at": old.get("last_run_at", ""),
                # 重登/重新导入凭据后自动清除历史失效告警
                "last_run_status": "" if old.get("last_run_status") == "auth_failed" else old.get("last_run_status", ""),
                "last_run_message": "" if old.get("last_run_status") == "auth_failed" else old.get("last_run_message", ""),
                "last_credits": old.get("last_credits"),
                "last_credits_text": old.get("last_credits_text", ""),
                "last_streak": old.get("last_streak", ""),
                "last_expiry_text": old.get("last_expiry_text", ""),
                "needs_manual_action": False if old.get("last_run_status") == "auth_failed" else bool(old.get("needs_manual_action", False)),
                "manual_action_url": old.get("manual_action_url", ""),
            }
            vault[aid] = entry
            self.save_vault(pid, vault)
            return build_public_platform_account(pid, aid, entry)

    def set_account_meta(self, pid: str, account_id: str, enabled=None, remark=None) -> dict:
        with self._lock:
            vault = self.load_vault(pid)
            ent = vault.get(account_id)
            if not isinstance(ent, dict):
                raise KeyError(account_id)
            if enabled is not None:
                ent["enabled"] = bool(enabled)
            if remark is not None:
                clean_rm = _clean_text(remark, 48)
                ent["remark"] = clean_rm
                if clean_rm:
                    ent["label"] = clean_rm
            ent["updated_at"] = now_str()
            vault[account_id] = ent
            self.save_vault(pid, vault)
            return build_public_platform_account(pid, account_id, ent)

    def delete_account(self, pid: str, account_id: str) -> bool:
        with self._lock:
            vault = self.load_vault(pid)
            if account_id not in vault:
                return False
            del vault[account_id]
            self.save_vault(pid, vault)
            return True

    def select_accounts_for_run(self, pid: str, target_account: str = "") -> list:
        """筛选待执行账号（包含凭据，仅传递给受控子进程使用）。"""
        vault = self.load_vault(pid)
        selected = []
        if target_account:
            ent = vault.get(target_account)
            if isinstance(ent, dict):
                selected.append((target_account, copy.deepcopy(ent)))
            return selected
        for aid, ent in sorted(vault.items()):
            if isinstance(ent, dict) and ent.get("enabled", True):
                selected.append((aid, copy.deepcopy(ent)))
        return selected

    def sync_back_after_run(self, pid: str, account_results: dict, synced_creds: dict = None) -> None:
        """执行结束后原子回写轮换后的新令牌与最新账号状态/积分摘要。"""
        ts = now_str()
        with self._lock:
            vault = self.load_vault(pid)
            changed = False
            if isinstance(synced_creds, dict):
                for aid, patch in synced_creds.items():
                    if aid not in vault or not isinstance(patch, dict):
                        continue
                    ent = vault[aid]
                    creds = ent.setdefault("credentials", {})
                    for k, v in patch.items():
                        if v not in ("", None):
                            creds[k] = v
                    ent["updated_at"] = ts
                    changed = True

            for aid, res in (account_results or {}).items():
                if aid not in vault or not isinstance(res, dict):
                    continue
                ent = vault[aid]
                ent["last_run_at"] = ts
                ent["last_run_status"] = str(res.get("status") or "error")
                ent["last_run_message"] = str(res.get("message") or "")[:180]
                if res.get("credits_num") is not None:
                    ent["last_credits"] = clean_points_number(res["credits_num"])
                if res.get("credits_text"):
                    ent["last_credits_text"] = str(res["credits_text"])[:80]
                if res.get("streak"):
                    ent["last_streak"] = str(res["streak"])[:32]
                if res.get("expiry_text"):
                    ent["last_expiry_text"] = str(res["expiry_text"])[:80]
                ent["needs_manual_action"] = bool(res.get("needs_manual_action", False))
                ent["manual_action_url"] = str(res.get("manual_action_url") or "")
                changed = True

            if changed:
                self.save_vault(pid, vault)

    def calc_platform_stats(self, pid: str) -> dict:
        accounts = self.list_accounts_public(pid)
        tot_credits = 0.0
        has_credits = False
        manual_cnt = 0
        for a in accounts:
            if isinstance(a.get("last_credits"), (int, float)) and a["last_credits"] >= 0:
                tot_credits += float(a["last_credits"])
                has_credits = True
            if a.get("needs_manual_action"):
                manual_cnt += 1
        return {
            "total_accounts": len(accounts),
            "enabled_accounts": sum(1 for a in accounts if a["enabled"]),
            "healthy_accounts": sum(1 for a in accounts if a["health"] == "healthy"),
            "expiring_accounts": sum(1 for a in accounts if a["health"] == "expiring"),
            "expired_accounts": sum(1 for a in accounts if a["health"] == "expired"),
            "paused_accounts": sum(1 for a in accounts if a["health"] == "paused"),
            "total_credits": clean_points_number(tot_credits) if has_credits else 0,
            "manual_action_accounts": manual_cnt,
        }


# ══════════════════ 6 大新平台严格日志解析（绝不假绿） ══════════════════

def _extract_first_number(text: str, patterns: tuple):
    for pat in patterns:
        m = re.search(pat, text)
        if m:
            raw = m.group(1).replace(",", "").strip()
            try:
                return clean_points_number(float(raw))
            except ValueError:
                continue
    return None


def _build_platform_summary(pid: str, mode: str, selected_records: list, acc_results: dict, cancelled: bool, exit_code: int) -> dict:
    ok_cnt = 0
    fail_cnt = 0
    pub_accounts = []
    for aid, ent in selected_records:
        display = str(ent.get("remark") or ent.get("label") or aid)
        res = acc_results.get(aid) or {
            "status": "error",
            "message": "日志中未找到该账号执行回执，已按失败处理",
        }
        st = str(res.get("status") or "error")
        if st in ("ok", "already", "pending"):
            ok_cnt += 1
        else:
            fail_cnt += 1
        pub_accounts.append({
            "account_id": aid,
            "masked_phone": display,
            "status": "ok" if st in ("ok", "already", "pending") else ("auth_failed" if st == "auth_failed" else "error"),
            "detail_status": st,
            "message": str(res.get("message") or "")[:140],
            "needs_manual_action": bool(res.get("needs_manual_action", False)),
            "manual_action_url": str(res.get("manual_action_url") or ""),
            "summary": {
                "credits_num": res.get("credits_num"),
                "credits_text": str(res.get("credits_text") or ""),
                "checkin_streak": str(res.get("streak") or ""),
                "expiry_text": str(res.get("expiry_text") or ""),
            },
        })

    if cancelled:
        overall = "cancelled"
    elif len(selected_records) == 0:
        overall = "failed"
    elif fail_cnt == 0 and ok_cnt == len(selected_records) and exit_code in (0, None):
        overall = "success"
    elif ok_cnt > 0:
        overall = "partial"
    else:
        overall = "failed"

    return {
        "overall_status": overall,
        "ok_accounts": ok_cnt,
        "fail_accounts": fail_cnt,
        "total_accounts": len(selected_records),
        "account_results": acc_results,
        "summary_public": {
            "edition": pid,
            "mode": mode,
            "status": overall,
            "accounts": pub_accounts,
        },
    }


def _parse_raccoon_log(log_text: str, selected_records: list) -> dict:
    """解析商汤小浣熊日志：区分每日积分到账、旧额度可用、需人工滑块提示与登录失效。"""
    results = {}
    blocks = {}
    cur_idx = None
    for line in log_text.splitlines():
        m_hdr = re.search(r"👤\s*\[(\d+)\]", line)
        if m_hdr:
            cur_idx = int(m_hdr.group(1))
            blocks.setdefault(cur_idx, []).append(line)
            continue
        if line.strip().startswith("🐻 小浣熊签到报告"):
            cur_idx = None
            continue
        if cur_idx is not None:
            blocks.setdefault(cur_idx, []).append(line)

    for idx, (aid, _ent) in enumerate(selected_records, 1):
        lines = blocks.get(idx) or []
        chunk = "\n".join(lines)
        if not chunk.strip():
            results[aid] = {"status": "error", "message": "未采集到小浣熊账号运行回执"}
            continue
        if any(kw in chunk for kw in ("登录状态失效", "refresh_token 已失效", "access_token 已过期", "没有 refresh_token", "200003")):
            results[aid] = {"status": "auth_failed", "message": "登录态或刷新令牌已失效，请重新微信扫码或导入 auth.json"}
            continue
        if "❌ 异常" in chunk or "❌" in chunk:
            err_line = next((l for l in lines if "❌" in l), lines[-1])
            results[aid] = {"status": "error", "message": re.sub(r"^\[[\d:]+\]\s*", "", err_line).strip()[:120]}
            continue

        # 提取余额与到期日
        credits_num = _extract_first_number(
            chunk,
            (
                r"每日积分\s*\+([\d,.]+)",
                r"今日额度可用\s*([\d,.]+)",
                r"余额[^\d]*([\d,.]+)",
            ),
        )
        m_exp = re.search(r"最早\s*(\d{4}-\d{2}-\d{2})\s*到期", chunk)
        expiry_text = f"最早 {m_exp.group(1)} 到期" if m_exp else ""
        m_streak = re.search(r"已打卡\s*(\d+)\s*天", chunk)
        streak = m_streak.group(1) if m_streak else ""

        if "✅" in chunk:
            ok_line = next((l for l in lines if "✅" in l), "")
            msg = re.sub(r"^\[[\d:]+\]\s*", "", ok_line).replace("✅", "").strip()
            results[aid] = {
                "status": "ok",
                "message": msg[:150] or "今日每日积分与任务已完成",
                "credits_num": credits_num,
                "credits_text": f"{credits_num} 积分" if credits_num is not None else "",
                "streak": streak,
                "expiry_text": expiry_text,
                "needs_manual_action": False,
                "manual_action_url": "",
            }
        elif "上游今日每日积分尚未发放" in chunk or "上游今日每日积分尚未同步" in chunk:
            info_line = next((l for l in lines if "ℹ️" in l), "")
            msg = re.sub(r"^\[[\d:]+\]\s*", "", info_line).replace("ℹ️", "").strip()
            results[aid] = {
                "status": "pending",
                "message": f"{msg[:110]}（2026-12-09 新规可能需人工前往官网完成滑块领取）",
                "credits_num": credits_num,
                "streak": streak,
                "expiry_text": expiry_text,
                "needs_manual_action": True,
                "manual_action_url": RACCOON_OFFICIAL_HOME_URL,
            }
        else:
            results[aid] = {"status": "error", "message": "未识别到明确的签到成功状态"}
    return results


def _parse_qoder_log(log_text: str, selected_records: list, mode: str) -> dict:
    """解析 Qoder 双区日志：区分成功领取、今日已领、10:00 未开窗中性态、风控提示与凭据失效。"""
    results = {}
    blocks = {}
    cur_idx = None
    for line in log_text.splitlines():
        m_hdr = re.search(r"👤\s*\[(\d+)\]", line)
        if m_hdr:
            cur_idx = int(m_hdr.group(1))
            blocks.setdefault(cur_idx, []).append(line)
            continue
        if line.strip().startswith("🧭 Qoder 签到报告"):
            cur_idx = None
            continue
        if cur_idx is not None:
            blocks.setdefault(cur_idx, []).append(line)

    for idx, (aid, _ent) in enumerate(selected_records, 1):
        lines = blocks.get(idx) or []
        chunk = "\n".join(lines)
        if not chunk.strip():
            # refresh 模式下可能只打印在报告行
            m_rep = re.search(rf"账号{idx}\s+[^:]+:\s*(.+)", log_text)
            if m_rep:
                chunk = m_rep.group(1)
                lines = [chunk]
            else:
                results[aid] = {"status": "error", "message": "未采集到 Qoder 账号运行回执"}
                continue

        if any(kw in chunk for kw in ("HTTP 401", "HTTP 403", "10019901001", "业务码 105", "重新登录", "鉴权失败", "token 续期失败")):
            results[aid] = {"status": "auth_failed", "message": "Qoder 登录态或刷新令牌失效，请重新网页设备授权"}
            continue
        if "❌" in chunk:
            err_line = next((l for l in lines if "❌" in l), lines[-1])
            results[aid] = {"status": "error", "message": re.sub(r"^\[[\d:]+\]\s*", "", err_line).strip()[:140]}
            continue

        # 提取额度数字（例如：额度回读 +100（500 → 600））
        credits_num = _extract_first_number(
            chunk,
            (
                r"→\s*([\d,.]+)",
                r"额度回读\s*\+([\d,.]+)",
            ),
        )
        if mode == "refresh" and ("续期成功" in chunk or "token 已刷新" in chunk or "✅" in chunk):
            results[aid] = {"status": "ok", "message": "Qoder 令牌续期成功并已同步回保险库"}
            continue
        if "签到成功" in chunk or "旧版签到成功" in chunk or "Pro 升级包领取成功" in chunk or "✅" in chunk:
            ok_line = next((l for l in lines if "✅" in l), lines[-1])
            results[aid] = {
                "status": "ok",
                "message": re.sub(r"^\[[\d:]+\]\s*", "", ok_line).replace("✅", "").strip()[:150],
                "credits_num": credits_num,
                "credits_text": f"{credits_num} 额度" if credits_num is not None else "",
            }
            continue
        if "今日已领取" in chunk or "今日已签到" in chunk:
            results[aid] = {
                "status": "already",
                "message": "今日每日额度已领取",
                "credits_num": credits_num,
            }
            continue
        if any(kw in chunk for kw in ("10:00（UTC+8）才刷新", "暂未给该账号下发每日积分活动", "签到已受理")):
            info_line = next((l for l in lines if "ℹ️" in l), lines[-1])
            results[aid] = {
                "status": "pending",
                "message": re.sub(r"^\[[\d:]+\]\s*", "", info_line).replace("ℹ️", "").strip()[:150],
                "credits_num": credits_num,
            }
            continue
        if "设备身份（UMID）" in chunk or "设备风控未通过" in chunk:
            info_line = next((l for l in lines if "ℹ️" in l or "未领取" in l), lines[-1])
            results[aid] = {
                "status": "error",
                "message": re.sub(r"^\[[\d:]+\]\s*", "", info_line).replace("ℹ️", "").strip()[:150],
            }
            continue
        results[aid] = {"status": "error", "message": "未识别到 Qoder 明确领取回执"}
    return results


def _parse_minimax_log(log_text: str, selected_records: list) -> dict:
    """解析 MiniMax 结构化单账号回执行 [MM_ACCOUNT:<aid>] {...}。"""
    results = {}
    parsed_by_id = {}
    for line in log_text.splitlines():
        m = re.search(r"\[MM_ACCOUNT:([^\]]+)\]\s*(\{.*\})$", line.strip())
        if not m:
            continue
        aid = m.group(1).strip()
        try:
            parsed_by_id[aid] = json.loads(m.group(2))
        except Exception:
            continue

    for aid, _ent in selected_records:
        obj = parsed_by_id.get(aid)
        if not isinstance(obj, dict):
            results[aid] = {"status": "error", "message": "未采集到 MiniMax 账号结构化回执"}
            continue
        code = str(obj.get("result") or "ERROR").upper()
        report = str(obj.get("report") or "").strip()[:150]
        credits = obj.get("credits")
        if credits is not None:
            try:
                credits = clean_points_number(float(credits))
            except (TypeError, ValueError):
                credits = None
        day_no = obj.get("day_no")
        streak = f"第 {day_no} 天" if day_no else ""
        if code == "CLAIMED":
            results[aid] = {"status": "ok", "message": report or "今日积分领取成功", "credits_num": credits, "streak": streak}
        elif code == "ALREADY":
            results[aid] = {"status": "already", "message": report or "今日已签到", "credits_num": credits, "streak": streak}
        elif code in ("PENDING", "INACTIVE"):
            results[aid] = {"status": "pending", "message": report or "查询完成", "credits_num": credits, "streak": streak}
        elif code in ("NO_SESSION", "NO_AUTH"):
            results[aid] = {"status": "auth_failed", "message": report or "登录态失效，请重新网页授权或导入 auth.json"}
        else:
            results[aid] = {"status": "error", "message": report or f"执行异常（{code}）"}
    return results


def _parse_trae_log(log_text: str, selected_records: list, mode: str) -> dict:
    """解析 Trae 签到（trae_checkin.py）或积分监控（trae_credit_monitor.py）日志。"""
    results = {}
    name_to_aid = {}
    for idx, (aid, ent) in enumerate(selected_records, 1):
        display = str(ent.get("remark") or ent.get("label") or aid)
        name_to_aid[display] = aid
        name_to_aid[f"账号{idx}"] = aid
        uid = str((ent.get("credentials") or {}).get("uid") or "").strip()
        if uid:
            name_to_aid[uid] = aid

    if mode == "query":
        for line in log_text.splitlines():
            s = line.strip()
            m_bal = re.match(r"^💰\s*(.+?)：已用\s*([\d,.]+)\s*·\s*剩余\s*([\d,.]+)", s)
            if m_bal:
                aid = name_to_aid.get(m_bal.group(1).strip())
                if aid:
                    rem = clean_points_number(float(m_bal.group(3).replace(",", "")))
                    results[aid] = {
                        "status": "ok",
                        "message": f"已用 {m_bal.group(2)} · 剩余 {m_bal.group(3)}",
                        "credits_num": rem,
                        "credits_text": f"剩余 {rem} 积分",
                    }
                continue
            m_pack = re.match(r"^📦\s*(.+?)：最早到期包\s*(.+?)\s*·\s*剩余\s*([\d,.]+)", s)
            if m_pack:
                aid = name_to_aid.get(m_pack.group(1).strip())
                if aid and aid in results:
                    results[aid]["expiry_text"] = f"最早 {m_pack.group(2)} 到期（剩 {m_pack.group(3)}）"
                continue
            m_err = re.match(r"^❌\s*\[(.+?)\]\s*(.+)$", s)
            if m_err:
                aid = name_to_aid.get(m_err.group(1).strip())
                if aid:
                    detail = m_err.group(2).strip()
                    st = "auth_failed" if "续期失败" in detail or "鉴权" in detail else "error"
                    results[aid] = {"status": st, "message": detail[:140]}
        for aid, _ in selected_records:
            results.setdefault(aid, {"status": "error", "message": "未采集到 Trae 积分查询回执"})
        return results

    # full 签到模式：读取逐账号终态行 `%s [%s] %s：%s`
    for line in log_text.splitlines():
        s = line.strip()
        m_row = re.match(r"^(?:✅|☑️|⏳|🚫|🔑|❌)\s*\[([^\]]+)\]\s*(.+?)：(.*)$", s)
        if not m_row:
            continue
        st_cn = m_row.group(1).strip()
        who = m_row.group(2).strip()
        detail = m_row.group(3).strip()
        aid = name_to_aid.get(who)
        if not aid:
            continue
        credits_num = _extract_first_number(detail, (r"余额\s*([\d,.]+)", r"积分\s*([\d,.]+)"))
        if st_cn == "签到成功":
            results[aid] = {"status": "ok", "message": detail[:150], "credits_num": credits_num}
        elif st_cn == "已签到":
            results[aid] = {"status": "already", "message": detail[:150], "credits_num": credits_num}
        elif st_cn in ("待重试", "待确认"):
            results[aid] = {"status": "rate_limited", "message": detail[:150], "credits_num": credits_num}
        elif st_cn in ("鉴权失败", "token失效", "无token"):
            results[aid] = {"status": "auth_failed", "message": detail[:150]}
        else:
            results[aid] = {"status": "error", "message": f"[{st_cn}] {detail}"[:150]}

    # 若某些账号处于当日冷却跳过，未进入 results 列表，捕获冷却提示
    for idx, (aid, ent) in enumerate(selected_records, 1):
        if aid in results:
            continue
        display = str(ent.get("remark") or ent.get("label") or aid)
        if re.search(rf"\[冷却\]\s*{re.escape(display)}", log_text):
            results[aid] = {"status": "rate_limited", "message": "9074 限流冷却中，本轮跳过等待下次补签"}
        else:
            results[aid] = {"status": "error", "message": "未采集到 Trae 签到终态回执"}
    return results


def _parse_doubaowork_log(log_text: str, selected_records: list) -> dict:
    """解析豆包工作纯接口日志。"""
    results = {}
    blocks = {}
    cur_idx = None
    for line in log_text.splitlines():
        m_hdr = re.search(r"👤\s*账号(\d+)", line)
        if m_hdr:
            cur_idx = int(m_hdr.group(1))
            blocks.setdefault(cur_idx, []).append(line)
            continue
        if line.strip().startswith("🫘 豆包工作每日奖励"):
            cur_idx = None
            continue
        if cur_idx is not None:
            blocks.setdefault(cur_idx, []).append(line)

    for idx, (aid, _ent) in enumerate(selected_records, 1):
        lines = blocks.get(idx) or []
        chunk = "\n".join(lines)
        if not chunk.strip():
            results[aid] = {"status": "error", "message": "未采集到豆包工作账号运行回执"}
            continue
        if "⛔ 登录态失效" in chunk or re.search(r"^\s*auth\s*:", chunk, re.M):
            err_line = next((l for l in lines if "⛔" in l or "auth:" in l), lines[-1])
            results[aid] = {"status": "auth_failed", "message": err_line.strip()[:150]}
            continue
        if "⏳ 限流" in chunk:
            err_line = next((l for l in lines if "⏳" in l), lines[-1])
            results[aid] = {"status": "rate_limited", "message": err_line.strip()[:150]}
            continue
        if "❌" in chunk or re.search(r"^\s*error\s*:", chunk, re.M):
            err_line = next((l for l in lines if "❌" in l or "error:" in l), lines[-1])
            results[aid] = {"status": "error", "message": err_line.strip()[:150]}
            continue

        credits_num = _extract_first_number(chunk, (r"奖励额度:\s*([\d,.]+)",))
        m_streak = re.search(r"连签:\s*(\d+)\s*天", chunk)
        streak = m_streak.group(1) if m_streak else ""
        m_st = re.search(r"^\s*(claimed|already|pending|inactive|ok|confirming)\s*:\s*(.+)$", chunk, re.M)
        if m_st:
            st_key = m_st.group(1).lower()
            st_msg = m_st.group(2).strip()[:150]
            mapped = "ok" if st_key in ("claimed", "ok") else ("already" if st_key == "already" else "pending")
            results[aid] = {
                "status": mapped,
                "message": st_msg,
                "credits_num": credits_num,
                "streak": streak,
            }
            continue
        results[aid] = {"status": "error", "message": "未识别到豆包工作明确签到回执"}
    return results


def parse_platform_run_output(
    platform_id: str,
    log_text: str,
    selected_records: list,
    mode: str,
    exit_code: int,
    cancelled: bool = False,
) -> dict:
    """统一入口：解析 6 大新平台运行日志，严格遵循绝不假绿原则。"""
    pid = str(platform_id or "").strip().lower()
    if pid == "raccoon":
        acc_res = _parse_raccoon_log(log_text, selected_records)
    elif pid in ("qoder_cn", "qoder_global"):
        acc_res = _parse_qoder_log(log_text, selected_records, mode)
    elif pid == "minimax":
        acc_res = _parse_minimax_log(log_text, selected_records)
    elif pid == "trae":
        acc_res = _parse_trae_log(log_text, selected_records, mode)
    elif pid == "doubaowork":
        acc_res = _parse_doubaowork_log(log_text, selected_records)
    else:
        raise ValueError(f"不支持解析该平台日志：{platform_id}")
    return _build_platform_summary(pid, mode, selected_records, acc_res, cancelled=cancelled, exit_code=exit_code)
