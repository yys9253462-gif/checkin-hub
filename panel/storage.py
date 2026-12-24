# -*- coding: utf-8 -*-
"""数据持久化层：配置管理、令牌保险库、运行记录数据库与会话存储。"""

import base64
import contextlib
import copy
import csv
import datetime
import errno
import hashlib
import io
import json
import math
import os
import re
import secrets
import sqlite3
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

# 北京时区常量（固定东八区，避免依赖系统时区数据包）
TZ_SHANGHAI = datetime.timezone(datetime.timedelta(hours=8))

# 国内版已知合法令牌签发域集合
ALLOWED_ISSUERS = {
    "https://www.codebuddy.cn/auth/realms/copilot",
    "https://www.workbuddy.cn/auth/realms/copilot",
    "https://copilot.tencent.com/auth/realms/copilot",
}

# 标准三段式令牌字符集校验（防止夹杂空格、换行或控制字符）
JWT_STRICT_RE = re.compile(r"^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$")
# 账号标识非法控制字符检测
CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
# 中国大陆 11 位手机号清洗匹配（兼容 +86 / 0086 / 86 前缀及空格横杠）
CN_PHONE_PREFIX_RE = re.compile(r"^(?:\+?86|0086)?(1[3-9]\d{9})$")
# 仅在明显分隔多条凭据时才把 @ 视为换行，避免误拆邮箱账号
AT_TOKEN_SEP_RE = re.compile(r"@(?=(?:eyJ|\+?\d{6,15}(?::|----|\||\t|,|;)))")
# 环境变量包装行匹配（兼容 WORKBUDDY_REFRESH_TOKEN / WB_ACCOUNTS / TOKENS 等常见变量名）
ENV_ASSIGN_RE = re.compile(
    r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]{1,63})\s*=\s*(.*)$"
)
# 常见导入导出格式元数据表（供服务端导出与前端展示共用）
CREDENTIAL_EXPORT_FORMATS = {
    "lines": {
        "label": "标准冒号行（手机号:AT:RT）",
        "ext": "txt",
        "mime": "text/plain; charset=utf-8",
        "desc": "每行一条，面板与上游脚本通用推荐格式",
    },
    "env": {
        "label": "环境变量单行（WORKBUDDY_REFRESH_TOKEN）",
        "ext": "env",
        "mime": "text/plain; charset=utf-8",
        "desc": "以 @ 拼接多账号，可直接填入青龙 / Docker / 自动化变量",
    },
    "json": {
        "label": "完整备份 JSON（含备注与启停状态）",
        "ext": "json",
        "mime": "application/json; charset=utf-8",
        "desc": "跨服务器无损迁移首选，完整保留备注与启用状态",
    },
    "agent2api": {
        "label": "Agent2API 批量导入（JSON）",
        "ext": "json",
        "mime": "application/json; charset=utf-8",
        "desc": "直接导入 Agent2API 反代网关（含 id / uid / 驼峰令牌）",
    },
    "magpie": {
        "label": "Magpie 专用导入（workbuddy）",
        "ext": "json",
        "mime": "application/json; charset=utf-8",
        "desc": "直导 Magpie「从文件导入账号」国内版（带防串区域名与双过期时间）",
    },
    "vault": {
        "label": "上游引擎字典（wb_refresh_tokens.json）",
        "ext": "json",
        "mime": "application/json; charset=utf-8",
        "desc": "兼容上游 workbuddy_daily.py 令牌池字典结构",
    },
    "csv": {
        "label": "表格文件 CSV（Excel / WPS 兼容）",
        "ext": "csv",
        "mime": "text/csv; charset=utf-8",
        "desc": "带表头与 UTF-8 签名，Excel 双击打开中文不乱码",
    },
    "tsv": {
        "label": "制表符文本 TSV（直接粘贴表格）",
        "ext": "tsv",
        "mime": "text/tab-separated-values; charset=utf-8",
        "desc": "Tab 分列，适合直接复制粘贴到在线表格",
    },
    "dash4": {
        "label": "四横杠分隔（手机号----AT----RT----备注）",
        "ext": "txt",
        "mime": "text/plain; charset=utf-8",
        "desc": "兼容各类批量账号管理工具常用格式",
    },
    "pipe": {
        "label": "竖线分隔（手机号|AT|RT|备注）",
        "ext": "txt",
        "mime": "text/plain; charset=utf-8",
        "desc": "简洁单行分隔格式，方便脚本切分处理",
    },
    "yaml": {
        "label": "结构化清单 YAML",
        "ext": "yaml",
        "mime": "text/yaml; charset=utf-8",
        "desc": "易读易审阅的配置清单格式，保留备注与状态",
    },
}

# 国际版导入导出格式元数据表（独立于国内版，绝不混用）
INTL_EXPORT_FORMATS = {
    "intl_lines": {
        "label": "国际版标准竖线行（备注|AT|uid|RT）",
        "ext": "txt",
        "mime": "text/plain; charset=utf-8",
        "desc": "上游 workbuddy_intl_daily.py 原生推荐格式，每行一条",
    },
    "intl_env": {
        "label": "国际版环境变量（WORKBUDDY_INTL_TOKENS）",
        "ext": "env",
        "mime": "text/plain; charset=utf-8",
        "desc": "以 & 拼接多账号，可直接填入青龙或自动化环境变量",
    },
    "json": {
        "label": "完整备份 JSON（含昵称、备注与启停状态）",
        "ext": "json",
        "mime": "application/json; charset=utf-8",
        "desc": "跨服务器无损迁移国际版首选格式",
    },
    "agent2api": {
        "label": "Agent2API 国际版导入（JSON）",
        "ext": "json",
        "mime": "application/json; charset=utf-8",
        "desc": "直接导入 Agent2API 国际版组（provider=workbuddy-intl，不串区）",
    },
    "magpie": {
        "label": "Magpie 专用导入（workbuddy-ai）",
        "ext": "json",
        "mime": "application/json; charset=utf-8",
        "desc": "直导 Magpie「从文件导入账号」国际版（www.workbuddy.ai，防串区）",
    },
    "intl_vault": {
        "label": "上游国际版字典（wb_intl_tokens.json）",
        "ext": "json",
        "mime": "application/json; charset=utf-8",
        "desc": "兼容上游国际版脚本令牌池字典结构",
    },
    "csv": {
        "label": "表格文件 CSV（Excel / WPS 兼容）",
        "ext": "csv",
        "mime": "text/csv; charset=utf-8",
        "desc": "带 UTF-8 签名，Excel 打开中文不乱码",
    },
    "yaml": {
        "label": "结构化清单 YAML",
        "ext": "yaml",
        "mime": "text/yaml; charset=utf-8",
        "desc": "易读易审阅的国际版账号清单格式",
    },
}

# 运行日志落库上限（防止异常脚本刷屏撑爆数据库）
MAX_STORED_LOG_CHARS = 2 * 1024 * 1024

# 默认定时计划（北京时间）：覆盖晨签、午检与 23:00-08:00 夜猫子窗口
DEFAULT_SCHEDULES = [
    {
        "id": "sch-morning",
        "name": "早间签到",
        "time": "07:00",
        "mode": "full",
        "edition": "cn",
        "enabled": True,
    },
    {
        "id": "sch-noon",
        "name": "午间补漏",
        "time": "12:00",
        "mode": "full",
        "edition": "cn",
        "enabled": True,
    },
    {
        "id": "sch-night",
        "name": "夜猫子窗口",
        "time": "23:30",
        "mode": "full",
        "edition": "cn",
        "enabled": True,
    },
]

# 默认配置结构
DEFAULT_CONFIG = {
    "auth": {
        "password_salt": "",
        "password_hash": "",
        "session_ttl_hours": 168,
    },
    "scheduler": {
        "enabled": True,
        "schedules": DEFAULT_SCHEDULES,
    },
    "task_options": {
        "cn_proxy": "",
        "tasks": "",
        "skip_tasks": "",
        "mp_gap": 45,
        "action_gap": 1.5,
        "makeup_max_per_run": 0,
        "no_desktop": False,
        "activity_chat_fallback": True,
        "activity_force_chat": False,
        "run_timeout_minutes": 45,
        "keep_runs": 120,
    },
    "intl_options": {
        "proxy": "",
        "models": "",
        "no_keepalive": False,
        "no_tasks": False,
        "run_timeout_minutes": 30,
    },
    "notify": {
        "policy": "fail",
        "telegram_bot_token": "",
        "telegram_chat_id": "",
        "telegram_api_base": "",
        "telegram_proxy": "",
        "pushplus_token": "",
        "bark_url": "",
        "wxpusher_app_token": "",
        "wxpusher_uid": "",
        "serverchan_sendkey": "",
        "wecom_webhook": "",
        "dingtalk_webhook": "",
        "dingtalk_secret": "",
    },
    "network": {
        "profiles": [],
        "bindings": {},
    },
}

# 敏感配置字段名集合（接口返回前端时统一脱敏）
NOTIFY_SECRET_FIELDS = {
    "telegram_bot_token",
    "telegram_chat_id",
    "telegram_api_base",
    "telegram_proxy",
    "pushplus_token",
    "bark_url",
    "wxpusher_app_token",
    "wxpusher_uid",
    "serverchan_sendkey",
    "wecom_webhook",
    "dingtalk_webhook",
    "dingtalk_secret",
}

# 须为网络地址的推送字段集合（企业微信允许仅填密钥或完整地址，单独校验）
NOTIFY_STRICT_URL_FIELDS = {
    "bark_url": "苹果端推送地址",
    "dingtalk_webhook": "钉钉机器人回调地址",
    "telegram_api_base": "电报机器人自定义接口地址",
}

# 电报机器人令牌与接收会话格式校验正则
TELEGRAM_BOT_TOKEN_RE = re.compile(r"^\d{5,16}:[A-Za-z0-9_-]{20,}$")
TELEGRAM_INT_CHAT_RE = re.compile(r"^-?[1-9]\d{0,19}$")
TELEGRAM_GROUP_CHAT_RE = re.compile(r"^-[1-9]\d{0,19}$")
TELEGRAM_USERNAME_RE = re.compile(r"^@[A-Za-z][A-Za-z0-9_]{3,63}$")
TELEGRAM_THREAD_ID_RE = re.compile(r"^[1-9]\d{0,12}$")


def now_shanghai() -> datetime.datetime:
    """获取当前北京时间对象。"""
    return datetime.datetime.now(TZ_SHANGHAI)


def now_str() -> str:
    """获取当前北京时间字符串（精确到秒）。"""
    return now_shanghai().strftime("%Y-%m-%d %H:%M:%S")


def mask_phone(phone: str) -> str:
    """手机号或账号标识脱敏显示。"""
    text = str(phone or "").strip()
    if len(text) >= 7:
        return f"{text[:3]}****{text[-2:]}"
    if len(text) >= 4:
        return f"{text[:2]}**{text[-1:]}"
    return text or "未知账号"


def mask_intl_uid(uid: str) -> str:
    """国际版账号编号脱敏显示。"""
    text = str(uid or "").strip()
    if not text:
        return "未知国际号"
    if len(text) >= 12:
        return f"{text[:4]}****{text[-4:]}"
    if len(text) >= 6:
        return f"{text[:2]}****{text[-2:]}"
    return f"{text[:2]}***"


def _looks_like_intl_token(val: str) -> bool:
    """判断字符串是否符合国际版令牌形态（标准 JWT 或无空白的长不透明令牌）。"""
    clean = str(val or "").strip()
    if len(clean) < 20 or len(clean) > 8192:
        return False
    if any(ch.isspace() for ch in clean) or CONTROL_CHAR_RE.search(clean):
        return False
    if JWT_STRICT_RE.match(clean):
        return True
    return bool(re.match(r"^[A-Za-z0-9._\-~+/=]{20,}$", clean))


def validate_intl_credential_pair(access_token: str, refresh_token: str = "") -> list:
    """校验国际版（workbuddy.ai）令牌对，拦截国内版令牌串区、伪造串与跨账号混配。"""
    errors = []
    at = str(access_token or "").strip()
    rt = str(refresh_token or "").strip()
    if not at and not rt:
        return ["访问令牌与刷新令牌不能同时为空"]

    at_payload = {}
    rt_payload = {}
    if at:
        if not _looks_like_intl_token(at):
            errors.append("国际版访问令牌格式不正确（包含非法空白或长度不足）")
        elif JWT_STRICT_RE.match(at):
            at_payload = decode_jwt_payload(at)
            iss = str(at_payload.get("iss") or "")
            if iss in ALLOWED_ISSUERS:
                errors.append("检测到国内版访问令牌，请导入至「国内版」而非「国际版」")
    if rt:
        if not _looks_like_intl_token(rt):
            errors.append("国际版刷新令牌格式不正确（包含非法空白或长度不足）")
        elif JWT_STRICT_RE.match(rt):
            rt_payload = decode_jwt_payload(rt)
            iss = str(rt_payload.get("iss") or "")
            if iss in ALLOWED_ISSUERS:
                errors.append("检测到国内版刷新令牌，请导入至「国内版」而非「国际版」")

    at_sub = str(at_payload.get("sub") or "").strip()
    rt_sub = str(rt_payload.get("sub") or "").strip()
    if at_sub and rt_sub and at_sub != rt_sub:
        errors.append("访问令牌与刷新令牌所属国际版账号不一致")
    return errors


def derive_intl_account_key(uid: str, access_token: str = "", refresh_token: str = "") -> str:
    """生成稳定的国际版账号主键：优先显式 uid → JWT sub → 令牌短指纹。"""
    clean_uid = CONTROL_CHAR_RE.sub("", str(uid or "").strip())
    if clean_uid and not any(ch.isspace() for ch in clean_uid) and not clean_uid.startswith("eyJ") and len(clean_uid) <= 80:
        return clean_uid
    for tok in (access_token, refresh_token):
        if tok and JWT_STRICT_RE.match(str(tok).strip()):
            sub = str(decode_jwt_payload(str(tok).strip()).get("sub") or "").strip()
            if sub and not any(ch.isspace() for ch in sub) and len(sub) <= 80:
                return sub
    seed = str(refresh_token or access_token or "").strip()
    digest = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:12]
    return f"intl_{digest}"


def _extract_intl_from_mapping(obj: dict, fallback_key: str = ""):
    """从 JSON / YAML / CSV 行映射中提取国际版账号条目。"""
    if not isinstance(obj, dict):
        return None
    norm = {str(k).strip().lower(): v for k, v in obj.items()}
    env_line = str(norm.get("env_line") or "").strip()
    if env_line and "|" in env_line:
        rec = _parse_single_intl_text_line(env_line)
        if rec:
            if not rec.get("uid") and norm.get("uid"):
                rec["uid"] = str(norm.get("uid")).strip()
            if not rec.get("remark") and (norm.get("remark") or norm.get("note")):
                rec["remark"] = _clean_import_remark(str(norm.get("remark") or norm.get("note") or ""))
            return rec

    at = str(
        norm.get("access_token")
        or norm.get("accesstoken")
        or norm.get("access")
        or norm.get("token")
        or norm.get("at")
        or ""
    ).strip()
    rt = str(
        norm.get("refresh_token")
        or norm.get("refreshtoken")
        or norm.get("refresh")
        or norm.get("rt")
        or ""
    ).strip()
    # 兼容 Agent2API / 客户端嵌套的 auth 与 account 对象
    auth_obj = obj.get("auth") if isinstance(obj.get("auth"), dict) else {}
    acct_obj = obj.get("account") if isinstance(obj.get("account"), dict) else {}
    if not at and auth_obj:
        at = str(auth_obj.get("accessToken") or auth_obj.get("access_token") or auth_obj.get("access") or auth_obj.get("token") or "").strip()
    if not rt and auth_obj:
        rt = str(auth_obj.get("refreshToken") or auth_obj.get("refresh_token") or auth_obj.get("refresh") or "").strip()
    if not at and not rt:
        return None
    raw_uid = str(
        norm.get("uid")
        or (acct_obj.get("uid") if acct_obj else "")
        or norm.get("user_id")
        or norm.get("userid")
        or ""
    ).strip()
    if not raw_uid:
        raw_id = str(norm.get("id") or fallback_key or "").strip()
        if raw_id.startswith("user-") and len(raw_id) > 5:
            raw_id = raw_id[5:].strip()
        raw_uid = raw_id
    uid = raw_uid
    if uid.startswith("eyJ") or "|" in uid:
        uid = ""
    remark = _clean_import_remark(
        str(norm.get("remark") or norm.get("note") or norm.get("name") or norm.get("accountid") or "")
    )
    nickname = _clean_import_remark(
        str(norm.get("nickname") or (acct_obj.get("nickname") if acct_obj else "") or norm.get("nick") or norm.get("accountid") or "")
    )
    enabled_val = _parse_optional_bool(norm.get("enabled"))
    return {
        "uid": uid,
        "access_token": at,
        "refresh_token": rt,
        "remark": remark,
        "nickname": nickname,
        "enabled": enabled_val,
    }


def _parse_single_intl_text_line(line: str):
    """解析单行国际版凭据：兼容 备注|AT|uid|RT、备注|AT|uid、备注|AT、纯AT 与四横杠。"""
    item = str(line or "").strip().strip('"\'')
    if not item or item.startswith("#"):
        return None
    m_env = ENV_ASSIGN_RE.match(item)
    if m_env:
        item = m_env.group(2).strip().strip('"\'')
        if not item:
            return None

    sep = None
    if "----" in item:
        sep = "----"
    elif "|" in item:
        sep = "|"
    elif "\t" in item:
        sep = "\t"

    if sep is not None:
        parts = [p.strip() for p in item.split(sep)]
        if len(parts) == 1:
            at = parts[0]
            if not _looks_like_intl_token(at):
                return None
            return {"uid": "", "access_token": at, "refresh_token": "", "remark": "", "nickname": "", "enabled": None}
        if len(parts) == 2:
            if _looks_like_intl_token(parts[0]) and _looks_like_intl_token(parts[1]):
                return {"uid": "", "access_token": parts[0], "refresh_token": parts[1], "remark": "", "nickname": "", "enabled": None}
            return {"uid": "", "access_token": parts[1], "refresh_token": "", "remark": _clean_import_remark(parts[0]), "nickname": "", "enabled": None}
        if len(parts) == 3:
            p2 = parts[2]
            if JWT_STRICT_RE.match(p2) or len(p2) > 80:
                return {"uid": "", "access_token": parts[1], "refresh_token": p2, "remark": _clean_import_remark(parts[0]), "nickname": "", "enabled": None}
            return {"uid": p2, "access_token": parts[1], "refresh_token": "", "remark": _clean_import_remark(parts[0]), "nickname": "", "enabled": None}
        return {
            "uid": parts[2],
            "access_token": parts[1],
            "refresh_token": parts[3],
            "remark": _clean_import_remark(parts[0]),
            "nickname": "",
            "enabled": None,
        }

    if _looks_like_intl_token(item):
        return {"uid": "", "access_token": item, "refresh_token": "", "remark": "", "nickname": "", "enabled": None}
    return None


def parse_intl_credential_payload(raw_text: str, default_remark: str = "", filename: str = "") -> dict:
    """智能识别并解析多格式国际版账号凭据（竖线行、环境变量、JSON、CSV、YAML）。"""
    text = str(raw_text or "").lstrip("\ufeff").strip()
    if not text:
        return {"detected_format": "空内容", "items": [], "errors": ["请先粘贴国际版凭据或选择文件"], "duplicate_count": 0}

    default_rm = _clean_import_remark(default_remark)
    candidates = []
    detected = ""
    parse_errors = []

    if text[0] in "{[":
        try:
            obj = json.loads(text)
            if isinstance(obj, list):
                detected = "国际版登录结果数组 JSON"
                for row in obj:
                    rec = _extract_intl_from_mapping(row)
                    if rec:
                        candidates.append(rec)
            elif isinstance(obj, dict):
                if isinstance(obj.get("accounts"), list):
                    detected = "面板国际版备份 JSON"
                    for row in obj["accounts"]:
                        rec = _extract_intl_from_mapping(row)
                        if rec:
                            candidates.append(rec)
                else:
                    direct = _extract_intl_from_mapping(obj)
                    if direct:
                        detected = "单账号凭据 JSON"
                        candidates.append(direct)
                    else:
                        detected = "上游国际版令牌池 JSON"
                        for k, v in obj.items():
                            if isinstance(v, dict):
                                rec = _extract_intl_from_mapping(v, fallback_key=str(k))
                                if rec:
                                    candidates.append(rec)
        except json.JSONDecodeError:
            pass

    if not candidates and ("," in text.splitlines()[0] and any(h in text.splitlines()[0].lower() for h in ("access_token", "refresh_token", "uid", "token"))):
        try:
            reader = csv.DictReader(io.StringIO(text))
            for row in reader:
                cleaned_row = {
                    k: (v[1:] if isinstance(v, str) and v.startswith("'") and len(v) > 1 and v[1] in "=+-@" else v)
                    for k, v in row.items()
                    if k is not None
                }
                rec = _extract_intl_from_mapping(cleaned_row)
                if rec:
                    candidates.append(rec)
            if candidates:
                detected = "表格文件 CSV"
        except Exception:
            pass

    if not candidates and re.search(r"^\s*-\s*(?:uid|remark|note|access_token|token)\s*:", text, re.MULTILINE):
        cur = {}
        for raw_ln in text.splitlines():
            s = raw_ln.strip()
            if not s or s.startswith("#"):
                continue
            if s.startswith("- "):
                if cur:
                    rec = _extract_intl_from_mapping(cur)
                    if rec:
                        candidates.append(rec)
                cur = {}
                s = s[2:].strip()
            if ":" in s:
                k, v = s.split(":", 1)
                cur[k.strip()] = v.strip().strip('"\'')
        if cur:
            rec = _extract_intl_from_mapping(cur)
            if rec:
                candidates.append(rec)
        if candidates:
            detected = "结构化清单 YAML"

    if not candidates:
        expanded_lines = []
        for raw_ln in text.splitlines():
            s = raw_ln.strip()
            if not s or s.startswith("#"):
                continue
            m_env = ENV_ASSIGN_RE.match(s)
            if m_env:
                detected = detected or f"环境变量（{m_env.group(1)}）"
                s = m_env.group(2).strip().strip('"\'')
            for piece in s.split("&"):
                p_clean = piece.strip()
                if p_clean:
                    expanded_lines.append(p_clean)
        for idx, piece in enumerate(expanded_lines, 1):
            rec = _parse_single_intl_text_line(piece)
            if rec:
                candidates.append(rec)
            else:
                parse_errors.append(f"第 {idx} 条无法识别为有效国际版凭据格式")
        if candidates and not detected:
            detected = "国际版竖线凭据（备注|AT|uid|RT）" if "|" in text else "国际版纯令牌文本"

    merged = {}
    order = []
    duplicate_count = 0
    for idx, rec in enumerate(candidates, 1):
        at = str(rec.get("access_token") or "").strip()
        rt = str(rec.get("refresh_token") or "").strip()
        errs = validate_intl_credential_pair(at, rt)
        if errs:
            parse_errors.append(f"第 {idx} 条被拦截：{'；'.join(errs)}")
            continue
        key = derive_intl_account_key(rec.get("uid", ""), at, rt)
        remark = _clean_import_remark(rec.get("remark") or "") or default_rm
        nickname = _clean_import_remark(rec.get("nickname") or "")
        enabled = rec.get("enabled")
        if key in merged:
            duplicate_count += 1
            old = merged[key]
            if at:
                old["access_token"] = at
            if rt:
                old["refresh_token"] = rt
            if remark:
                old["remark"] = remark
            if nickname:
                old["nickname"] = nickname
            if enabled is not None:
                old["enabled"] = enabled
        else:
            merged[key] = {
                "uid": key,
                "access_token": at,
                "refresh_token": rt,
                "remark": remark,
                "nickname": nickname,
                "enabled": enabled,
            }
            order.append(key)

    return {
        "detected_format": detected or "未识别格式",
        "items": [merged[k] for k in order],
        "errors": parse_errors[:25],
        "duplicate_count": duplicate_count,
    }


def mask_secret_preview(value: str) -> str:
    """把通知密钥、短会话编号或反代地址脱敏为首尾可辨识的安全摘要，绝不返回原文。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if "://" in text:
        try:
            parsed = urllib.parse.urlsplit(text)
            scheme = parsed.scheme.lower()
            if scheme and parsed.netloc:
                netloc = parsed.netloc
                if "@" in netloc:
                    netloc = netloc.rsplit("@", 1)[-1]
                rest = netloc + (parsed.path or "")
                if parsed.query:
                    rest += "?" + parsed.query
                if len(rest) <= 4:
                    return f"{scheme}://****"
                if len(rest) <= 10:
                    return f"{scheme}://{rest[:2]}****{rest[-2:]}"
                return f"{scheme}://{rest[:4]}****{rest[-4:]}"
        except Exception:
            pass
    n = len(text)
    if n <= 3:
        return "*" * n
    if n <= 6:
        return f"{text[:1]}****{text[-1:]}"
    if n <= 11:
        return f"{text[:2]}****{text[-2:]}"
    return f"{text[:4]}****{text[-4:]}"


def _safe_unix_ts(value) -> int:
    """安全将载荷时间字段转换为整数秒级时间戳，异常或溢出返回 0。"""
    if value is None or isinstance(value, bool):
        return 0
    try:
        num = float(value)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(num) or num <= 0:
        return 0
    # 兼容误传毫秒级时间戳并防止超出平台 datetime 范围
    if num > 10**12:
        num = num / 1000.0
    if num > 32503680000:  # 公元 3000 年上限
        return 0
    return int(num)


# 上游引擎积分分批到期行匹配正则（兼容单批明细段与 N 天内多批汇总段）
CREDIT_BATCH_SEG_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}|\d{2}-\d{2})\s*(到期|月包清零)\s*([0-9]+(?:\.[0-9]+)?)\s*分(?:[（(]([^）)]+)[）)])?$"
)
CREDIT_WINDOW_SEG_RE = re.compile(
    r"^(\d+)\s*天内共\s*(\d+)\s*批\s*([0-9]+(?:\.[0-9]+)?)\s*分$"
)


def clean_points_number(value):
    """将积分浮点值规整为干净的整数或最多两位小数。"""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return 0
    if not math.isfinite(num):
        return 0
    rounded = round(num, 2)
    if abs(rounded - round(rounded)) < 1e-6:
        return int(round(rounded))
    return rounded


def _parse_ref_date(ref_run_at: str, default_date: datetime.date) -> datetime.date:
    text = str(ref_run_at or "").strip()
    if len(text) >= 10:
        try:
            return datetime.date.fromisoformat(text[:10])
        except ValueError:
            pass
    return default_date


def _resolve_expiry_date(date_token: str, ref_date: datetime.date):
    token = str(date_token or "").strip()
    if len(token) == 10:
        try:
            return datetime.date.fromisoformat(token)
        except ValueError:
            return None
    parts = token.split("-")
    if len(parts) != 2:
        return None
    try:
        month, day = int(parts[0]), int(parts[1])
    except ValueError:
        return None
    for year_offset in range(0, 5):
        cand_year = ref_date.year + year_offset
        try:
            cand = datetime.date(cand_year, month, day)
        except ValueError:
            continue
        if year_offset == 0 and (cand - ref_date).days < -60:
            continue
        return cand
    return None


def _format_expiry_when(days_left: int) -> str:
    if days_left < 0:
        return "待刷新"
    if days_left == 0:
        return "今天到期"
    if days_left == 1:
        return "明天到期"
    if days_left == 2:
        return "后天到期"
    return f"{days_left} 天后"


def parse_credits_expiry_detail(
    raw_expiry: str,
    ref_run_at: str = "",
    now_dt: datetime.datetime = None,
) -> dict:
    """将引擎输出的积分到期流水行解析为前端可直接渲染的结构化分批到期摘要。"""
    empty_result = {
        "has_data": False,
        "raw": "",
        "urgency": "",
        "fallback_text": "",
        "nearest_date": "",
        "nearest_full_date": "",
        "nearest_tag": "",
        "nearest_points": 0,
        "nearest_batches": 0,
        "nearest_days_left": None,
        "nearest_when": "",
        "soon_days": 7,
        "soon_points": 0,
        "soon_batches": 0,
        "next_later_date": "",
        "next_later_full_date": "",
        "next_later_points": 0,
        "next_later_when": "",
        "monthly_date": "",
        "monthly_full_date": "",
        "monthly_points": 0,
        "monthly_days_left": None,
        "monthly_when": "",
        "buckets": [],
    }
    text = str(raw_expiry or "").strip()
    if not text:
        return empty_result

    clean_raw = re.sub(r"^[⏰⏳⚠️\s]+", "", text).strip()
    if not clean_raw:
        return empty_result

    base_now = now_dt.astimezone(TZ_SHANGHAI) if (now_dt and now_dt.tzinfo) else (now_dt or now_shanghai())
    today = base_now.date()
    ref_date = _parse_ref_date(ref_run_at, today)

    segments = [seg.strip() for seg in re.split(r"[｜|]+", clean_raw) if seg.strip()]
    grouped = {}
    window_days = None
    window_batches = None
    window_points = None

    for seg in segments:
        m_win = CREDIT_WINDOW_SEG_RE.match(seg)
        if m_win:
            try:
                window_days = int(m_win.group(1))
                window_batches = int(m_win.group(2))
                window_points = float(m_win.group(3))
            except ValueError:
                pass
            continue

        m_batch = CREDIT_BATCH_SEG_RE.match(seg)
        if m_batch:
            d_tok, tag, pts_raw, _orig_when = m_batch.groups()
            resolved = _resolve_expiry_date(d_tok, ref_date)
            if resolved is None:
                continue
            try:
                pts_val = float(pts_raw)
            except ValueError:
                continue
            if not math.isfinite(pts_val) or pts_val <= 0:
                continue
            full_str = resolved.strftime("%Y-%m-%d")
            short_str = resolved.strftime("%m-%d")
            days_left = (resolved - today).days
            b_key = (full_str, tag)
            if b_key not in grouped:
                grouped[b_key] = {
                    "date": short_str,
                    "full_date": full_str,
                    "tag": tag,
                    "points_float": pts_val,
                    "batches": 1,
                    "days_left": days_left,
                    "when": _format_expiry_when(days_left),
                }
            else:
                grouped[b_key]["points_float"] += pts_val
                grouped[b_key]["batches"] += 1

    if not grouped and window_points is None:
        fallback = dict(empty_result)
        fallback["has_data"] = True
        fallback["raw"] = clean_raw
        fallback["urgency"] = "normal"
        fallback["fallback_text"] = clean_raw
        return fallback

    sorted_buckets = sorted(
        grouped.values(),
        key=lambda item: (item["full_date"], 0 if item["tag"] == "到期" else 1),
    )
    buckets_public = [
        {
            "date": b["date"],
            "full_date": b["full_date"],
            "tag": b["tag"],
            "points": clean_points_number(b["points_float"]),
            "batches": b["batches"],
            "days_left": b["days_left"],
            "when": b["when"],
        }
        for b in sorted_buckets
    ]

    live_buckets = [b for b in sorted_buckets if b["days_left"] >= 0]
    nearest_src = live_buckets[0] if live_buckets else (sorted_buckets[-1] if sorted_buckets else None)

    soon_days = int(window_days) if (window_days and window_days > 0) else 7
    visible_soon = [b for b in sorted_buckets if 0 <= b["days_left"] <= soon_days]
    visible_soon_pts = sum(b["points_float"] for b in visible_soon)
    visible_soon_batches = sum(b["batches"] for b in visible_soon)

    if window_points is not None and (today - ref_date).days <= soon_days:
        expired_in_ref = [b for b in sorted_buckets if b["days_left"] < 0]
        expired_pts = sum(b["points_float"] for b in expired_in_ref)
        expired_batches = sum(b["batches"] for b in expired_in_ref)
        final_soon_pts = max(visible_soon_pts, window_points - expired_pts)
        final_soon_batches = max(visible_soon_batches, int(window_batches or 0) - expired_batches)
    else:
        final_soon_pts = visible_soon_pts
        final_soon_batches = visible_soon_batches

    monthly_candidates = [b for b in live_buckets if b["tag"] == "月包清零"] or [
        b for b in sorted_buckets if b["tag"] == "月包清零"
    ]
    monthly_src = monthly_candidates[0] if monthly_candidates else None

    later_promo = [b for b in live_buckets if b["tag"] == "到期" and b["days_left"] > soon_days]
    later_src = later_promo[0] if later_promo else None

    urgency = "normal"
    if nearest_src is not None and nearest_src["days_left"] == 0:
        urgency = "today"
    elif final_soon_pts > 0 or (nearest_src is not None and 0 <= nearest_src["days_left"] <= soon_days):
        urgency = "soon"

    result = dict(empty_result)
    result.update(
        {
            "has_data": True,
            "raw": clean_raw,
            "urgency": urgency,
            "soon_days": soon_days,
            "soon_points": clean_points_number(final_soon_pts),
            "soon_batches": int(max(0, final_soon_batches)),
            "buckets": buckets_public,
        }
    )
    if nearest_src is not None:
        result.update(
            {
                "nearest_date": nearest_src["date"],
                "nearest_full_date": nearest_src["full_date"],
                "nearest_tag": nearest_src["tag"],
                "nearest_points": clean_points_number(nearest_src["points_float"]),
                "nearest_batches": nearest_src["batches"],
                "nearest_days_left": nearest_src["days_left"],
                "nearest_when": nearest_src["when"],
            }
        )
    if later_src is not None:
        result.update(
            {
                "next_later_date": later_src["date"],
                "next_later_full_date": later_src["full_date"],
                "next_later_points": clean_points_number(later_src["points_float"]),
                "next_later_when": later_src["when"],
            }
        )
    if monthly_src is not None:
        result.update(
            {
                "monthly_date": monthly_src["date"],
                "monthly_full_date": monthly_src["full_date"],
                "monthly_points": clean_points_number(monthly_src["points_float"]),
                "monthly_days_left": monthly_src["days_left"],
                "monthly_when": monthly_src["when"],
            }
        )
    return result


def _format_ts_shanghai(ts: int) -> str:
    """安全将时间戳格式化为北京时间，异常返回空字符串。"""
    if ts <= 0:
        return ""
    try:
        return datetime.datetime.fromtimestamp(ts, TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return ""


def _parse_int_in_range(raw, default: int, min_val: int, max_val: int, label: str) -> int:
    """严格校验整数范围（拒绝布尔值、非有限数及非数字文本）。"""
    val = default if raw is None else raw
    if isinstance(val, bool):
        raise ValueError(f"{label}须为整数")
    if isinstance(val, float):
        if not math.isfinite(val) or not val.is_integer():
            raise ValueError(f"{label}须为整数")
        num = int(val)
    else:
        try:
            text = str(val).strip()
            if not text:
                raise ValueError("空值")
            num = int(text)
        except (TypeError, ValueError):
            raise ValueError(f"{label}格式不正确，请输入整数")
    if num < min_val or num > max_val:
        raise ValueError(f"{label}须在 {min_val} 至 {max_val} 之间")
    return num


def _parse_float_in_range(raw, default: float, min_val: float, max_val: float, label: str) -> float:
    """严格校验浮点数范围（拒绝布尔值、非数 NaN 与无穷大）。"""
    val = default if raw is None else raw
    if isinstance(val, bool):
        raise ValueError(f"{label}须为有效数值")
    try:
        num = float(val)
    except (TypeError, ValueError):
        raise ValueError(f"{label}格式不正确，请输入数值")
    if not math.isfinite(num):
        raise ValueError(f"{label}须为有效数值")
    if num < min_val or num > max_val:
        raise ValueError(f"{label}须在 {min_val:.1f} 至 {max_val:.1f} 之间")
    return num


def _validate_http_url(url: str, label: str) -> None:
    """校验推送回调地址必须为合法的 http 或 https 地址。"""
    if any(ch.isspace() for ch in str(url or "")):
        raise ValueError(f"{label}格式不正确，不能包含空格或空白字符")
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError:
        raise ValueError(f"{label}格式不正确，端口号无效")
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"{label}格式不正确，须以 http:// 或 https:// 开头并包含有效主机名")


def _validate_proxy_url(url: str, label: str = "电报机器人代理地址") -> None:
    """校验代理地址必须以 http://、https://、socks5:// 或 socks5h:// 开头并包含有效主机名。"""
    if any(ch.isspace() for ch in str(url or "")):
        raise ValueError(f"{label}格式不正确，不能包含空格或空白字符")
    try:
        parsed = urllib.parse.urlsplit(url)
        _ = parsed.port
    except ValueError:
        raise ValueError(f"{label}格式不正确，端口号无效")
    if (
        parsed.scheme.lower() not in ("http", "https", "socks5", "socks5h")
        or not parsed.netloc
        or not parsed.hostname
    ):
        raise ValueError(
            f"{label}格式不正确，须以 http://、https://、socks5:// 或 socks5h:// 开头并包含有效主机名"
        )


def parse_telegram_targets(raw_chat_id: str) -> list:
    """解析并严格校验电报接收会话目标，返回去重后的 (chat_id, message_thread_id_or_None) 列表。"""
    raw = str(raw_chat_id or "").strip()
    if not raw:
        raise ValueError("电报接收会话编号不能为空")
    tokens = [seg.strip() for seg in re.split(r"[,;，；\s]+", raw) if seg.strip()]
    if not tokens:
        raise ValueError("电报接收会话编号不能为空")

    targets = []
    seen = set()
    for item in tokens:
        thread_id = None
        if ":" in item or "/" in item:
            parts = re.split(r"[:/]", item)
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError(
                    f"电报接收会话编号格式不正确（{item[:40]}），超级群话题格式应为「-100群组编号:话题编号」"
                )
            chat_part, thread_part = parts[0].strip(), parts[1].strip()
            if not (TELEGRAM_GROUP_CHAT_RE.match(chat_part) or TELEGRAM_USERNAME_RE.match(chat_part)):
                raise ValueError(
                    f"电报话题所属群组编号格式不正确（{item[:40]}），群组须为负整数（如 -100...）或 @频道用户名"
                )
            if not TELEGRAM_THREAD_ID_RE.match(thread_part):
                raise ValueError(
                    f"电报话题编号格式不正确（{item[:40]}），话题编号须为正整数"
                )
            chat_id = chat_part
            thread_id = int(thread_part)
        else:
            if not (TELEGRAM_INT_CHAT_RE.match(item) or TELEGRAM_USERNAME_RE.match(item)):
                raise ValueError(
                    f"电报接收会话编号格式不正确（{item[:40]}），请填写数字编号、-100 群组编号、@频道用户名或 群组编号:话题编号"
                )
            chat_id = item

        pair = (chat_id, thread_id)
        if pair not in seen:
            seen.add(pair)
            targets.append(pair)
    return targets


def _validate_account_key(phone: str) -> str:
    """校验并清洗账号键名，阻断路径穿越与控制字符。"""
    key = str(phone or "").strip()
    if not key:
        raise ValueError("账号手机号不能为空")
    if len(key) > 64:
        raise ValueError("账号标识长度不能超过 64 个字符")
    if CONTROL_CHAR_RE.search(key) or "/" in key or "\\" in key or ".." in key:
        raise ValueError("账号标识包含非法字符，请填写正确的手机号或账号名称")
    return key


def decode_jwt_payload(token: str) -> dict:
    """本地解析令牌载荷（不验签，仅提取时间、类型与签发域元数据）。"""
    tok = str(token or "").strip()
    if not tok or tok.count(".") != 2 or not tok.startswith("eyJ"):
        return {}
    try:
        seg = tok.split(".")[1]
        pad = "=" * ((4 - len(seg) % 4) % 4)
        raw = base64.urlsafe_b64decode(seg + pad)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def inspect_token_meta(token: str) -> dict:
    """提取单条令牌的安全元数据摘要（不含任何原文）。"""
    tok = str(token or "").strip()
    if not tok:
        return {
            "present": False,
            "valid_jwt": False,
            "typ": "",
            "iss": "",
            "user": "",
            "iat_str": "",
            "exp_ts": 0,
            "exp_str": "",
            "days_left": None,
            "expired": False,
        }
    is_jwt = bool(JWT_STRICT_RE.match(tok))
    payload = decode_jwt_payload(tok) if is_jwt else {}
    exp_ts = _safe_unix_ts(payload.get("exp"))
    iat_ts = _safe_unix_ts(payload.get("iat"))
    now_ts = int(time.time())
    iat_str = _format_ts_shanghai(iat_ts)
    exp_str = _format_ts_shanghai(exp_ts)
    days_left = None
    expired = False
    if exp_ts > 0:
        days_left = round((exp_ts - now_ts) / 86400.0, 1)
        expired = exp_ts <= now_ts
    return {
        "present": True,
        "valid_jwt": is_jwt and bool(payload),
        "typ": str(payload.get("typ") or ""),
        "iss": str(payload.get("iss") or ""),
        "user": str(payload.get("preferred_username") or ""),
        "iat_str": iat_str,
        "exp_ts": exp_ts,
        "exp_str": exp_str,
        "days_left": days_left,
        "expired": expired,
    }


def validate_credential_pair(access_token: str, refresh_token: str) -> list:
    """本地校验访问令牌与刷新令牌结构，返回错误提示列表（为空代表通过）。"""
    errors = []
    at = str(access_token or "").strip()
    rt = str(refresh_token or "").strip()
    if not at and not rt:
        return ["访问令牌与刷新令牌不能同时为空"]
    payloads = {}
    for key_name, label, tok, expected_typ in (
        ("at", "访问令牌", at, "Bearer"),
        ("rt", "刷新令牌", rt, "Offline"),
    ):
        if not tok:
            continue
        if "$wbEncrypted" in tok or '"envelope"' in tok:
            errors.append(f"{label}是新版客户端加密信封，无法直接导入，请改用面板内的短信验证码登录")
            continue
        if not JWT_STRICT_RE.match(tok):
            errors.append(f"{label}格式不正确（应为标准三段式令牌且不能含空格换行，当前长度 {len(tok)}）")
            continue
        payload = decode_jwt_payload(tok)
        if not payload:
            errors.append(f"{label}内容损坏，无法解析载荷")
            continue
        payloads[key_name] = payload
        typ = str(payload.get("typ") or "")
        iss = str(payload.get("iss") or "")
        if typ and typ != expected_typ:
            errors.append(f"{label}类型异常（期望 {expected_typ}，实际为 {typ}），可能把两个令牌填反了")
        if iss and iss not in ALLOWED_ISSUERS:
            errors.append(f"{label}签发域不受国内版支持：{iss[:80]}")

    # 若同时提供访问令牌与刷新令牌且两者都有用户主体标识，校验是否属于同一账号
    if "at" in payloads and "rt" in payloads:
        at_sub = str(payloads["at"].get("sub") or "").strip()
        rt_sub = str(payloads["rt"].get("sub") or "").strip()
        at_user = str(payloads["at"].get("preferred_username") or "").strip()
        rt_user = str(payloads["rt"].get("preferred_username") or "").strip()
        if at_sub and rt_sub and at_sub != rt_sub:
            errors.append("访问令牌与刷新令牌的用户主体不一致，可能混填了两个不同账号的凭据")
        elif at_user and rt_user and at_user != rt_user:
            errors.append("访问令牌与刷新令牌所属账号不一致，可能混填了两个不同账号的凭据")
    return errors


def _normalize_possible_phone(raw: str) -> str:
    """若账号标识是带区号/分隔符的中国大陆 11 位手机号，清洗为纯 11 位；非手机号标识保持原样。"""
    text = str(raw or "").strip()
    if not text:
        return ""
    compact = re.sub(r"[\s\-()]+", "", text)
    m = CN_PHONE_PREFIX_RE.match(compact)
    if m:
        return m.group(1)
    return text


def _parse_optional_bool(val):
    """把多格式导入中的启用状态字段转为 True/False，未提供或无法判断则返回 None。"""
    if val is None:
        return None
    if isinstance(val, bool):
        return val
    if isinstance(val, (int, float)):
        return bool(int(val))
    low = str(val).strip().lower()
    if not low:
        return None
    if low in ("1", "true", "yes", "y", "on", "enabled", "active", "normal", "是", "启用", "开启", "正常"):
        return True
    if low in ("0", "false", "no", "n", "off", "disabled", "paused", "inactive", "否", "暂停", "禁用", "关闭", "停用"):
        return False
    return None


def _clean_import_remark(val: str) -> str:
    """清理导入备注中的控制字符与首尾空白，并限制最长 40 字。"""
    text = CONTROL_CHAR_RE.sub("", str(val or "").strip())
    return text[:40]


def _extract_from_mapping(obj: dict, fallback_phone: str = "") -> dict:
    """从任意风格的字典对象中提取凭据字段（兼容驼峰、下划线、中文字段名与嵌套 data）。"""
    if not isinstance(obj, dict):
        return {}
    # 兼容直接粘贴登录接口原样响应：{"code": 0, "data": {"accessToken": ..., "refreshToken": ...}}
    if isinstance(obj.get("data"), dict) and not any(
        k in obj for k in ("access_token", "accessToken", "refresh_token", "refreshToken", "at", "rt", "env_line")
    ):
        merged = dict(obj["data"])
        for k in ("phone", "account", "user", "username", "remark", "note", "enabled"):
            if k in obj and k not in merged:
                merged[k] = obj[k]
        obj = merged

    # 兼容官方客户端登录态与 Agent2API 嵌套结构：{"auth": {...}, "account": {...}}
    auth_nested = obj.get("auth") if isinstance(obj.get("auth"), dict) else {}
    acct_nested = obj.get("account") if isinstance(obj.get("account"), dict) else {}

    lower_map = {str(k).strip().lower(): v for k, v in obj.items()}

    def _pick(*keys):
        for k in keys:
            v = lower_map.get(k)
            if v is not None and str(v).strip() != "":
                return v
        return ""

    phone = _pick("phone", "account", "user", "username", "mobile", "uid_phone", "手机号", "账号", "账号标识")
    if not phone or isinstance(phone, dict):
        raw_id = str(_pick("id") or "").strip()
        # Agent2API 的合成主键（user-<uid>）不是手机号，留空交由令牌载荷 preferred_username 反推真实手机号
        is_agent2api_id = raw_id.startswith("user-") and (
            "uid" in lower_map or "provider" in lower_map or bool(acct_nested.get("uid"))
        )
        phone = "" if is_agent2api_id else raw_id
    at = _pick("access_token", "accesstoken", "at", "token", "access", "访问令牌")
    rt = _pick("refresh_token", "refreshtoken", "rt", "refresh", "刷新令牌")
    if not at and auth_nested:
        at = auth_nested.get("accessToken") or auth_nested.get("access_token") or auth_nested.get("token") or ""
    if not rt and auth_nested:
        rt = auth_nested.get("refreshToken") or auth_nested.get("refresh_token") or ""
    remark = _pick("remark", "note", "memo", "label", "name", "accountid", "comment", "备注", "说明")
    # 若仅由 Agent2API / Magpie 导出填充的脱敏手机号充当 name/accountId（无单独 remark），回导时不污染备注栏
    if remark and "remark" not in lower_map and "note" not in lower_map:
        nick_val = str(lower_map.get("nickname") or "").strip()
        if (str(remark).strip() == nick_val and "****" in nick_val) or (
            "****" in str(remark) and "accountid" in lower_map and str(remark).strip() == str(lower_map.get("accountid") or "").strip()
        ):
            remark = ""
    enabled_raw = None
    for k in ("enabled", "enable", "active", "is_enabled", "status", "启用", "启用状态", "状态"):
        if k in lower_map and lower_map[k] is not None and str(lower_map[k]).strip() != "":
            enabled_raw = lower_map[k]
            break
    env_line = _pick("env_line", "line", "credential", "cred", "raw", "凭据")

    # 若对象中未单独拆出 AT/RT，但提供了 env_line / credential 字符串，则交由行解析补全
    if not at and not rt and env_line:
        parsed_line = _parse_single_text_record(str(env_line))
        if parsed_line and not parsed_line.get("error"):
            phone = phone or parsed_line.get("phone", "")
            at = parsed_line.get("access_token", "")
            rt = parsed_line.get("refresh_token", "")
            remark = remark or parsed_line.get("remark", "")

    return {
        "phone": str(phone or fallback_phone or "").strip(),
        "access_token": str(at or "").strip(),
        "refresh_token": str(rt or "").strip(),
        "remark": _clean_import_remark(remark),
        "enabled": _parse_optional_bool(enabled_raw),
    }


def _parse_single_text_record(line: str) -> dict:
    """解析单条非结构化文本凭据，支持冒号、四横杠、竖线、制表符、逗号、分号与键值对混排。"""
    item = str(line or "").strip()
    if not item or item.startswith("#") or item.startswith("//"):
        return {}
    # 剥离可能包裹整行的成对引号
    if len(item) >= 2 and item[0] == item[-1] and item[0] in ('"', "'"):
        item = item[1:-1].strip()
    if not item:
        return {}
    if "$wbEncrypted" in item or '"envelope"' in item:
        return {"error": "是新版客户端加密信封，请使用短信验证码登录获取明文凭据"}

    # 剥离单行环境变量前缀（如 export WORKBUDDY_REFRESH_TOKEN=... 或 WB_TOKEN=...）
    m_env = ENV_ASSIGN_RE.match(item)
    if m_env:
        val_part = m_env.group(2).strip()
        if len(val_part) >= 2 and val_part[0] == val_part[-1] and val_part[0] in ('"', "'"):
            val_part = val_part[1:-1].strip()
        # 仅当值部分明显像凭据而非普通键值对（如 phone=...）时剥离外层变量名
        if "eyJ" in val_part or ":" in val_part or "----" in val_part or "|" in val_part:
            key_low = m_env.group(1).lower()
            if key_low not in ("phone", "account", "access_token", "accesstoken", "refresh_token", "refreshtoken", "at", "rt"):
                item = val_part

    # 兼容空格分隔的 key=value 混排（例如 phone=138... access_token=eyJ... refresh_token=eyJ... remark=主力）
    if re.search(r"\b(?:access_token|accessToken|refresh_token|refreshToken|at|rt)\s*=", item, re.I):
        kv_pairs = re.findall(
            r'([A-Za-z_\u4e00-\u9fa5]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s,;]+))',
            item,
        )
        if kv_pairs:
            kv_dict = {k: (v1 or v2 or v3) for k, v1, v2, v3 in kv_pairs}
            extracted = _extract_from_mapping(kv_dict)
            if extracted.get("access_token") or extracted.get("refresh_token"):
                return extracted

    # 依次探测显式多列分隔符：仅当拆分后确实切出至少一个独立标准 JWT 时才采纳，防止备注内含逗号/分号/竖线误拆冒号行
    parts = None
    sep_used = ""
    candidates = []
    if "----" in item:
        candidates.append(("----", [p.strip() for p in item.split("----")]))
    if "||" in item and "|" not in item.replace("||", ""):
        candidates.append(("||", [p.strip() for p in item.split("||")]))
    elif "|" in item:
        candidates.append(("|", [p.strip() for p in item.split("|")]))
    if "\t" in item:
        candidates.append(("\t", [p.strip() for p in item.split("\t")]))
    if ";" in item and "eyJ" in item:
        candidates.append((";", [p.strip() for p in item.split(";")]))
    if "," in item and "eyJ" in item:
        try:
            row = next(csv.reader([item]))
            candidates.append((",", [p.strip() for p in row]))
        except Exception:
            candidates.append((",", [p.strip() for p in item.split(",")]))

    for cand_sep, cand_parts in candidates:
        if any(JWT_STRICT_RE.match(p) for p in cand_parts):
            parts = cand_parts
            sep_used = cand_sep
            break

    phone, at, rt, remark, enabled = "", "", "", "", None

    if parts is not None:
        # 过滤纯空尾列，但保留中间空占位（如 手机号||RT 或 手机号----''----RT）
        while len(parts) > 3 and not parts[-1]:
            parts.pop()
        if len(parts) >= 4:
            # 判断前两列是否就是 AT, RT（省略手机号场景）
            if parts[0].startswith("eyJ"):
                at, rt, remark = parts[0], parts[1], parts[2]
                enabled = _parse_optional_bool(parts[3])
            else:
                phone, at, rt, remark = parts[0], parts[1], parts[2], parts[3]
                if len(parts) >= 5:
                    enabled = _parse_optional_bool(parts[4])
        elif len(parts) == 3:
            if parts[0].startswith("eyJ") and parts[1].startswith("eyJ"):
                at, rt, remark = parts[0], parts[1], parts[2]
            else:
                phone, at, rt = parts[0], parts[1], parts[2]
        elif len(parts) == 2:
            left, right = parts[0], parts[1]
            if left.startswith("eyJ"):
                at, rt = left, right
            else:
                phone = left
                right_meta = inspect_token_meta(right)
                if right_meta["typ"] == "Bearer":
                    at = right
                else:
                    rt = right
        elif len(parts) == 1:
            parts = None

    if parts is None:
        # 兼容中文全角冒号误输入（仅在无英文冒号时替换）
        colon_item = item.replace("：", ":") if (":" not in item and "：" in item) else item
        # 尝试识别带第 4 段备注的「手机号:AT:RT:备注」，前提是第 2/3 段均为合法 JWT 或空占位
        cparts4 = colon_item.split(":", 3)
        if len(cparts4) == 4:
            _p1, _p2 = cparts4[1].strip(), cparts4[2].strip()
            _p1_ok = (not _p1) or bool(JWT_STRICT_RE.match(_p1))
            _p2_ok = (not _p2) or bool(JWT_STRICT_RE.match(_p2))
            if (_p1 or _p2) and _p1_ok and _p2_ok:
                phone, at, rt, remark = (
                    cparts4[0].strip(),
                    _p1,
                    _p2,
                    cparts4[3].strip(),
                )
            else:
                cparts4 = []
        if len(cparts4) != 4:
            cparts = colon_item.split(":", 2)
            if len(cparts) == 3:
                phone, at, rt = cparts[0].strip(), cparts[1].strip(), cparts[2].strip()
            elif len(cparts) == 2:
                left, right = cparts[0].strip(), cparts[1].strip()
                if left.startswith("eyJ"):
                    at, rt = left, right
                else:
                    phone = left
                    right_meta = inspect_token_meta(right)
                    if right_meta["typ"] == "Bearer":
                        at = right
                    else:
                        rt = right
            else:
                meta = inspect_token_meta(colon_item)
                if meta["typ"] == "Offline":
                    rt = colon_item
                    phone = meta["user"]
                elif meta["typ"] == "Bearer" or colon_item.startswith("eyJ"):
                    at = colon_item
                    phone = meta["user"]
                else:
                    return {"error": "无法识别格式，支持冒号 / 四横杠 / 竖线 / CSV / JSON / YAML 等格式"}

    return {
        "phone": phone,
        "access_token": at,
        "refresh_token": rt,
        "remark": _clean_import_remark(remark),
        "enabled": enabled,
        "_sep": sep_used or ":",
    }


def _parse_json_candidates(text: str) -> tuple:
    """尝试解析任意形态的 JSON / NDJSON，返回 (是否命中JSON, 格式名, 原始记录列表, 错误列表)。"""
    stripped = text.strip()
    if not stripped:
        return False, "", [], []

    # 1. 尝试整体 JSON 解析
    if stripped[0] in ("{", "["):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = None
        if data is not None:
            records = []
            errors = []
            if isinstance(data, list):
                fmt_name = "JSON 数组（兼容上游登录工具导出）"
                for idx, elem in enumerate(data, 1):
                    if isinstance(elem, dict):
                        rec = _extract_from_mapping(elem)
                        rec["_label"] = f"第 {idx} 项"
                        records.append(rec)
                    elif isinstance(elem, str):
                        rec = _parse_single_text_record(elem)
                        if rec:
                            rec["_label"] = f"第 {idx} 项"
                            records.append(rec)
                    else:
                        errors.append(f"第 {idx} 项不是合法的账号对象或凭据字符串")
                return True, fmt_name, records, errors
            if isinstance(data, dict):
                # 1a. 标准面板备份或嵌套 accounts / items / list / data 数组
                arr = None
                for key in ("accounts", "items", "list", "credentials", "tokens"):
                    if isinstance(data.get(key), list):
                        arr = data[key]
                        break
                if arr is not None:
                    fmt_name = "JSON 备份清单"
                    for idx, elem in enumerate(arr, 1):
                        if isinstance(elem, dict):
                            rec = _extract_from_mapping(elem)
                            rec["_label"] = f"第 {idx} 项"
                            records.append(rec)
                        elif isinstance(elem, str):
                            rec = _parse_single_text_record(elem)
                            if rec:
                                rec["_label"] = f"第 {idx} 项"
                                records.append(rec)
                        else:
                            errors.append(f"第 {idx} 项格式无效")
                    return True, fmt_name, records, errors

                # 1b. 单账号对象（或官方登录响应 {"code": 0, "data": {"accessToken": ...}}）
                single = _extract_from_mapping(data)
                if single.get("access_token") or single.get("refresh_token"):
                    single["_label"] = "JSON 对象"
                    return True, "JSON 单账号对象", [single], []

                # 1c. 账号字典映射（兼容 accounts_vault.json 与 wb_refresh_tokens.json）
                dict_records = []
                for k, v in data.items():
                    if isinstance(v, dict):
                        rec = _extract_from_mapping(v, fallback_phone=str(k))
                        rec["_label"] = f"键 {mask_phone(str(k))}"
                        dict_records.append(rec)
                    elif isinstance(v, str) and ("eyJ" in v or "$wbEncrypted" in v):
                        rec = _parse_single_text_record(v)
                        if rec:
                            if not rec.get("phone"):
                                rec["phone"] = str(k)
                            rec["_label"] = f"键 {mask_phone(str(k))}"
                            dict_records.append(rec)
                if dict_records:
                    return True, "JSON 账号字典（保险库 / 引擎池格式）", dict_records, []
                return True, "JSON", [], ["JSON 中未找到任何可识别的账号凭据字段"]

    # 2. 尝试 NDJSON / JSONL（每非空行均为独立 JSON 对象）
    non_empty = [ln.strip() for ln in stripped.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if non_empty and all(ln.startswith("{") and ln.endswith("}") for ln in non_empty):
        records = []
        errors = []
        for idx, ln in enumerate(non_empty, 1):
            try:
                obj = json.loads(ln)
            except Exception:
                errors.append(f"第 {idx} 行 JSON 语法无效")
                continue
            if isinstance(obj, dict):
                rec = _extract_from_mapping(obj)
                rec["_label"] = f"第 {idx} 行"
                records.append(rec)
            else:
                errors.append(f"第 {idx} 行不是 JSON 对象")
        return True, "NDJSON / JSONL 逐行对象", records, errors

    return False, "", [], []


def _parse_yaml_or_ini_candidates(text: str, filename: str = "") -> tuple:
    """零依赖轻量解析 YAML 列表清单与 INI 分节格式，返回 (是否命中, 格式名, 原始记录列表, 错误列表)。"""
    fn_low = str(filename or "").strip().lower()
    lines = text.splitlines()
    non_empty = [ln for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    if not non_empty:
        return False, "", [], []

    # 1. INI 分节格式：[13800000001]\naccess_token=...\nrefresh_token=...
    if any(re.match(r"^\s*\[[^\[\]]+\]\s*$", ln) for ln in non_empty) and any(
        re.match(r"^\s*(?:access_token|refresh_token|at|rt)\s*=", ln, re.I) for ln in non_empty
    ):
        records = []
        current = None
        for ln in non_empty:
            m_sec = re.match(r"^\s*\[([^\[\]]+)\]\s*$", ln)
            if m_sec:
                if current:
                    records.append(current)
                current = {"_section": m_sec.group(1).strip()}
                continue
            if current is not None and "=" in ln:
                k, v = ln.split("=", 1)
                val = v.strip()
                if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                    val = val[1:-1]
                current[k.strip()] = val
        if current:
            records.append(current)
        extracted = []
        for idx, obj in enumerate(records, 1):
            sec = obj.pop("_section", "")
            rec = _extract_from_mapping(obj, fallback_phone=sec)
            rec["_label"] = f"第 {idx} 节"
            extracted.append(rec)
        return True, "INI 配置分节", extracted, []

    # 2. YAML 列表格式（以 "- phone:" / "accounts:" 等开头或 .yaml/.yml 扩展名）
    yaml_item_re = re.compile(r"^\s*-\s*([A-Za-z_\u4e00-\u9fa5]+)\s*:\s*(.*)$")
    yaml_kv_re = re.compile(r"^\s+([A-Za-z_\u4e00-\u9fa5]+)\s*:\s*(.*)$")
    looks_yaml = fn_low.endswith((".yaml", ".yml")) or any(
        yaml_item_re.match(ln) and yaml_item_re.match(ln).group(1).lower()
        in ("phone", "account", "access_token", "accesstoken", "refresh_token", "refreshtoken", "at", "rt", "手机号", "账号")
        for ln in non_empty
    )
    if looks_yaml:
        raw_objs = []
        cur = None

        def _unquote_yaml(s: str) -> str:
            val = s.strip()
            if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
                if val[0] == '"':
                    try:
                        return json.loads(val)
                    except Exception:
                        return val[1:-1]
                return val[1:-1].replace("''", "'")
            return val

        for ln in non_empty:
            m_item = yaml_item_re.match(ln)
            if m_item:
                if cur:
                    raw_objs.append(cur)
                cur = {m_item.group(1).strip(): _unquote_yaml(m_item.group(2))}
                continue
            m_kv = yaml_kv_re.match(ln)
            if m_kv and cur is not None:
                cur[m_kv.group(1).strip()] = _unquote_yaml(m_kv.group(2))
                continue
            # 支持 `-` 独占一行后跟缩进键值
            if re.match(r"^\s*-\s*$", ln):
                if cur:
                    raw_objs.append(cur)
                cur = {}
        if cur:
            raw_objs.append(cur)
        if raw_objs:
            extracted = []
            for idx, obj in enumerate(raw_objs, 1):
                rec = _extract_from_mapping(obj)
                rec["_label"] = f"第 {idx} 项"
                extracted.append(rec)
            return True, "YAML 账号清单", extracted, []

    return False, "", [], []


def _parse_csv_or_tsv_candidates(text: str, filename: str = "") -> tuple:
    """检测并解析带表头的 CSV / TSV 表格文件，返回 (是否命中, 格式名, 原始记录列表, 错误列表)。"""
    fn_low = str(filename or "").strip().lower()
    raw_lines = [ln for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    if not raw_lines:
        return False, "", [], []

    first = raw_lines[0]
    header_keywords = {
        "phone", "account", "id", "user", "username", "mobile",
        "access_token", "accesstoken", "at", "token",
        "refresh_token", "refreshtoken", "rt",
        "remark", "note", "memo", "enabled", "status",
        "手机号", "账号", "访问令牌", "刷新令牌", "备注", "状态", "启用",
    }

    delimiter = None
    if "\t" in first:
        cand_cols = [c.strip().strip('"').strip("'").lower() for c in first.split("\t")]
        if sum(1 for c in cand_cols if c in header_keywords) >= 2:
            delimiter = "\t"
    if delimiter is None and "," in first:
        try:
            cand_cols = [c.strip().lower() for c in next(csv.reader([first]))]
        except Exception:
            cand_cols = []
        if sum(1 for c in cand_cols if c in header_keywords) >= 2:
            delimiter = ","
    if delimiter is None and fn_low.endswith(".tsv"):
        delimiter = "\t"
    elif delimiter is None and fn_low.endswith(".csv"):
        delimiter = ","

    if delimiter is None:
        return False, "", [], []

    fmt_name = "TSV 制表符表格" if delimiter == "\t" else "CSV 表格"
    reader = csv.reader(io.StringIO("\n".join(raw_lines)), delimiter=delimiter)
    rows = [r for r in reader if any(cell.strip() for cell in r)]
    if not rows:
        return True, fmt_name, [], ["表格中未找到有效数据行"]

    first_norm = [c.strip().lower() for c in rows[0]]
    has_header = sum(1 for c in first_norm if c in header_keywords) >= 2 and not any(
        c.startswith("eyj") for c in first_norm
    )

    records = []
    if has_header:
        headers = [c.strip() for c in rows[0]]
        for idx, row in enumerate(rows[1:], 2):
            row_map = {}
            for col_i, h in enumerate(headers):
                if col_i < len(row):
                    val = row[col_i].strip()
                    # 去除导出时为防表格公式注入而添加的前置单引号
                    if h.lower() in ("remark", "note", "memo", "备注") and len(val) >= 2 and val[0] == "'" and val[1] in ("=", "+", "-", "@"):
                        val = val[1:]
                    row_map[h] = val
            rec = _extract_from_mapping(row_map)
            rec["_label"] = f"第 {idx} 行"
            records.append(rec)
    else:
        for idx, row in enumerate(rows, 1):
            rec = _parse_single_text_record(delimiter.join(row))
            if rec:
                rec["_label"] = f"第 {idx} 行"
                records.append(rec)

    return True, fmt_name, records, []


def _expand_env_multiline_blocks(text: str) -> tuple:
    """识别并展开类似 WORKBUDDY_REFRESH_TOKEN=\"...多行...\" 的环境变量定义。"""
    stripped = text.strip()
    m = re.match(r'^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=\s*(["\'])([\s\S]*)\1\s*$', stripped)
    if m and ("eyJ" in m.group(2) or "$wbEncrypted" in m.group(2)):
        return True, m.group(2)
    return False, text


def parse_credential_payload(raw_text: str, filename: str = "", deduplicate: bool = True) -> dict:
    """全格式智能解析导入凭据，返回结构化结果字典：
    {
      "detected_format": str,
      "items": [{"phone", "access_token", "refresh_token", "remark", "enabled"}],
      "errors": [str, ...],
      "duplicate_count": int,
    }
    """
    normalized = str(raw_text or "").lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    if not normalized.strip():
        return {"detected_format": "空内容", "items": [], "errors": [], "duplicate_count": 0}

    detected_format = ""
    raw_records = []
    pre_errors = []

    # 1. JSON / NDJSON 优先识别
    hit, fmt, recs, errs = _parse_json_candidates(normalized)
    if hit:
        detected_format, raw_records, pre_errors = fmt, recs, errs
    else:
        # 2. YAML / INI 结构化配置
        hit, fmt, recs, errs = _parse_yaml_or_ini_candidates(normalized, filename=filename)
        if hit:
            detected_format, raw_records, pre_errors = fmt, recs, errs
        else:
            # 3. 带表头或显式扩展名的 CSV / TSV
            hit, fmt, recs, errs = _parse_csv_or_tsv_candidates(normalized, filename=filename)
            if hit:
                detected_format, raw_records, pre_errors = fmt, recs, errs
            else:
                # 4. 环境变量 / 多分隔符逐行格式（冒号、四横杠、竖线、Tab、逗号、分号、@ 拼接）
                env_wrapped, body_text = _expand_env_multiline_blocks(normalized)
                has_at_sep = bool(AT_TOKEN_SEP_RE.search(body_text))
                expanded = AT_TOKEN_SEP_RE.sub("\n", body_text)
                seps_seen = set()
                has_env_line = env_wrapped
                for idx, line in enumerate(expanded.splitlines(), 1):
                    s = line.strip()
                    if not s or s.startswith("#") or s.startswith("//"):
                        continue
                    if ENV_ASSIGN_RE.match(s) and not s.lower().startswith(("phone=", "account=", "access_token=", "refresh_token=")):
                        has_env_line = True
                    rec = _parse_single_text_record(s)
                    if not rec:
                        continue
                    rec["_label"] = f"第 {idx} 行"
                    if rec.get("_sep"):
                        seps_seen.add(rec["_sep"])
                    raw_records.append(rec)
                if has_env_line or has_at_sep:
                    detected_format = "环境变量 / @ 拼接格式"
                elif "----" in seps_seen:
                    detected_format = "四横杠分隔（----）"
                elif "|" in seps_seen or "||" in seps_seen:
                    detected_format = "竖线分隔（|）"
                elif "\t" in seps_seen:
                    detected_format = "制表符分隔（TSV）"
                elif "," in seps_seen or ";" in seps_seen:
                    detected_format = "逗号 / 分号分隔"
                else:
                    detected_format = "标准冒号行（手机号:AT:RT）"

    # 统一字段标准化、严格安全校验与可选同批去重合并
    errors = list(pre_errors)
    raw_valid_items = []
    dedup_order = []
    dedup_map = {}
    duplicate_count = 0

    for rec in raw_records:
        label = str(rec.get("_label") or "凭据项")
        if rec.get("error"):
            errors.append(f"{label}{rec['error']}")
            continue
        at = str(rec.get("access_token") or "").strip()
        rt = str(rec.get("refresh_token") or "").strip()
        phone = _normalize_possible_phone(str(rec.get("phone") or "").strip())
        remark = _clean_import_remark(rec.get("remark") or "")
        enabled = rec.get("enabled")

        if not phone and at:
            phone = _normalize_possible_phone(str(decode_jwt_payload(at).get("preferred_username") or "").strip())
        if not phone and rt:
            phone = _normalize_possible_phone(str(decode_jwt_payload(rt).get("preferred_username") or "").strip())
        if not phone:
            errors.append(f"{label}缺少手机号且无法从令牌反推，请补充账号标识")
            continue
        try:
            phone = _validate_account_key(phone)
        except ValueError as exc:
            errors.append(f"{label}：{exc}")
            continue
        pair_errors = validate_credential_pair(at, rt)
        if pair_errors:
            errors.append(f"{label}（{mask_phone(phone)}）：{'；'.join(pair_errors)}")
            continue
        item = {
            "phone": phone,
            "access_token": at,
            "refresh_token": rt,
            "remark": remark,
            "enabled": enabled,
        }
        raw_valid_items.append(item)
        if phone in dedup_map:
            duplicate_count += 1
            prev = dedup_map[phone]
            merged_at = item["access_token"] or prev["access_token"]
            merged_rt = item["refresh_token"] or prev["refresh_token"]
            if validate_credential_pair(merged_at, merged_rt):
                merged_at = item["access_token"]
                merged_rt = item["refresh_token"]
            dedup_map[phone] = {
                "phone": phone,
                "access_token": merged_at,
                "refresh_token": merged_rt,
                "remark": item["remark"] or prev["remark"],
                "enabled": item["enabled"] if item["enabled"] is not None else prev["enabled"],
            }
        else:
            dedup_order.append(phone)
            dedup_map[phone] = item

    valid_items = [dedup_map[k] for k in dedup_order] if deduplicate else raw_valid_items
    return {
        "detected_format": detected_format or "自动识别",
        "items": valid_items,
        "errors": errors,
        "duplicate_count": duplicate_count if deduplicate else 0,
    }


def parse_credential_lines(raw_text: str) -> tuple:
    """解析多格式导入文本，返回 (合法账号列表, 错误明细列表)（向后兼容旧接口）。"""
    parsed = parse_credential_payload(raw_text, deduplicate=False)
    return parsed["items"], parsed["errors"]


def _escape_csv_cell(val: str) -> str:
    """防御 Excel / WPS 表格公式注入，仅对危险首字符补充单引号前缀。"""
    text = str(val or "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _yaml_quote(val: str) -> str:
    """安全序列化单个 YAML 字符串字段（使用标准 JSON 双引号转义，兼容所有 YAML 1.2 解析器）。"""
    return json.dumps(str(val or ""), ensure_ascii=False)


def _format_delimited_remark(val: str, sep: str) -> str:
    """清理单行分隔格式中的备注，避免备注内包含分隔符或换行破坏列结构。"""
    text = _clean_import_remark(val).replace("\r", " ").replace("\n", " ")
    if sep:
        text = text.replace(sep, " ")
    return text.strip()


def _is_transient_replace_error(exc: OSError) -> bool:
    """判断文件替换异常是否为 Windows/类 Unix 短暂占用引起的瞬时错误。"""
    if isinstance(exc, PermissionError):
        return True
    err_no = getattr(exc, "errno", None)
    win_err = getattr(exc, "winerror", None)
    return err_no in (errno.EACCES, errno.EBUSY, errno.ETXTBSY) or win_err in (5, 32, 33)


def _replace_with_retry(src_path: str, dst_path: str, max_attempts: int = 6) -> None:
    """以有限短退避重试原子替换文件，规避瞬时文件占用引发的写入失败。"""
    for attempt in range(max_attempts):
        try:
            os.replace(src_path, dst_path)
            return
        except OSError as exc:
            if attempt >= max_attempts - 1 or not _is_transient_replace_error(exc):
                raise
            time.sleep(0.02 * (attempt + 1))


def _atomic_write_json(path: Path, payload: dict, mode: int = 0o600) -> None:
    """以原子替换方式写入敏感配置文件，避免中断写入半截文件或瞬时占用失败。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(path.parent))
    try:
        try:
            os.fchmod(fd, mode)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "wb") as fp:
            fp.write(raw)
            fp.flush()
            os.fsync(fp.fileno())
        _replace_with_retry(tmp_name, str(path))
        try:
            os.chmod(str(path), mode)
        except OSError:
            pass
    except Exception:
        try:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _deep_merge(base: dict, override: dict) -> dict:
    """递归合并配置字典，保证新增默认字段向后兼容。"""
    merged = copy.deepcopy(base)
    if not isinstance(override, dict):
        return merged
    for key, val in override.items():
        if key in merged and isinstance(merged[key], dict) and isinstance(val, dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = copy.deepcopy(val)
    return merged


class PanelStore:
    """面板统一数据访问对象（线程安全，数据库连接自动回收）。"""

    def __init__(self, data_dir: str):
        self.data_dir = Path(data_dir).resolve()
        self.state_dir = self.data_dir / "state"
        self.intl_state_dir = self.data_dir / "intl_state"
        self.config_path = self.data_dir / "config.json"
        self.vault_path = self.data_dir / "accounts_vault.json"
        self.intl_vault_path = self.data_dir / "intl_accounts_vault.json"
        self.db_path = self.data_dir / "panel.db"
        self._lock = threading.RLock()
        self._last_prune_monotonic = 0.0

        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.intl_state_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(self.data_dir), 0o700)
            os.chmod(str(self.state_dir), 0o700)
            os.chmod(str(self.intl_state_dir), 0o700)
        except OSError:
            pass

        self._init_db()
        self.prune_expired_records(force=True)
        if not self.config_path.exists():
            _atomic_write_json(self.config_path, copy.deepcopy(DEFAULT_CONFIG), 0o600)
        if not self.vault_path.exists():
            _atomic_write_json(self.vault_path, {}, 0o600)
        if not self.intl_vault_path.exists():
            _atomic_write_json(self.intl_vault_path, {}, 0o600)

        # 多平台物理隔离保险库（6 个新增平台均置于 data/platforms/<pid>/，不触碰原有双区文件）
        from .platforms import PlatformVaultStore
        self.platforms = PlatformVaultStore(self.data_dir, self._lock)

    @contextlib.contextmanager
    def _connect(self):
        """以受控上下文打开 SQLite 连接，退出时必然提交或回滚并显式关闭连接。"""
        conn = sqlite3.connect(str(self.db_path), timeout=15)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA busy_timeout=15000")
            conn.execute("PRAGMA foreign_keys=ON")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS runs (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        edition TEXT NOT NULL DEFAULT 'cn',
                        trigger_type TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        target_account TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL,
                        started_at TEXT NOT NULL,
                        finished_at TEXT NOT NULL DEFAULT '',
                        duration_sec REAL NOT NULL DEFAULT 0,
                        exit_code INTEGER,
                        total_accounts INTEGER NOT NULL DEFAULT 0,
                        ok_accounts INTEGER NOT NULL DEFAULT 0,
                        fail_accounts INTEGER NOT NULL DEFAULT 0,
                        summary_json TEXT NOT NULL DEFAULT '{}',
                        log_text TEXT NOT NULL DEFAULT ''
                    );
                    CREATE TABLE IF NOT EXISTS sessions (
                        token_hash TEXT PRIMARY KEY,
                        created_at INTEGER NOT NULL,
                        expires_at INTEGER NOT NULL,
                        client_ip TEXT NOT NULL DEFAULT '',
                        user_agent TEXT NOT NULL DEFAULT ''
                    );
                    CREATE TABLE IF NOT EXISTS login_attempts (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        client_ip TEXT NOT NULL,
                        attempted_at INTEGER NOT NULL,
                        success INTEGER NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(id DESC);
                    CREATE INDEX IF NOT EXISTS idx_attempts_ip_time ON login_attempts(client_ip, attempted_at);
                    """
                )
                # 兼容旧版本已存在数据库：自动平滑补齐 runs.edition 列
                cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(runs)").fetchall()}
                if "edition" not in cols:
                    conn.execute("ALTER TABLE runs ADD COLUMN edition TEXT NOT NULL DEFAULT 'cn'")
            try:
                os.chmod(str(self.db_path), 0o600)
            except OSError:
                pass

    # ---------------- 配置读写 ----------------

    def load_config(self) -> dict:
        """读取完整面板配置（自动补齐缺失默认字段）。"""
        with self._lock:
            try:
                raw = json.loads(self.config_path.read_text(encoding="utf-8"))
            except Exception:
                raw = {}
            return _deep_merge(DEFAULT_CONFIG, raw)

    def save_config(self, cfg: dict) -> dict:
        """保存完整面板配置并返回规范化结果。"""
        with self._lock:
            merged = _deep_merge(DEFAULT_CONFIG, cfg)
            _atomic_write_json(self.config_path, merged, 0o600)
            return merged

    def update_auth_password(self, salt_hex: str, hash_hex: str) -> None:
        """在内部互斥锁保护下原子更新管理员密码盐值与摘要。"""
        with self._lock:
            cfg = self.load_config()
            cfg["auth"]["password_salt"] = str(salt_hex)
            cfg["auth"]["password_hash"] = str(hash_hex)
            self.save_config(cfg)

    def get_public_config(self) -> dict:
        """返回面向前端展示的脱敏配置（隐藏密码哈希与通知密钥原文）。"""
        cfg = self.load_config()
        notify_raw = cfg.get("notify") or {}
        notify_view = {
            "policy": notify_raw.get("policy", "fail"),
            "configured_channels": [],
            "fields": {},
        }
        channel_checks = [
            ("telegram", bool(notify_raw.get("telegram_bot_token") and notify_raw.get("telegram_chat_id"))),
            ("pushplus", bool(notify_raw.get("pushplus_token"))),
            ("bark", bool(notify_raw.get("bark_url"))),
            ("wxpusher", bool(notify_raw.get("wxpusher_app_token") and notify_raw.get("wxpusher_uid"))),
            ("serverchan", bool(notify_raw.get("serverchan_sendkey"))),
            ("wecom", bool(notify_raw.get("wecom_webhook"))),
            ("dingtalk", bool(notify_raw.get("dingtalk_webhook"))),
        ]
        for ch_name, ok in channel_checks:
            if ok:
                notify_view["configured_channels"].append(ch_name)
        for field in NOTIFY_SECRET_FIELDS:
            val = str(notify_raw.get(field) or "")
            notify_view["fields"][field] = {
                "configured": bool(val),
                "preview": mask_secret_preview(val),
            }
        from .platforms import ALL_PLATFORM_IDS
        sched_raw = cfg.get("scheduler") or {}
        sched_items = []
        for s_item in (sched_raw.get("schedules") or []):
            if isinstance(s_item, dict):
                normalized_s = dict(s_item)
                raw_ed = str(normalized_s.get("edition") or "cn").strip().lower()
                normalized_s["edition"] = raw_ed if raw_ed in ALL_PLATFORM_IDS else "cn"
                sched_items.append(normalized_s)

        task_raw = cfg.get("task_options") or {}
        cn_proxy_val = str(task_raw.get("cn_proxy") or "").strip()
        task_view = {k: v for k, v in task_raw.items() if k != "cn_proxy"}
        task_view["cn_proxy_configured"] = bool(cn_proxy_val)
        task_view["cn_proxy_preview"] = mask_secret_preview(cn_proxy_val)

        intl_raw = cfg.get("intl_options") or {}
        intl_proxy_val = str(intl_raw.get("proxy") or "").strip()
        intl_view = {
            "proxy_configured": bool(intl_proxy_val),
            "proxy_preview": mask_secret_preview(intl_proxy_val),
            "models": str(intl_raw.get("models") or ""),
            "no_keepalive": bool(intl_raw.get("no_keepalive", False)),
            "no_tasks": bool(intl_raw.get("no_tasks", False)),
            "run_timeout_minutes": int(intl_raw.get("run_timeout_minutes", 30)),
        }
        return {
            "scheduler": {
                "enabled": bool(sched_raw.get("enabled", True)),
                "schedules": sched_items,
            },
            "task_options": task_view,
            "intl_options": intl_view,
            "notify": notify_view,
        }

    def update_scheduler_config(self, enabled: bool, schedules: list) -> dict:
        """校验并更新定时计划列表（支持全部 8 个已注册平台调度）。"""
        from .platforms import ALL_PLATFORM_IDS, PLATFORM_REGISTRY, get_platform_valid_modes
        time_re = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
        cleaned = []
        seen_ids = set()
        enabled_times = set()
        if not isinstance(schedules, list):
            raise ValueError("定时计划列表格式不正确")
        if len(schedules) > 48:
            raise ValueError("最多支持配置 48 条定时计划")
        for idx, item in enumerate(schedules):
            if not isinstance(item, dict):
                raise ValueError(f"第 {idx + 1} 条计划格式错误")
            t_str = str(item.get("time") or "").strip()
            if not time_re.match(t_str):
                raise ValueError(f"第 {idx + 1} 条时间格式无效（应为 24 小时制 HH:MM）：{t_str}")
            edition = str(item.get("edition") or "cn").strip().lower()
            if edition not in ALL_PLATFORM_IDS:
                raise ValueError(f"不支持的平台或版区标识：{edition}")
            mode = str(item.get("mode") or "full").strip()
            if mode not in get_platform_valid_modes(edition):
                p_name = PLATFORM_REGISTRY[edition]["name"]
                raise ValueError(f"平台「{p_name}」不支持的执行模式：{mode}")
            sid = CONTROL_CHAR_RE.sub("", str(item.get("id") or "").strip())[:48] or f"sch-{secrets.token_hex(4)}"
            if sid in seen_ids:
                sid = f"{sid}-{idx}"
            seen_ids.add(sid)
            name = CONTROL_CHAR_RE.sub("", str(item.get("name") or f"定时任务 {t_str}").strip())[:32] or f"定时任务 {t_str}"
            is_enabled = bool(item.get("enabled", True))
            if is_enabled:
                if t_str in enabled_times:
                    raise ValueError(f"存在重复的启用时间点（{t_str}），同一分钟仅支持配置一条启用计划")
                enabled_times.add(t_str)
            cleaned.append(
                {
                    "id": sid,
                    "name": name,
                    "time": t_str,
                    "mode": mode,
                    "edition": edition,
                    "enabled": is_enabled,
                }
            )
        cleaned.sort(key=lambda x: x["time"])
        with self._lock:
            cfg = self.load_config()
            cfg["scheduler"] = {
                "enabled": bool(enabled),
                "schedules": cleaned,
            }
            self.save_config(cfg)
            return cfg["scheduler"]

    def update_intl_options(self, data: dict) -> dict:
        """校验并更新国际版执行与代理策略（代理留空保留原值，传 clear_proxy 清空）。"""
        if not isinstance(data, dict):
            raise ValueError("国际版参数格式无效")
        timeout_min = _parse_int_in_range(data.get("run_timeout_minutes"), 30, 5, 120, "国际版超时时间（分钟）")
        models = CONTROL_CHAR_RE.sub("", str(data.get("models") or "").strip())[:300]
        clear_proxy = bool(data.get("clear_proxy", False))
        new_proxy_raw = str(data.get("proxy") or "").strip() if ("proxy" in data and not clear_proxy) else ""
        if new_proxy_raw:
            if CONTROL_CHAR_RE.search(new_proxy_raw) or len(new_proxy_raw) > 512:
                raise ValueError("国际版代理地址包含非法字符或长度超限")
            _validate_proxy_url(new_proxy_raw, "国际版代理地址")

        with self._lock:
            cfg = self.load_config()
            old_intl = cfg.get("intl_options") or {}
            if clear_proxy:
                final_proxy = ""
            elif new_proxy_raw:
                final_proxy = new_proxy_raw
            else:
                final_proxy = str(old_intl.get("proxy") or "")
            cfg["intl_options"] = {
                "proxy": final_proxy,
                "models": models,
                "no_keepalive": bool(data.get("no_keepalive", False)),
                "no_tasks": bool(data.get("no_tasks", False)),
                "run_timeout_minutes": timeout_min,
            }
            self.save_config(cfg)
        return self.get_public_config()["intl_options"]

    def update_task_options(self, data: dict) -> dict:
        """校验并更新国内版签到任务运行参数与可选专属代理（代理留空保留原值，传 clear_cn_proxy 清空）。"""
        if not isinstance(data, dict):
            raise ValueError("任务参数格式无效")
        mp_gap = _parse_int_in_range(data.get("mp_gap"), 45, 5, 180, "小程序对话间隔（秒）")
        action_gap = _parse_float_in_range(data.get("action_gap"), 1.5, 1.0, 10.0, "写动作间隔（秒）")
        makeup_max = _parse_int_in_range(data.get("makeup_max_per_run"), 0, 0, 31, "单次补签上限")
        timeout_min = _parse_int_in_range(data.get("run_timeout_minutes"), 45, 5, 180, "单次超时时间（分钟）")
        keep_runs = _parse_int_in_range(data.get("keep_runs"), 120, 10, 1000, "历史日志保留条数")

        tasks = CONTROL_CHAR_RE.sub("", str(data.get("tasks") or "").strip())[:300]
        skip_tasks = CONTROL_CHAR_RE.sub("", str(data.get("skip_tasks") or "").strip())[:300]
        clear_cn_proxy = bool(data.get("clear_cn_proxy", False))
        new_cn_proxy_raw = str(data.get("cn_proxy") or "").strip() if ("cn_proxy" in data and not clear_cn_proxy) else ""
        if new_cn_proxy_raw:
            if CONTROL_CHAR_RE.search(new_cn_proxy_raw) or len(new_cn_proxy_raw) > 512:
                raise ValueError("国内版代理地址包含非法字符或长度超限")
            _validate_proxy_url(new_cn_proxy_raw, "国内版代理地址")

        with self._lock:
            cfg = self.load_config()
            old_opts = cfg.get("task_options") or {}
            if clear_cn_proxy:
                final_cn_proxy = ""
            elif new_cn_proxy_raw:
                final_cn_proxy = new_cn_proxy_raw
            else:
                final_cn_proxy = str(old_opts.get("cn_proxy") or "")
            cfg["task_options"] = {
                "cn_proxy": final_cn_proxy,
                "tasks": tasks,
                "skip_tasks": skip_tasks,
                "mp_gap": mp_gap,
                "action_gap": round(action_gap, 1),
                "makeup_max_per_run": makeup_max,
                "no_desktop": bool(data.get("no_desktop", False)),
                "activity_chat_fallback": bool(data.get("activity_chat_fallback", True)),
                "activity_force_chat": bool(data.get("activity_force_chat", False)),
                "run_timeout_minutes": timeout_min,
                "keep_runs": keep_runs,
            }
            self.save_config(cfg)
        return self.get_public_config()["task_options"]

    def update_notify_config(self, data: dict) -> dict:
        """更新通知策略与渠道密钥（空字符串保留原值，传 clear_fields 清空指定渠道）。"""
        if not isinstance(data, dict):
            raise ValueError("通知配置格式无效")
        policy = str(data.get("policy") or "fail").strip()
        if policy not in {"fail", "always", "off"}:
            raise ValueError("通知策略只能为 fail / always / off")
        raw_clear = data.get("clear_fields")
        if raw_clear is None:
            clear_fields = set()
        elif isinstance(raw_clear, list):
            clear_fields = {str(x) for x in raw_clear}
        else:
            raise ValueError("清空字段清单格式不正确")

        validated_updates = {}
        for field in NOTIFY_SECRET_FIELDS:
            if field in clear_fields:
                continue
            if field in data:
                val = str(data.get(field) or "").strip()
                if not val:
                    continue
                if CONTROL_CHAR_RE.search(val):
                    raise ValueError(f"通知配置项（{field}）包含非法换行或控制字符")
                if len(val) > 512:
                    raise ValueError(f"通知配置项（{field}）长度超限")
                if field in NOTIFY_STRICT_URL_FIELDS:
                    _validate_http_url(val, NOTIFY_STRICT_URL_FIELDS[field])
                elif field == "telegram_bot_token":
                    if not TELEGRAM_BOT_TOKEN_RE.match(val):
                        raise ValueError("电报机器人令牌格式不正确，应为 BotFather 签发的「数字编号:密钥」格式")
                elif field == "telegram_chat_id":
                    parse_telegram_targets(val)
                elif field == "telegram_proxy":
                    _validate_proxy_url(val, "电报机器人代理地址")
                elif field == "wecom_webhook" and ("://" in val or val.lower().startswith("http")):
                    _validate_http_url(val, "企业微信机器人回调地址")
                validated_updates[field] = val

        with self._lock:
            cfg = self.load_config()
            notify = cfg.get("notify") or {}
            notify["policy"] = policy
            for field in NOTIFY_SECRET_FIELDS:
                if field in clear_fields:
                    notify[field] = ""
                elif field in validated_updates:
                    notify[field] = validated_updates[field]
            cfg["notify"] = notify
            self.save_config(cfg)
        return self.get_public_config()["notify"]

    # ---------------- 网络与代理中心（线路池、路由绑定与级联同步） ----------------

    def _read_target_proxy_unlocked(self, cfg: dict, target: str) -> str:
        tid = str(target or "").strip().lower()
        if tid == "cn":
            return str((cfg.get("task_options") or {}).get("cn_proxy") or "").strip()
        if tid == "intl":
            return str((cfg.get("intl_options") or {}).get("proxy") or "").strip()
        if tid == "telegram":
            return str((cfg.get("notify") or {}).get("telegram_proxy") or "").strip()
        from .platforms import is_generic_platform
        if is_generic_platform(tid):
            return str(self.platforms.load_options(tid).get("proxy") or "").strip()
        return ""

    def _write_target_proxy_unlocked(self, cfg: dict, target: str, proxy_url: str) -> bool:
        """将代理地址原子写回目标原有存储位；若修改了 cfg 返回 True。"""
        tid = str(target or "").strip().lower()
        clean = str(proxy_url or "").strip()
        if tid == "cn":
            opts = cfg.setdefault("task_options", {})
            opts["cn_proxy"] = clean
            return True
        if tid == "intl":
            opts = cfg.setdefault("intl_options", {})
            opts["proxy"] = clean
            return True
        if tid == "telegram":
            notify = cfg.setdefault("notify", {})
            notify["telegram_proxy"] = clean
            return True
        from .platforms import is_generic_platform
        if is_generic_platform(tid):
            if clean:
                self.platforms.update_options(tid, {"proxy": clean})
            else:
                self.platforms.update_options(tid, {"clear_proxy": True})
            return False
        raise ValueError(f"不支持代理配置的目标：{tid}")

    def _load_network_section_unlocked(self, cfg: dict) -> tuple:
        net = cfg.get("network") if isinstance(cfg.get("network"), dict) else {}
        raw_profiles = net.get("profiles") if isinstance(net.get("profiles"), list) else []
        profiles = []
        seen_ids = set()
        for item in raw_profiles:
            if not isinstance(item, dict):
                continue
            pid = str(item.get("id") or "").strip()
            url = str(item.get("url") or "").strip()
            if not pid or pid in seen_ids or not url:
                continue
            seen_ids.add(pid)
            region = str(item.get("region") or "custom").strip().lower()
            if region not in ("cn", "global", "custom"):
                region = "custom"
            profiles.append(
                {
                    "id": pid,
                    "name": CONTROL_CHAR_RE.sub("", str(item.get("name") or pid).strip())[:36] or pid,
                    "region": region,
                    "url": url,
                    "note": CONTROL_CHAR_RE.sub("", str(item.get("note") or "").strip())[:80],
                    "created_at": str(item.get("created_at") or ""),
                    "updated_at": str(item.get("updated_at") or ""),
                }
            )
        raw_bindings = net.get("bindings") if isinstance(net.get("bindings"), dict) else {}
        bindings = {}
        for k, v in raw_bindings.items():
            tk = str(k or "").strip().lower()
            pv = str(v or "").strip()
            if tk and pv in seen_ids:
                bindings[tk] = pv
        return profiles, bindings

    def get_target_proxy(self, target: str) -> str:
        with self._lock:
            cfg = self.load_config()
            return self._read_target_proxy_unlocked(cfg, target)

    def get_network_profile_url(self, profile_id: str) -> str:
        pid = str(profile_id or "").strip()
        if not pid:
            return ""
        with self._lock:
            cfg = self.load_config()
            profiles, _ = self._load_network_section_unlocked(cfg)
            for item in profiles:
                if item["id"] == pid:
                    return item["url"]
            return ""

    def get_public_network_config(self) -> dict:
        """返回面向前端的脱敏网络线路池、全平台路由总表与统计摘要（绝不返回任何明文代理密码）。"""
        from .network_probe import NETWORK_GROUPS, NETWORK_TARGETS

        with self._lock:
            cfg = self.load_config()
            profiles, bindings = self._load_network_section_unlocked(cfg)
            profile_map = {p["id"]: p for p in profiles}
            bound_by_profile = {p["id"]: [] for p in profiles}

            routes = []
            proxied_count = 0
            direct_count = 0
            custom_count = 0
            adoptable_targets = []

            for meta in NETWORK_TARGETS:
                tid = meta["id"]
                if not meta["supports_proxy"]:
                    routes.append(
                        {
                            **meta,
                            "mode": "unsupported",
                            "profile_id": "",
                            "profile_name": "",
                            "proxy_configured": False,
                            "proxy_preview": "",
                        }
                    )
                    continue

                actual_proxy = self._read_target_proxy_unlocked(cfg, tid)
                bound_pid = bindings.get(tid, "")
                bound_prof = profile_map.get(bound_pid) if bound_pid else None

                if actual_proxy and bound_prof and bound_prof["url"] == actual_proxy:
                    mode = "profile"
                    profile_id = bound_prof["id"]
                    profile_name = bound_prof["name"]
                    bound_by_profile[profile_id].append(tid)
                    proxied_count += 1
                elif actual_proxy:
                    mode = "custom"
                    profile_id = ""
                    profile_name = ""
                    proxied_count += 1
                    custom_count += 1
                    adoptable_targets.append(
                        {
                            "id": tid,
                            "name": meta["name"],
                            "proxy_preview": mask_secret_preview(actual_proxy),
                        }
                    )
                else:
                    mode = "direct"
                    profile_id = ""
                    profile_name = ""
                    direct_count += 1

                routes.append(
                    {
                        **meta,
                        "mode": mode,
                        "profile_id": profile_id,
                        "profile_name": profile_name,
                        "proxy_configured": bool(actual_proxy),
                        "proxy_preview": mask_secret_preview(actual_proxy) if actual_proxy else "",
                    }
                )

            pub_profiles = []
            for p in profiles:
                pub_profiles.append(
                    {
                        "id": p["id"],
                        "name": p["name"],
                        "region": p["region"],
                        "note": p["note"],
                        "url_configured": True,
                        "url_preview": mask_secret_preview(p["url"]),
                        "bound_targets": list(bound_by_profile.get(p["id"], [])),
                        "created_at": p["created_at"],
                        "updated_at": p["updated_at"],
                    }
                )

            return {
                "profiles": pub_profiles,
                "routes": routes,
                "groups": [
                    {"id": g["id"], "label": g["label"], "targets": list(g["targets"])}
                    for g in NETWORK_GROUPS.values()
                ],
                "summary": {
                    "profile_count": len(pub_profiles),
                    "proxied_count": proxied_count,
                    "direct_count": direct_count,
                    "custom_count": custom_count,
                    "adoptable_targets": adoptable_targets,
                },
            }

    def create_network_profile(self, data: dict) -> dict:
        """新增一条可复用代理线路（支持填代理地址，或从现有平台已存独立代理无明文收编）。"""
        from .network_probe import PROXY_SUPPORTED_TARGETS

        if not isinstance(data, dict):
            raise ValueError("代理线路参数格式无效")
        name = CONTROL_CHAR_RE.sub("", str(data.get("name") or "").strip())[:36]
        if not name:
            raise ValueError("请输入代理线路名称（例如：呼和浩特国内出口）")
        region = str(data.get("region") or "cn").strip().lower()
        if region not in ("cn", "global", "custom"):
            raise ValueError("线路区域分类仅支持 cn / global / custom")
        note = CONTROL_CHAR_RE.sub("", str(data.get("note") or "").strip())[:80]
        adopt_target = str(data.get("adopt_from_target") or "").strip().lower()
        raw_url = str(data.get("url") or "").strip()
        auto_bind_matching = bool(data.get("auto_bind_matching", True))

        with self._lock:
            cfg = self.load_config()
            profiles, bindings = self._load_network_section_unlocked(cfg)
            if len(profiles) >= 24:
                raise ValueError("代理线路池最多支持保存 24 条线路")

            if adopt_target:
                if adopt_target not in PROXY_SUPPORTED_TARGETS:
                    raise ValueError(f"不支持从目标 {adopt_target} 收编代理")
                final_url = self._read_target_proxy_unlocked(cfg, adopt_target)
                if not final_url:
                    raise ValueError("该目标当前未配置独立代理，无法收编")
            else:
                if not raw_url:
                    raise ValueError("请填写代理地址（例如 http://user:pass@host:port 或 socks5h://...）")
                if CONTROL_CHAR_RE.search(raw_url) or len(raw_url) > 512:
                    raise ValueError("代理地址包含非法字符或长度超限")
                _validate_proxy_url(raw_url, "代理线路地址")
                final_url = raw_url

            pid = f"pf-{secrets.token_hex(4)}"
            ts = now_str()
            profiles.append(
                {
                    "id": pid,
                    "name": name,
                    "region": region,
                    "url": final_url,
                    "note": note,
                    "created_at": ts,
                    "updated_at": ts,
                }
            )
            adopted_targets = []
            if adopt_target or auto_bind_matching:
                for tid in PROXY_SUPPORTED_TARGETS:
                    if self._read_target_proxy_unlocked(cfg, tid) == final_url:
                        bindings[tid] = pid
                        adopted_targets.append(tid)

            cfg["network"] = {"profiles": profiles, "bindings": bindings}
            self.save_config(cfg)

        net_pub = self.get_public_network_config()
        created_pub = next((p for p in net_pub["profiles"] if p["id"] == pid), None)
        return {
            "profile": created_pub,
            "adopted_targets": adopted_targets,
            "network": net_pub,
        }

    def update_network_profile(self, profile_id: str, data: dict) -> dict:
        """修改代理线路元信息或地址；若地址变更，自动级联同步全部已绑定目标。"""
        from .network_probe import PROXY_SUPPORTED_TARGETS

        pid = str(profile_id or "").strip()
        if not pid or not isinstance(data, dict):
            raise ValueError("代理线路标识或参数无效")

        with self._lock:
            cfg = self.load_config()
            profiles, bindings = self._load_network_section_unlocked(cfg)
            target_prof = next((p for p in profiles if p["id"] == pid), None)
            if not target_prof:
                raise KeyError(pid)

            if "name" in data:
                new_name = CONTROL_CHAR_RE.sub("", str(data.get("name") or "").strip())[:36]
                if not new_name:
                    raise ValueError("线路名称不能为空")
                target_prof["name"] = new_name
            if "region" in data:
                new_region = str(data.get("region") or "custom").strip().lower()
                if new_region not in ("cn", "global", "custom"):
                    raise ValueError("线路区域分类仅支持 cn / global / custom")
                target_prof["region"] = new_region
            if "note" in data:
                target_prof["note"] = CONTROL_CHAR_RE.sub("", str(data.get("note") or "").strip())[:80]

            old_url = target_prof["url"]
            new_url_raw = str(data.get("url") or "").strip() if "url" in data else ""
            synced_targets = []
            if new_url_raw:
                if CONTROL_CHAR_RE.search(new_url_raw) or len(new_url_raw) > 512:
                    raise ValueError("代理地址包含非法字符或长度超限")
                _validate_proxy_url(new_url_raw, "代理线路地址")
                target_prof["url"] = new_url_raw
                if new_url_raw != old_url:
                    for tid in PROXY_SUPPORTED_TARGETS:
                        if bindings.get(tid) == pid and self._read_target_proxy_unlocked(cfg, tid) == old_url:
                            self._write_target_proxy_unlocked(cfg, tid, new_url_raw)
                            synced_targets.append(tid)

            target_prof["updated_at"] = now_str()
            cfg["network"] = {"profiles": profiles, "bindings": bindings}
            self.save_config(cfg)

        net_pub = self.get_public_network_config()
        updated_pub = next((p for p in net_pub["profiles"] if p["id"] == pid), None)
        return {
            "profile": updated_pub,
            "synced_targets": synced_targets,
            "network": net_pub,
        }

    def delete_network_profile(self, profile_id: str) -> dict:
        """删除代理线路，并将仍绑定该线路的目标自动安全回切为直连模式。"""
        from .network_probe import PROXY_SUPPORTED_TARGETS

        pid = str(profile_id or "").strip()
        if not pid:
            raise ValueError("代理线路标识不能为空")
        with self._lock:
            cfg = self.load_config()
            profiles, bindings = self._load_network_section_unlocked(cfg)
            target_prof = next((p for p in profiles if p["id"] == pid), None)
            if not target_prof:
                raise KeyError(pid)
            old_url = target_prof["url"]
            profiles = [p for p in profiles if p["id"] != pid]
            affected_targets = []
            for tid in PROXY_SUPPORTED_TARGETS:
                if bindings.get(tid) == pid:
                    bindings.pop(tid, None)
                    if self._read_target_proxy_unlocked(cfg, tid) == old_url:
                        self._write_target_proxy_unlocked(cfg, tid, "")
                        affected_targets.append(tid)
            cfg["network"] = {"profiles": profiles, "bindings": bindings}
            self.save_config(cfg)

        return {
            "deleted_id": pid,
            "affected_targets": affected_targets,
            "network": self.get_public_network_config(),
        }

    def update_network_route(self, data: dict) -> dict:
        """切换单个目标的代理模式（direct 直连 / profile 绑定线路 / custom 独立代理）。"""
        from .network_probe import PROXY_SUPPORTED_TARGETS

        if not isinstance(data, dict):
            raise ValueError("路由参数格式无效")
        target = str(data.get("target") or "").strip().lower()
        if target not in PROXY_SUPPORTED_TARGETS:
            raise ValueError(f"目标「{target}」不支持配置代理")
        mode = str(data.get("mode") or "direct").strip().lower()
        if mode not in ("direct", "profile", "custom"):
            raise ValueError("路由模式仅支持 direct / profile / custom")

        with self._lock:
            cfg = self.load_config()
            profiles, bindings = self._load_network_section_unlocked(cfg)
            if mode == "direct":
                bindings.pop(target, None)
                self._write_target_proxy_unlocked(cfg, target, "")
            elif mode == "profile":
                pid = str(data.get("profile_id") or "").strip()
                prof = next((p for p in profiles if p["id"] == pid), None)
                if not prof:
                    raise ValueError("所选代理线路不存在，请先创建或刷新列表")
                bindings[target] = pid
                self._write_target_proxy_unlocked(cfg, target, prof["url"])
            else:
                raw_proxy = str(data.get("proxy") or "").strip()
                if raw_proxy:
                    if CONTROL_CHAR_RE.search(raw_proxy) or len(raw_proxy) > 512:
                        raise ValueError("独立代理地址包含非法字符或长度超限")
                    _validate_proxy_url(raw_proxy, "独立代理地址")
                    bindings.pop(target, None)
                    self._write_target_proxy_unlocked(cfg, target, raw_proxy)
                else:
                    existing = self._read_target_proxy_unlocked(cfg, target)
                    if not existing:
                        raise ValueError("选择自定义独立代理时请填写有效代理地址")
                    bindings.pop(target, None)

            cfg["network"] = {"profiles": profiles, "bindings": bindings}
            self.save_config(cfg)

        return {"target": target, "network": self.get_public_network_config()}

    def apply_network_group(self, group_id: str, profile_id: str = "") -> dict:
        """按分组一键套用指定代理线路，或传空 profile_id 一键全部恢复直连。"""
        from .network_probe import NETWORK_GROUPS

        gid = str(group_id or "").strip().lower()
        group = NETWORK_GROUPS.get(gid)
        if not group:
            raise ValueError(f"不支持的目标分组：{gid}")
        pid = str(profile_id or "").strip()

        with self._lock:
            cfg = self.load_config()
            profiles, bindings = self._load_network_section_unlocked(cfg)
            target_url = ""
            if pid:
                prof = next((p for p in profiles if p["id"] == pid), None)
                if not prof:
                    raise ValueError("所选代理线路不存在")
                target_url = prof["url"]

            applied_targets = []
            for tid in group["targets"]:
                if pid:
                    bindings[tid] = pid
                    self._write_target_proxy_unlocked(cfg, tid, target_url)
                else:
                    bindings.pop(tid, None)
                    self._write_target_proxy_unlocked(cfg, tid, "")
                applied_targets.append(tid)

            cfg["network"] = {"profiles": profiles, "bindings": bindings}
            self.save_config(cfg)

        return {
            "group": gid,
            "profile_id": pid,
            "applied_targets": applied_targets,
            "network": self.get_public_network_config(),
        }

    # ---------------- 账号令牌保险库 ----------------

    def load_vault(self) -> dict:
        """读取完整账号令牌保险库（仅后端内部使用）。"""
        with self._lock:
            try:
                raw = json.loads(self.vault_path.read_text(encoding="utf-8"))
                return raw if isinstance(raw, dict) else {}
            except Exception:
                return {}

    def save_vault(self, vault: dict) -> None:
        """原子写回账号令牌保险库。"""
        with self._lock:
            _atomic_write_json(self.vault_path, vault, 0o600)

    def upsert_account(
        self,
        phone: str,
        access_token: str,
        refresh_token: str,
        remark: str = "",
        enabled: bool = True,
        source: str = "sms",
        explicit_enabled=None,
    ) -> dict:
        """新增或更新单个账号凭据（保留历史统计字段，换发新凭据时自动清除旧失效状态）。"""
        key = _validate_account_key(phone)
        errors = validate_credential_pair(access_token, refresh_token)
        if errors:
            raise ValueError("；".join(errors))
        clean_at = str(access_token or "").strip()
        clean_rt = str(refresh_token or "").strip()
        clean_remark = CONTROL_CHAR_RE.sub("", str(remark or "").strip())[:40]
        with self._lock:
            vault = self.load_vault()
            old = vault.get(key) if isinstance(vault.get(key), dict) else {}
            now_min = now_shanghai().strftime("%Y-%m-%d %H:%M")

            # 若只更新了访问令牌而未提供刷新令牌，且旧刷新令牌与新访问令牌同属该账号，则保留旧刷新令牌防丢失
            if old and not clean_rt and clean_at:
                old_rt = str(old.get("refresh_token") or "").strip()
                if old_rt and not validate_credential_pair(clean_at, old_rt):
                    clean_rt = old_rt

            # 检测凭据是否实质更新：一旦重新登录、重导入或续期换发新令牌，必须解除旧的失效告警状态
            creds_changed = bool(
                old
                and (
                    (clean_at and clean_at != str(old.get("access_token") or ""))
                    or (clean_rt and clean_rt != str(old.get("refresh_token") or ""))
                )
            )
            old_status = str(old.get("last_status") or "")
            if not old:
                next_status = "pending"
                next_message = "刚导入，尚未运行"
            elif creds_changed and old_status in ("auth_failed", "error"):
                next_status = "pending"
                next_message = "凭据已更新，等待下次执行"
            else:
                next_status = old_status or "pending"
                next_message = str(old.get("last_message") or "刚导入，尚未运行")

            if explicit_enabled is not None:
                final_enabled = bool(explicit_enabled)
            else:
                final_enabled = bool(enabled) if not old else bool(old.get("enabled", True))

            vault[key] = {
                "phone": key,
                "access_token": clean_at,
                "refresh_token": clean_rt,
                "updated": now_min,
                "enabled": final_enabled,
                "remark": clean_remark if clean_remark else str(old.get("remark") or ""),
                "source": source,
                "added_at": old.get("added_at") or now_str(),
                "last_status": next_status,
                "last_message": next_message,
                "last_run_at": old.get("last_run_at") or "",
                "last_summary": old.get("last_summary") or {},
            }
            self.save_vault(vault)
            return self._serialize_account_public(key, vault[key])

    def set_account_meta(self, phone: str, enabled=None, remark=None) -> dict:
        """修改账号启用状态或备注。"""
        key = str(phone or "").strip()
        with self._lock:
            vault = self.load_vault()
            if key not in vault:
                raise KeyError("账号不存在")
            if enabled is not None:
                vault[key]["enabled"] = bool(enabled)
            if remark is not None:
                vault[key]["remark"] = CONTROL_CHAR_RE.sub("", str(remark).strip())[:40]
            self.save_vault(vault)
            return self._serialize_account_public(key, vault[key])

    def delete_account(self, phone: str) -> bool:
        """从保险库删除指定账号。"""
        key = str(phone or "").strip()
        with self._lock:
            vault = self.load_vault()
            if key not in vault:
                return False
            del vault[key]
            self.save_vault(vault)
            return True

    def _serialize_account_public(self, key: str, ent: dict) -> dict:
        """构造前端可安全展示的账号摘要（绝不含任何令牌原文）。"""
        at_meta = inspect_token_meta(ent.get("access_token", ""))
        rt_meta = inspect_token_meta(ent.get("refresh_token", ""))
        health = "healthy"
        health_label = "正常"
        if not ent.get("enabled", True):
            health = "paused"
            health_label = "已暂停"
        elif ent.get("last_status") == "auth_failed" or (
            at_meta["expired"] and (not rt_meta["present"] or rt_meta["expired"])
        ) or (not at_meta["present"] and rt_meta["expired"]):
            health = "expired"
            health_label = "凭据失效"
        elif rt_meta["present"] and rt_meta["expired"]:
            health = "expiring"
            health_label = "刷新已过期"
        elif rt_meta["present"] and rt_meta["days_left"] is not None and rt_meta["days_left"] <= 7:
            health = "expiring"
            health_label = "即将到期"
        elif at_meta["present"] and at_meta["days_left"] is not None and at_meta["days_left"] <= 5:
            health = "expiring"
            health_label = "待续期"

        last_run_at = str(ent.get("last_run_at") or "")
        raw_summary = ent.get("last_summary")
        public_summary = dict(raw_summary) if isinstance(raw_summary, dict) else {}
        raw_credit_exp = str(public_summary.get("credits_expiry") or "").strip()
        public_summary["credits_expiry_detail"] = parse_credits_expiry_detail(
            raw_credit_exp,
            ref_run_at=last_run_at,
        )

        return {
            "id": key,
            "masked_phone": mask_phone(key),
            "remark": str(ent.get("remark") or ""),
            "enabled": bool(ent.get("enabled", True)),
            "source": str(ent.get("source") or "manual"),
            "updated": str(ent.get("updated") or ""),
            "added_at": str(ent.get("added_at") or ""),
            "health": health,
            "health_label": health_label,
            "last_status": str(ent.get("last_status") or "pending"),
            "last_message": str(ent.get("last_message") or ""),
            "last_run_at": last_run_at,
            "last_summary": public_summary,
            "at_meta": {
                "present": at_meta["present"],
                "exp_str": at_meta["exp_str"],
                "days_left": at_meta["days_left"],
                "expired": at_meta["expired"],
                "iss": at_meta["iss"],
            },
            "rt_meta": {
                "present": rt_meta["present"],
                "exp_str": rt_meta["exp_str"],
                "days_left": rt_meta["days_left"],
                "expired": rt_meta["expired"],
            },
        }

    def list_accounts_public(self) -> list:
        """返回全部账号的脱敏视图列表。"""
        vault = self.load_vault()
        return [self._serialize_account_public(k, v) for k, v in vault.items() if isinstance(v, dict)]

    def export_accounts_credentials(
        self,
        fmt: str = "lines",
        scope: str = "all",
        account_ids=None,
        rt_only: bool = False,
        include_remark: bool = True,
    ) -> dict:
        """按指定格式与筛选范围导出账号明文凭据（仅供已鉴权导出接口显式触发）。"""
        fmt_key = str(fmt or "lines").strip().lower()
        if fmt_key not in CREDENTIAL_EXPORT_FORMATS:
            raise ValueError(f"不支持的导出格式：{fmt_key}")
        scope_key = str(scope or "all").strip().lower()
        if scope_key not in ("all", "enabled", "healthy", "selected"):
            raise ValueError(f"不支持的导出范围：{scope_key}")

        selected_set = None
        if scope_key == "selected":
            if not isinstance(account_ids, (list, tuple, set)):
                raise ValueError("按勾选导出时必须提供账号标识列表")
            selected_set = {str(x).strip() for x in account_ids if str(x).strip()}
            if not selected_set:
                raise ValueError("请先勾选至少 1 个需要导出的账号")

        vault = self.load_vault()
        rows = []
        for key, ent in vault.items():
            if not isinstance(ent, dict):
                continue
            pub = self._serialize_account_public(key, ent)
            if scope_key == "enabled" and not pub["enabled"]:
                continue
            if scope_key == "healthy" and pub["health"] != "healthy":
                continue
            if scope_key == "selected" and key not in selected_set:
                continue
            raw_at = str(ent.get("access_token") or "").strip()
            at = "" if rt_only else raw_at
            rt = str(ent.get("refresh_token") or "").strip()
            if not at and not rt:
                continue
            rows.append(
                {
                    "phone": key,
                    "raw_access_token": raw_at,
                    "access_token": at,
                    "refresh_token": rt,
                    "remark": str(ent.get("remark") or ""),
                    "enabled": bool(ent.get("enabled", True)),
                    "source": str(ent.get("source") or "manual"),
                    "updated": str(ent.get("updated") or ""),
                    "health": pub["health"],
                    "health_label": pub["health_label"],
                    "at_exp": pub["at_meta"]["exp_str"],
                    "rt_exp": pub["rt_meta"]["exp_str"],
                }
            )

        if not rows:
            raise ValueError("当前筛选范围内没有可导出的有效账号凭据")

        meta = CREDENTIAL_EXPORT_FORMATS[fmt_key]
        stamp = now_shanghai().strftime("%Y%m%d-%H%M%S")
        filename = f"workbuddy-accounts-{fmt_key}-{stamp}.{meta['ext']}"
        bom_prefix = ""

        if fmt_key == "lines":
            out_lines = []
            for r in rows:
                if rt_only:
                    line = f"{r['phone']}:{r['refresh_token']}"
                else:
                    line = f"{r['phone']}:{r['access_token']}:{r['refresh_token']}"
                    if include_remark and r["remark"]:
                        clean_rm = _format_delimited_remark(r["remark"], ":")
                        if clean_rm:
                            line += f":{clean_rm}"
                out_lines.append(line)
            content = "\n".join(out_lines) + "\n"
        elif fmt_key == "env":
            joined = "@".join(
                (
                    f"{r['phone']}:{r['refresh_token']}"
                    if rt_only
                    else f"{r['phone']}:{r['access_token']}:{r['refresh_token']}"
                )
                for r in rows
            )
            content = f'WORKBUDDY_REFRESH_TOKEN="{joined}"\n'
        elif fmt_key == "json":
            payload = {
                "format": "workbuddy-checkin-panel",
                "version": 1,
                "exported_at": now_str(),
                "count": len(rows),
                "accounts": [
                    {
                        "phone": r["phone"],
                        "access_token": r["access_token"],
                        "refresh_token": r["refresh_token"],
                        "remark": r["remark"] if include_remark else "",
                        "enabled": r["enabled"],
                        "source": r["source"],
                        "updated": r["updated"],
                    }
                    for r in rows
                ],
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        elif fmt_key == "agent2api":
            # 严格对齐 Agent2API 批量导入协议（version=2 + id/provider/edition/uid/accessToken/refreshToken）
            seen_ids = set()
            a2a_accounts = []
            for r in rows:
                uid_val = (
                    str(decode_jwt_payload(r["raw_access_token"]).get("sub") or "").strip()
                    or str(decode_jwt_payload(r["refresh_token"]).get("sub") or "").strip()
                    or f"phone-{r['phone']}"
                )
                base_id = f"user-{uid_val}"
                rec_id = base_id
                seq = 2
                while rec_id in seen_ids:
                    rec_id = f"{base_id}-{seq}"
                    seq += 1
                seen_ids.add(rec_id)
                at_meta = inspect_token_meta(r["access_token"]) if r["access_token"] else {}
                rt_meta = inspect_token_meta(r["refresh_token"]) if r["refresh_token"] else {}
                masked = mask_phone(r["phone"])
                disp_name = (r["remark"] if include_remark and r["remark"] else "") or masked
                a2a_accounts.append(
                    {
                        "id": rec_id,
                        "provider": "workbuddy",
                        "edition": "cn",
                        "uid": uid_val,
                        "name": disp_name,
                        "nickname": masked,
                        "accessToken": r["access_token"],
                        "refreshToken": r["refresh_token"],
                        "expiresAt": int(at_meta["exp_ts"]) * 1000 if at_meta.get("exp_ts") else None,
                        "refreshExpiresAt": int(rt_meta["exp_ts"]) * 1000 if rt_meta.get("exp_ts") else None,
                        "domain": "",
                        "endpoint": "",
                        "prefixPath": "",
                        "platform": "",
                        "type": "personal",
                        "enabled": bool(r["enabled"]),
                        "proxy": None,
                    }
                )
            payload = {
                "version": 2,
                "exportedAt": int(time.time() * 1000),
                "accounts": a2a_accounts,
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        elif fmt_key == "magpie":
            # 严格对齐 Magpie @magpie-community/opencode-workbuddy-auth 插件（workbuddy 国内版）文件导入格式
            magpie_entries = []
            for r in rows:
                uid_val = (
                    str(decode_jwt_payload(r["raw_access_token"]).get("sub") or "").strip()
                    or str(decode_jwt_payload(r["refresh_token"]).get("sub") or "").strip()
                )
                at_meta = inspect_token_meta(r["access_token"]) if r["access_token"] else {}
                rt_meta = inspect_token_meta(r["refresh_token"]) if r["refresh_token"] else {}
                masked = mask_phone(r["phone"])
                disp_name = (r["remark"] if include_remark and r["remark"] else "") or masked
                entry = {
                    "type": "oauth",
                    "access": r["access_token"],
                    "refresh": r["refresh_token"],
                    "expires": int(at_meta["exp_ts"]) * 1000 if at_meta.get("exp_ts") else 0,
                    "refreshExpiresAt": int(rt_meta["exp_ts"]) * 1000 if rt_meta.get("exp_ts") else 0,
                    "domain": "copilot.tencent.com",
                    "tokenType": "Bearer",
                    "accountId": disp_name,
                    "nickname": disp_name,
                }
                if uid_val:
                    entry["uid"] = uid_val
                magpie_entries.append(entry)
            content = json.dumps(magpie_entries, ensure_ascii=False, indent=2) + "\n"
        elif fmt_key == "vault":
            payload = {}
            for r in rows:
                payload[r["phone"]] = {
                    "access_token": r["access_token"],
                    "refresh_token": r["refresh_token"],
                    "remark": r["remark"] if include_remark else "",
                    "enabled": r["enabled"],
                    "updated": r["updated"],
                }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        elif fmt_key in ("csv", "tsv"):
            delim = "," if fmt_key == "csv" else "\t"
            buf = io.StringIO()
            writer = csv.writer(buf, delimiter=delim, lineterminator="\n")
            writer.writerow(
                ["phone", "access_token", "refresh_token", "remark", "enabled", "health", "at_exp", "rt_exp"]
            )
            for r in rows:
                rm_val = r["remark"] if include_remark else ""
                if fmt_key == "csv":
                    rm_val = _escape_csv_cell(rm_val)
                writer.writerow(
                    [
                        r["phone"],
                        r["access_token"],
                        r["refresh_token"],
                        rm_val,
                        "true" if r["enabled"] else "false",
                        r["health_label"],
                        r["at_exp"],
                        r["rt_exp"],
                    ]
                )
            content = buf.getvalue()
            if fmt_key == "csv":
                bom_prefix = "\ufeff"
        elif fmt_key == "dash4":
            out_lines = []
            for r in rows:
                cols = [r["phone"], r["access_token"], r["refresh_token"]]
                if include_remark and r["remark"]:
                    cols.append(_format_delimited_remark(r["remark"], "----"))
                out_lines.append("----".join(cols))
            content = "\n".join(out_lines) + "\n"
        elif fmt_key == "pipe":
            out_lines = []
            for r in rows:
                cols = [r["phone"], r["access_token"], r["refresh_token"]]
                if include_remark and r["remark"]:
                    cols.append(_format_delimited_remark(r["remark"], "|"))
                out_lines.append("|".join(cols))
            content = "\n".join(out_lines) + "\n"
        elif fmt_key == "yaml":
            y_lines = [
                "# WorkBuddy 自动签到管理面板 · 账号凭据导出清单",
                f"# 导出时间：{now_str()}",
                "accounts:",
            ]
            for r in rows:
                y_lines.append(f"  - phone: {_yaml_quote(r['phone'])}")
                y_lines.append(f"    access_token: {_yaml_quote(r['access_token'])}")
                y_lines.append(f"    refresh_token: {_yaml_quote(r['refresh_token'])}")
                y_lines.append(f"    remark: {_yaml_quote(r['remark'] if include_remark else '')}")
                y_lines.append(f"    enabled: {'true' if r['enabled'] else 'false'}")
            content = "\n".join(y_lines) + "\n"
        else:
            raise ValueError(f"不支持的导出格式：{fmt_key}")

        return {
            "format": fmt_key,
            "format_label": meta["label"],
            "filename": filename,
            "mime": meta["mime"],
            "count": len(rows),
            "content": content,
            "download_bytes": (bom_prefix + content).encode("utf-8"),
        }

    def prepare_engine_state(self, target_phone: str = "") -> list:
        """在执行签到前，把本次要运行的账号同步到引擎隔离状态目录。"""
        with self._lock:
            vault = self.load_vault()
            selected_keys = []
            engine_store = {}
            for key, ent in vault.items():
                if not isinstance(ent, dict):
                    continue
                if target_phone:
                    if key != target_phone:
                        continue
                else:
                    if not ent.get("enabled", True):
                        continue
                selected_keys.append(key)
                row = {
                    "refresh_token": str(ent.get("refresh_token") or ""),
                    "access_token": str(ent.get("access_token") or ""),
                }
                if ent.get("updated"):
                    row["updated"] = str(ent["updated"])
                engine_store[key] = row

            refresh_file = self.state_dir / "wb_refresh_tokens.json"
            token_txt = self.state_dir / "WORKBUDDY_ACCESS_TOKEN.txt"
            _atomic_write_json(refresh_file, engine_store, 0o600)
            try:
                if token_txt.exists():
                    token_txt.unlink()
            except OSError:
                pass
            return selected_keys

    def sync_back_from_engine_state(self, selected_keys: list, account_results: dict) -> None:
        """执行结束后，把引擎轮换产生的新令牌（经合法性校验）与本次运行摘要安全回写进保险库。"""
        with self._lock:
            vault = self.load_vault()
            refresh_file = self.state_dir / "wb_refresh_tokens.json"
            engine_store = {}
            if refresh_file.exists():
                try:
                    raw = json.loads(refresh_file.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        engine_store = raw
                except Exception:
                    engine_store = {}

            changed = False
            run_time = now_str()
            for key in selected_keys:
                if key not in vault or not isinstance(vault[key], dict):
                    continue
                eng = engine_store.get(key)
                if isinstance(eng, dict):
                    new_rt = str(eng.get("refresh_token") or "").strip()
                    new_at = str(eng.get("access_token") or "").strip()
                    cand_at = new_at or str(vault[key].get("access_token") or "")
                    cand_rt = new_rt or str(vault[key].get("refresh_token") or "")
                    # 仅在轮换出的凭据通过结构校验时回写，防止损坏文件覆盖有效凭据
                    if (new_at or new_rt) and not validate_credential_pair(cand_at, cand_rt):
                        if new_rt and new_rt != vault[key].get("refresh_token"):
                            vault[key]["refresh_token"] = new_rt
                            changed = True
                        if new_at and new_at != vault[key].get("access_token"):
                            vault[key]["access_token"] = new_at
                            changed = True
                        if eng.get("updated") and eng.get("updated") != vault[key].get("updated"):
                            vault[key]["updated"] = str(eng["updated"])
                            changed = True

                res = account_results.get(key)
                if isinstance(res, dict):
                    vault[key]["last_run_at"] = run_time
                    vault[key]["last_status"] = res.get("status", "ok")
                    vault[key]["last_message"] = res.get("message", "")
                    if res.get("summary"):
                        merged_summary = dict(vault[key].get("last_summary") or {})
                        incoming = dict(res["summary"])
                        # 若本次运行未回传积分到期（如探测接口临时超时或仅活跃上报），保留上次已查到的到期数据以免被空串覆盖
                        if not incoming.get("credits_expiry") and merged_summary.get("credits_expiry"):
                            incoming.pop("credits_expiry", None)
                            incoming.pop("credits_expiry_detail", None)
                        if incoming.get("checkin_streak") in (None, "", "?") and merged_summary.get("checkin_streak") not in (None, "", "?"):
                            incoming.pop("checkin_streak", None)
                        merged_summary.update(incoming)
                        vault[key]["last_summary"] = merged_summary
                    changed = True

            if changed:
                self.save_vault(vault)

    # ---------------- 国际版账号令牌保险库（与国内版物理隔离） ----------------

    def load_intl_vault(self) -> dict:
        """读取国际版完整账号令牌保险库（仅后端内部使用）。"""
        with self._lock:
            try:
                raw = json.loads(self.intl_vault_path.read_text(encoding="utf-8"))
                return raw if isinstance(raw, dict) else {}
            except Exception:
                return {}

    def save_intl_vault(self, vault: dict) -> None:
        """原子写回国际版账号令牌保险库。"""
        with self._lock:
            _atomic_write_json(self.intl_vault_path, vault, 0o600)

    def upsert_intl_account(
        self,
        uid: str,
        access_token: str,
        refresh_token: str = "",
        remark: str = "",
        nickname: str = "",
        enabled: bool = True,
        source: str = "oauth",
        explicit_enabled=None,
    ) -> dict:
        """新增或更新单个国际版账号凭据（物理隔离于国内版保险库）。"""
        errors = validate_intl_credential_pair(access_token, refresh_token)
        if errors:
            raise ValueError("；".join(errors))
        clean_at = str(access_token or "").strip()
        clean_rt = str(refresh_token or "").strip()
        key = derive_intl_account_key(uid, clean_at, clean_rt)
        clean_remark = CONTROL_CHAR_RE.sub("", str(remark or "").strip())[:40]
        clean_nick = CONTROL_CHAR_RE.sub("", str(nickname or "").strip())[:40]
        with self._lock:
            vault = self.load_intl_vault()
            old = vault.get(key) if isinstance(vault.get(key), dict) else {}
            now_min = now_shanghai().strftime("%Y-%m-%d %H:%M")

            if old and not clean_rt and clean_at:
                old_rt = str(old.get("refresh_token") or "").strip()
                if old_rt and not validate_intl_credential_pair(clean_at, old_rt):
                    clean_rt = old_rt

            creds_changed = bool(
                old
                and (
                    (clean_at and clean_at != str(old.get("access_token") or ""))
                    or (clean_rt and clean_rt != str(old.get("refresh_token") or ""))
                )
            )
            old_status = str(old.get("last_status") or "")
            if not old:
                next_status = "pending"
                next_message = "刚接入国际版，尚未运行"
            elif creds_changed and old_status in ("auth_failed", "error"):
                next_status = "pending"
                next_message = "国际版凭据已更新，等待下次执行"
            else:
                next_status = old_status or "pending"
                next_message = str(old.get("last_message") or "刚接入国际版，尚未运行")

            if explicit_enabled is not None:
                final_enabled = bool(explicit_enabled)
            else:
                final_enabled = bool(enabled) if not old else bool(old.get("enabled", True))

            final_nick = clean_nick or str(old.get("nickname") or "")
            final_remark = clean_remark or str(old.get("remark") or "") or final_nick

            vault[key] = {
                "uid": key,
                "nickname": final_nick,
                "access_token": clean_at,
                "refresh_token": clean_rt,
                "updated": now_min,
                "enabled": final_enabled,
                "remark": final_remark,
                "source": source,
                "added_at": old.get("added_at") or now_str(),
                "last_status": next_status,
                "last_message": next_message,
                "last_run_at": old.get("last_run_at") or "",
                "last_summary": old.get("last_summary") or {},
            }
            self.save_intl_vault(vault)
            return self._serialize_intl_account_public(key, vault[key])

    def set_intl_account_meta(self, uid: str, enabled=None, remark=None) -> dict:
        """修改国际版账号启用状态或备注。"""
        key = str(uid or "").strip()
        with self._lock:
            vault = self.load_intl_vault()
            if key not in vault:
                raise KeyError("国际版账号不存在")
            if enabled is not None:
                vault[key]["enabled"] = bool(enabled)
            if remark is not None:
                vault[key]["remark"] = CONTROL_CHAR_RE.sub("", str(remark).strip())[:40]
            self.save_intl_vault(vault)
            return self._serialize_intl_account_public(key, vault[key])

    def delete_intl_account(self, uid: str) -> bool:
        """从国际版保险库删除指定账号。"""
        key = str(uid or "").strip()
        with self._lock:
            vault = self.load_intl_vault()
            if key not in vault:
                return False
            del vault[key]
            self.save_intl_vault(vault)
            return True

    def _serialize_intl_account_public(self, key: str, ent: dict) -> dict:
        """构造前端可安全展示的国际版账号脱敏摘要（绝不含任何令牌原文）。"""
        at_raw = str(ent.get("access_token") or "")
        rt_raw = str(ent.get("refresh_token") or "")
        at_meta = inspect_token_meta(at_raw)
        rt_meta = inspect_token_meta(rt_raw)
        health = "healthy"
        health_label = "正常"
        if not ent.get("enabled", True):
            health = "paused"
            health_label = "已暂停"
        elif ent.get("last_status") == "auth_failed" or (
            at_meta["expired"] and (not rt_meta["present"] or rt_meta["expired"])
        ) or (not at_meta["present"] and rt_meta["expired"]):
            health = "expired"
            health_label = "凭据失效"
        elif rt_meta["present"] and rt_meta["expired"]:
            health = "expiring"
            health_label = "刷新已过期"
        elif rt_meta["present"] and rt_meta["days_left"] is not None and rt_meta["days_left"] <= 14:
            health = "expiring"
            health_label = "即将到期"
        elif at_meta["present"] and at_meta["days_left"] is not None and at_meta["days_left"] <= 5 and not rt_meta["present"]:
            health = "expiring"
            health_label = "待重新授权"

        last_run_at = str(ent.get("last_run_at") or "")
        raw_summary = ent.get("last_summary")
        public_summary = dict(raw_summary) if isinstance(raw_summary, dict) else {}
        raw_credit_exp = str(public_summary.get("credits_expiry") or "").strip()
        public_summary["credits_expiry_detail"] = parse_credits_expiry_detail(
            raw_credit_exp,
            ref_run_at=last_run_at,
        )
        masked = mask_intl_uid(key)
        nickname = str(ent.get("nickname") or "")
        remark = str(ent.get("remark") or "")
        display_name = remark or nickname or masked

        return {
            "id": key,
            "edition": "intl",
            "masked_uid": masked,
            "masked_phone": masked,
            "display_name": display_name,
            "nickname": nickname,
            "remark": remark,
            "enabled": bool(ent.get("enabled", True)),
            "source": str(ent.get("source") or "oauth"),
            "updated": str(ent.get("updated") or ""),
            "added_at": str(ent.get("added_at") or ""),
            "health": health,
            "health_label": health_label,
            "last_status": str(ent.get("last_status") or "pending"),
            "last_message": str(ent.get("last_message") or ""),
            "last_run_at": last_run_at,
            "last_summary": public_summary,
            "at_meta": {
                "present": at_meta["present"],
                "exp_str": at_meta["exp_str"],
                "days_left": at_meta["days_left"],
                "expired": at_meta["expired"],
                "iss": at_meta["iss"] or "https://www.workbuddy.ai",
            },
            "rt_meta": {
                "present": rt_meta["present"],
                "exp_str": rt_meta["exp_str"],
                "days_left": rt_meta["days_left"],
                "expired": rt_meta["expired"],
            },
        }

    def list_intl_accounts_public(self) -> list:
        """返回全部国际版账号的脱敏视图列表。"""
        vault = self.load_intl_vault()
        return [self._serialize_intl_account_public(k, v) for k, v in vault.items() if isinstance(v, dict)]

    def export_intl_accounts_credentials(
        self,
        fmt: str = "intl_lines",
        scope: str = "all",
        account_ids=None,
    ) -> dict:
        """按指定格式与筛选范围导出国际版明文凭据（独立于国内版，绝不混导）。"""
        fmt_key = str(fmt or "intl_lines").strip().lower()
        if fmt_key not in INTL_EXPORT_FORMATS:
            raise ValueError(f"不支持的国际版导出格式：{fmt_key}")
        scope_key = str(scope or "all").strip().lower()
        if scope_key not in ("all", "enabled", "healthy", "selected"):
            raise ValueError(f"不支持的导出范围：{scope_key}")

        selected_set = None
        if scope_key == "selected":
            if not isinstance(account_ids, (list, tuple, set)):
                raise ValueError("按勾选导出时必须提供国际版账号标识列表")
            selected_set = {str(x).strip() for x in account_ids if str(x).strip()}
            if not selected_set:
                raise ValueError("请先勾选至少 1 个需要导出的国际版账号")

        vault = self.load_intl_vault()
        rows = []
        for key, ent in vault.items():
            if not isinstance(ent, dict):
                continue
            pub = self._serialize_intl_account_public(key, ent)
            if scope_key == "enabled" and not pub["enabled"]:
                continue
            if scope_key == "healthy" and pub["health"] != "healthy":
                continue
            if scope_key == "selected" and key not in selected_set:
                continue
            at = str(ent.get("access_token") or "").strip()
            rt = str(ent.get("refresh_token") or "").strip()
            if not at and not rt:
                continue
            rows.append(
                {
                    "uid": key,
                    "access_token": at,
                    "refresh_token": rt,
                    "remark": str(ent.get("remark") or ent.get("nickname") or mask_intl_uid(key)),
                    "nickname": str(ent.get("nickname") or ""),
                    "enabled": bool(ent.get("enabled", True)),
                    "source": str(ent.get("source") or "oauth"),
                    "updated": str(ent.get("updated") or ""),
                    "health_label": pub["health_label"],
                    "at_exp": pub["at_meta"]["exp_str"],
                    "rt_exp": pub["rt_meta"]["exp_str"],
                }
            )
        if not rows:
            raise ValueError("当前筛选范围内没有可导出的国际版有效账号凭据")

        meta = INTL_EXPORT_FORMATS[fmt_key]
        stamp = now_shanghai().strftime("%Y%m%d-%H%M%S")
        filename = f"workbuddy-intl-accounts-{fmt_key}-{stamp}.{meta['ext']}"
        bom_prefix = ""

        if fmt_key == "intl_lines":
            out_lines = []
            for r in rows:
                safe_note = _format_delimited_remark(r["remark"], "|") or "国际号"
                out_lines.append(f"{safe_note}|{r['access_token']}|{r['uid']}|{r['refresh_token']}")
            content = "\n".join(out_lines) + "\n"
        elif fmt_key == "intl_env":
            parts = []
            for r in rows:
                safe_note = _format_delimited_remark(r["remark"], "|").replace("&", "_") or "国际号"
                parts.append(f"{safe_note}|{r['access_token']}|{r['uid']}|{r['refresh_token']}")
            content = f'WORKBUDDY_INTL_TOKENS="{"&".join(parts)}"\n'
        elif fmt_key == "json":
            payload = {
                "format": "workbuddy-checkin-panel-intl",
                "edition": "intl",
                "version": 1,
                "exported_at": now_str(),
                "count": len(rows),
                "accounts": [
                    {
                        "uid": r["uid"],
                        "nickname": r["nickname"],
                        "remark": r["remark"],
                        "access_token": r["access_token"],
                        "refresh_token": r["refresh_token"],
                        "enabled": r["enabled"],
                        "source": r["source"],
                        "updated": r["updated"],
                    }
                    for r in rows
                ],
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        elif fmt_key == "agent2api":
            # 严格对齐 Agent2API 国际版批量导入协议（provider=workbuddy-intl + edition=intl，不串入国内版）
            seen_ids = set()
            a2a_accounts = []
            for r in rows:
                uid_val = str(r["uid"] or "").strip()
                if uid_val.startswith("intl_"):
                    jwt_sub = (
                        str(decode_jwt_payload(r["access_token"]).get("sub") or "").strip()
                        or str(decode_jwt_payload(r["refresh_token"]).get("sub") or "").strip()
                    )
                    if jwt_sub:
                        uid_val = jwt_sub
                base_id = f"user-{uid_val}"
                rec_id = base_id
                seq = 2
                while rec_id in seen_ids:
                    rec_id = f"{base_id}-{seq}"
                    seq += 1
                seen_ids.add(rec_id)
                at_meta = inspect_token_meta(r["access_token"]) if r["access_token"] else {}
                rt_meta = inspect_token_meta(r["refresh_token"]) if r["refresh_token"] else {}
                disp_name = r["remark"] or r["nickname"] or mask_intl_uid(uid_val)
                nick_val = r["nickname"] or r["remark"] or mask_intl_uid(uid_val)
                a2a_accounts.append(
                    {
                        "id": rec_id,
                        "provider": "workbuddy-intl",
                        "edition": "intl",
                        "uid": uid_val,
                        "name": disp_name,
                        "nickname": nick_val,
                        "accessToken": r["access_token"],
                        "refreshToken": r["refresh_token"],
                        "expiresAt": int(at_meta["exp_ts"]) * 1000 if at_meta.get("exp_ts") else None,
                        "refreshExpiresAt": int(rt_meta["exp_ts"]) * 1000 if rt_meta.get("exp_ts") else None,
                        "domain": "",
                        "endpoint": "",
                        "prefixPath": "",
                        "platform": "",
                        "type": "personal",
                        "enabled": bool(r["enabled"]),
                        "proxy": None,
                    }
                )
            payload = {
                "version": 2,
                "exportedAt": int(time.time() * 1000),
                "accounts": a2a_accounts,
            }
            content = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
        elif fmt_key == "magpie":
            # 严格对齐 Magpie @magpie-community/opencode-workbuddy-auth 插件（workbuddy-ai 国际版）文件导入格式
            magpie_entries = []
            for r in rows:
                uid_val = str(r["uid"] or "").strip()
                if uid_val.startswith("intl_"):
                    jwt_sub = (
                        str(decode_jwt_payload(r["access_token"]).get("sub") or "").strip()
                        or str(decode_jwt_payload(r["refresh_token"]).get("sub") or "").strip()
                    )
                    if jwt_sub:
                        uid_val = jwt_sub
                at_meta = inspect_token_meta(r["access_token"]) if r["access_token"] else {}
                rt_meta = inspect_token_meta(r["refresh_token"]) if r["refresh_token"] else {}
                disp_name = r["remark"] or r["nickname"] or mask_intl_uid(uid_val)
                nick_val = r["nickname"] or r["remark"] or mask_intl_uid(uid_val)
                entry = {
                    "type": "oauth",
                    "access": r["access_token"],
                    "refresh": r["refresh_token"],
                    "expires": int(at_meta["exp_ts"]) * 1000 if at_meta.get("exp_ts") else 0,
                    "refreshExpiresAt": int(rt_meta["exp_ts"]) * 1000 if rt_meta.get("exp_ts") else 0,
                    "domain": "www.workbuddy.ai",
                    "tokenType": "Bearer",
                    "accountId": disp_name,
                    "nickname": nick_val,
                }
                if uid_val and not uid_val.startswith("intl_"):
                    entry["uid"] = uid_val
                magpie_entries.append(entry)
            content = json.dumps(magpie_entries, ensure_ascii=False, indent=2) + "\n"
        elif fmt_key == "intl_vault":
            obj = {}
            for r in rows:
                obj[r["uid"]] = {
                    "access_token": r["access_token"],
                    "refresh_token": r["refresh_token"],
                    "note": r["remark"],
                    "updated": r["updated"],
                }
            content = json.dumps(obj, ensure_ascii=False, indent=2) + "\n"
        elif fmt_key == "csv":
            buf = io.StringIO()
            writer = csv.writer(buf, lineterminator="\n")
            writer.writerow(["uid", "remark", "nickname", "access_token", "refresh_token", "enabled", "health", "at_exp", "rt_exp"])
            for r in rows:
                writer.writerow(
                    [
                        _escape_csv_cell(r["uid"]),
                        _escape_csv_cell(r["remark"]),
                        _escape_csv_cell(r["nickname"]),
                        _escape_csv_cell(r["access_token"]),
                        _escape_csv_cell(r["refresh_token"]),
                        "true" if r["enabled"] else "false",
                        _escape_csv_cell(r["health_label"]),
                        _escape_csv_cell(r["at_exp"]),
                        _escape_csv_cell(r["rt_exp"]),
                    ]
                )
            content = buf.getvalue()
            bom_prefix = "\ufeff"
        else:
            y_lines = [
                f"# WorkBuddy 国际版账号凭据导出（{now_str()}，共 {len(rows)} 个账号）",
                "edition: intl",
                "accounts:",
            ]
            for r in rows:
                y_lines.append(f"  - uid: {_yaml_quote(r['uid'])}")
                y_lines.append(f"    remark: {_yaml_quote(r['remark'])}")
                if r["nickname"]:
                    y_lines.append(f"    nickname: {_yaml_quote(r['nickname'])}")
                y_lines.append(f"    access_token: {_yaml_quote(r['access_token'])}")
                y_lines.append(f"    refresh_token: {_yaml_quote(r['refresh_token'])}")
                y_lines.append(f"    enabled: {'true' if r['enabled'] else 'false'}")
            content = "\n".join(y_lines) + "\n"

        return {
            "format": fmt_key,
            "format_label": meta["label"],
            "filename": filename,
            "mime": meta["mime"],
            "count": len(rows),
            "content": content,
            "download_bytes": (bom_prefix + content).encode("utf-8"),
        }

    def prepare_intl_engine_state(self, target_uid: str = "") -> tuple:
        """在执行国际版任务前，将本次要运行的账号写入隔离目录并构造 WORKBUDDY_INTL_TOKENS。"""
        with self._lock:
            vault = self.load_intl_vault()
            selected_keys = []
            engine_store = {}
            env_lines = []
            for key, ent in vault.items():
                if not isinstance(ent, dict):
                    continue
                if target_uid:
                    if key != target_uid:
                        continue
                else:
                    if not ent.get("enabled", True):
                        continue
                at = str(ent.get("access_token") or "").strip()
                rt = str(ent.get("refresh_token") or "").strip()
                if not at and not rt:
                    continue
                selected_keys.append(key)
                safe_note = (
                    CONTROL_CHAR_RE.sub("", str(ent.get("remark") or ent.get("nickname") or mask_intl_uid(key)))
                    .replace("|", "_")
                    .replace("&", "_")
                    .strip()
                    or mask_intl_uid(key)
                )
                env_lines.append(f"{safe_note}|{at}|{key}|{rt}")
                row = {"access_token": at, "refresh_token": rt}
                if ent.get("updated"):
                    row["updated"] = str(ent["updated"])
                engine_store[key] = row

            store_file = self.intl_state_dir / "wb_intl_tokens.json"
            _atomic_write_json(store_file, engine_store, 0o600)
            return selected_keys, "\n".join(env_lines)

    def sync_back_from_intl_engine_state(self, selected_keys: list, account_results: dict) -> None:
        """国际版任务结束后，把引擎续期产生的新令牌与本次运行摘要安全回写进国际版保险库。"""
        with self._lock:
            vault = self.load_intl_vault()
            store_file = self.intl_state_dir / "wb_intl_tokens.json"
            engine_store = {}
            if store_file.exists():
                try:
                    raw = json.loads(store_file.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        engine_store = raw
                except Exception:
                    engine_store = {}

            changed = False
            run_time = now_str()
            for key in selected_keys:
                if key not in vault or not isinstance(vault[key], dict):
                    continue
                eng = engine_store.get(key)
                if isinstance(eng, dict):
                    new_rt = str(eng.get("refresh_token") or "").strip()
                    new_at = str(eng.get("access_token") or "").strip()
                    cand_at = new_at or str(vault[key].get("access_token") or "")
                    cand_rt = new_rt or str(vault[key].get("refresh_token") or "")
                    if (new_at or new_rt) and not validate_intl_credential_pair(cand_at, cand_rt):
                        if new_rt and new_rt != vault[key].get("refresh_token"):
                            vault[key]["refresh_token"] = new_rt
                            changed = True
                        if new_at and new_at != vault[key].get("access_token"):
                            vault[key]["access_token"] = new_at
                            changed = True
                        if eng.get("updated") and eng.get("updated") != vault[key].get("updated"):
                            vault[key]["updated"] = str(eng["updated"])
                            changed = True

                res = account_results.get(key)
                if isinstance(res, dict):
                    vault[key]["last_run_at"] = run_time
                    vault[key]["last_status"] = res.get("status", "ok")
                    vault[key]["last_message"] = res.get("message", "")
                    if res.get("summary"):
                        merged_summary = dict(vault[key].get("last_summary") or {})
                        incoming = dict(res["summary"])
                        # 若本次运行未回传积分到期（如探测接口临时超时或仅活跃上报），保留上次已查到的到期数据以免被空串覆盖
                        if not incoming.get("credits_expiry") and merged_summary.get("credits_expiry"):
                            incoming.pop("credits_expiry", None)
                            incoming.pop("credits_expiry_detail", None)
                        if incoming.get("checkin_streak") in (None, "", "?") and merged_summary.get("checkin_streak") not in (None, "", "?"):
                            incoming.pop("checkin_streak", None)
                        merged_summary.update(incoming)
                        vault[key]["last_summary"] = merged_summary
                    changed = True

            if changed:
                self.save_intl_vault(vault)

    # ---------------- 运行历史记录 ----------------

    def create_run(
        self,
        trigger_type: str,
        mode: str,
        target_account: str,
        total_accounts: int,
        edition: str = "cn",
    ) -> int:
        """创建一条新的运行记录并返回记录编号。"""
        from .platforms import ALL_PLATFORM_IDS
        raw_ed = str(edition or "cn").strip().lower()
        ed = raw_ed if raw_ed in ALL_PLATFORM_IDS else "cn"
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO runs(edition, trigger_type, mode, target_account, status, started_at, total_accounts)
                    VALUES (?, ?, ?, ?, 'running', ?, ?)
                    """,
                    (ed, trigger_type, mode, target_account, now_str(), int(total_accounts)),
                )
                return int(cur.lastrowid)

    def finish_run(
        self,
        run_id: int,
        status: str,
        duration_sec: float,
        exit_code: int,
        ok_accounts: int,
        fail_accounts: int,
        summary_dict: dict,
        log_text: str,
    ) -> None:
        """写入运行终态、统计结果与脱敏日志，并按配置清理过旧记录。"""
        keep_runs = int(self.load_config().get("task_options", {}).get("keep_runs", 120))
        safe_log = str(log_text or "")
        if len(safe_log) > MAX_STORED_LOG_CHARS:
            head_len = MAX_STORED_LOG_CHARS // 4
            tail_len = MAX_STORED_LOG_CHARS - head_len - 80
            safe_log = (
                safe_log[:head_len]
                + "\n...[日志超出容量上限，中间部分已省略]...\n"
                + safe_log[-tail_len:]
            )
        with self._lock:
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE runs
                    SET status=?, finished_at=?, duration_sec=?, exit_code=?,
                        ok_accounts=?, fail_accounts=?, summary_json=?, log_text=?
                    WHERE id=?
                    """,
                    (
                        status,
                        now_str(),
                        round(float(duration_sec), 2),
                        int(exit_code) if exit_code is not None else None,
                        int(ok_accounts),
                        int(fail_accounts),
                        json.dumps(summary_dict or {}, ensure_ascii=False),
                        safe_log,
                        int(run_id),
                    ),
                )
                conn.execute(
                    """
                    DELETE FROM runs
                    WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)
                    """,
                    (max(10, keep_runs),),
                )

    def mark_stale_runs_interrupted(self) -> int:
        """服务重启时把异常遗留的运行中记录标记为已中断。"""
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    UPDATE runs
                    SET status='cancelled', finished_at=?, log_text=log_text || ?
                    WHERE status='running'
                    """,
                    (now_str(), "\n[面板提示] 服务重启，上一次未结束的任务已自动标记为中断。\n"),
                )
                return int(cur.rowcount)

    def list_runs(self, limit: int = 30, edition: str = "") -> list:
        """查询最近运行记录列表（不含大段日志正文，支持按任意已注册平台筛选）。"""
        from .platforms import ALL_PLATFORM_IDS
        limit = max(1, min(int(limit), 200))
        ed_filter = str(edition or "").strip().lower()
        with self._connect() as conn:
            if ed_filter in ALL_PLATFORM_IDS:
                rows = conn.execute(
                    """
                    SELECT id, edition, trigger_type, mode, target_account, status,
                           started_at, finished_at, duration_sec, exit_code,
                           total_accounts, ok_accounts, fail_accounts, summary_json
                    FROM runs
                    WHERE edition=?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (ed_filter, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, edition, trigger_type, mode, target_account, status,
                           started_at, finished_at, duration_sec, exit_code,
                           total_accounts, ok_accounts, fail_accounts, summary_json
                    FROM runs
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
        from .platforms import PLATFORM_REGISTRY
        out = []
        for row in rows:
            item = dict(row)
            ed = item.get("edition") or "cn"
            item["edition"] = ed
            if item["target_account"]:
                if ed == "intl":
                    item["target_masked"] = mask_intl_uid(item["target_account"])
                elif ed == "cn":
                    item["target_masked"] = mask_phone(item["target_account"])
                else:
                    ent = self.platforms.load_vault(ed).get(item["target_account"]) if ed in PLATFORM_REGISTRY else None
                    item["target_masked"] = (
                        str(ent.get("remark") or ent.get("label") or item["target_account"])
                        if isinstance(ent, dict)
                        else str(item["target_account"])
                    )
            else:
                if ed == "intl":
                    item["target_masked"] = "全部启用国际号"
                elif ed == "cn":
                    item["target_masked"] = "全部启用账号"
                else:
                    p_short = (PLATFORM_REGISTRY.get(ed) or {}).get("short_name", ed)
                    item["target_masked"] = f"全部启用 {p_short} 账号"
            try:
                item["summary"] = json.loads(item.pop("summary_json") or "{}")
            except Exception:
                item["summary"] = {}
            out.append(item)
        return out

    def get_run_detail(self, run_id: int):
        """查询单条运行记录详情（包含完整脱敏日志）。"""
        from .platforms import PLATFORM_REGISTRY
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id=?", (int(run_id),)).fetchone()
        if not row:
            return None
        item = dict(row)
        ed = item.get("edition") or "cn"
        item["edition"] = ed
        if item["target_account"]:
            if ed == "intl":
                item["target_masked"] = mask_intl_uid(item["target_account"])
            elif ed == "cn":
                item["target_masked"] = mask_phone(item["target_account"])
            else:
                ent = self.platforms.load_vault(ed).get(item["target_account"]) if ed in PLATFORM_REGISTRY else None
                item["target_masked"] = (
                    str(ent.get("remark") or ent.get("label") or item["target_account"])
                    if isinstance(ent, dict)
                    else str(item["target_account"])
                )
        else:
            if ed == "intl":
                item["target_masked"] = "全部启用国际号"
            elif ed == "cn":
                item["target_masked"] = "全部启用账号"
            else:
                p_short = (PLATFORM_REGISTRY.get(ed) or {}).get("short_name", ed)
                item["target_masked"] = f"全部启用 {p_short} 账号"
        try:
            item["summary"] = json.loads(item.pop("summary_json") or "{}")
        except Exception:
            item["summary"] = {}
        return item

    def delete_run(self, run_id: int) -> str:
        """删除单条已完成的运行记录，返回 deleted / running / not_found。"""
        rid = int(run_id)
        with self._lock:
            with self._connect() as conn:
                row = conn.execute("SELECT status FROM runs WHERE id=?", (rid,)).fetchone()
                if not row:
                    return "not_found"
                if str(row["status"]) == "running":
                    return "running"
                conn.execute("DELETE FROM runs WHERE id=? AND status!='running'", (rid,))
            return "deleted"

    def clear_finished_runs(self, active_run_id=None) -> tuple:
        """清空全部已完成的运行历史，严格保留运行中记录，返回 (删除条数, 保留的运行中条数)。"""
        with self._lock:
            with self._connect() as conn:
                if active_run_id is not None:
                    cur = conn.execute(
                        "DELETE FROM runs WHERE status!='running' AND id!=?",
                        (int(active_run_id),),
                    )
                    kept_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM runs WHERE status='running' OR id=?",
                        (int(active_run_id),),
                    ).fetchone()
                else:
                    cur = conn.execute("DELETE FROM runs WHERE status!='running'")
                    kept_row = conn.execute(
                        "SELECT COUNT(*) AS cnt FROM runs WHERE status='running'"
                    ).fetchone()
                deleted = int(cur.rowcount or 0)
                kept_running = int(kept_row["cnt"] if kept_row else 0)
                if deleted > 0:
                    try:
                        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                    except sqlite3.Error:
                        pass
            return deleted, kept_running

    def get_daily_trend(self, days: int = 7, now_dt: datetime.datetime = None) -> list:
        """按北京时间统计近 N 天每日的成功/部分/失败/中止执行次数（按日期升序）。"""
        span = max(1, min(int(days), 30))
        base_dt = now_dt.astimezone(TZ_SHANGHAI) if (now_dt and now_dt.tzinfo) else (now_dt or now_shanghai())
        today = base_dt.date()
        date_list = [today - datetime.timedelta(days=offset) for offset in range(span - 1, -1, -1)]
        start_str = date_list[0].strftime("%Y-%m-%d 00:00:00")
        buckets = {
            d.strftime("%Y-%m-%d"): {
                "date": d.strftime("%Y-%m-%d"),
                "label": d.strftime("%m-%d"),
                "success": 0,
                "partial": 0,
                "failed": 0,
                "cancelled": 0,
                "total": 0,
            }
            for d in date_list
        }
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT substr(started_at, 1, 10) AS day, status, COUNT(*) AS cnt
                FROM runs
                WHERE started_at >= ? AND status IN ('success', 'partial', 'failed', 'cancelled')
                GROUP BY day, status
                """,
                (start_str,),
            ).fetchall()
        for row in rows:
            day_key = str(row["day"] or "")
            status = str(row["status"] or "")
            cnt = int(row["cnt"] or 0)
            bucket = buckets.get(day_key)
            if bucket is not None and status in ("success", "partial", "failed", "cancelled"):
                bucket[status] += cnt
                bucket["total"] += cnt
        return [buckets[d.strftime("%Y-%m-%d")] for d in date_list]

    def get_disk_usage_kb(self) -> float:
        """统计数据目录占用总大小（千字节，容忍遍历期间并发删除的临时文件）。"""
        total_bytes = 0
        try:
            for root, _dirs, files in os.walk(str(self.data_dir)):
                for name in files:
                    try:
                        total_bytes += os.path.getsize(os.path.join(root, name))
                    except OSError:
                        continue
        except OSError:
            pass
        return round(total_bytes / 1024.0, 1)

    def get_storage_diagnostics(self) -> dict:
        """返回脱敏的数据库完整性、记录数与磁盘占用指标。"""
        self.prune_expired_records(force=False)
        now_ts = int(time.time())
        integrity = "unknown"
        total_runs = 0
        active_sessions = 0
        with self._connect() as conn:
            try:
                chk_row = conn.execute("PRAGMA quick_check(1)").fetchone()
                integrity = str(chk_row[0]) if chk_row else "unknown"
            except sqlite3.Error as exc:
                integrity = f"error:{str(exc)[:60]}"
            r_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM runs").fetchone()
            total_runs = int(r_cnt["cnt"] if r_cnt else 0)
            s_cnt = conn.execute("SELECT COUNT(*) AS cnt FROM sessions WHERE expires_at > ?", (now_ts,)).fetchone()
            active_sessions = int(s_cnt["cnt"] if s_cnt else 0)
        return {
            "disk_usage_kb": self.get_disk_usage_kb(),
            "db_integrity": integrity,
            "total_runs": total_runs,
            "active_sessions": active_sessions,
        }

    # ---------------- 会话与防爆破存储 ----------------

    def prune_expired_records(self, force: bool = False) -> tuple:
        """清理过期会话与超过 24 小时的历史登录尝试记录（支持节流避免高频写锁）。"""
        now_mono = time.monotonic()
        with self._lock:
            if not force and (now_mono - self._last_prune_monotonic) < 600.0:
                return 0, 0
            now_ts = int(time.time())
            with self._connect() as conn:
                c1 = conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_ts,))
                c2 = conn.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (now_ts - 86400,))
            self._last_prune_monotonic = now_mono
            return int(c1.rowcount or 0), int(c2.rowcount or 0)

    def create_session(self, token_hash: str, ttl_seconds: int, client_ip: str, user_agent: str) -> None:
        now_ts = int(time.time())
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM sessions WHERE expires_at <= ?", (now_ts,))
                conn.execute(
                    """
                    INSERT OR REPLACE INTO sessions(token_hash, created_at, expires_at, client_ip, user_agent)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (token_hash, now_ts, now_ts + int(ttl_seconds), client_ip[:64], user_agent[:180]),
                )

    def verify_session(self, token_hash: str) -> bool:
        now_ts = int(time.time())
        with self._connect() as conn:
            row = conn.execute(
                "SELECT expires_at FROM sessions WHERE token_hash=?",
                (token_hash,),
            ).fetchone()
        if not row:
            return False
        if int(row["expires_at"]) <= now_ts:
            # 命中已过期会话时立即惰性清理，避免僵尸会话长期滞留
            self.delete_session(token_hash)
            return False
        return True

    def delete_session(self, token_hash: str) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    def clear_all_sessions(self) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM sessions")

    def record_login_attempt(self, client_ip: str, success: bool) -> None:
        now_ts = int(time.time())
        with self._lock:
            with self._connect() as conn:
                conn.execute("DELETE FROM login_attempts WHERE attempted_at < ?", (now_ts - 86400,))
                conn.execute(
                    "INSERT INTO login_attempts(client_ip, attempted_at, success) VALUES (?, ?, ?)",
                    (client_ip[:64], now_ts, 1 if success else 0),
                )

    def count_recent_failures(self, client_ip: str, window_seconds: int = 300) -> int:
        """统计时间窗口内自最近一次成功登录以来的连续失败次数。"""
        self.prune_expired_records(force=False)
        cutoff = int(time.time()) - int(window_seconds)
        ip_key = client_ip[:64]
        with self._connect() as conn:
            last_ok = conn.execute(
                """
                SELECT MAX(id) AS max_id FROM login_attempts
                WHERE client_ip=? AND attempted_at>=? AND success=1
                """,
                (ip_key, cutoff),
            ).fetchone()
            last_ok_id = int(last_ok["max_id"] or 0) if last_ok else 0
            row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM login_attempts
                WHERE client_ip=? AND attempted_at>=? AND success=0 AND id>?
                """,
                (ip_key, cutoff, last_ok_id),
            ).fetchone()
        return int(row["cnt"] if row else 0)
