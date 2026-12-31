# -*- coding: utf-8 -*-
"""多格式凭据解析、校验与导出编解码模块（国内版与国际版独立编解码，零外部耦合）。"""

import base64
import csv
import datetime
import hashlib
import io
import json
import math
import re
import time
import urllib.parse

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

# 常见国内版导入导出格式元数据表（供服务端导出与前端展示共用）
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
        "desc": "以 @ 拼接多账号，可直接填入青龙 / 容器 / 自动化变量",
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
        "desc": "带表头与 UTF-8 签名，表格软件双击打开中文不乱码",
    },
    "tsv": {
        "label": "制表符文本 TSV（直接粘贴表格）",
        "ext": "tsv",
        "mime": "text/tab-separated-values; charset=utf-8",
        "desc": "制表符分列，适合直接复制粘贴到在线表格",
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
        "desc": "带 UTF-8 签名，表格软件打开中文不乱码",
    },
    "yaml": {
        "label": "结构化清单 YAML",
        "ext": "yaml",
        "mime": "text/yaml; charset=utf-8",
        "desc": "易读易审阅的国际版账号清单格式",
    },
}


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
    # 兼容误传毫秒级时间戳并防止超出平台时间上限
    if num > 10**12:
        num = num / 1000.0
    if num > 32503680000:  # 公元 3000 年上限
        return 0
    return int(num)


def _format_ts_shanghai(ts: int) -> str:
    """安全将时间戳格式化为北京时间，异常返回空字符串。"""
    if ts <= 0:
        return ""
    try:
        return datetime.datetime.fromtimestamp(ts, TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError):
        return ""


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
    """生成稳定的国际版账号主键：优先显式 uid，再回退令牌主体，最后使用令牌短指纹。"""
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
    """把多格式导入中的启用状态字段转为布尔值，未提供或无法判断则返回空。"""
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
    # 兼容反代网关与客户端嵌套的 auth 与 account 对象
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


def _extract_from_mapping(obj: dict, fallback_phone: str = "") -> dict:
    """从任意风格的字典对象中提取国内版凭据字段（兼容驼峰、下划线、中文字段名与嵌套结构）。"""
    if not isinstance(obj, dict):
        return {}
    # 兼容直接粘贴登录接口原样响应
    if isinstance(obj.get("data"), dict) and not any(
        k in obj for k in ("access_token", "accessToken", "refresh_token", "refreshToken", "at", "rt", "env_line")
    ):
        merged = dict(obj["data"])
        for k in ("phone", "account", "user", "username", "remark", "note", "enabled"):
            if k in obj and k not in merged:
                merged[k] = obj[k]
        obj = merged

    # 兼容官方客户端登录态与反代网关嵌套结构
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
        # 反代网关的合成主键（user-<uid>）不是手机号，留空交由令牌载荷反推真实手机号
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
    # 若仅由网关导出填充的脱敏手机号充当显示名（无单独备注），回导时不污染备注栏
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

    # 若对象中未单独拆出访问/刷新令牌，但提供了整行凭据字符串，则交由行解析补全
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
    """解析单条非结构化国内版文本凭据，支持冒号、四横杠、竖线、制表符、逗号、分号与键值对混排。"""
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

    # 剥离单行环境变量前缀
    m_env = ENV_ASSIGN_RE.match(item)
    if m_env:
        val_part = m_env.group(2).strip()
        if len(val_part) >= 2 and val_part[0] == val_part[-1] and val_part[0] in ('"', "'"):
            val_part = val_part[1:-1].strip()
        # 仅当值部分明显像凭据而非普通键值对时剥离外层变量名
        if "eyJ" in val_part or ":" in val_part or "----" in val_part or "|" in val_part:
            key_low = m_env.group(1).lower()
            if key_low not in ("phone", "account", "access_token", "accesstoken", "refresh_token", "refreshtoken", "at", "rt"):
                item = val_part

    # 兼容空格分隔的键值对混排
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

    # 依次探测显式多列分隔符：仅当拆分后确实切出至少一个独立标准令牌时才采纳，防止备注内符号误拆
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
        # 过滤纯空尾列，但保留中间空占位
        while len(parts) > 3 and not parts[-1]:
            parts.pop()
        if len(parts) >= 4:
            # 判断前两列是否直接为访问令牌与刷新令牌（省略手机号场景）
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
        # 尝试识别带第 4 段备注的冒号行，前提是第 2/3 段均为合法令牌或空占位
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
                # 1a. 标准面板备份或嵌套账号数组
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

                # 1b. 单账号对象或官方登录响应
                single = _extract_from_mapping(data)
                if single.get("access_token") or single.get("refresh_token"):
                    single["_label"] = "JSON 对象"
                    return True, "JSON 单账号对象", [single], []

                # 1c. 账号字典映射（兼容保险库与引擎令牌池）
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

    # 2. 尝试逐行独立 JSON 对象格式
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

    # 1. INI 分节格式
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

    # 2. YAML 列表格式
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
    """全格式智能解析国内版导入凭据，返回包含格式名、有效条目、拦截错误与去重数的字典。"""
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
                # 4. 环境变量 / 多分隔符逐行格式（冒号、四横杠、竖线、制表符、逗号、分号、@ 拼接）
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
    """防御表格软件公式注入，仅对危险首字符补充单引号前缀。"""
    text = str(val or "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _yaml_quote(val: str) -> str:
    """安全序列化单个 YAML 字符串字段（采用双引号转义，兼容标准 YAML 解析器）。"""
    return json.dumps(str(val or ""), ensure_ascii=False)


def _format_delimited_remark(val: str, sep: str) -> str:
    """清理单行分隔格式中的备注，避免备注内包含分隔符或换行破坏列结构。"""
    text = _clean_import_remark(val).replace("\r", " ").replace("\n", " ")
    if sep:
        text = text.replace(sep, " ")
    return text.strip()


def format_cn_credentials_export(
    rows: list,
    fmt_key: str,
    rt_only: bool = False,
    include_remark: bool = True,
) -> dict:
    """将已筛选好的国内版账号行编码为目标导出格式（共 11 种格式）。"""
    if fmt_key not in CREDENTIAL_EXPORT_FORMATS:
        raise ValueError(f"不支持的导出格式：{fmt_key}")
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
        # 对齐 Agent2API 批量导入协议（version=2 + 驼峰令牌字段）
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
        # 对齐 Magpie 国内版文件导入格式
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
            rm_val = _escape_csv_cell(rm_val)
            writer.writerow(
                [
                    _escape_csv_cell(r["phone"]),
                    _escape_csv_cell(r["access_token"]),
                    _escape_csv_cell(r["refresh_token"]),
                    rm_val,
                    "true" if r["enabled"] else "false",
                    _escape_csv_cell(r["health_label"]),
                    _escape_csv_cell(r["at_exp"]),
                    _escape_csv_cell(r["rt_exp"]),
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


def format_intl_credentials_export(rows: list, fmt_key: str) -> dict:
    """将已筛选好的国际版账号行编码为目标导出格式（共 8 种格式，独立于国内版）。"""
    if fmt_key not in INTL_EXPORT_FORMATS:
        raise ValueError(f"不支持的国际版导出格式：{fmt_key}")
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
        # 对齐 Agent2API 国际版批量导入协议（provider=workbuddy-intl + edition=intl，防串区）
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
        # 对齐 Magpie 国际版文件导入格式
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
