# -*- coding: utf-8 -*-
"""数据持久化层：配置管理、令牌保险库、运行记录数据库与会话存储。"""

import contextlib
import copy
import datetime
import errno
import hashlib
import json
import math
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

# 从独立凭据编解码子模块完整再导出，确保既有导入路径 100% 向后兼容且零循环依赖
from .credential_formats import (
    ALLOWED_ISSUERS,
    AT_TOKEN_SEP_RE,
    CN_PHONE_PREFIX_RE,
    CONTROL_CHAR_RE,
    CREDENTIAL_EXPORT_FORMATS,
    ENV_ASSIGN_RE,
    INTL_EXPORT_FORMATS,
    JWT_STRICT_RE,
    TZ_SHANGHAI,
    _clean_import_remark,
    _escape_csv_cell,
    _expand_env_multiline_blocks,
    _extract_from_mapping,
    _extract_intl_from_mapping,
    _format_delimited_remark,
    _format_ts_shanghai,
    _looks_like_intl_token,
    _normalize_possible_phone,
    _parse_csv_or_tsv_candidates,
    _parse_json_candidates,
    _parse_optional_bool,
    _parse_single_intl_text_line,
    _parse_single_text_record,
    _parse_yaml_or_ini_candidates,
    _safe_unix_ts,
    _validate_account_key,
    _yaml_quote,
    clean_points_number,
    decode_jwt_payload,
    derive_intl_account_key,
    format_cn_credentials_export,
    format_intl_credentials_export,
    inspect_token_meta,
    mask_intl_uid,
    mask_phone,
    mask_secret_preview,
    now_shanghai,
    now_str,
    parse_credential_lines,
    parse_credential_payload,
    parse_intl_credential_payload,
    validate_credential_pair,
    validate_intl_credential_pair,
)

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

# 全 8 大平台官方最佳错峰定时预设（新增账号时自动按窗口分配无冲突时间；Qoder 严守 10:00 开窗后）
PLATFORM_AUTO_SCHEDULE_PRESETS = {
    "cn": {
        "window_start": 5,       # 00:05
        "window_end": 1435,      # 23:55
        "slots": [
            ("早间签到", "07:00", "full"),
            ("午间补漏", "12:00", "full"),
            ("夜猫子窗口", "23:30", "full"),
        ],
    },
    "intl": {
        "window_start": 5,       # 00:05
        "window_end": 1435,      # 23:55
        "slots": [
            ("国际版早间签到", "07:15", "full"),
            ("国际版午后保活", "13:15", "full"),
            ("国际版晚间复查", "21:15", "full"),
        ],
    },
    "raccoon": {
        "window_start": 10,      # 00:10
        "window_end": 1430,      # 23:50
        "slots": [
            ("小浣熊早间签到", "08:10", "full"),
            ("小浣熊午后补漏", "14:10", "full"),
        ],
    },
    "qoder_cn": {
        "window_start": 605,     # 10:05（严守 10:00 开窗后）
        "window_end": 1425,      # 23:45
        "slots": [
            ("Qoder国内首发", "10:15", "full"),
            ("Qoder国内补签", "15:15", "full"),
        ],
    },
    "qoder_global": {
        "window_start": 605,     # 10:05（严守 10:00 开窗后）
        "window_end": 1425,      # 23:45
        "slots": [
            ("Qoder国际首发", "10:30", "full"),
            ("Qoder国际补签", "15:30", "full"),
        ],
    },
    "minimax": {
        "window_start": 10,      # 00:10
        "window_end": 1430,      # 23:50
        "slots": [
            ("MiniMax早间签到", "08:30", "full"),
            ("MiniMax午后补漏", "16:30", "full"),
        ],
    },
    "trae": {
        "window_start": 10,      # 00:10
        "window_end": 1430,      # 23:50
        "slots": [
            ("Trae早间首发", "09:05", "full"),
            ("Trae午间错峰", "13:40", "full"),
            ("Trae晚间补漏", "20:10", "full"),
        ],
    },
    "doubaowork": {
        "window_start": 10,      # 00:10
        "window_end": 1430,      # 23:50
        "slots": [
            ("豆包工作早间签到", "08:50", "full"),
            ("豆包工作傍晚补漏", "17:20", "full"),
        ],
    },
}


def _hhmm_to_minutes(raw_time) -> int:
    """将 HH:MM 文本或整数分钟规范转换为 [0, 1439] 分钟数，非法返回 -1。"""
    if isinstance(raw_time, int) and not isinstance(raw_time, bool):
        return raw_time if 0 <= raw_time <= 1439 else -1
    text = str(raw_time or "").strip()
    parts = text.split(":")
    if len(parts) != 2:
        return -1
    try:
        hh, mm = int(parts[0]), int(parts[1])
    except ValueError:
        return -1
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        return -1
    return hh * 60 + mm


def _minutes_to_hhmm(minutes: int) -> str:
    """将 [0, 1439] 分钟数格式化为 24 小时制 HH:MM 字符串。"""
    val = int(minutes) % 1440
    return f"{val // 60:02d}:{val % 60:02d}"


def _circular_minute_distance(a: int, b: int) -> int:
    """计算两个 24 小时分钟点之间的跨午夜最小距离（单位：分钟）。"""
    diff = abs(int(a) - int(b)) % 1440
    return min(diff, 1440 - diff)


def allocate_non_conflicting_time(
    existing_minutes,
    preferred_hhmm,
    min_gap: int = 10,
    window_start: int = 0,
    window_end: int = 1439,
) -> str:
    """在指定时间窗口内为定时任务分配无冲突错峰时间（跨午夜最小间距优先 min_gap，满载时优雅降级 5->1 分钟）。"""
    w_start = max(0, min(1439, int(window_start)))
    w_end = max(w_start, min(1439, int(window_end)))

    pref = _hhmm_to_minutes(preferred_hhmm)
    if pref < 0:
        pref = w_start
    pref = max(w_start, min(w_end, pref))

    occupied = set()
    for item in existing_minutes or []:
        m = _hhmm_to_minutes(item)
        if 0 <= m <= 1439:
            occupied.add(m)

    if not occupied:
        return _minutes_to_hhmm(pref)

    # 优先从期望时间起向后顺延，若窗尾无空位再向前近邻搜索，确保严守 [w_start, w_end]
    search_order = list(range(pref, w_end + 1)) + list(range(pref - 1, w_start - 1, -1))

    gap_ladder = []
    for g in (max(1, int(min_gap)), 5, 1):
        if g not in gap_ladder and g <= max(1, int(min_gap)):
            gap_ladder.append(g)
    if 1 not in gap_ladder:
        gap_ladder.append(1)

    for gap in gap_ladder:
        for cand in search_order:
            if all(_circular_minute_distance(cand, ex) >= gap for ex in occupied):
                return _minutes_to_hhmm(cand)

    # 极端满载兜底：返回首个未完全重合的分钟，或退回窗口内期望时间
    for cand in search_order:
        if cand not in occupied:
            return _minutes_to_hhmm(cand)
    return _minutes_to_hhmm(pref)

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
        "skip_campaign_app": False,
        "skip_campaign": False,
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


# 上游引擎积分分批到期行匹配正则（兼容单批明细段与 N 天内多批汇总段）
CREDIT_BATCH_SEG_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}|\d{2}-\d{2})\s*(到期|月包清零)\s*([0-9]+(?:\.[0-9]+)?)\s*分(?:[（(]([^）)]+)[）)])?$"
)
CREDIT_WINDOW_SEG_RE = re.compile(
    r"^(\d+)\s*天内共\s*(\d+)\s*批\s*([0-9]+(?:\.[0-9]+)?)\s*分$"
)


# 签到类与非签到类执行模式集合（用于隔离签到结果与纯查询/续期运维操作）
CHECKIN_RUN_MODES = frozenset({"full", "sign_retry", "report_only"})
NON_CHECKIN_RUN_MODES = frozenset({"query", "refresh"})

# 独立签到持久化字段清单
CHECKIN_PERSIST_FIELDS = (
    "last_checkin_at",
    "last_checkin_date",
    "last_checkin_status",
    "last_checkin_message",
    "last_checkin_reason",
    "last_checkin_mode",
    "last_checkin_run_id",
)

# 匹配 YYYY-MM-DD HH:MM(:SS) 日期时间前缀
_DATE_TIME_PREFIX_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})(?:[ T](\d{2}:\d{2})(?::\d{2})?)?")
# 匹配 Trae 仅查询模式输出的资产摘要行
_TRAE_QUERY_MSG_RE = re.compile(r"^已用\s*[\d,.]+\s*·\s*剩余\s*[\d,.]+")

# 老数据占位初始文案（导入或更新凭据后尚未运行）
_INITIAL_PLACEHOLDER_KEYWORDS = (
    "刚导入，尚未运行",
    "刚接入国际版，尚未运行",
    "凭据已更新，等待下次执行",
    "国际版凭据已更新，等待下次执行",
)

# 老数据仅续期文案识别词
_LEGACY_REFRESH_KEYWORDS = (
    "刷新令牌续期成功",
    "令牌检查完成",
    "国际版令牌续期成功",
    "Qoder 令牌续期成功",
    "令牌续期成功",
)

# 老数据仅查资产文案识别词
_LEGACY_QUERY_KEYWORDS = (
    "资产与成长状态查询完成",
    "国际版资产查询完成",
    "积分查询完成",
    "仅查询资产",
)

# 凭据失效语义关键词
_AUTH_FAILED_KEYWORDS = (
    "凭据失效",
    "凭据已失效",
    "未授权",
    "HTTP 401",
    "登录态失效",
    "登录状态失效",
    "刷新令牌已失效",
    "刷新令牌失效",
    "token失效",
    "token 失效",
    "鉴权失败",
    "重新短信登录",
    "重新网页授权",
    "重新微信扫码",
    "重新登录",
    "invalid_grant",
    "token revoked",
    "没有 refresh_token",
    "没有 refresh token",
)

# 任务中止与超时语义关键词
_CANCELLED_KEYWORDS = (
    "中止",
    "超时被自动终止",
    "执行超时",
)

# 限流与待补签语义关键词
_RATE_LIMITED_KEYWORDS = (
    "限流",
    "9074",
    "冷却",
    "待重试",
    "待补签",
    "仍待下一轮补签",
    "参与用户太多",
)

# 需人工领取（滑块）语义关键词
_MANUAL_CLAIM_KEYWORDS = (
    "滑块",
    "人工前往官网",
    "人工领取",
    "需人工",
    "尚未发放",
    "尚未同步",
)

# 待开窗 / 暂未下发语义关键词
_WINDOW_PENDING_KEYWORDS = (
    "10:00",
    "未开窗",
    "暂未给该账号下发",
    "签到已受理",
    "才刷新",
)

# 一般失败与异常语义关键词
_GENERIC_FAIL_KEYWORDS = (
    "失败",
    "异常",
    "未返回",
    "未采集",
    "未识别",
    "中断",
    "受限",
    "拦截",
    "出错",
    "错误",
    "超时",
    "未完成",
)


def _extract_date_and_short_time(ts_str: str, today_str: str) -> tuple:
    """将时间字符串解析为 (YYYY-MM-DD, 简短展示时间)。"""
    raw = str(ts_str or "").strip()
    if not raw:
        return "", ""
    m = _DATE_TIME_PREFIX_RE.match(raw)
    if not m:
        return "", raw[:16]
    date_part = m.group(1)
    hhmm = m.group(2) or ""
    if date_part == today_str:
        short = f"今日 {hhmm}" if hhmm else "今日"
    else:
        mmdd = date_part[5:]
        short = f"{mmdd} {hhmm}" if hhmm else mmdd
    return date_part, short


def _is_initial_placeholder_msg(msg: str) -> bool:
    text = str(msg or "").strip()
    if not text:
        return True
    return any(kw in text for kw in _INITIAL_PLACEHOLDER_KEYWORDS)


def _infer_legacy_non_checkin_op(msg: str) -> str:
    """识别老数据中仅查询资产或仅续期令牌的成功文案，防止误判为已签到。"""
    text = str(msg or "").strip()
    if not text:
        return ""
    if any(kw in text for kw in _LEGACY_REFRESH_KEYWORDS):
        return "refresh"
    if any(kw in text for kw in _LEGACY_QUERY_KEYWORDS):
        return "query"
    if _TRAE_QUERY_MSG_RE.match(text):
        return "query"
    if "查询完成" in text and "补签" not in text and "签到" not in text:
        return "query"
    return ""


def _classify_non_ok_text(text: str) -> str:
    """依据异常/提示文案细分非成功状态。"""
    s = str(text or "").strip()
    if not s:
        return ""
    if any(kw in s for kw in _AUTH_FAILED_KEYWORDS):
        return "auth_failed"
    if any(kw in s for kw in _CANCELLED_KEYWORDS):
        return "cancelled"
    if any(kw in s for kw in _RATE_LIMITED_KEYWORDS):
        return "rate_limited"
    if any(kw in s for kw in _MANUAL_CLAIM_KEYWORDS) or any(kw in s for kw in _WINDOW_PENDING_KEYWORDS):
        return "pending"
    if any(kw in s for kw in _GENERIC_FAIL_KEYWORDS):
        return "failed"
    return ""


def _build_last_op_note(
    last_run_mode: str,
    last_run_at: str,
    last_run_id: int,
    raw_last_status: str,
    checkin_time: str,
    checkin_run_id: int,
    today_str: str,
) -> str:
    """若最近一次运维操作为查资产/续期且晚于上次签到，生成轻量提示文案。"""
    if last_run_mode not in NON_CHECKIN_RUN_MODES or not last_run_at:
        return ""
    is_newer = (
        not checkin_time
        or last_run_at > checkin_time
        or (last_run_at == checkin_time and last_run_id > 0 and last_run_id != checkin_run_id)
    )
    if not is_newer:
        return ""
    _, short_op = _extract_date_and_short_time(last_run_at, today_str)
    if last_run_mode == "query":
        verb = "已查资产" if raw_last_status in ("", "ok", "already", "pending") else "查资产失败"
    else:
        verb = "已续期" if raw_last_status in ("", "ok", "already") else "续期失败"
    return f"{short_op} {verb}".strip()


def build_account_checkin_status(entry: dict, today_str: str = None) -> dict:
    """生成全部 8 大平台统一的结构化签到状态与失败原因对象，100% 兼容老数据。"""
    ent = entry if isinstance(entry, dict) else {}
    today = str(today_str or "").strip() or now_shanghai().strftime("%Y-%m-%d")

    raw_last_status = str(ent.get("last_status") or ent.get("last_run_status") or "").strip().lower()
    raw_last_msg = str(ent.get("last_message") or ent.get("last_run_message") or "").strip()
    raw_last_at = str(ent.get("last_run_at") or "").strip()
    last_run_mode = str(ent.get("last_run_mode") or "").strip().lower()
    try:
        last_run_id = int(ent.get("last_run_id") or 0)
    except (TypeError, ValueError):
        last_run_id = 0
    needs_manual = bool(ent.get("needs_manual_action", False))

    persisted_at = str(ent.get("last_checkin_at") or "").strip()
    persisted_date = str(ent.get("last_checkin_date") or "").strip()
    persisted_status = str(ent.get("last_checkin_status") or "").strip().lower()
    persisted_msg = str(ent.get("last_checkin_message") or "").strip()
    persisted_reason = str(ent.get("last_checkin_reason") or "").strip()
    persisted_mode = str(ent.get("last_checkin_mode") or "").strip().lower()
    try:
        persisted_run_id = int(ent.get("last_checkin_run_id") or 0)
    except (TypeError, ValueError):
        persisted_run_id = 0

    has_persisted = bool(persisted_at or persisted_status)

    def _result(
        state: str,
        label: str,
        is_today: bool,
        ts: str,
        short_t: str,
        summary: str,
        reason: str,
        run_id: int,
        mode: str,
        op_note: str,
    ) -> dict:
        return {
            "state": state,
            "label": label,
            "is_today": bool(is_today),
            "time": ts,
            "short_time": short_t,
            "summary": summary,
            "reason": reason,
            "run_id": int(run_id or 0),
            "mode": str(mode or ""),
            "last_op_note": str(op_note or ""),
        }

    # 若外部直接把老字段 last_status / last_run_status 置为 auth_failed，必须优先反映凭据失效
    if raw_last_status == "auth_failed" and (not has_persisted or persisted_status != "auth_failed"):
        eff_time = raw_last_at or persisted_at
        d_part, short_t = _extract_date_and_short_time(eff_time, today)
        eff_reason = raw_last_msg or persisted_reason or "账号凭据已失效，请重新登录或导入有效令牌"
        return _result(
            state="auth_failed",
            label="凭据已失效",
            is_today=bool(d_part and d_part == today),
            ts=eff_time,
            short_t=short_t,
            summary="",
            reason=eff_reason,
            run_id=last_run_id or persisted_run_id,
            mode=last_run_mode or persisted_mode,
            op_note="",
        )

    if has_persisted:
        ck_time = persisted_at
        ck_date, short_t = _extract_date_and_short_time(ck_time, today)
        if not ck_date and persisted_date:
            ck_date = persisted_date
            if not short_t:
                short_t = "今日" if ck_date == today else ck_date[5:]
        ck_status = persisted_status
        ck_msg = persisted_msg
        ck_reason = persisted_reason
        ck_mode = persisted_mode
        ck_run_id = persisted_run_id
        op_note = _build_last_op_note(
            last_run_mode, raw_last_at, last_run_id, raw_last_status, ck_time, ck_run_id, today
        )
    else:
        # 尚无 last_checkin_* 字段：识别纯 query/refresh、全新未跑与老数据平滑推断
        if last_run_mode in NON_CHECKIN_RUN_MODES and raw_last_status != "auth_failed":
            op_note = _build_last_op_note(
                last_run_mode, raw_last_at, last_run_id, raw_last_status, "", 0, today
            )
            return _result(
                state="never",
                label="尚未签到",
                is_today=False,
                ts="",
                short_t="",
                summary="尚未执行签到",
                reason="",
                run_id=0,
                mode="",
                op_note=op_note,
            )

        if not raw_last_at and raw_last_status in ("", "pending") and _is_initial_placeholder_msg(raw_last_msg):
            return _result(
                state="never",
                label="尚未签到",
                is_today=False,
                ts="",
                short_t="",
                summary="尚未执行签到",
                reason="",
                run_id=0,
                mode="",
                op_note="",
            )

        # 老数据无 last_run_mode：识别非签到成功文案，绝不把查资产/续期伪装为今日已签到
        legacy_op = _infer_legacy_non_checkin_op(raw_last_msg) if not last_run_mode else ""
        if legacy_op in NON_CHECKIN_RUN_MODES and raw_last_status in ("", "ok", "already"):
            _, short_op = _extract_date_and_short_time(raw_last_at, today)
            verb = "已查资产" if legacy_op == "query" else "已续期"
            op_note = f"{short_op} {verb}".strip() if short_op else verb
            tip = "尚未执行签到（上次仅查询资产）" if legacy_op == "query" else "尚未执行签到（上次仅续期令牌）"
            return _result(
                state="never",
                label="尚未签到",
                is_today=False,
                ts="",
                short_t="",
                summary=tip,
                reason="",
                run_id=0,
                mode="",
                op_note=op_note,
            )

        # 凭据刚更新但保留过旧 last_run_at 时，若文案已是占位提示且状态为 pending，也视为待首次签到
        if raw_last_status == "pending" and _is_initial_placeholder_msg(raw_last_msg) and not needs_manual:
            return _result(
                state="never",
                label="尚未签到",
                is_today=False,
                ts="",
                short_t="",
                summary="凭据已就绪，尚未执行签到",
                reason="",
                run_id=0,
                mode="",
                op_note="",
            )

        ck_time = raw_last_at
        ck_date, short_t = _extract_date_and_short_time(ck_time, today)
        ck_status = raw_last_status
        ck_msg = raw_last_msg
        ck_reason = "" if ck_status in ("ok", "already", "success") else raw_last_msg
        ck_mode = last_run_mode
        ck_run_id = last_run_id
        op_note = ""

    is_today = bool(ck_date and ck_date == today)
    combined_text = ck_reason or ck_msg

    # 1. 凭据已失效
    inferred_kind = _classify_non_ok_text(combined_text)
    if ck_status == "auth_failed" or (ck_status in ("error", "failed", "") and inferred_kind == "auth_failed"):
        return _result(
            state="auth_failed",
            label="凭据已失效",
            is_today=is_today,
            ts=ck_time,
            short_t=short_t,
            summary="",
            reason=combined_text or "账号凭据已失效，请重新登录或导入有效令牌",
            run_id=ck_run_id,
            mode=ck_mode,
            op_note=op_note,
        )

    # 2. 任务中止 / 超时终止
    if ck_status == "cancelled" or (ck_status in ("error", "failed", "") and inferred_kind == "cancelled"):
        return _result(
            state="cancelled",
            label="今日任务中止" if is_today else "任务已中止",
            is_today=is_today,
            ts=ck_time,
            short_t=short_t,
            summary="",
            reason=combined_text or "任务在完成前被中止，签到未完成",
            run_id=ck_run_id,
            mode=ck_mode,
            op_note=op_note,
        )

    # 3. 限流待补签
    if ck_status == "rate_limited" or (
        ck_status in ("error", "failed", "pending", "ok", "") and inferred_kind == "rate_limited"
    ):
        return _result(
            state="rate_limited",
            label="限流待补签",
            is_today=is_today,
            ts=ck_time,
            short_t=short_t,
            summary="",
            reason=combined_text or "触发上游限流冷却，等待后续自动补签",
            run_id=ck_run_id,
            mode=ck_mode,
            op_note=op_note,
        )

    # 4. 签到成功（按北京时间今日 vs 非今日区分 success 与 not_today）
    if ck_status in ("ok", "already", "success"):
        if is_today:
            return _result(
                state="success",
                label="今日已签到",
                is_today=True,
                ts=ck_time,
                short_t=short_t,
                summary=ck_msg or "今日签到已完成",
                reason="",
                run_id=ck_run_id,
                mode=ck_mode,
                op_note=op_note,
            )
        last_tip = f"今日尚未执行签到 · 上次成功（{short_t}）" if short_t else "今日尚未执行签到"
        return _result(
            state="not_today",
            label="今日待签到",
            is_today=False,
            ts=ck_time,
            short_t=short_t,
            summary=last_tip,
            reason="",
            run_id=ck_run_id,
            mode=ck_mode,
            op_note=op_note,
        )

    # 5. 待人工领取（滑块）/ 待开窗
    if ck_status == "pending" or inferred_kind == "pending":
        is_manual = needs_manual or any(kw in combined_text for kw in _MANUAL_CLAIM_KEYWORDS)
        if is_today or (not ck_time and is_manual):
            lbl = "需人工领取" if is_manual else "待开窗"
            default_rsn = (
                "上游要求人工前往官网完成滑块领取"
                if is_manual
                else "当前尚未到活动开窗时间，稍后自动重试"
            )
            return _result(
                state="pending",
                label=lbl,
                is_today=is_today,
                ts=ck_time,
                short_t=short_t,
                summary="",
                reason=combined_text or default_rsn,
                run_id=ck_run_id,
                mode=ck_mode,
                op_note=op_note,
            )
        if ck_time:
            brief = combined_text[:60]
            tip = f"今日尚未执行签到 · 上次（{short_t}）：{brief}" if brief else f"今日尚未执行签到 · 上次（{short_t}）"
            return _result(
                state="not_today",
                label="今日待签到",
                is_today=False,
                ts=ck_time,
                short_t=short_t,
                summary=tip,
                reason="",
                run_id=ck_run_id,
                mode=ck_mode,
                op_note=op_note,
            )
        return _result(
            state="never",
            label="尚未签到",
            is_today=False,
            ts="",
            short_t="",
            summary="尚未执行签到",
            reason="",
            run_id=0,
            mode="",
            op_note=op_note,
        )

    # 6. 一般签到失败
    if ck_status in ("error", "failed") or inferred_kind == "failed":
        return _result(
            state="failed",
            label="今日签到失败" if is_today else "上次签到失败",
            is_today=is_today,
            ts=ck_time,
            short_t=short_t,
            summary="",
            reason=combined_text or "签到执行失败，请点击「看日志」查看详细报错",
            run_id=ck_run_id,
            mode=ck_mode,
            op_note=op_note,
        )

    # 7. 兜底从未签到
    return _result(
        state="never",
        label="尚未签到",
        is_today=False,
        ts=ck_time,
        short_t=short_t,
        summary="尚未执行签到",
        reason="",
        run_id=ck_run_id,
        mode=ck_mode,
        op_note=op_note,
    )


def extract_checkin_status_fields(old: dict, clear_auth_failed: bool = False) -> dict:
    """在凭据更新重建保险库条目时无损保留独立签到字段，并在恢复失效账号时清除旧 auth_failed 状态。"""
    src = old if isinstance(old, dict) else {}
    old_ck_st = str(src.get("last_checkin_status") or "").strip().lower()
    old_last_st = str(src.get("last_status") or src.get("last_run_status") or "").strip().lower()
    should_clear = bool(clear_auth_failed and (old_ck_st == "auth_failed" or old_last_st == "auth_failed"))

    out = {
        "last_run_mode": str(src.get("last_run_mode") or ""),
        "last_run_id": int(src.get("last_run_id") or 0),
    }
    if should_clear:
        out.update(
            {
                "last_checkin_at": "",
                "last_checkin_date": "",
                "last_checkin_status": "",
                "last_checkin_message": "",
                "last_checkin_reason": "",
                "last_checkin_mode": "",
                "last_checkin_run_id": 0,
            }
        )
    else:
        out.update(
            {
                "last_checkin_at": str(src.get("last_checkin_at") or ""),
                "last_checkin_date": str(src.get("last_checkin_date") or ""),
                "last_checkin_status": str(src.get("last_checkin_status") or ""),
                "last_checkin_message": str(src.get("last_checkin_message") or ""),
                "last_checkin_reason": str(src.get("last_checkin_reason") or ""),
                "last_checkin_mode": str(src.get("last_checkin_mode") or ""),
                "last_checkin_run_id": int(src.get("last_checkin_run_id") or 0),
            }
        )
    return out


def apply_run_result_to_vault_entry(
    entry: dict,
    res: dict,
    run_time: str,
    mode: str = "full",
    run_id: int = 0,
) -> None:
    """将本次执行结果按模式隔离写入保险库条目：查资产/续期绝不覆盖已有签到记录。"""
    mode_clean = str(mode or "full").strip().lower() or "full"
    try:
        rid_int = int(run_id or 0)
    except (TypeError, ValueError):
        rid_int = 0
    run_date = str(run_time or "")[:10]

    res_status = str((res or {}).get("status") or "ok").strip().lower()
    res_ck_state = str((res or {}).get("checkin_state") or "").strip().lower()
    effective_status = res_ck_state or res_status
    res_msg = str((res or {}).get("message") or "").strip()
    res_reason = str((res or {}).get("reason") or "").strip()

    # 若即将执行非签到模式且条目尚无 last_checkin_*，先平滑固化老数据中的历史签到，避免被本次查资产/续期冲掉
    has_persisted = bool(entry.get("last_checkin_at") or entry.get("last_checkin_status"))
    if mode_clean not in CHECKIN_RUN_MODES and res_status != "auth_failed" and not has_persisted:
        prev = build_account_checkin_status(entry)
        if prev["state"] != "never" and prev["time"]:
            state_to_ck = {
                "success": "ok",
                "not_today": "ok",
                "failed": "error",
                "auth_failed": "auth_failed",
                "rate_limited": "rate_limited",
                "pending": "pending",
                "cancelled": "cancelled",
            }
            entry["last_checkin_at"] = prev["time"]
            entry["last_checkin_date"] = prev["time"][:10]
            entry["last_checkin_status"] = state_to_ck.get(prev["state"], "error")
            entry["last_checkin_message"] = str(
                entry.get("last_message") or entry.get("last_run_message") or prev["summary"] or prev["reason"]
            )[:200]
            entry["last_checkin_reason"] = prev["reason"][:260]
            entry["last_checkin_mode"] = str(prev.get("mode") or "")
            entry["last_checkin_run_id"] = int(prev.get("run_id") or 0)

    entry["last_run_mode"] = mode_clean
    entry["last_run_id"] = rid_int

    if mode_clean in CHECKIN_RUN_MODES or res_status == "auth_failed":
        entry["last_checkin_at"] = run_time
        entry["last_checkin_date"] = run_date
        entry["last_checkin_status"] = effective_status
        entry["last_checkin_message"] = res_msg[:200]
        if effective_status in ("ok", "already", "success"):
            entry["last_checkin_reason"] = ""
        else:
            entry["last_checkin_reason"] = (res_reason or res_msg)[:260]
        entry["last_checkin_mode"] = mode_clean
        entry["last_checkin_run_id"] = rid_int
    elif mode_clean == "refresh" and res_status == "ok":
        # 手动/批量刷新令牌成功时，若此前挂着凭据失效标记，同步清除以便恢复正常签到
        if str(entry.get("last_checkin_status") or "").strip().lower() == "auth_failed":
            entry["last_checkin_at"] = ""
            entry["last_checkin_date"] = ""
            entry["last_checkin_status"] = ""
            entry["last_checkin_message"] = ""
            entry["last_checkin_reason"] = ""
            entry["last_checkin_mode"] = ""
            entry["last_checkin_run_id"] = 0


def summarize_accounts_checkin_stats(accounts: list) -> dict:
    """汇总全部 8 大平台一致口径的今日签到统计指标（已暂停且未成功账号不产生失败/待签误报）。"""
    today_ok = 0
    today_fail = 0
    today_pending = 0
    for acc in accounts or []:
        if not isinstance(acc, dict):
            continue
        cs = acc.get("checkin_status") if isinstance(acc.get("checkin_status"), dict) else {}
        st = str(cs.get("state") or "never").strip().lower()
        enabled = bool(acc.get("enabled", True))
        if st == "success":
            today_ok += 1
        elif not enabled:
            continue
        elif st in ("failed", "auth_failed", "cancelled", "rate_limited"):
            today_fail += 1
        else:
            today_pending += 1
    return {
        "checkin_today_ok": today_ok,
        "checkin_today_fail": today_fail,
        "checkin_today_pending": today_pending,
    }


def account_needs_today_checkin_retry(entry: dict, today_str: str = None) -> bool:
    """判断单个账号条目是否需要今日补签（排除今日已签到成功与凭据已失效账号）。"""
    cs = build_account_checkin_status(entry, today_str=today_str)
    return str(cs.get("state") or "never").strip().lower() not in ("success", "auth_failed")


# 国内版上游引擎共享辅助状态文件清单（同平台并发执行时拷贝进隔离目录，结束后加锁安全合并）
CN_AUX_STATE_FILES = (
    "workbuddy_benefit_state.json",
    "workbuddy_sign_retry.json",
    "workbuddy_activity_state.json",
)


def _cn_sign_retry_key_from_token(access_token: str) -> str:
    """复现上游国内版引擎的补签队列键名规则（取访问令牌中的用户标识哈希前 16 位）。"""
    payload = decode_jwt_payload(access_token)
    uid = str(payload.get("sub") or "").strip()
    if not uid:
        return ""
    return hashlib.sha256(f"workbuddy-sign-retry:{uid}".encode("utf-8")).hexdigest()[:16]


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
        self.platforms = PlatformVaultStore(
            self.data_dir,
            self._lock,
            on_account_upserted=self.ensure_platform_auto_schedules,
        )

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
        task_view["skip_campaign_app"] = bool(task_raw.get("skip_campaign_app", False))
        task_view["skip_campaign"] = bool(task_raw.get("skip_campaign", False))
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
        enabled_edition_times = set()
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
                ed_time_key = (edition, t_str)
                if ed_time_key in enabled_edition_times:
                    p_name = PLATFORM_REGISTRY[edition]["name"]
                    raise ValueError(f"平台「{p_name}」存在重复的启用时间点（{t_str}），同一平台同一分钟仅支持配置一条启用计划")
                enabled_edition_times.add(ed_time_key)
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

    def _platform_has_enabled_accounts_locked(self, edition: str) -> bool:
        """检查指定平台当前是否存在至少 1 个已启用账号。"""
        ed = str(edition or "cn").strip().lower()
        if ed == "cn":
            vault = self.load_vault()
        elif ed == "intl":
            vault = self.load_intl_vault()
        else:
            from .platforms import is_generic_platform
            if not is_generic_platform(ed):
                return False
            vault = self.platforms.load_vault(ed)
        return any(isinstance(v, dict) and v.get("enabled", True) for v in vault.values())

    def ensure_platform_auto_schedules(self, edition: str, save: bool = True) -> list:
        """当指定平台已有启用账号且尚无任何定时计划时，自动分配无冲突错峰计划并落盘。"""
        ed = str(edition or "cn").strip().lower()
        preset = PLATFORM_AUTO_SCHEDULE_PRESETS.get(ed)
        if not preset:
            return []

        with self._lock:
            if not self._platform_has_enabled_accounts_locked(ed):
                return []
            cfg = self.load_config()
            sched_cfg = cfg.get("scheduler") or {}
            schedules = [copy.deepcopy(s) for s in (sched_cfg.get("schedules") or []) if isinstance(s, dict)]

            # 若该平台已存在任意定时任务（无论启停），绝不重复堆叠
            if any(str(s.get("edition") or "cn").strip().lower() == ed for s in schedules):
                return []

            existing_minutes = []
            seen_ids = set()
            for s in schedules:
                sid_old = str(s.get("id") or "").strip()
                if sid_old:
                    seen_ids.add(sid_old)
                m = _hhmm_to_minutes(s.get("time"))
                if m >= 0:
                    existing_minutes.append(m)

            created = []
            for idx, (slot_name, pref_time, slot_mode) in enumerate(preset["slots"], start=1):
                alloc_time = allocate_non_conflicting_time(
                    existing_minutes,
                    pref_time,
                    min_gap=10,
                    window_start=preset["window_start"],
                    window_end=preset["window_end"],
                )
                alloc_min = _hhmm_to_minutes(alloc_time)
                if alloc_min >= 0:
                    existing_minutes.append(alloc_min)
                sid = f"sch-auto-{ed}-{idx}"
                if sid in seen_ids:
                    sid = f"sch-auto-{ed}-{idx}-{secrets.token_hex(3)}"
                seen_ids.add(sid)
                new_item = {
                    "id": sid,
                    "name": slot_name,
                    "time": alloc_time,
                    "mode": slot_mode,
                    "edition": ed,
                    "enabled": True,
                    "auto_created": True,
                }
                schedules.append(new_item)
                created.append(copy.deepcopy(new_item))

            if created and save:
                schedules.sort(key=lambda x: str(x.get("time") or ""))
                cfg["scheduler"] = {
                    "enabled": bool(sched_cfg.get("enabled", True)),
                    "schedules": schedules,
                }
                self.save_config(cfg)
            return created

    def ensure_all_active_platforms_scheduled(self) -> list:
        """为全部已有启用账号但尚无定时计划的平台一次性无损补齐无冲突错峰定时任务。"""
        from .platforms import PLATFORM_ORDER
        all_created = []
        with self._lock:
            for pid in PLATFORM_ORDER:
                created = self.ensure_platform_auto_schedules(pid, save=True)
                if created:
                    all_created.extend(created)
        return all_created

    def auto_arrange_schedules(self) -> dict:
        """一键补齐所有已启用平台的定时计划，并重排间隔不足 10 分钟或 Qoder 早于 10:00 开窗的冲突计划。"""
        with self._lock:
            created_list = self.ensure_all_active_platforms_scheduled()
            cfg = self.load_config()
            sched_cfg = cfg.get("scheduler") or {}
            schedules = [copy.deepcopy(s) for s in (sched_cfg.get("schedules") or []) if isinstance(s, dict)]

            # 先按时间升序稳定排序，让既有较早计划优先保留原时间点
            schedules.sort(key=lambda x: (str(x.get("time") or ""), str(x.get("id") or "")))
            placed_minutes = []
            adjusted_list = []

            for item in schedules:
                if not item.get("enabled", True):
                    continue
                ed = str(item.get("edition") or "cn").strip().lower()
                preset = PLATFORM_AUTO_SCHEDULE_PRESETS.get(ed) or {"window_start": 5, "window_end": 1435}
                w_start = int(preset["window_start"])
                w_end = int(preset["window_end"])
                orig_time = str(item.get("time") or "").strip()
                orig_min = _hhmm_to_minutes(orig_time)
                is_qoder_early = ed in ("qoder_cn", "qoder_global") and (orig_min < 0 or orig_min < 600)
                is_out_of_window = orig_min < 0 or orig_min < w_start or orig_min > w_end
                has_conflict = (orig_min >= 0) and any(
                    _circular_minute_distance(orig_min, pm) < 10 for pm in placed_minutes
                )

                if is_qoder_early or is_out_of_window or has_conflict:
                    if is_qoder_early:
                        pref = "10:15" if ed == "qoder_cn" else "10:30"
                    elif orig_min >= 0:
                        pref = orig_time
                    else:
                        pref = _minutes_to_hhmm(w_start)
                    new_time = allocate_non_conflicting_time(
                        placed_minutes,
                        pref,
                        min_gap=10,
                        window_start=w_start,
                        window_end=w_end,
                    )
                    new_min = _hhmm_to_minutes(new_time)
                    if new_time != orig_time:
                        reason = (
                            "Qoder 需在 10:00 开窗后执行"
                            if is_qoder_early
                            else "消除与相邻计划间隔不足 10 分钟的冲突"
                        )
                        adjusted_list.append(
                            {
                                "id": str(item.get("id") or ""),
                                "name": str(item.get("name") or orig_time),
                                "edition": ed,
                                "old_time": orig_time,
                                "new_time": new_time,
                                "reason": reason,
                            }
                        )
                        item["time"] = new_time
                    if new_min >= 0:
                        placed_minutes.append(new_min)
                else:
                    placed_minutes.append(orig_min)

            if created_list or adjusted_list:
                schedules.sort(key=lambda x: str(x.get("time") or ""))
                cfg["scheduler"] = {
                    "enabled": bool(sched_cfg.get("enabled", True)),
                    "schedules": schedules,
                }
                self.save_config(cfg)

            if created_list and adjusted_list:
                msg = f"已自动补齐 {len(created_list)} 条定时计划，并错峰重排 {len(adjusted_list)} 条冲突或早于开窗计划"
            elif created_list:
                msg = f"已为已启用平台自动补齐 {len(created_list)} 条错峰定时计划"
            elif adjusted_list:
                msg = f"已自动错峰重排 {len(adjusted_list)} 条冲突或早于开窗的定时计划"
            else:
                msg = "所有已启用平台均已配置定时计划，且各时间点间隔均满足至少 10 分钟无冲突"

            return {
                "scheduler": cfg["scheduler"],
                "created": created_list,
                "adjusted": adjusted_list,
                "created_count": len(created_list),
                "adjusted_count": len(adjusted_list),
                "message": msg,
            }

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
                "skip_campaign_app": bool(data.get("skip_campaign_app", False)),
                "skip_campaign": bool(data.get("skip_campaign", False)),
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
        auto_created_out: list = None,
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
            elif creds_changed and old_status in ("auth_failed", "error", "cancelled"):
                next_status = "pending"
                next_message = "凭据已更新，等待下次执行"
            else:
                next_status = old_status or "pending"
                next_message = str(old.get("last_message") or "刚导入，尚未运行")

            if explicit_enabled is not None:
                final_enabled = bool(explicit_enabled)
            else:
                final_enabled = bool(enabled) if not old else bool(old.get("enabled", True))

            persisted_ck = extract_checkin_status_fields(old, clear_auth_failed=creds_changed)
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
                **persisted_ck,
            }
            self.save_vault(vault)
            if final_enabled:
                created_sch = self.ensure_platform_auto_schedules("cn", save=True)
                if auto_created_out is not None and created_sch:
                    auto_created_out.extend(created_sch)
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
            if vault[key].get("enabled", True):
                self.ensure_platform_auto_schedules("cn", save=True)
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
            "checkin_status": build_account_checkin_status(ent),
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

        return format_cn_credentials_export(
            rows,
            fmt_key,
            rt_only=rt_only,
            include_remark=include_remark,
        )

    def select_cn_accounts_for_run(
        self,
        target_phone: str = "",
        only_unsuccessful: bool = False,
        exclude_keys=None,
    ) -> list:
        """只读筛选本次待执行的国内版账号键列表（不写磁盘状态文件）。"""
        exclude_set = {str(k).strip() for k in (exclude_keys or []) if str(k).strip()}
        with self._lock:
            vault = self.load_vault()
            selected_keys = []
            for key, ent in vault.items():
                if not isinstance(ent, dict):
                    continue
                if target_phone:
                    if key != target_phone:
                        continue
                else:
                    if not ent.get("enabled", True):
                        continue
                if key in exclude_set:
                    continue
                if only_unsuccessful and not account_needs_today_checkin_retry(ent):
                    continue
                selected_keys.append(key)
            return selected_keys

    def _copy_cn_aux_state_to_dir_locked(self, dest_dir: Path) -> None:
        """将公共国内版状态目录中的辅助状态文件安全只读拷贝至单次运行隔离目录。"""
        for fname in CN_AUX_STATE_FILES:
            src = self.state_dir / fname
            if not src.is_file():
                continue
            dst = dest_dir / fname
            try:
                raw = src.read_bytes()
                dst.write_bytes(raw)
                try:
                    os.chmod(str(dst), 0o600)
                except OSError:
                    pass
            except OSError:
                continue

    def _merge_cn_aux_state_from_dir_locked(self, src_dir: Path, owned_retry_keys: set) -> None:
        """将单次隔离目录产出的补签队列、礼包防重与活跃状态安全合并回公共国内版状态目录。"""
        today_str = now_shanghai().strftime("%Y-%m-%d")

        # 1. 合并补签队列文件（仅更新或清理本轮所属账号哈希，绝不误删其他并行任务写入的待补签项）
        retry_src = src_dir / "workbuddy_sign_retry.json"
        retry_pub = self.state_dir / "workbuddy_sign_retry.json"
        if retry_src.is_file() or (retry_pub.is_file() and owned_retry_keys):
            pub_data = {}
            if retry_pub.is_file():
                try:
                    raw_pub = json.loads(retry_pub.read_text(encoding="utf-8"))
                    if isinstance(raw_pub, dict):
                        pub_data = {
                            k: v
                            for k, v in raw_pub.items()
                            if isinstance(v, dict) and str(v.get("day") or "") == today_str
                        }
                except Exception:
                    pub_data = {}
            src_data = {}
            if retry_src.is_file():
                try:
                    raw_src = json.loads(retry_src.read_text(encoding="utf-8"))
                    if isinstance(raw_src, dict):
                        src_data = {
                            k: v
                            for k, v in raw_src.items()
                            if isinstance(v, dict) and str(v.get("day") or "") == today_str
                        }
                except Exception:
                    src_data = {}

            merged_retry = dict(pub_data)
            for owned_k in owned_retry_keys:
                if owned_k not in src_data:
                    merged_retry.pop(owned_k, None)
            for k, v in src_data.items():
                prev = merged_retry.get(k)
                if k in owned_retry_keys or not isinstance(prev, dict):
                    merged_retry[k] = v
                else:
                    prev_ts = int(prev.get("last_failure_at") or prev.get("started_at") or 0)
                    cur_ts = int(v.get("last_failure_at") or v.get("started_at") or 0)
                    if cur_ts >= prev_ts:
                        merged_retry[k] = v
            if merged_retry != pub_data or (retry_src.is_file() and not retry_pub.is_file()):
                _atomic_write_json(retry_pub, merged_retry, 0o600)

        # 2. 合并礼包期次防重与每日活跃去重文件（纯增量字典按账号/期次键合并）
        for fname in ("workbuddy_benefit_state.json", "workbuddy_activity_state.json"):
            aux_src = src_dir / fname
            if not aux_src.is_file():
                continue
            aux_pub = self.state_dir / fname
            try:
                src_obj = json.loads(aux_src.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(src_obj, dict):
                continue
            pub_obj = {}
            if aux_pub.is_file():
                try:
                    raw_pub = json.loads(aux_pub.read_text(encoding="utf-8"))
                    if isinstance(raw_pub, dict):
                        pub_obj = raw_pub
                except Exception:
                    pub_obj = {}
            merged = dict(pub_obj)
            merged.update(src_obj)
            if merged != pub_obj or not aux_pub.is_file():
                _atomic_write_json(aux_pub, merged, 0o600)

    def has_due_cn_sign_retry(self, now_ts: int = None) -> bool:
        """检查国内版补签状态文件中是否存在北京时间当日且已到点的待补签账号。"""
        if now_ts is None:
            now_dt = now_shanghai()
            cur_ts = int(now_dt.timestamp())
            today_str = now_dt.strftime("%Y-%m-%d")
        else:
            cur_ts = int(now_ts)
            today_str = datetime.datetime.fromtimestamp(cur_ts, TZ_SHANGHAI).strftime("%Y-%m-%d")

        retry_file = self.state_dir / "workbuddy_sign_retry.json"
        with self._lock:
            if not retry_file.is_file():
                return False
            try:
                raw = json.loads(retry_file.read_text(encoding="utf-8"))
            except Exception:
                return False
            if not isinstance(raw, dict):
                return False
            for rec in raw.values():
                if not isinstance(rec, dict):
                    continue
                if str(rec.get("day") or "").strip() != today_str:
                    continue
                try:
                    next_at = int(rec.get("next_at") or 0)
                except (TypeError, ValueError):
                    continue
                if next_at > 0 and cur_ts >= next_at:
                    return True
            return False

    def prepare_engine_state(
        self,
        target_phone: str = "",
        only_unsuccessful: bool = False,
        state_dir: Path = None,
        exclude_keys=None,
    ) -> list:
        """在执行签到前，把本次要运行的账号同步到引擎隔离状态目录（支持并发独立子目录）。"""
        dest_dir = Path(state_dir).resolve() if state_dir is not None else self.state_dir
        is_isolated = dest_dir != self.state_dir
        exclude_set = {str(k).strip() for k in (exclude_keys or []) if str(k).strip()}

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
                if key in exclude_set:
                    continue
                if only_unsuccessful and not account_needs_today_checkin_retry(ent):
                    continue
                selected_keys.append(key)
                row = {
                    "refresh_token": str(ent.get("refresh_token") or ""),
                    "access_token": str(ent.get("access_token") or ""),
                }
                if ent.get("updated"):
                    row["updated"] = str(ent["updated"])
                engine_store[key] = row

            if is_isolated and not selected_keys:
                return []

            dest_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(str(dest_dir), 0o700)
            except OSError:
                pass
            if is_isolated:
                self._copy_cn_aux_state_to_dir_locked(dest_dir)

            refresh_file = dest_dir / "wb_refresh_tokens.json"
            token_txt = dest_dir / "WORKBUDDY_ACCESS_TOKEN.txt"
            _atomic_write_json(refresh_file, engine_store, 0o600)
            try:
                if token_txt.exists():
                    token_txt.unlink()
            except OSError:
                pass
            return selected_keys

    def sync_back_from_engine_state(
        self,
        selected_keys: list,
        account_results: dict,
        mode: str = "full",
        run_id: int = 0,
        state_dir: Path = None,
    ) -> None:
        """执行结束后，把引擎轮换产生的新令牌（经合法性校验）与本次运行摘要安全回写进保险库，并合并隔离辅助状态。"""
        src_dir = Path(state_dir).resolve() if state_dir is not None else self.state_dir
        is_isolated = src_dir != self.state_dir
        with self._lock:
            vault = self.load_vault()
            refresh_file = src_dir / "wb_refresh_tokens.json"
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
            owned_retry_keys = set()
            for key in selected_keys:
                if key not in vault or not isinstance(vault[key], dict):
                    continue
                old_at_k = _cn_sign_retry_key_from_token(str(vault[key].get("access_token") or ""))
                if old_at_k:
                    owned_retry_keys.add(old_at_k)
                eng = engine_store.get(key)
                if isinstance(eng, dict):
                    new_rt = str(eng.get("refresh_token") or "").strip()
                    new_at = str(eng.get("access_token") or "").strip()
                    new_at_k = _cn_sign_retry_key_from_token(new_at)
                    if new_at_k:
                        owned_retry_keys.add(new_at_k)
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
                    apply_run_result_to_vault_entry(vault[key], res, run_time, mode=mode, run_id=run_id)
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
            if is_isolated:
                self._merge_cn_aux_state_from_dir_locked(src_dir, owned_retry_keys)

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
        auto_created_out: list = None,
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
            elif creds_changed and old_status in ("auth_failed", "error", "cancelled"):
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

            persisted_ck = extract_checkin_status_fields(old, clear_auth_failed=creds_changed)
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
                **persisted_ck,
            }
            self.save_intl_vault(vault)
            if final_enabled:
                created_sch = self.ensure_platform_auto_schedules("intl", save=True)
                if auto_created_out is not None and created_sch:
                    auto_created_out.extend(created_sch)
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
            if vault[key].get("enabled", True):
                self.ensure_platform_auto_schedules("intl", save=True)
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
            "checkin_status": build_account_checkin_status(ent),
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

        return format_intl_credentials_export(rows, fmt_key)

    def select_intl_accounts_for_run(
        self,
        target_uid: str = "",
        only_unsuccessful: bool = False,
        exclude_keys=None,
    ) -> list:
        """只读筛选本次待执行的国际版账号键列表（不写磁盘状态文件）。"""
        exclude_set = {str(k).strip() for k in (exclude_keys or []) if str(k).strip()}
        with self._lock:
            vault = self.load_intl_vault()
            selected_keys = []
            for key, ent in vault.items():
                if not isinstance(ent, dict):
                    continue
                if target_uid:
                    if key != target_uid:
                        continue
                else:
                    if not ent.get("enabled", True):
                        continue
                if key in exclude_set:
                    continue
                if only_unsuccessful and not account_needs_today_checkin_retry(ent):
                    continue
                at = str(ent.get("access_token") or "").strip()
                rt = str(ent.get("refresh_token") or "").strip()
                if not at and not rt:
                    continue
                selected_keys.append(key)
            return selected_keys

    def prepare_intl_engine_state(
        self,
        target_uid: str = "",
        only_unsuccessful: bool = False,
        state_dir: Path = None,
        exclude_keys=None,
    ) -> tuple:
        """在执行国际版任务前，将本次要运行的账号写入隔离目录并构造 WORKBUDDY_INTL_TOKENS（支持并发独立子目录）。"""
        dest_dir = Path(state_dir).resolve() if state_dir is not None else self.intl_state_dir
        is_isolated = dest_dir != self.intl_state_dir
        exclude_set = {str(k).strip() for k in (exclude_keys or []) if str(k).strip()}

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
                if key in exclude_set:
                    continue
                if only_unsuccessful and not account_needs_today_checkin_retry(ent):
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

            if is_isolated and not selected_keys:
                return [], ""

            dest_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(str(dest_dir), 0o700)
            except OSError:
                pass
            store_file = dest_dir / "wb_intl_tokens.json"
            _atomic_write_json(store_file, engine_store, 0o600)
            return selected_keys, "\n".join(env_lines)

    def sync_back_from_intl_engine_state(
        self,
        selected_keys: list,
        account_results: dict,
        mode: str = "full",
        run_id: int = 0,
        state_dir: Path = None,
    ) -> None:
        """国际版任务结束后，把引擎续期产生的新令牌与本次运行摘要安全回写进国际版保险库。"""
        src_dir = Path(state_dir).resolve() if state_dir is not None else self.intl_state_dir
        with self._lock:
            vault = self.load_intl_vault()
            store_file = src_dir / "wb_intl_tokens.json"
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
                    apply_run_result_to_vault_entry(vault[key], res, run_time, mode=mode, run_id=run_id)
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
        initial_summary: dict = None,
    ) -> int:
        """创建一条新的运行记录并返回记录编号（支持写入初始摘要元数据，如补签范围标签）。"""
        from .platforms import ALL_PLATFORM_IDS
        raw_ed = str(edition or "cn").strip().lower()
        ed = raw_ed if raw_ed in ALL_PLATFORM_IDS else "cn"
        init_sum_json = json.dumps(initial_summary if isinstance(initial_summary, dict) else {}, ensure_ascii=False)
        with self._lock:
            with self._connect() as conn:
                cur = conn.execute(
                    """
                    INSERT INTO runs(edition, trigger_type, mode, target_account, status, started_at, total_accounts, summary_json)
                    VALUES (?, ?, ?, ?, 'running', ?, ?, ?)
                    """,
                    (ed, trigger_type, mode, target_account, now_str(), int(total_accounts), init_sum_json),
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
                    WHERE status != 'running'
                      AND id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT ?)
                    """,
                    (max(10, keep_runs),),
                )

    def append_run_log(self, run_id: int, text: str) -> bool:
        """线程安全地向指定运行记录日志末尾追加脱敏回执内容（用于异步通知落库）。"""
        addition = str(text or "").strip()
        if not addition:
            return False
        rid = int(run_id)
        with self._lock:
            with self._connect() as conn:
                row = conn.execute("SELECT log_text FROM runs WHERE id=?", (rid,)).fetchone()
                if not row:
                    return False
                existing = str(row["log_text"] or "")
                combined = (existing.rstrip("\n") + "\n" + addition) if existing else addition
                if len(combined) > MAX_STORED_LOG_CHARS:
                    head_len = MAX_STORED_LOG_CHARS // 4
                    tail_len = MAX_STORED_LOG_CHARS - head_len - 80
                    combined = (
                        combined[:head_len]
                        + "\n...[日志超出容量上限，中间部分已省略]...\n"
                        + combined[-tail_len:]
                    )
                conn.execute("UPDATE runs SET log_text=? WHERE id=?", (combined, rid))
        return True

    def mark_stale_runs_interrupted(self) -> int:
        """服务重启时把异常遗留的运行中记录标记为已中断，并清理残留的单次并发临时目录。"""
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
                count = int(cur.rowcount)
            for base_dir in (self.state_dir, self.intl_state_dir):
                try:
                    for sub in base_dir.glob(".run-*"):
                        if sub.is_dir():
                            shutil.rmtree(sub, ignore_errors=True)
                except OSError:
                    pass
            return count

    def _decorate_run_record(self, item: dict) -> dict:
        """统一补全运行记录的平台标识、摘要对象与准确的目标范围脱敏标签（区分补签与全量）。"""
        from .platforms import PLATFORM_REGISTRY
        ed = item.get("edition") or "cn"
        item["edition"] = ed
        try:
            parsed_summary = json.loads(item.pop("summary_json") or "{}")
            summary = parsed_summary if isinstance(parsed_summary, dict) else {}
        except Exception:
            summary = {}
        item["summary"] = summary
        is_retry_only = bool(summary.get("only_unsuccessful")) or (
            not item.get("target_account") and str(item.get("trigger_type") or "") == "auto_retry"
        )
        item["only_unsuccessful"] = is_retry_only

        if item.get("target_account"):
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
            custom_label = str(summary.get("target_label") or "").strip()
            if custom_label:
                item["target_masked"] = custom_label
            elif is_retry_only:
                total_cnt = int(item.get("total_accounts") or 0)
                cnt_suffix = f"（{total_cnt} 个）" if total_cnt > 0 else ""
                if ed == "intl":
                    item["target_masked"] = f"补签国际号{cnt_suffix}"
                elif ed == "cn":
                    item["target_masked"] = f"补签国内号{cnt_suffix}"
                else:
                    p_short = (PLATFORM_REGISTRY.get(ed) or {}).get("short_name", ed)
                    item["target_masked"] = f"补签 {p_short}{cnt_suffix}"
            else:
                if ed == "intl":
                    item["target_masked"] = "全部启用国际号"
                elif ed == "cn":
                    item["target_masked"] = "全部启用账号"
                else:
                    p_short = (PLATFORM_REGISTRY.get(ed) or {}).get("short_name", ed)
                    item["target_masked"] = f"全部启用 {p_short} 账号"
        return item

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
        return [self._decorate_run_record(dict(row)) for row in rows]

    def get_run_detail(self, run_id: int):
        """查询单条运行记录详情（包含完整脱敏日志）。"""
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE id=?", (int(run_id),)).fetchone()
        if not row:
            return None
        return self._decorate_run_record(dict(row))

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

    def clear_finished_runs(self, active_run_id=None, active_run_ids=None) -> tuple:
        """清空全部已完成的运行历史，严格保留所有运行中记录，返回 (删除条数, 保留的运行中条数)。"""
        protected = set()
        if active_run_id is not None:
            protected.add(int(active_run_id))
        if active_run_ids:
            for rid in active_run_ids:
                if rid is not None:
                    protected.add(int(rid))
        with self._lock:
            with self._connect() as conn:
                if protected:
                    sorted_ids = tuple(sorted(protected))
                    placeholders = ",".join("?" for _ in sorted_ids)
                    cur = conn.execute(
                        f"DELETE FROM runs WHERE status!='running' AND id NOT IN ({placeholders})",
                        sorted_ids,
                    )
                    kept_row = conn.execute(
                        f"SELECT COUNT(*) AS cnt FROM runs WHERE status='running' OR id IN ({placeholders})",
                        sorted_ids,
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
