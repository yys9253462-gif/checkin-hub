# -*- coding: utf-8 -*-
"""签到引擎并发调度执行器：多任务安全并发隔离、实时日志脱敏、结果精确解析、测试通知与上游同步。"""

import base64
import hashlib
import hmac
import html
import json
import os
import py_compile
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path

import requests

from .platform_parsers import (
    _clean_reason_text,
    _humanize_exception_line,
    _is_benign_log_line,
    extract_account_error_hint,
    extract_global_error_hint,
)
from .platforms import (
    ALL_PLATFORM_IDS,
    PLATFORM_REGISTRY,
    UPSTREAM_ENGINE_GROUPS,
    get_platform_valid_modes,
    is_generic_platform,
    is_valid_platform,
    parse_platform_run_output,
)
from .storage import (
    TELEGRAM_BOT_TOKEN_RE,
    PanelStore,
    _atomic_write_json,
    _replace_with_retry,
    _validate_proxy_url,
    clean_points_number,
    mask_intl_uid,
    mask_phone,
    now_str,
    parse_credits_expiry_detail,
    parse_telegram_targets,
)

# 脱敏正则：彻底遮蔽任何可能出现在日志里的令牌与通知密钥原文
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9_\-\.]{16,}", re.IGNORECASE)
REFRESH_HDR_RE = re.compile(r"(X-Refresh-Token\s*[:=]\s*)[^\s,'\";]+", re.IGNORECASE)
JSON_TOKEN_RE = re.compile(
    r'("(?:accessToken|refreshToken|access_token|refresh_token)"\s*:\s*")[^"]+(")',
    re.IGNORECASE,
)
URL_SECRET_PARAM_RE = re.compile(r"((?:access_token|key|sign|token)=)[^&\s'\"<>]+", re.IGNORECASE)
SERVERCHAN_KEY_RE = re.compile(r"\b(?:SCT[A-Za-z0-9]{12,}|sctp\d+t[A-Za-z0-9]{8,})\b")
TG_BOT_URL_TOKEN_RE = re.compile(r"bot\d{5,16}(?::|%3[Aa])[A-Za-z0-9_-]{20,}")
PROXY_AUTH_RE = re.compile(r"((?:https?|socks5h?)://)([^/\s:@]+:[^/\s@]+@)", re.IGNORECASE)
COOKIE_SECRET_RE = re.compile(
    r"(?i)\b(sessionid(?:_ss)?|sid_guard|sid_tt|uid_tt(?:_ss)?|passport_csrf_token)\s*[:=]\s*[\"']?([^\"'\s;,}&]+)"
)
PLATFORM_TOKEN_RE = re.compile(r"\b(?:mmoat_|dt-|drt-|jt-|jrt-)[A-Za-z0-9_\-\.]{12,}\b")
PEM_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# 上游仓库名与提交指纹安全格式校验
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")

# 引擎版本号提取正则
ENGINE_VERSION_RE = re.compile(r"全能签到脚本\s+(v[0-9]+\.[0-9]+(?:\.[0-9]+)?)")

# 实时执行日志逐账号前缀正则（兼容并发查询交错输出）
LIVE_ACCOUNT_PREFIX_RE = re.compile(r"^\[[^\]]+\]\[账号(\d+)\]\s*(.*)$")
LIVE_GROWTH_RE = re.compile(
    r"等级([^\s|]+)\s+签到连签([^\s天|]+)天\s+活跃连签([^\s天|]+)天\s+能量([^\s|]+)"
)
LIVE_FINISH_RE = re.compile(
    r"🏁\s*.+?:\s*桌面成长任务完成(\d+)/(\d+).*?等级([^\s]+)\s+剩余:\s*(.+)$"
)

# 汇总报告行解析正则（兼容上游 workbuddy_daily.py 汇总摘要输出格式）
REPORT_ACCOUNT_RE = re.compile(r"👤\s*账号(\d+)\s+(\S+)")
CREDITS_ARROW_RE = re.compile(r"💰\s*积分:\s*([0-9.]+)\s*→\s*([0-9.]+)(.*)")
CREDITS_TOTAL_RE = re.compile(r"剩余积分合计\s*([0-9.]+)")
GROWTH_LINE_RE = re.compile(
    r"等级([^\s|]+)\s*\|\s*签到连签([^\s天|]+)天\s*\|\s*活跃连签([^\s天|]+)天\s*\|\s*能量([^\s|]+)"
)
UNFINISHED_RE = re.compile(r"⏳\s*(?:桌面任务)?未完成:\s*(.+)")
AUTH_FAIL_LINE_RE = re.compile(
    r"\[账号(\d+)\].*(?:凭据失效|HTTP\s*401|未授权|AT\s*为空|401\s*后自动续期失败|401\s*后需要续期，但该账号没有\s*RT|401\s*后无法安全读取账号状态|401\s*后自动续期异常)"
)
REFRESH_OK_RE = re.compile(r"🔄\s*(\S+)\s*token已(?:自动)?续期")
REFRESH_FAIL_RE = re.compile(r"⚠️\s*(\S+)\s*续期失败:\s*(.+)")
REFRESH_NO_RT_RE = re.compile(r"ℹ️\s*(\S+)\s*只有\s*AT\s*没有\s*RT")
REFRESH_SUMMARY_OK_RE = re.compile(r"✅\s*共续期\s*\d+\s*个账号:\s*(.+)")

# 单行日志、内存环形缓冲区与磁盘完整日志文件安全上限
MAX_SINGLE_LINE_CHARS = 4000
MAX_LIVE_LINES = 8000
TRIM_LIVE_KEEP = 6000
MAX_FULL_LOG_BYTES = 16 * 1024 * 1024
CN_MOBILE_11_RE = re.compile(r"^1[3-9]\d{9}$")

# 默认全局最大并发运行任务数（支持通过环境变量 WBPANEL_MAX_CONCURRENT_RUNS 在 1~16 间覆盖）
MAX_CONCURRENT_RUNS = 6


def _parse_max_concurrent_runs(raw, default: int = MAX_CONCURRENT_RUNS) -> int:
    """解析并限制最大并发运行任务数至安全范围 [1, 16]。"""
    try:
        val = int(str(raw).strip())
        return max(1, min(val, 16))
    except (TypeError, ValueError):
        return default


def _rmtree_with_retry(target_dir: Path, attempts: int = 4) -> None:
    """带短暂重试清理单次运行的临时隔离目录，规避 Windows 子进程退出瞬间的句柄延迟。"""
    if target_dir is None:
        return
    for idx in range(max(1, attempts)):
        if not target_dir.exists():
            return
        try:
            shutil.rmtree(target_dir)
            return
        except OSError:
            if idx < attempts - 1:
                time.sleep(0.05 * (idx + 1))
    shutil.rmtree(target_dir, ignore_errors=True)


def _engine_mask_phone(phone: str) -> str:
    """复现上游引擎的手机号脱敏规则（11 位数字保留前 2 后 2，中间 7 星）。"""
    text = str(phone or "").strip()
    if len(text) == 11 and text.isdigit():
        return text[:2] + "*******" + text[-2:]
    return text


def _is_valid_http_url(url: str) -> bool:
    """检查推送地址是否为合法的 http 或 https 链接。"""
    parsed = urllib.parse.urlsplit(str(url or "").strip())
    return parsed.scheme.lower() in ("http", "https") and bool(parsed.netloc)


def _safe_json_dict(resp: requests.Response) -> dict:
    """安全解析响应体为字典，非 JSON 时返回空字典。"""
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _describe_github_http_error(resp: requests.Response) -> str:
    """将 GitHub 接口异常响应翻译为清晰的简体中文说明（精确识别 403 限流）。"""
    status = int(getattr(resp, "status_code", 0) or 0)
    data = _safe_json_dict(resp)
    msg = str(data.get("message") or "")
    low = msg.lower()
    remaining = str(resp.headers.get("X-RateLimit-Remaining") or "").strip()
    if status == 403 and (remaining == "0" or "rate limit" in low):
        reset_raw = str(resp.headers.get("X-RateLimit-Reset") or "").strip()
        wait_tip = ""
        if reset_raw.isdigit():
            wait_min = max(1, int((int(reset_raw) - time.time() + 59) // 60))
            wait_tip = f"，约 {wait_min} 分钟后恢复"
        return f"上游仓库访问频率受限（HTTP 403 限流{wait_tip}），请稍后再试"
    if status == 404:
        return "上游仓库或目标文件不存在（HTTP 404）"
    if status >= 500:
        return f"上游托管服务暂时异常（HTTP {status}），请稍后重试"
    return f"上游接口返回异常（HTTP {status}：{msg[:80] or '未知错误'}）"


def _describe_github_net_error(exc: Exception) -> str:
    """将网络层异常翻译为简体中文提示。"""
    if isinstance(exc, requests.Timeout):
        return "连接上游仓库超时，请检查服务器网络后重试"
    if isinstance(exc, requests.ConnectionError):
        return "无法连接上游仓库，请检查服务器外网连通性"
    return str(exc)[:120]


def _terminate_process_tree(proc: subprocess.Popen, force: bool = False) -> None:
    """跨平台终止完整子进程树（类 Unix 按进程组清理，Windows 优先 taskkill /F /T /PID 并兜底强杀）。"""
    if proc is None or proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except Exception:
            pass
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
        return
    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.killpg(proc.pid, sig)
        return
    except ProcessLookupError:
        return
    except OSError:
        pass
    try:
        if force:
            proc.kill()
        else:
            proc.terminate()
    except OSError:
        pass


def sanitize_log_line(line: str, extra_secrets=None, extra_phones=None) -> str:
    """清理终端控制符并遮蔽任何令牌、通知密钥与已知账号 11 位手机号原文，防止敏感信息落盘或前端泄露。"""
    clean = ANSI_RE.sub("", str(line or ""))
    clean = TG_BOT_URL_TOKEN_RE.sub("bot***[已脱敏]***", clean)
    clean = PROXY_AUTH_RE.sub(r"\1***@", clean)
    clean = JWT_RE.sub("<令牌已脱敏>", clean)
    clean = BEARER_RE.sub(r"\1<令牌已脱敏>", clean)
    clean = REFRESH_HDR_RE.sub(r"\1<令牌已脱敏>", clean)
    clean = JSON_TOKEN_RE.sub(r"\1<令牌已脱敏>\2", clean)
    clean = URL_SECRET_PARAM_RE.sub(r"\1<密钥已脱敏>", clean)
    clean = SERVERCHAN_KEY_RE.sub("<密钥已脱敏>", clean)
    clean = COOKIE_SECRET_RE.sub(r"\1=<会话已脱敏>", clean)
    clean = PLATFORM_TOKEN_RE.sub("<令牌已脱敏>", clean)
    clean = PEM_KEY_RE.sub("<私钥已脱敏>", clean)
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret) >= 8 and secret in clean:
                clean = clean.replace(secret, "<密钥已脱敏>")
    if extra_phones:
        for raw_phone in extra_phones:
            phone_str = str(raw_phone or "").strip()
            if CN_MOBILE_11_RE.match(phone_str) and phone_str in clean:
                clean = clean.replace(phone_str, mask_phone(phone_str))
    if len(clean) > MAX_SINGLE_LINE_CHARS:
        clean = clean[:MAX_SINGLE_LINE_CHARS] + "...[单行超长已截断]"
    return clean


def _empty_account_record(idx: int) -> dict:
    """构造单账号解析中间记录结构。"""
    return {
        "idx": idx,
        "masked": "",
        "credits_text": "",
        "credits_num": None,
        "credits_expiry": "",
        "usage_text": "",
        "level": "?",
        "checkin_streak": "?",
        "active_streak": "?",
        "energy": "?",
        "unfinished": [],
        "all_done": False,
        "auth_failed": False,
        "has_live_data": False,
        "finished_live": False,
        "seen_live": False,
        "error_lines": [],
        "checkin_ok_seen": False,
        "checkin_fail_lines": [],
        "sign_retry_queued": False,
        "special_status": "",
        "special_message": "",
    }


# 国内版账号级错误捕获正则（用于收集失败/超时/网络/风控行）
_CN_ERROR_LINE_RE = re.compile(
    r"(?:❌|ProxyError|SSLError|ConnectionError|ConnectTimeout|ReadTimeout|TimeoutError|"
    r"HTTPError|HTTP\s*[45]\d\d|风控|限流|失败|异常|超时|无法连接|断开|拒绝)",
    re.IGNORECASE,
)


def _is_auth_error_text(text: str) -> bool:
    s = str(text or "")
    return any(
        kw in s
        for kw in (
            "凭据失效",
            "HTTP 401",
            "未授权",
            "AT 为空",
            "续期失败",
            "没有 RT",
            "登录态失效",
            "登录状态失效",
            "invalid_grant",
            "token revoked",
        )
    )


def _consume_matching_event(candidates: tuple, events: list):
    """按候选标识（明文/引擎脱敏/面板脱敏）顺序消费最早一条匹配事件，避免同掩码账号串号。"""
    for i, item in enumerate(events):
        if item[0] in candidates:
            return events.pop(i)
    return None


def parse_run_output(
    log_text: str,
    selected_keys: list,
    mode: str,
    exit_code: int,
    cancelled: bool = False,
    timed_out: bool = False,
) -> dict:
    """解析引擎输出日志，同时支持真实实时输出与汇总报告区块，返回精准状态、失败原因与逐账号资产摘要。"""
    lines = str(log_text or "").splitlines()
    per_idx = {}
    auth_failed_indices = set()
    recovered_indices = set()
    sign_retry_states = {}
    refresh_ok_events = []
    refresh_fail_events = []
    refresh_no_rt_events = []
    refresh_summary_users = set()
    no_refresh_happened = False

    def _get_rec(idx: int) -> dict:
        if idx not in per_idx:
            per_idx[idx] = _empty_account_record(idx)
        return per_idx[idx]

    # 第一遍：扫描实时逐账号日志、续期事件、报错行与补签事件（兼容并发查询交错输出）
    last_credits_idx = None
    for line in lines:
        if "⚠️ 无账号续期" in line:
            no_refresh_happened = True

        m_rok = REFRESH_OK_RE.search(line)
        if m_rok:
            refresh_ok_events.append((m_rok.group(1).strip(), ""))

        m_rfail = REFRESH_FAIL_RE.search(line)
        if m_rfail:
            refresh_fail_events.append((m_rfail.group(1).strip(), m_rfail.group(2).strip()[:120]))

        m_nort = REFRESH_NO_RT_RE.search(line)
        if m_nort:
            refresh_no_rt_events.append((m_nort.group(1).strip(), "仅配置了访问令牌，缺少刷新令牌无法续期"))

        m_rsum = REFRESH_SUMMARY_OK_RE.search(line)
        if m_rsum:
            for item in m_rsum.group(1).split(","):
                clean_u = item.strip()
                if clean_u:
                    refresh_summary_users.add(clean_u)

        m_auth = AUTH_FAIL_LINE_RE.search(line)
        if m_auth:
            auth_idx = int(m_auth.group(1))
            auth_failed_indices.add(auth_idx)
            _get_rec(auth_idx)["auth_failed"] = True

        m_live = LIVE_ACCOUNT_PREFIX_RE.match(line)
        if m_live:
            idx = int(m_live.group(1))
            body = m_live.group(2).strip()
            rec = _get_rec(idx)
            rec["seen_live"] = True

            # 检测 401 后自动续期恢复重试（按时序清除此前的临时失效状态与旧 401 错）
            if "401 后已续期一次" in body or "已载入其他执行者续期的令牌" in body:
                recovered_indices.add(idx)
                rec["auth_failed"] = False
                rec["error_lines"] = [ln for ln in rec["error_lines"] if not _is_auth_error_text(ln)]

            # 记录明确签到成功或签到失败信号
            if (
                ("✅" in body and any(kw in body for kw in ("签到", "已签", "完成")))
                or "今日已签" in body
                or "签到成功" in body
                or "已签到" in body
            ):
                rec["checkin_ok_seen"] = True
                rec["sign_retry_queued"] = False

            if (
                any(kw in body for kw in ("每日签到失败", "签到失败", "签到异常", "签到请求失败", "签到出错"))
                or (
                    ("每日签到" in body or "签到:" in body or "签到：" in body)
                    and ("❌" in body or "失败" in body or "异常" in body)
                    and not any(ok_kw in body for ok_kw in ("成功", "已签到", "已完成", "补签完成"))
                )
            ):
                clean_cf = _humanize_exception_line(body)
                if clean_cf and clean_cf not in rec["checkin_fail_lines"]:
                    rec["checkin_fail_lines"].append(clean_cf)

            # 收集该账号的失败/异常行（过滤正常无异常提示）
            if not _is_benign_log_line(body) and _CN_ERROR_LINE_RE.search(body):
                clean_err = _humanize_exception_line(body)
                if clean_err and clean_err not in rec["error_lines"]:
                    rec["error_lines"].append(clean_err)

            if "时间预算不足" in body:
                rec["special_status"] = "error"
                rec["special_message"] = "触发上游时间预算上限（WORKBUDDY_TIME_BUDGET），本轮跳过未执行"
                last_credits_idx = None
                continue

            if "两轮机会已用完" in body or "补签队列已耗尽" in body or "今日补签队列已结束" in body:
                rec["special_status"] = "error"
                rec["special_message"] = "上游签到多次重试均失败（今日补签次数已耗尽）"
                if mode == "sign_retry":
                    sign_retry_states[idx] = ("error", "上游签到多次重试均失败（今日补签次数已耗尽）")
                last_credits_idx = None
                continue

            if (
                ("签到补签" in body and ("已排队" in body or "已排下一轮" in body))
                or "已排下一轮" in body
                or ("⏳" in body and "已排第" in body and "轮补签" in body)
            ):
                rec["sign_retry_queued"] = True
                if mode == "sign_retry":
                    sign_retry_states[idx] = ("ok", "仍待下一轮补签")
                last_credits_idx = None
                continue

            if "🚫" in body and ("渠道指纹拦截" in body or "11-128" in body):
                rec["special_status"] = "error"
                rec["special_message"] = "触发渠道指纹拦截（11-128），本轮已停止"
                last_credits_idx = None
                continue

            if "🚫" in body and ("账号受限" in body or "11140" in body):
                rec["special_status"] = "error"
                rec["special_message"] = "账号受限（11140），请在官方客户端确认账号状态"
                last_credits_idx = None
                continue

            if "🏢" in body and "企业版账号" in body:
                rec["special_status"] = "error"
                rec["special_message"] = "企业版账号无个人成长体系，已自动跳过"
                last_credits_idx = None
                continue

            if "❌" in body and ("查询异常" in body or "本账号异常" in body):
                rec["special_status"] = "error"
                rec["special_message"] = _humanize_exception_line(body)[:160]
                last_credits_idx = None
                continue

            # 补签重试模式专用事件
            if mode == "sign_retry":
                if "补签异常" in body:
                    sign_retry_states[idx] = ("error", _humanize_exception_line(body)[:160])
                elif "补签队列已耗尽" in body:
                    sign_retry_states[idx] = ("error", "今日补签队列已耗尽")
                elif "补签完成" in body:
                    sign_retry_states[idx] = ("ok", "补签成功")
                elif "仍待下一轮补签" in body:
                    sign_retry_states[idx] = ("ok", "仍待下一轮补签")

            # 实时积分行：💰 积分: 剩余积分合计4494.63（...）
            if "💰" in body:
                after_icon = body.split("💰", 1)[1].strip()
                if after_icon.startswith("积分:"):
                    after_icon = after_icon[len("积分:"):].strip()
                m_arr = CREDITS_ARROW_RE.search(body)
                if m_arr:
                    rec["credits_num"] = float(m_arr.group(2))
                    rec["credits_text"] = f"{m_arr.group(1)} → {m_arr.group(2)}{m_arr.group(3).strip()}"
                    rec["has_live_data"] = True
                else:
                    rec["credits_text"] = after_icon
                    m_tot = CREDITS_TOTAL_RE.search(after_icon)
                    if m_tot:
                        try:
                            rec["credits_num"] = float(m_tot.group(1))
                        except ValueError:
                            pass
                    if after_icon and "查询失败" not in after_icon:
                        rec["has_live_data"] = True
                last_credits_idx = idx
                continue

            # 实时用量行：📊 用量: 共74类资源，本月已使用4494次
            if "📊" in body and "用量:" in body:
                rec["usage_text"] = body.split("用量:", 1)[1].strip()
                rec["has_live_data"] = True
                last_credits_idx = None
                continue

            # 实时成长行：🌱 成长: 等级4 签到连签58天 活跃连签26天 能量5 累签100天
            if "🌱" in body:
                m_lg = LIVE_GROWTH_RE.search(body)
                if m_lg:
                    rec["level"] = m_lg.group(1)
                    rec["checkin_streak"] = m_lg.group(2)
                    rec["active_streak"] = m_lg.group(3)
                    rec["energy"] = m_lg.group(4)
                    rec["has_live_data"] = True
                last_credits_idx = None
                continue

            # 实时全流程终态行：🏁 13*******01: 桌面成长任务完成20/23 ... 等级4 剩余: ...
            m_fin = LIVE_FINISH_RE.search(body)
            if m_fin:
                rec["level"] = m_fin.group(3)
                rest_raw = m_fin.group(4).strip()
                if rest_raw in ("无", ""):
                    rec["unfinished"] = []
                    rec["all_done"] = True
                else:
                    rec["unfinished"] = [x.strip() for x in re.split(r"[,、，]+", rest_raw) if x.strip()]
                    rec["all_done"] = False
                rec["finished_live"] = True
                rec["has_live_data"] = True
                last_credits_idx = None
                continue

            last_credits_idx = None
            continue

        # 兼容无 [HH:MM:SS][账号N] 标准前缀的时间预算不足告警行
        if "时间预算不足" in line:
            m_tb_acc = re.search(r"账号(\d+)", line)
            if m_tb_acc:
                tb_rec = _get_rec(int(m_tb_acc.group(1)))
                tb_rec["seen_live"] = True
                tb_rec["special_status"] = "error"
                tb_rec["special_message"] = "触发上游时间预算上限（WORKBUDDY_TIME_BUDGET），本轮跳过未执行"

        # 紧跟在实时积分行之后的无前缀缩进有效期行（兼容普通到期与月包清零）
        stripped_line = line.strip()
        if (
            last_credits_idx is not None
            and line.startswith("   ")
            and (
                stripped_line.startswith("⏰")
                or "有效期" in stripped_line
                or "月包清零" in stripped_line
                or ("到期" in stripped_line and "⏳" not in stripped_line and "任务" not in stripped_line)
            )
        ):
            rec = _get_rec(last_credits_idx)
            rec["credits_expiry"] = stripped_line
        elif stripped_line:
            last_credits_idx = None

    # 第二遍：解析「各账号运行报告」结构化区块（若存在则覆盖/补充更完整字段）
    in_report = False
    cur_idx = None
    report_indices = set()
    for line in lines:
        if "各账号运行报告" in line:
            in_report = True
            cur_idx = None
            continue
        if not in_report:
            continue
        if "══ 总计 ══" in line:
            in_report = False
            cur_idx = None
            continue

        m_acc = REPORT_ACCOUNT_RE.search(line)
        if m_acc:
            cur_idx = int(m_acc.group(1))
            report_indices.add(cur_idx)
            rec = _get_rec(cur_idx)
            rec["masked"] = m_acc.group(2).strip()
            if cur_idx in auth_failed_indices and cur_idx not in recovered_indices:
                rec["auth_failed"] = True
            continue
        if cur_idx is None:
            continue
        rec = _get_rec(cur_idx)
        if "💰" in line:
            m_arr = CREDITS_ARROW_RE.search(line)
            if m_arr:
                rec["credits_num"] = float(m_arr.group(2))
                rec["credits_text"] = f"{m_arr.group(1)} → {m_arr.group(2)}{m_arr.group(3).strip()}"
            else:
                after_icon = line.split("💰", 1)[1].strip()
                rec["credits_text"] = after_icon
                m_tot = CREDITS_TOTAL_RE.search(after_icon)
                if m_tot:
                    try:
                        rec["credits_num"] = float(m_tot.group(1))
                    except ValueError:
                        pass
        elif (
            line.strip().startswith("⏰")
            or "有效期" in line
            or "月包清零" in line
            or ("到期" in line and "⏳" not in line and "任务" not in line)
        ):
            rec["credits_expiry"] = line.strip()
        elif "📊" in line and "各账号" not in line:
            rec["usage_text"] = line.split("📊", 1)[1].strip()
        elif "🌱" in line:
            m_g = GROWTH_LINE_RE.search(line)
            if m_g:
                rec["level"] = m_g.group(1)
                rec["checkin_streak"] = m_g.group(2)
                rec["active_streak"] = m_g.group(3)
                rec["energy"] = m_g.group(4)
        elif "⏳" in line:
            m_u = UNFINISHED_RE.search(line)
            if m_u:
                raw_items = [x.strip() for x in m_u.group(1).split("、") if x.strip()]
                rec["unfinished"] = raw_items
                if any("凭据失效" in x or "凭据缺失" in x for x in raw_items):
                    rec["auth_failed"] = True
                elif any("时间预算不足" in x for x in raw_items):
                    rec["special_status"] = "error"
                    rec["special_message"] = "触发上游时间预算上限（WORKBUDDY_TIME_BUDGET），本轮跳过未执行"
                elif any("两轮机会已用完" in x or "补签队列已耗尽" in x or "今日补签队列已结束" in x for x in raw_items):
                    rec["special_status"] = "error"
                    rec["special_message"] = "上游签到多次重试均失败（今日补签次数已耗尽）"
                elif any("已排队" in x or "已排下一轮" in x or "签到补签" in x for x in raw_items):
                    rec["sign_retry_queued"] = True
                elif any("异常中断" in x for x in raw_items):
                    rec["special_status"] = "error"
                    rec["special_message"] = "任务执行异常中断，请点击「看日志」定位具体异常"
                elif any("账号受限" in x for x in raw_items):
                    rec["special_status"] = "error"
                    rec["special_message"] = "账号受限（11140），请在官方客户端确认账号状态"
                elif any("渠道拦截" in x for x in raw_items):
                    rec["special_status"] = "error"
                    rec["special_message"] = "触发渠道指纹拦截（11-128），本轮已停止"
                elif any("企业版账号" in x for x in raw_items):
                    rec["special_status"] = "error"
                    rec["special_message"] = "企业版账号无个人成长体系，已自动跳过"
            elif "签到补签" in line and ("已排队" in line or "已排下一轮" in line):
                rec["sign_retry_queued"] = True
        elif "时间预算不足" in line:
            rec["special_status"] = "error"
            rec["special_message"] = "触发上游时间预算上限（WORKBUDDY_TIME_BUDGET），本轮跳过未执行"
        elif "两轮机会已用完" in line or "补签队列已耗尽" in line or "今日补签队列已结束" in line:
            rec["special_status"] = "error"
            rec["special_message"] = "上游签到多次重试均失败（今日补签次数已耗尽）"
        elif "✅" in line and "全部完成" in line:
            rec["all_done"] = True
            rec["checkin_ok_seen"] = True
            rec["sign_retry_queued"] = False
            rec["unfinished"] = []

    # 预提取全局致命报错（面板启动异常 / Python Traceback 终行 / 全局网络错）
    global_err = extract_global_error_hint(log_text)

    def _pick_cn_acc_err(rec_obj) -> str:
        if not rec_obj:
            return ""
        raw_errs = list(rec_obj.get("error_lines") or [])
        if rec_obj.get("has_live_data"):
            # 后续已读到真实资产数据时，过滤掉已恢复的临时「查询失败」行
            filtered = [e for e in raw_errs if "查询失败" not in e]
            if filtered:
                raw_errs = filtered
        return extract_account_error_hint(raw_errs)

    def _build_cn_fallback(rec_obj, default_zero_msg: str) -> dict:
        if timed_out:
            reason = "执行超时被自动终止（超出单次运行时间上限），该账号未完成签到"
            return {"status": "cancelled", "checkin_state": "cancelled", "message": reason, "reason": reason, "summary": {}}
        if cancelled:
            reason = (
                "任务在执行该账号期间被手动中止，签到未完成"
                if (rec_obj and rec_obj.get("seen_live"))
                else "任务在前面账号阶段被手动中止，尚未轮到该账号执行"
            )
            return {"status": "cancelled", "checkin_state": "cancelled", "message": reason, "reason": reason, "summary": {}}
        acc_err = _pick_cn_acc_err(rec_obj)
        if acc_err:
            reason = f"执行失败（退出码 {exit_code}）：{acc_err}" if exit_code not in (0, None) else acc_err
        elif global_err:
            reason = (
                f"脚本异常退出（退出码 {exit_code}）：{global_err}"
                if exit_code not in (0, None)
                else f"上游接口或脚本异常：{global_err}"
            )
        elif exit_code not in (0, None):
            reason = f"脚本异常退出（退出码 {exit_code}），未输出该账号结果，请点击「看日志」查看详细报错"
        else:
            reason = default_zero_msg
        return {"status": "error", "message": reason[:180], "reason": reason[:260], "summary": {}}

    # 把按 1..N 编号解析出的结果映射回实际账号键名
    account_results = {}
    ok_count = 0
    fail_count = 0
    ok_events_pool = list(refresh_ok_events)
    fail_events_pool = list(refresh_fail_events)
    no_rt_events_pool = list(refresh_no_rt_events)

    for idx, key in enumerate(selected_keys, 1):
        candidates = (key, _engine_mask_phone(key), mask_phone(key))
        matched_ok = _consume_matching_event(candidates, ok_events_pool)
        matched_fail = _consume_matching_event(candidates, fail_events_pool)
        matched_no_rt = _consume_matching_event(candidates, no_rt_events_pool)
        in_summary_ok = any(c in refresh_summary_users for c in candidates)
        rec = per_idx.get(idx)

        if mode == "refresh":
            if matched_ok or in_summary_ok:
                ok_count += 1
                account_results[key] = {
                    "status": "ok",
                    "message": "刷新令牌续期成功",
                    "reason": "",
                    "summary": {},
                }
            elif matched_fail:
                fail_count += 1
                rsn = f"续期失败：{matched_fail[1]}"
                account_results[key] = {
                    "status": "auth_failed",
                    "message": rsn,
                    "reason": rsn,
                    "summary": {},
                }
            elif matched_no_rt:
                fail_count += 1
                account_results[key] = {
                    "status": "error",
                    "message": matched_no_rt[1],
                    "reason": matched_no_rt[1],
                    "summary": {},
                }
            elif timed_out or cancelled:
                fail_count += 1
                account_results[key] = _build_cn_fallback(rec, "未完成令牌续期")
            elif exit_code != 0 or no_refresh_happened:
                fail_count += 1
                account_results[key] = _build_cn_fallback(rec, "未完成令牌续期，请检查账号刷新令牌与执行日志")
            else:
                ok_count += 1
                account_results[key] = {
                    "status": "ok",
                    "message": "令牌检查完成",
                    "reason": "",
                    "summary": {},
                }
            continue

        if mode == "sign_retry":
            if idx in auth_failed_indices or matched_fail:
                fail_count += 1
                reason = matched_fail[1] if matched_fail else "补签检查失败：凭据失效或访问令牌缺失"
                account_results[key] = {
                    "status": "auth_failed",
                    "message": reason,
                    "reason": reason,
                    "summary": {},
                }
            elif idx in sign_retry_states:
                st, msg = sign_retry_states[idx]
                if st == "ok":
                    ok_count += 1
                    if "仍待下一轮补签" in msg:
                        account_results[key] = {
                            "status": "ok",
                            "checkin_state": "rate_limited",
                            "message": msg,
                            "reason": "触发上游限流或队列冷却，仍待下一轮自动补签",
                            "summary": {},
                        }
                    else:
                        account_results[key] = {"status": "ok", "message": msg, "reason": "", "summary": {}}
                else:
                    fail_count += 1
                    account_results[key] = {"status": st, "message": msg, "reason": msg, "summary": {}}
            elif exit_code == 0 and not cancelled and not timed_out:
                ok_count += 1
                account_results[key] = {
                    "status": "ok",
                    "message": "补签队列检查完成",
                    "reason": "",
                    "summary": {},
                }
            else:
                fail_count += 1
                account_results[key] = _build_cn_fallback(rec, "补签执行异常，未返回该账号补签结果")
            continue

        has_report_entry = idx in report_indices
        has_live_entry = bool(
            rec and (rec["has_live_data"] or rec["special_status"] or rec["auth_failed"] or rec["sign_retry_queued"])
        )

        # 如果账号在 401 后又通过自动续期拿到真实数据，且未被汇总报告标为失效，则不算鉴权失败
        effectively_auth_failed = bool(
            (rec and rec["auth_failed"])
            or (
                idx in auth_failed_indices
                and (idx not in recovered_indices or not (rec and rec["has_live_data"]))
            )
            or (matched_fail and not (rec and rec["has_live_data"]))
        )

        def _build_cn_summary_if_any(r_obj) -> dict:
            if not r_obj:
                return {}
            if (
                r_obj["level"] == "?"
                and (not r_obj["credits_text"] or r_obj["credits_text"] == "暂无数据")
                and r_obj["credits_num"] is None
                and not r_obj["credits_expiry"]
                and not r_obj["usage_text"]
            ):
                return {}
            return {
                "credits_text": r_obj["credits_text"],
                "credits_num": r_obj["credits_num"],
                "credits_expiry": r_obj["credits_expiry"],
                "credits_expiry_detail": parse_credits_expiry_detail(r_obj["credits_expiry"]),
                "usage_text": r_obj["usage_text"],
                "level": r_obj["level"],
                "checkin_streak": r_obj["checkin_streak"],
                "active_streak": r_obj["active_streak"],
                "energy": r_obj["energy"],
                "unfinished": r_obj["unfinished"],
                "all_done": r_obj["all_done"],
            }

        if not rec or (not has_report_entry and not has_live_entry):
            fail_count += 1
            if effectively_auth_failed:
                acc_err = _pick_cn_acc_err(rec)
                err_msg = (matched_fail[1] if matched_fail else "") or acc_err or "凭据失效（HTTP 401 未授权），请重新登录"
                account_results[key] = {
                    "status": "auth_failed",
                    "message": err_msg[:180],
                    "reason": err_msg[:260],
                    "summary": {},
                }
            else:
                account_results[key] = _build_cn_fallback(
                    rec,
                    "引擎正常退出但未输出该账号签到回执（可能被上游跳过或接口无响应，点击「看日志」定位）",
                )
            continue

        if rec["special_status"]:
            fail_count += 1
            rsn = rec["special_message"] or "账号执行异常"
            item_res = {
                "status": rec["special_status"],
                "message": rsn[:180],
                "reason": rsn[:260],
                "summary": _build_cn_summary_if_any(rec),
            }
            if rec["special_status"] == "rate_limited":
                item_res["checkin_state"] = "rate_limited"
            account_results[key] = item_res
            continue

        if mode != "query" and rec["sign_retry_queued"] and not rec["checkin_ok_seen"] and not rec["all_done"]:
            fail_count += 1
            rsn = "上游签到接口临时波动，已加入补签队列等待到点自动补签"
            account_results[key] = {
                "status": "rate_limited",
                "checkin_state": "rate_limited",
                "message": rsn,
                "reason": rsn,
                "summary": _build_cn_summary_if_any(rec),
            }
            continue

        no_effective_metrics = (
            rec["level"] == "?"
            and (not rec["credits_text"] or rec["credits_text"] == "暂无数据")
            and rec["credits_num"] is None
        )
        if effectively_auth_failed or no_effective_metrics:
            fail_count += 1
            if effectively_auth_failed:
                acc_err = _pick_cn_acc_err(rec)
                reason = (matched_fail[1] if matched_fail else "") or acc_err or "凭据失效，请重新短信登录"
                account_results[key] = {
                    "status": "auth_failed",
                    "message": reason[:180],
                    "reason": reason[:260],
                    "summary": {},
                }
            elif timed_out or cancelled:
                account_results[key] = _build_cn_fallback(rec, "任务在完成前被中止")
            else:
                acc_err = _pick_cn_acc_err(rec)
                non_auth_err = ""
                if acc_err and not _is_auth_error_text(acc_err):
                    non_auth_err = acc_err
                elif global_err and not _is_auth_error_text(global_err):
                    non_auth_err = global_err
                if non_auth_err:
                    rsn = f"执行失败（退出码 {exit_code}）：{non_auth_err}" if exit_code not in (0, None) else non_auth_err
                    account_results[key] = {
                        "status": "error",
                        "message": rsn[:180],
                        "reason": rsn[:260],
                        "summary": {},
                    }
                else:
                    reason = (matched_fail[1] if matched_fail else "") or "凭据失效，请重新短信登录"
                    account_results[key] = {
                        "status": "auth_failed",
                        "message": reason[:180],
                        "reason": reason[:260],
                        "summary": {},
                    }
            continue

        if (cancelled or timed_out) and not rec["finished_live"] and not has_report_entry and mode == "full":
            fail_count += 1
            account_results[key] = _build_cn_fallback(rec, "任务在完成前被中止")
            continue

        unfinished = rec["unfinished"]
        summary_payload = {
            "credits_text": rec["credits_text"],
            "credits_num": rec["credits_num"],
            "credits_expiry": rec["credits_expiry"],
            "credits_expiry_detail": parse_credits_expiry_detail(rec["credits_expiry"]),
            "usage_text": rec["usage_text"],
            "level": rec["level"],
            "checkin_streak": rec["checkin_streak"],
            "active_streak": rec["active_streak"],
            "energy": rec["energy"],
            "unfinished": unfinished,
            "all_done": rec["all_done"],
        }

        # 全流程模式下虽查到积分，但捕获到明确签到失败且无签到成功行，诚实标为失败并写出具体原因
        if mode == "full" and rec["checkin_fail_lines"] and not rec["checkin_ok_seen"] and not rec["all_done"]:
            fail_count += 1
            detail = "；".join(rec["checkin_fail_lines"][:2])
            reason = detail if detail.startswith(("每日签到", "签到")) else f"每日签到失败：{detail}"
            account_results[key] = {
                "status": "error",
                "message": reason[:180],
                "reason": reason[:260],
                "summary": summary_payload,
            }
            continue

        ok_count += 1
        if mode == "query":
            msg = "资产与成长状态查询完成"
        elif unfinished:
            msg = f"今日签到成功（尚有未完成项：{'、'.join(unfinished[:3])}）"
        else:
            msg = "任务全部完成"
        account_results[key] = {
            "status": "ok",
            "message": msg,
            "reason": "",
            "summary": summary_payload,
        }

    total_accounts = len(selected_keys)
    if cancelled or timed_out:
        overall_status = "cancelled"
    elif exit_code != 0:
        overall_status = "failed"
    elif total_accounts > 0 and fail_count == total_accounts:
        overall_status = "failed"
    elif fail_count > 0 and ok_count > 0:
        overall_status = "partial"
    else:
        overall_status = "success"

    public_accounts = []
    for key in selected_keys:
        info = account_results.get(key, {})
        public_accounts.append(
            {
                "masked_phone": mask_phone(key),
                "status": info.get("status", "unknown"),
                "message": info.get("message", ""),
                "reason": info.get("reason", ""),
                "summary": info.get("summary", {}),
            }
        )

    return {
        "overall_status": overall_status,
        "total_accounts": total_accounts,
        "ok_accounts": ok_count,
        "fail_accounts": fail_count,
        "account_results": account_results,
        "summary_public": {
            "edition": "cn",
            "mode": mode,
            "status": overall_status,
            "accounts": public_accounts,
        },
    }


INTL_ACCOUNT_HDR_RE = re.compile(r"👤\s*\[(\d+)\]\s*(.+?)(?:\s+token=|$)")
INTL_CREDIT_ARROW_RE = re.compile(r"积分\s*([0-9]+(?:\.[0-9]+)?)\s*→\s*([0-9]+(?:\.[0-9]+)?)(.*)")
INTL_CREDIT_SINGLE_RE = re.compile(r"(?:操作前剩余积分|当前剩余积分)\s*[:：]\s*([0-9]+(?:\.[0-9]+)?)")
INTL_STREAK_RE = re.compile(r"连登\s*(\d+)\s*天")


def parse_intl_run_output(
    log_text: str,
    selected_keys: list,
    mode: str,
    exit_code: int,
    cancelled: bool = False,
    timed_out: bool = False,
) -> dict:
    """解析国际版（workbuddy.ai）运行日志，精确区分凭据失效、风控受限、超时中止与网络异常，严禁假绿。"""
    lines = str(log_text or "").splitlines()
    per_idx = {}
    cur_idx = None

    def _rec(idx: int) -> dict:
        if idx not in per_idx:
            per_idx[idx] = {
                "credits_num": None,
                "credits_text": "",
                "credits_expiry": "",
                "checkin_note": "",
                "report_ok": None,
                "report_note": "",
                "keepalive_ok": None,
                "keepalive_note": "",
                "web_ok": None,
                "web_note": "",
                "checkin_streak": "?",
                "refreshed": False,
                "refresh_failed": "",
                "auth_failed": False,
                "restricted": "",
                "error_msg": "",
                "error_lines": [],
                "checkin_ok_seen": False,
                "checkin_fail_lines": [],
                "seen": True,
                "has_data": False,
            }
        return per_idx[idx]

    for line in lines:
        m_hdr = INTL_ACCOUNT_HDR_RE.search(line)
        if m_hdr:
            cur_idx = int(m_hdr.group(1))
            _rec(cur_idx)
            continue
        if cur_idx is None:
            continue
        r = _rec(cur_idx)
        stripped = line.strip()

        if not _is_benign_log_line(stripped) and _CN_ERROR_LINE_RE.search(stripped):
            clean_err = _humanize_exception_line(stripped)
            if clean_err and clean_err not in r["error_lines"]:
                r["error_lines"].append(clean_err)

        if "🚫" in stripped:
            r["restricted"] = stripped.split("🚫", 1)[1].strip()[:140]
            continue

        if "HTTP 401" in stripped or "登录状态失效" in stripped or "未继续使用旧 AT" in stripped:
            if "续期" in stripped and "失败" in stripped:
                r["auth_failed"] = True
                r["error_msg"] = _clean_reason_text(stripped, max_len=160)
            elif "没有 refresh token" in stripped or "仍返回 HTTP 401" in stripped or "登录状态失效" in stripped:
                r["auth_failed"] = True
                r["error_msg"] = _clean_reason_text(stripped, max_len=160)

        if "🔑" in stripped and "令牌已续期" in stripped:
            r["refreshed"] = True
            r["has_data"] = True
            continue

        if ("⚠️" in stripped or "❌" in stripped) and ("令牌续期失败" in stripped or "缺少 refresh token" in stripped or "续期异常" in stripped):
            r["refresh_failed"] = _humanize_exception_line(stripped)[:160]
            continue

        if "领取:" in stripped and ("❌" in stripped or "失败" in stripped or "异常" in stripped) and "✅" not in stripped:
            clean_fail = _humanize_exception_line(stripped)
            if clean_fail and clean_fail not in r["checkin_fail_lines"]:
                r["checkin_fail_lines"].append(clean_fail)
            if not r["error_msg"]:
                r["error_msg"] = clean_fail[:160]
            continue

        if "❌" in stripped and ("异常:" in stripped or "积分回读失败:" in stripped or "领取:" in stripped or "失败" in stripped):
            if not r["error_msg"]:
                r["error_msg"] = _humanize_exception_line(stripped)[:160]
            continue

        if "💰" in stripped:
            m_arr = INTL_CREDIT_ARROW_RE.search(stripped)
            if m_arr:
                r["credits_num"] = float(m_arr.group(2))
                r["credits_text"] = f"{m_arr.group(1)} → {m_arr.group(2)}{m_arr.group(3).strip()}"
                r["has_data"] = True
            else:
                m_single = INTL_CREDIT_SINGLE_RE.search(stripped)
                if m_single:
                    r["credits_num"] = float(m_single.group(1))
                    r["credits_text"] = f"剩余积分 {m_single.group(1)}"
                    r["has_data"] = True
            continue

        if "⏰" in stripped:
            # 国际版日志每行带有 [HH:MM:SS] 时间戳前缀，须从 ⏰ 起截取净内容，避免时间戳干扰日期解析
            r["credits_expiry"] = stripped[stripped.index("⏰"):].strip()
            r["has_data"] = True
            continue

        if "月包清零" in stripped or (
            "到期" in stripped and "⏳" not in stripped and "任务" not in stripped and "令牌" not in stripped
        ):
            clean_exp = re.sub(r"^\[\d{2}:\d{2}:\d{2}\]\s*", "", stripped).strip()
            if clean_exp:
                r["credits_expiry"] = clean_exp
                r["has_data"] = True
            continue

        if "探测:" in stripped:
            r["checkin_note"] = stripped.split("探测:", 1)[1].strip()[:80]
            if any(kw in r["checkin_note"] for kw in ("已领取", "正常", "已签到", "完成")):
                r["checkin_ok_seen"] = True
            r["has_data"] = True
            continue

        if "领取:" in stripped and "✅" in stripped:
            r["checkin_note"] = stripped.split("领取:", 1)[1].strip()[:80]
            r["checkin_ok_seen"] = True
            r["has_data"] = True
            continue

        if "活跃上报:" in stripped:
            r["report_ok"] = "✅" in stripped
            r["report_note"] = stripped.split("活跃上报:", 1)[1].strip()[:80]
            m_st = INTL_STREAK_RE.search(stripped)
            if m_st:
                r["checkin_streak"] = m_st.group(1)
            r["has_data"] = True
            continue

        if "🌱" in stripped:
            m_st = INTL_STREAK_RE.search(stripped)
            if m_st:
                r["checkin_streak"] = m_st.group(1)
                r["has_data"] = True
            continue

        if "保活:" in stripped:
            r["keepalive_ok"] = "✅" in stripped
            r["keepalive_note"] = stripped.split("保活:", 1)[1].strip()[:80]
            r["has_data"] = True
            continue

        if "网页会话:" in stripped:
            r["web_ok"] = "✅" in stripped
            r["web_note"] = stripped.split("网页会话:", 1)[1].strip()[:80]
            r["has_data"] = True
            continue

    global_err = extract_global_error_hint(log_text)

    def _build_intl_fallback(rec_obj, default_zero_msg: str) -> dict:
        if timed_out:
            reason = "执行超时被自动终止（超出单次运行时间上限），该国际版账号未完成签到"
            return {"status": "cancelled", "checkin_state": "cancelled", "message": reason, "reason": reason, "summary": {}}
        if cancelled:
            reason = (
                "任务在执行该国际版账号期间被手动中止，签到未完成"
                if (rec_obj and rec_obj.get("seen"))
                else "任务在前面账号阶段被手动中止，尚未轮到该国际版账号执行"
            )
            return {"status": "cancelled", "checkin_state": "cancelled", "message": reason, "reason": reason, "summary": {}}
        acc_err = extract_account_error_hint(rec_obj.get("error_lines") if rec_obj else [])
        if acc_err:
            reason = f"执行失败（退出码 {exit_code}）：{acc_err}" if exit_code not in (0, None) else acc_err
        elif global_err:
            reason = (
                f"脚本异常退出（退出码 {exit_code}）：{global_err}"
                if exit_code not in (0, None)
                else f"上游接口或代理异常：{global_err}"
            )
        elif exit_code not in (0, None):
            reason = f"国际版脚本异常退出（退出码 {exit_code}），未输出该账号结果，请点击「看日志」查看详细报错"
        else:
            reason = default_zero_msg
        return {"status": "error", "message": reason[:180], "reason": reason[:260], "summary": {}}

    account_results = {}
    ok_count = 0
    fail_count = 0

    for idx, key in enumerate(selected_keys, 1):
        rec = per_idx.get(idx)
        if not rec:
            fail_count += 1
            account_results[key] = _build_intl_fallback(
                None,
                "国际版引擎正常退出但未输出该账号回执（可能被上游跳过或代理无响应，点击「看日志」定位）",
            )
            continue

        if mode == "refresh":
            if rec["refreshed"]:
                ok_count += 1
                account_results[key] = {"status": "ok", "message": "国际版令牌续期成功", "reason": "", "summary": {}}
            elif rec["refresh_failed"] or rec["auth_failed"]:
                fail_count += 1
                st = "auth_failed" if ("401" in rec["refresh_failed"] or rec["auth_failed"]) else "error"
                rsn = rec["refresh_failed"] or rec["error_msg"] or "国际版令牌续期失败"
                account_results[key] = {
                    "status": st,
                    "message": rsn[:180],
                    "reason": rsn[:260],
                    "summary": {},
                }
            else:
                fail_count += 1
                account_results[key] = _build_intl_fallback(rec, "未完成国际版令牌续期，请点击「看日志」查看详情")
            continue

        if rec["auth_failed"]:
            fail_count += 1
            rsn = rec["error_msg"] or "国际版凭据已失效（HTTP 401），请重新网页授权登录"
            account_results[key] = {
                "status": "auth_failed",
                "message": rsn[:180],
                "reason": rsn[:260],
                "summary": {},
            }
            continue

        if rec["restricted"]:
            fail_count += 1
            account_results[key] = {
                "status": "error",
                "message": rec["restricted"][:180],
                "reason": rec["restricted"][:260],
                "summary": {},
            }
            continue

        if rec["error_msg"] and not rec["has_data"]:
            fail_count += 1
            account_results[key] = {
                "status": "error",
                "message": rec["error_msg"][:180],
                "reason": rec["error_msg"][:260],
                "summary": {},
            }
            continue

        if not rec["has_data"]:
            fail_count += 1
            account_results[key] = _build_intl_fallback(
                rec,
                "未读取到国际版有效回执，请检查国际版网络或代理设置",
            )
            continue

        summary_payload = {
            "credits_text": rec["credits_text"],
            "credits_num": rec["credits_num"],
            "credits_expiry": rec["credits_expiry"],
            "credits_expiry_detail": parse_credits_expiry_detail(rec["credits_expiry"]),
            "checkin_streak": rec["checkin_streak"],
            "checkin_note": rec["checkin_note"],
            "report_ok": rec["report_ok"],
            "keepalive_ok": rec["keepalive_ok"],
            "web_ok": rec["web_ok"],
        }

        if mode == "full" and rec["checkin_fail_lines"] and not rec["checkin_ok_seen"] and rec["report_ok"] is not True:
            fail_count += 1
            rsn = "；".join(rec["checkin_fail_lines"][:2])
            account_results[key] = {
                "status": "error",
                "message": rsn[:180],
                "reason": rsn[:260],
                "summary": summary_payload,
            }
            continue

        ok_count += 1
        msg_parts = []
        if rec["checkin_note"]:
            msg_parts.append(rec["checkin_note"])
        if rec["report_ok"] is True:
            msg_parts.append("活跃已上报")
        if rec["keepalive_ok"] is True:
            msg_parts.append("保活正常")
        if rec["web_ok"] is True:
            msg_parts.append("网页活跃已点亮")
        if mode == "query":
            msg = f"国际版资产查询完成{(' · ' + rec['checkin_note']) if rec['checkin_note'] else ''}"
        elif mode == "report_only":
            msg = "活跃上报成功" if rec["report_ok"] else (rec["report_note"] or "活跃上报完成")
        else:
            msg = " · ".join(msg_parts[:3]) if msg_parts else "国际版执行完成"
        account_results[key] = {
            "status": "ok",
            "message": msg[:140],
            "reason": "",
            "summary": summary_payload,
        }

    total_accounts = len(selected_keys)
    if cancelled or timed_out:
        overall_status = "cancelled"
    elif exit_code != 0 and ok_count == 0:
        overall_status = "failed"
    elif total_accounts > 0 and fail_count == total_accounts:
        overall_status = "failed"
    elif fail_count > 0 and ok_count > 0:
        overall_status = "partial"
    else:
        overall_status = "success"

    public_accounts = []
    for key in selected_keys:
        info = account_results.get(key, {})
        public_accounts.append(
            {
                "masked_phone": mask_intl_uid(key),
                "status": info.get("status", "unknown"),
                "message": info.get("message", ""),
                "reason": info.get("reason", ""),
                "summary": info.get("summary", {}),
            }
        )

    return {
        "overall_status": overall_status,
        "total_accounts": total_accounts,
        "ok_accounts": ok_count,
        "fail_accounts": fail_count,
        "account_results": account_results,
        "summary_public": {
            "edition": "intl",
            "mode": mode,
            "status": overall_status,
            "accounts": public_accounts,
        },
    }


def _resolve_serverchan_url(sendkey: str) -> str:
    """兼容 Server 酱普通通道与 sctp 方糖专属通道地址。"""
    key = str(sendkey or "").strip()
    if key.startswith("sctp"):
        m = re.match(r"^sctp(\d+)t", key)
        if m:
            return f"https://{m.group(1)}.push.ft07.com/send/{key}.send"
    return f"https://sctapi.ftqq.com/{key}.send"


def _resolve_wecom_url(raw_wecom: str) -> str:
    """兼容企业微信完整回调地址或仅填机器人密钥两种形态。"""
    raw = str(raw_wecom or "").strip()
    if raw.lower().startswith(("http://", "https://")):
        return raw
    return "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=" + urllib.parse.quote(raw, safe="")


NOTIFY_CHANNEL_LABELS = {
    "telegram": "Telegram 机器人",
    "wecom": "企业微信机器人",
    "dingtalk": "钉钉机器人",
    "pushplus": "微信推送（PushPlus）",
    "wxpusher": "微信推送（WxPusher）",
    "bark": "苹果端推送（Bark）",
    "serverchan": "Server 酱",
}


def _parse_telegram_targets(raw_chat_id: str) -> list:
    """拆解并校验电报接收会话目标，返回 (chat_id, message_thread_id_or_None) 列表。"""
    return parse_telegram_targets(raw_chat_id)


def _format_telegram_html_message(title: str, body: str) -> str:
    """构造经过 HTML 安全转义且不超过 3900 字符上限的电报通知正文。"""
    clean_title = str(title or "WorkBuddy 签到面板通知").strip()[:200]
    clean_body = str(body or "").strip()
    max_body_chars = max(500, 3750 - len(clean_title))
    if len(clean_body) > max_body_chars:
        clean_body = clean_body[:max_body_chars] + "\n...(内容超长已截断)"
    escaped_title = html.escape(clean_title, quote=False)
    escaped_body = html.escape(clean_body, quote=False)
    html_text = f"<b>{escaped_title}</b>\n\n{escaped_body}"
    if len(html_text) > 3900:
        safe_cut = html_text[:3875]
        amp_pos = safe_cut.rfind("&")
        if amp_pos != -1 and ";" not in safe_cut[amp_pos:]:
            safe_cut = safe_cut[:amp_pos]
        if "<b>" in safe_cut and "</b>" not in safe_cut:
            safe_cut += "</b>"
        html_text = safe_cut + "\n...(内容超长已截断)"
    return html_text


def send_telegram_message(notify_cfg: dict, title: str, body: str, timeout: int = 15) -> dict:
    """向配置的单个或多个电报会话（含超级群话题）发送中文通知，严格校验响应并彻底脱敏异常。"""
    cfg = notify_cfg if isinstance(notify_cfg, dict) else {}
    bot_token = str(cfg.get("telegram_bot_token") or "").strip()
    raw_chat_id = str(cfg.get("telegram_chat_id") or "").strip()
    raw_api_base = str(cfg.get("telegram_api_base") or "").strip()
    raw_proxy = str(cfg.get("telegram_proxy") or "").strip()
    extra_secrets = [s for s in (bot_token, raw_proxy) if s and len(s) >= 8]

    if not bot_token and not raw_chat_id:
        return {
            "configured": False,
            "ok": False,
            "channel": "Telegram 机器人",
            "key": "telegram",
            "message": "尚未配置电报机器人令牌与会话编号",
        }
    if not bot_token or not raw_chat_id:
        return {
            "configured": True,
            "ok": False,
            "channel": "Telegram 机器人",
            "key": "telegram",
            "message": "需同时填写机器人令牌与接收会话编号",
        }
    if not TELEGRAM_BOT_TOKEN_RE.match(bot_token):
        return {
            "configured": True,
            "ok": False,
            "channel": "Telegram 机器人",
            "key": "telegram",
            "message": "电报机器人令牌格式不正确，应为「数字编号:密钥」格式",
        }
    try:
        targets = _parse_telegram_targets(raw_chat_id)
    except ValueError as exc:
        return {
            "configured": True,
            "ok": False,
            "channel": "Telegram 机器人",
            "key": "telegram",
            "message": sanitize_log_line(str(exc), extra_secrets=extra_secrets)[:100],
        }

    base = "https://api.telegram.org"
    if raw_api_base:
        if not _is_valid_http_url(raw_api_base):
            return {
                "configured": True,
                "ok": False,
                "channel": "Telegram 机器人",
                "key": "telegram",
                "message": "电报机器人自定义接口地址格式无效，须以 http:// 或 https:// 开头",
            }
        base = raw_api_base.rstrip("/")
        if base.lower().endswith("/bot"):
            base = base[:-4].rstrip("/")

    req_proxies = None
    if raw_proxy:
        try:
            _validate_proxy_url(raw_proxy, "电报机器人代理地址")
        except ValueError as exc:
            return {
                "configured": True,
                "ok": False,
                "channel": "Telegram 机器人",
                "key": "telegram",
                "message": sanitize_log_line(str(exc), extra_secrets=extra_secrets)[:100],
            }
        req_proxies = {"http": raw_proxy, "https": raw_proxy}

    html_text = _format_telegram_html_message(title, body)
    api_url = f"{base}/bot{bot_token}/sendMessage"
    delivered_cnt = 0
    last_msg_id = None
    errors = []

    with requests.Session() as sess:
        sess.trust_env = False
        for chat_id, thread_id in targets:
            payload = {
                "chat_id": chat_id,
                "text": html_text,
                "parse_mode": "HTML",
                "disable_web_page_preview": True,
            }
            if thread_id is not None:
                payload["message_thread_id"] = int(thread_id)
            post_kwargs = {"json": payload, "timeout": timeout}
            if req_proxies:
                post_kwargs["proxies"] = req_proxies
            try:
                resp = sess.post(api_url, **post_kwargs)
                data = _safe_json_dict(resp)
                if resp.status_code == 200 and data.get("ok") is True:
                    delivered_cnt += 1
                    res_obj = data.get("result")
                    if isinstance(res_obj, dict) and res_obj.get("message_id") is not None:
                        last_msg_id = res_obj.get("message_id")
                else:
                    desc = str(data.get("description") or f"状态码 {resp.status_code}").strip()
                    errors.append(sanitize_log_line(desc, extra_secrets=extra_secrets))
            except Exception as exc:
                errors.append(sanitize_log_line(str(exc), extra_secrets=extra_secrets))

    total_targets = len(targets)
    if delivered_cnt == total_targets and total_targets > 0:
        if total_targets == 1:
            raw_msg = f"已送达（消息编号 {last_msg_id}）" if last_msg_id is not None else "已送达目标会话"
        else:
            raw_msg = f"已全部送达（{delivered_cnt}/{total_targets} 个会话）"
        return {
            "configured": True,
            "ok": True,
            "channel": "Telegram 机器人",
            "key": "telegram",
            "message": sanitize_log_line(raw_msg, extra_secrets=extra_secrets)[:100],
        }

    first_err = errors[0] if errors else "未知投递错误"
    if delivered_cnt > 0:
        raw_msg = f"部分送达（{delivered_cnt}/{total_targets}），失败：{first_err}"
    else:
        raw_msg = first_err
    return {
        "configured": True,
        "ok": False,
        "channel": "Telegram 机器人",
        "key": "telegram",
        "message": sanitize_log_line(raw_msg, extra_secrets=extra_secrets)[:100],
    }


def should_trigger_run_telegram(mode: str, policy: str, overall_status: str) -> bool:
    """判断本轮签到任务结束后是否应触发面板侧电报战报推送。"""
    if mode in ("query", "refresh"):
        return False
    pol = str(policy or "fail").strip().lower()
    if pol == "off":
        return False
    if pol == "always":
        return True
    if pol == "fail":
        return str(overall_status or "") != "success"
    return False


def build_run_telegram_report(mode: str, parsed: dict, duration_sec: float, edition: str = "cn") -> tuple:
    """构造签到任务完成后的中文脱敏战报，返回 (标题, 正文)，绝不含明文手机号、编号或令牌。"""
    ed = str(edition or "cn").strip().lower()
    is_intl = ed == "intl"
    is_generic = is_generic_platform(ed)
    plat_meta = PLATFORM_REGISTRY.get(ed) or PLATFORM_REGISTRY["cn"]
    mode_map = {
        "full": "国际版每日活跃与签到" if is_intl else ("每日签到与任务" if is_generic else "全流程签到"),
        "sign_retry": "补签重试",
        "report_only": "国际版仅活跃上报",
        "query": "仅查询资产",
        "refresh": "刷新令牌",
    }
    status_map = {
        "success": "全部成功",
        "partial": "部分失败",
        "failed": "执行失败",
        "cancelled": "已中止",
    }
    acc_status_map = {
        "ok": "成功",
        "auth_failed": "凭据失效",
        "cancelled": "已中止",
        "rate_limited": "限流待补签",
        "error": "失败",
    }
    data = parsed if isinstance(parsed, dict) else {}
    overall = str(data.get("overall_status") or "failed")
    mode_cn = mode_map.get(mode, str(mode or "签到任务"))
    status_cn = status_map.get(overall, overall)
    ok_cnt = int(data.get("ok_accounts") or 0)
    fail_cnt = int(data.get("fail_accounts") or 0)
    pub_summary = data.get("summary_public") if isinstance(data.get("summary_public"), dict) else {}
    pub_accounts = pub_summary.get("accounts") if isinstance(pub_summary.get("accounts"), list) else []
    total_cnt = int(data.get("total_accounts") or len(pub_accounts) or (ok_cnt + fail_cnt))
    dur_val = round(max(0.0, float(duration_sec or 0.0)), 1)

    if is_generic:
        prefix_label = f"{plat_meta['name']} 战报"
        region_desc = f"{plat_meta['name']}（{plat_meta['domain']}）"
    else:
        prefix_label = "WorkBuddy 国际版战报" if is_intl else "WorkBuddy 签到战报"
        region_desc = "国际版（workbuddy.ai）" if is_intl else "国内版（workbuddy.cn）"
    title = sanitize_log_line(f"{prefix_label} · {status_cn}（{ok_cnt}/{total_cnt}）")
    lines = [
        f"所属平台：{region_desc}" if is_generic else f"所属版区：{region_desc}",
        f"执行模式：{mode_cn}",
        f"整体状态：{status_cn}",
        f"账号统计：成功 {ok_cnt} / 失败 {fail_cnt}（共 {total_cnt} 个）",
        f"执行耗时：{dur_val} 秒",
        f"播报时间：{now_str()}",
    ]
    if pub_accounts:
        lines.append("")
        lines.append("逐账号明细：")
        for idx, acc in enumerate(pub_accounts, start=1):
            if not isinstance(acc, dict):
                continue
            raw_masked = str(acc.get("masked_phone") or "").strip()
            if is_generic:
                safe_phone = raw_masked or f"账号{idx}"
            else:
                safe_phone = raw_masked if ("*" in raw_masked and raw_masked) else mask_phone(raw_masked or f"账号{idx}")
            st_key = str(acc.get("status") or "unknown")
            st_cn = acc_status_map.get(st_key, st_key)
            sm = acc.get("summary") if isinstance(acc.get("summary"), dict) else {}
            detail_parts = []
            credits_num = sm.get("credits_num")
            credits_text = str(sm.get("credits_text") or "").strip()
            if credits_num is not None:
                detail_parts.append(f"积分 {credits_num}")
            elif credits_text:
                detail_parts.append(f"积分 {credits_text[:36]}")
            streak = str(sm.get("checkin_streak") or "").strip()
            if streak and streak != "?":
                detail_parts.append(f"连签 {streak} 天")
            level = str(sm.get("level") or "").strip()
            if level and level != "?":
                detail_parts.append(f"等级 {level}")
            exp_detail = sm.get("credits_expiry_detail")
            if not isinstance(exp_detail, dict) and sm.get("credits_expiry"):
                exp_detail = parse_credits_expiry_detail(str(sm.get("credits_expiry") or ""))
            if isinstance(exp_detail, dict) and exp_detail.get("has_data"):
                if exp_detail.get("nearest_full_date") and exp_detail.get("nearest_points"):
                    n_tag = exp_detail.get("nearest_tag") or "到期"
                    exp_brief = f"最近 {exp_detail['nearest_date']} {n_tag} {exp_detail['nearest_points']} 分"
                    if exp_detail.get("soon_points") and exp_detail["soon_points"] > exp_detail["nearest_points"]:
                        exp_brief += f"（{exp_detail.get('soon_days', 7)}天内 {exp_detail['soon_points']} 分）"
                    detail_parts.append(exp_brief)
            msg_text = sanitize_log_line(str(acc.get("reason") or acc.get("message") or "").strip())
            if msg_text:
                detail_parts.append(msg_text[:80])
            joined = " | ".join(detail_parts) if detail_parts else "无附加摘要"
            lines.append(sanitize_log_line(f"{idx}. {safe_phone} [{st_cn}]：{joined}"))
    return title, "\n".join(lines)


def send_panel_notification(notify_cfg: dict, title: str, body: str, target_channel: str = "") -> dict:
    """向全部已配置推送渠道或指定的单一渠道发送中文通知，返回分渠道投递明细。"""
    cfg = notify_cfg if isinstance(notify_cfg, dict) else {}
    target = str(target_channel or "").strip().lower()
    if target and target not in NOTIFY_CHANNEL_LABELS:
        return {"ok": False, "message": "未知的推送渠道标识", "results": []}

    extra_secrets = [
        str(v).strip()
        for k, v in cfg.items()
        if k != "policy" and len(str(v or "").strip()) >= 8
    ]

    def _safe_msg(raw_text: str) -> str:
        return sanitize_log_line(raw_text, extra_secrets=extra_secrets)[:100]

    def _test_one(ch_key: str, sess: requests.Session):
        label = NOTIFY_CHANNEL_LABELS[ch_key]
        if ch_key == "telegram":
            tg_tok = str(cfg.get("telegram_bot_token") or "").strip()
            tg_chat = str(cfg.get("telegram_chat_id") or "").strip()
            if not tg_tok and not tg_chat:
                return None
            tg_res = send_telegram_message(cfg, title, body, timeout=15)
            return {"key": "telegram", "channel": label, "ok": bool(tg_res["ok"]), "message": tg_res["message"]}

        if ch_key == "wecom":
            wecom = str(cfg.get("wecom_webhook") or "").strip()
            if not wecom:
                return None
            wecom_url = _resolve_wecom_url(wecom)
            if not _is_valid_http_url(wecom_url):
                return {"key": "wecom", "channel": label, "ok": False, "message": "回调地址格式无效"}
            try:
                r = sess.post(
                    wecom_url,
                    json={"msgtype": "text", "text": {"content": f"{title}\n\n{body}"}},
                    timeout=15,
                )
                d = _safe_json_dict(r)
                ok = d.get("errcode") == 0
                return {
                    "key": "wecom",
                    "channel": label,
                    "ok": ok,
                    "message": _safe_msg(str(d.get("errmsg") or f"状态码 {r.status_code}")),
                }
            except Exception as exc:
                return {"key": "wecom", "channel": label, "ok": False, "message": _safe_msg(str(exc))}

        if ch_key == "dingtalk":
            dt_url = str(cfg.get("dingtalk_webhook") or "").strip()
            dt_sec = str(cfg.get("dingtalk_secret") or "").strip()
            if not dt_url and not dt_sec:
                return None
            if not dt_url:
                return {"key": "dingtalk", "channel": label, "ok": False, "message": "需填写钉钉机器人回调地址"}
            if not _is_valid_http_url(dt_url):
                return {"key": "dingtalk", "channel": label, "ok": False, "message": "回调地址格式无效，须以 http:// 或 https:// 开头"}
            try:
                target_url = dt_url
                if dt_sec:
                    ts = str(int(time.time() * 1000))
                    sign_raw = f"{ts}\n{dt_sec}".encode("utf-8")
                    sign = urllib.parse.quote_plus(
                        base64.b64encode(hmac.new(dt_sec.encode("utf-8"), sign_raw, hashlib.sha256).digest())
                    )
                    sep = "&" if "?" in target_url else "?"
                    target_url = f"{target_url}{sep}timestamp={ts}&sign={sign}"
                r = sess.post(
                    target_url,
                    json={"msgtype": "text", "text": {"content": f"{title}\n\n{body}"}},
                    timeout=15,
                )
                d = _safe_json_dict(r)
                ok = d.get("errcode") == 0
                return {
                    "key": "dingtalk",
                    "channel": label,
                    "ok": ok,
                    "message": _safe_msg(str(d.get("errmsg") or f"状态码 {r.status_code}")),
                }
            except Exception as exc:
                return {"key": "dingtalk", "channel": label, "ok": False, "message": _safe_msg(str(exc))}

        if ch_key == "pushplus":
            pp_tok = str(cfg.get("pushplus_token") or "").strip()
            if not pp_tok:
                return None
            try:
                r = sess.post(
                    "https://www.pushplus.plus/send",
                    json={"token": pp_tok, "title": title, "content": body.replace("\n", "<br>"), "template": "html"},
                    timeout=15,
                )
                d = _safe_json_dict(r)
                ok = d.get("code") == 200
                return {
                    "key": "pushplus",
                    "channel": label,
                    "ok": ok,
                    "message": _safe_msg(str(d.get("msg") or f"状态码 {r.status_code}")),
                }
            except Exception as exc:
                return {"key": "pushplus", "channel": label, "ok": False, "message": _safe_msg(str(exc))}

        if ch_key == "wxpusher":
            wx_tok = str(cfg.get("wxpusher_app_token") or "").strip()
            wx_uid = str(cfg.get("wxpusher_uid") or "").strip()
            if not wx_tok and not wx_uid:
                return None
            if not wx_tok or not wx_uid:
                return {
                    "key": "wxpusher",
                    "channel": label,
                    "ok": False,
                    "message": "需同时填写 WxPusher 应用令牌与用户编号",
                }
            try:
                uids = [x.strip() for x in re.split(r"[,;，；\s]+", wx_uid) if x.strip()]
                r = sess.post(
                    "https://wxpusher.zjiecode.com/api/send/message",
                    json={"appToken": wx_tok, "content": body, "summary": title, "contentType": 1, "uids": uids},
                    timeout=15,
                )
                d = _safe_json_dict(r)
                if d.get("code") == 1000:
                    items = d.get("data") if isinstance(d.get("data"), list) else []
                    if items:
                        delivered = [x for x in items if isinstance(x, dict) and x.get("code") == 1000]
                        if delivered:
                            return {
                                "key": "wxpusher",
                                "channel": label,
                                "ok": True,
                                "message": f"已送达 {len(delivered)}/{len(uids)} 个接收人",
                            }
                        why = "；".join(
                            sorted({str(x.get("status") or x.get("code"))[:60] for x in items if isinstance(x, dict)})
                        )
                        return {
                            "key": "wxpusher",
                            "channel": label,
                            "ok": False,
                            "message": _safe_msg(why or "接收人未送达"),
                        }
                    return {
                        "key": "wxpusher",
                        "channel": label,
                        "ok": True,
                        "message": _safe_msg(str(d.get("msg") or "发送成功")),
                    }
                return {
                    "key": "wxpusher",
                    "channel": label,
                    "ok": False,
                    "message": _safe_msg(str(d.get("msg") or f"状态码 {r.status_code}")),
                }
            except Exception as exc:
                return {"key": "wxpusher", "channel": label, "ok": False, "message": _safe_msg(str(exc))}

        if ch_key == "bark":
            bark_url = str(cfg.get("bark_url") or "").strip().rstrip("/")
            if not bark_url:
                return None
            if not _is_valid_http_url(bark_url):
                return {"key": "bark", "channel": label, "ok": False, "message": "推送地址格式无效，须以 http:// 或 https:// 开头"}
            try:
                r = sess.post(bark_url, json={"title": title, "body": body}, timeout=15)
                d = _safe_json_dict(r)
                ok = d.get("code") == 200
                return {
                    "key": "bark",
                    "channel": label,
                    "ok": ok,
                    "message": _safe_msg(str(d.get("message") or f"状态码 {r.status_code}")),
                }
            except Exception as exc:
                return {"key": "bark", "channel": label, "ok": False, "message": _safe_msg(str(exc))}

        if ch_key == "serverchan":
            sc_key = str(cfg.get("serverchan_sendkey") or "").strip()
            if not sc_key:
                return None
            try:
                url = _resolve_serverchan_url(sc_key)
                r = sess.post(url, data={"title": title, "desp": body}, timeout=15)
                d = _safe_json_dict(r)
                ok = d.get("code") == 0
                return {
                    "key": "serverchan",
                    "channel": label,
                    "ok": ok,
                    "message": _safe_msg(str(d.get("message") or f"状态码 {r.status_code}")),
                }
            except Exception as exc:
                return {"key": "serverchan", "channel": label, "ok": False, "message": _safe_msg(str(exc))}
        return None

    with requests.Session() as sess:
        sess.trust_env = False
        if target:
            single = _test_one(target, sess)
            if single is None:
                unconfigured_msg = "该渠道尚未保存配置，请先填写并点击保存推送配置后再测试"
                return {
                    "ok": False,
                    "message": unconfigured_msg,
                    "results": [
                        {
                            "key": target,
                            "channel": NOTIFY_CHANNEL_LABELS[target],
                            "ok": False,
                            "message": unconfigured_msg,
                        }
                    ],
                }
            ok_single = bool(single["ok"])
            top_msg = (
                f"{single['channel']}测试发送成功"
                if ok_single
                else f"{single['channel']}测试失败：{single['message']}"
            )
            return {"ok": ok_single, "message": top_msg, "results": [single]}

        results = []
        for ch_key in NOTIFY_CHANNEL_LABELS:
            item = _test_one(ch_key, sess)
            if item is not None:
                results.append(item)

    if not results:
        return {"ok": False, "message": "尚未配置任何推送渠道，请先保存至少一个通道的密钥", "results": []}
    ok_all = all(x["ok"] for x in results)
    ok_any = any(x["ok"] for x in results)
    msg = "所有已配置渠道测试发送成功" if ok_all else ("部分渠道发送成功，请查看明细" if ok_any else "测试推送全部失败，请核对密钥")
    return {"ok": ok_any, "message": msg, "results": results}


def send_direct_test_notification(notify_cfg: dict, target_channel: str = "") -> dict:
    """向全部已配置推送渠道或指定的单一渠道发送中文测试通知，返回分渠道投递明细。"""
    title = "WorkBuddy 签到面板 · 测试通知"
    body = (
        f"这是一条来自 WorkBuddy 自动签到管理面板的测试推送。\n"
        f"发送时间（北京时间）：{now_str()}\n"
        f"如果你看到这条消息，说明当前告警渠道已配置连通。"
    )
    return send_panel_notification(notify_cfg, title, body, target_channel=target_channel)


class RunManager:
    """签到任务多任务安全并发运行管理器（跨平台与同平台不相交账号真并发、实时多路日志流、精准单停与上游同步）。"""

    def __init__(self, store: PanelStore, engine_dir: str):
        self.store = store
        self.engine_dir = Path(engine_dir).resolve()
        self._state_lock = threading.RLock()
        self._active_runs = {}
        self._default_max_concurrent_runs = _parse_max_concurrent_runs(
            os.environ.get("WBPANEL_MAX_CONCURRENT_RUNS"),
            MAX_CONCURRENT_RUNS,
        )
        self._last_live_lines = []
        self._last_live_base_offset = 0
        self._updating_engine = False
        self._notify_threads = set()

    def _get_max_concurrent_runs(self) -> int:
        """获取当前允许的最大并发任务数（支持通过环境变量 WBPANEL_MAX_CONCURRENT_RUNS 在 1~16 间覆盖）。"""
        raw_env = os.environ.get("WBPANEL_MAX_CONCURRENT_RUNS")
        if raw_env is not None and str(raw_env).strip():
            return _parse_max_concurrent_runs(raw_env, self._default_max_concurrent_runs)
        return self._default_max_concurrent_runs

    def _make_run_ctx(
        self,
        run_id: int,
        edition: str = "cn",
        meta: dict = None,
        account_keys=None,
        run_state_dir: Path = None,
        live_lines: list = None,
        live_base_offset: int = 0,
    ) -> dict:
        keys_list = list(account_keys or [])
        now_mono = time.monotonic()
        return {
            "run_id": int(run_id),
            "proc": None,
            "worker": None,
            "meta": dict(meta or {}),
            "live_lines": list(live_lines or []),
            "live_base_offset": int(live_base_offset),
            "cancel_requested": False,
            "cancel_kill_timer": None,
            "edition": str(edition or "cn").strip().lower() or "cn",
            "account_keys": set(keys_list),
            "account_ids": keys_list,
            "run_state_dir": run_state_dir,
            "started_mono": now_mono,
            "last_output_mono": now_mono,
            "last_output_at": now_str(),
        }

    def _latest_ctx_locked(self):
        """在持锁状态下获取最近启动的运行中任务上下文（无活跃任务返回 None）。"""
        if not self._active_runs:
            return None
        latest_id = max(self._active_runs.keys())
        return self._active_runs[latest_id]

    # ---------- 兼容既有单测对内部单槽位属性的只读/读写访问 ----------

    @property
    def _current_run_id(self):
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            return ctx["run_id"] if ctx is not None else None

    @_current_run_id.setter
    def _current_run_id(self, value) -> None:
        with self._state_lock:
            if value is None:
                for ctx in self._active_runs.values():
                    timer = ctx.get("cancel_kill_timer")
                    if timer is not None:
                        try:
                            timer.cancel()
                        except Exception:
                            pass
                        ctx["cancel_kill_timer"] = None
                self._active_runs.clear()
                return
            rid = int(value)
            if rid not in self._active_runs:
                self._active_runs[rid] = self._make_run_ctx(run_id=rid)

    @property
    def _current_proc(self):
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            return ctx["proc"] if ctx is not None else None

    @_current_proc.setter
    def _current_proc(self, value) -> None:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            if ctx is not None:
                ctx["proc"] = value

    @property
    def _current_meta(self):
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            return ctx["meta"] if ctx is not None else None

    @_current_meta.setter
    def _current_meta(self, value) -> None:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            if ctx is not None:
                ctx["meta"] = dict(value or {})

    @property
    def _current_worker(self):
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            return ctx["worker"] if ctx is not None else None

    @_current_worker.setter
    def _current_worker(self, value) -> None:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            if ctx is not None:
                ctx["worker"] = value

    @property
    def _cancel_requested(self) -> bool:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            return bool(ctx["cancel_requested"]) if ctx is not None else False

    @_cancel_requested.setter
    def _cancel_requested(self, value: bool) -> None:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            if ctx is not None:
                ctx["cancel_requested"] = bool(value)

    @property
    def _cancel_kill_timer(self):
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            return ctx["cancel_kill_timer"] if ctx is not None else None

    @_cancel_kill_timer.setter
    def _cancel_kill_timer(self, value) -> None:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            if ctx is not None:
                ctx["cancel_kill_timer"] = value

    @property
    def _live_lines(self) -> list:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            return ctx["live_lines"] if ctx is not None else self._last_live_lines

    @_live_lines.setter
    def _live_lines(self, value: list) -> None:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            if ctx is not None:
                ctx["live_lines"] = list(value or [])
            else:
                self._last_live_lines = list(value or [])

    @property
    def _live_base_offset(self) -> int:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            return int(ctx["live_base_offset"]) if ctx is not None else int(self._last_live_base_offset)

    @_live_base_offset.setter
    def _live_base_offset(self, value: int) -> None:
        with self._state_lock:
            ctx = self._latest_ctx_locked()
            if ctx is not None:
                ctx["live_base_offset"] = int(value or 0)
            else:
                self._last_live_base_offset = int(value or 0)

    def _cancel_force_kill_timer_locked(self, run_id: int = None) -> None:
        """在持锁状态下取消指定任务（或全部活跃任务）已挂起的兜底强杀定时器。"""
        targets = (
            [self._active_runs[int(run_id)]]
            if (run_id is not None and int(run_id) in self._active_runs)
            else ([] if run_id is not None else list(self._active_runs.values()))
        )
        for ctx in targets:
            timer = ctx.get("cancel_kill_timer")
            if timer is not None:
                try:
                    timer.cancel()
                except Exception:
                    pass
                ctx["cancel_kill_timer"] = None

    def _schedule_force_kill_locked(self, run_id: int, proc: subprocess.Popen, delay: float = 3.0) -> None:
        """在持锁状态下为指定任务子进程挂载兜底强杀定时器，防止软终止无响应。"""
        ctx = self._active_runs.get(int(run_id))
        if ctx is None:
            return
        self._cancel_force_kill_timer_locked(run_id)

        def _force_kill_if_alive():
            if proc.poll() is None:
                _terminate_process_tree(proc, force=True)

        killer = threading.Timer(delay, _force_kill_if_alive)
        killer.daemon = True
        ctx["cancel_kill_timer"] = killer
        killer.start()

    def get_active_run_id(self):
        """返回最近启动的运行中任务编号（无运行中任务则返回 None）。"""
        with self._state_lock:
            if not self._active_runs:
                return None
            return max(self._active_runs.keys())

    def get_active_run_ids(self) -> list:
        """返回当前全部活跃运行任务的编号列表（按编号升序）。"""
        with self._state_lock:
            return sorted(self._active_runs.keys())

    def is_run_active(self, run_id: int = None) -> bool:
        """判断指定任务编号（或任意任务，当 run_id 为空时）是否正在运行中。"""
        with self._state_lock:
            if run_id is None:
                return bool(self._active_runs)
            return int(run_id) in self._active_runs

    def has_active_edition(self, edition: str) -> bool:
        """判断指定平台当前是否存在任意正在运行中的任务。"""
        ed = str(edition or "cn").strip().lower()
        with self._state_lock:
            return any(ctx["edition"] == ed for ctx in self._active_runs.values())

    def get_export_log(self, run_id: int):
        """生成指定运行记录的可下载纯文本脱敏日志，返回 (文件名, 日志文本) 或 None。"""
        rid = int(run_id)
        mode_cn = {
            "full": "全流程签到",
            "query": "仅查询资产",
            "refresh": "刷新令牌",
            "sign_retry": "补签重试",
            "report_only": "仅活跃上报",
        }
        trigger_cn = {"manual": "手动触发", "schedule": "定时触发", "auto_retry": "异常自动补签"}
        status_cn = {
            "running": "运行中",
            "success": "全部成功",
            "partial": "部分失败",
            "failed": "执行失败",
            "cancelled": "已中止",
        }
        notify_cfg = self.store.load_config().get("notify") or {}
        extra_secrets = [
            str(v).strip()
            for k, v in notify_cfg.items()
            if k != "policy" and len(str(v or "").strip()) >= 8
        ]
        extra_phones = [
            str(k).strip()
            for k in (self.store.load_vault() or {}).keys()
            if CN_MOBILE_11_RE.match(str(k or "").strip())
        ]
        with self._state_lock:
            ctx = self._active_runs.get(rid)
            if ctx is not None:
                meta = dict(ctx.get("meta") or {})
                lines_copy = list(ctx["live_lines"])
                header = [
                    "============================================================",
                    f"WorkBuddy 自动签到面板 · 运行日志导出（任务 #{rid}）",
                    f"状态：运行中 | 模式：{mode_cn.get(meta.get('mode', ''), meta.get('mode', ''))} | 来源：{trigger_cn.get(meta.get('trigger_type', ''), meta.get('trigger_type', ''))}",
                    f"目标：{meta.get('target_masked', '全部启用账号')} | 开始时间：{meta.get('started_at', '')}",
                    f"导出时间（北京时间）：{now_str()}",
                    "============================================================",
                    "",
                ]
                body = "\n".join(
                    sanitize_log_line(line, extra_secrets=extra_secrets, extra_phones=extra_phones)
                    for line in lines_copy
                )
                return f"workbuddy-run-{rid}.log", "\n".join(header) + body + "\n"

        detail = self.store.get_run_detail(rid)
        if not detail:
            return None
        header = [
            "============================================================",
            f"WorkBuddy 自动签到面板 · 运行日志导出（任务 #{rid}）",
            f"状态：{status_cn.get(detail.get('status', ''), detail.get('status', ''))} | 模式：{mode_cn.get(detail.get('mode', ''), detail.get('mode', ''))} | 来源：{trigger_cn.get(detail.get('trigger_type', ''), detail.get('trigger_type', ''))}",
            f"目标：{detail.get('target_masked', '全部启用账号')} | 账号结果：{detail.get('ok_accounts', 0)}/{detail.get('total_accounts', 0)} 成功",
            f"开始时间：{detail.get('started_at', '')} | 结束时间：{detail.get('finished_at', '')} | 耗时：{detail.get('duration_sec', 0)} 秒",
            f"导出时间（北京时间）：{now_str()}",
            "============================================================",
            "",
        ]
        safe_lines = [
            sanitize_log_line(line, extra_secrets=extra_secrets, extra_phones=extra_phones)
            for line in str(detail.get("log_text") or "").splitlines()
        ]
        return f"workbuddy-run-{rid}.log", "\n".join(header) + "\n".join(safe_lines) + "\n"

    def _append_live_line_locked(self, line: str, run_id: int = None) -> None:
        """在持锁状态下向指定运行任务（默认最近任务）追加一行实时日志，并在截断时推进基准偏移量避免前端丢行。"""
        ctx = self._active_runs.get(int(run_id)) if run_id is not None else self._latest_ctx_locked()
        if ctx is None:
            return
        ctx["live_lines"].append(line)
        ctx["last_output_mono"] = time.monotonic()
        ctx["last_output_at"] = now_str()
        if len(ctx["live_lines"]) > MAX_LIVE_LINES:
            dropped = len(ctx["live_lines"]) - TRIM_LIVE_KEEP
            ctx["live_lines"] = ctx["live_lines"][dropped:]
            ctx["live_base_offset"] += dropped

    def get_engine_info(self) -> dict:
        """读取本地国内版与国际版双签到引擎版本及上游元信息。"""
        script_path = self.engine_dir / "workbuddy_daily.py"
        intl_script_path = self.engine_dir / "workbuddy_intl_daily.py"
        meta_path = self.engine_dir / "upstream_meta.json"
        version = "未知"
        exists = script_path.exists()
        if exists:
            try:
                head = script_path.read_text(encoding="utf-8", errors="ignore")[:2048]
                m = ENGINE_VERSION_RE.search(head)
                if m:
                    version = m.group(1)
            except Exception:
                pass
        intl_exists = intl_script_path.exists()
        intl_version = "已就绪" if intl_exists else "未安装"
        if intl_exists:
            try:
                i_head = intl_script_path.read_text(encoding="utf-8", errors="ignore")[:4096]
                m_cv = re.search(r'CLIENT_VERSION\s*=\s*"([^"]+)"', i_head)
                if m_cv:
                    intl_version = f"国际版 · 客户端协议 {m_cv.group(1)}"
            except Exception:
                pass
        meta = {}
        if meta_path.exists():
            try:
                raw_meta = json.loads(meta_path.read_text(encoding="utf-8"))
                if isinstance(raw_meta, dict):
                    meta = raw_meta
            except Exception:
                meta = {}
        repo = str(meta.get("upstream_repo") or "L0NE-6/WorkBuddy-Daily").strip()
        if not REPO_SLUG_RE.match(repo):
            repo = "L0NE-6/WorkBuddy-Daily"
        return {
            "exists": exists,
            "script_version": version,
            "intl_exists": intl_exists,
            "intl_version": intl_version,
            "upstream_repo": repo,
            "release_tag": str(meta.get("release_tag") or ""),
            "commit_sha": str(meta.get("commit_sha") or "")[:8],
            "synced_at": str(meta.get("synced_at") or ""),
        }

    def get_all_engines_info(self) -> list:
        """返回全部 6 大上游引擎组的本地安装状态、版本号、提交指纹与同步时间。"""
        out = []
        for gid, grp in UPSTREAM_ENGINE_GROUPS.items():
            if gid == "workbuddy":
                wb = self.get_engine_info()
                out.append({
                    "id": gid,
                    "name": grp["name"],
                    "platforms": grp["platforms"],
                    "upstream_repo": wb["upstream_repo"],
                    "exists": bool(wb["exists"] and wb["intl_exists"]),
                    "version": wb["script_version"] or wb["release_tag"] or "已安装",
                    "release_tag": wb["release_tag"],
                    "commit_sha": wb["commit_sha"],
                    "synced_at": wb["synced_at"],
                    "files": grp["files"],
                })
                continue
            base_dir = self.engine_dir / grp["subdir"]
            meta_file = base_dir / "upstream_meta.json"
            meta = {}
            if meta_file.exists():
                try:
                    raw = json.loads(meta_file.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        meta = raw
                except Exception:
                    meta = {}
            all_exist = all((base_dir / fn).exists() for fn in grp["files"])
            rel_tag = str(meta.get("release_tag") or "").strip()
            sha_short = str(meta.get("commit_sha") or "").strip()[:8]
            out.append({
                "id": gid,
                "name": grp["name"],
                "platforms": grp["platforms"],
                "upstream_repo": str(meta.get("upstream_repo") or grp["repo"]),
                "exists": all_exist,
                "version": rel_tag or (sha_short if all_exist else "未安装"),
                "release_tag": rel_tag,
                "commit_sha": sha_short,
                "synced_at": str(meta.get("synced_at") or ""),
                "files": grp["files"],
            })
        return out

    def check_platform_engine_update(self, group_id: str) -> dict:
        """检查指定上游引擎组（6 选 1）的最新版本与提交差异。"""
        gid = str(group_id or "").strip().lower()
        if gid == "workbuddy":
            return self.check_upstream_update()
        grp = UPSTREAM_ENGINE_GROUPS.get(gid)
        if not grp:
            return {"ok": False, "message": f"未知引擎组：{group_id}"}
        local_list = {x["id"]: x for x in self.get_all_engines_info()}
        local = local_list.get(gid) or {}
        repo = str(local.get("upstream_repo") or grp["repo"]).strip()
        if not REPO_SLUG_RE.match(repo):
            repo = grp["repo"]
        gh_headers = {"Accept": "application/vnd.github+json", "User-Agent": "checkin-hub"}
        try:
            with requests.Session() as sess:
                r_commit = sess.get(f"https://api.github.com/repos/{repo}/commits/main", headers=gh_headers, timeout=15)
                if r_commit.status_code != 200:
                    return {"ok": False, "message": _describe_github_http_error(r_commit), "local": local}
                cdata = _safe_json_dict(r_commit)
                latest_sha = str(cdata.get("sha") or "").strip()
                if not COMMIT_SHA_RE.match(latest_sha):
                    return {"ok": False, "message": "上游返回了无效提交指纹", "local": local}
                c_obj = cdata.get("commit") if isinstance(cdata.get("commit"), dict) else {}
                latest_msg = (str(c_obj.get("message") or "").splitlines() or [""])[0]
                latest_date = str((c_obj.get("author") or {}).get("date") or "")
                r_rel = sess.get(f"https://api.github.com/repos/{repo}/releases/latest", headers=gh_headers, timeout=15)
                latest_tag = str(_safe_json_dict(r_rel).get("tag_name") or "") if r_rel.status_code == 200 else ""
            has_update = bool(latest_sha and not latest_sha.startswith(local.get("commit_sha") or "NONE"))
            return {
                "ok": True,
                "group_id": gid,
                "has_update": has_update,
                "local": local,
                "remote": {
                    "release_tag": latest_tag,
                    "commit_sha": latest_sha[:8],
                    "commit_message": latest_msg,
                    "commit_date": latest_date,
                },
            }
        except Exception as exc:
            return {"ok": False, "message": f"检查 {grp['name']} 更新失败：{_describe_github_net_error(exc)}", "local": local}

    def update_platform_engine(self, group_id: str) -> dict:
        """经 py_compile 语法门禁与完整回滚保护，原子热更新指定上游平台引擎组。"""
        gid = str(group_id or "").strip().lower()
        if gid == "workbuddy":
            return self.update_upstream_engine()
        grp = UPSTREAM_ENGINE_GROUPS.get(gid)
        if not grp:
            return {"ok": False, "message": f"未知引擎组：{group_id}"}
        with self._state_lock:
            if self._current_run_id is not None:
                return {"ok": False, "message": "当前有签到任务正在执行，请等待结束后再更新引擎"}
            if self._updating_engine:
                return {"ok": False, "message": "已有引擎更新正在进行中，请稍候"}
            self._updating_engine = True

        target_dir = self.engine_dir / grp["subdir"]
        repo = grp["repo"]
        gh_headers = {"Accept": "application/vnd.github+json", "User-Agent": "checkin-hub"}
        staged_tmps = {}
        backups = {}
        replaced_files = []
        try:
            target_dir.mkdir(parents=True, exist_ok=True)
            with requests.Session() as sess:
                r_meta = sess.get(f"https://api.github.com/repos/{repo}/commits/main", headers=gh_headers, timeout=15)
                if r_meta.status_code != 200:
                    return {"ok": False, "message": _describe_github_http_error(r_meta)}
                commit_sha = str(_safe_json_dict(r_meta).get("sha") or "").strip()
                if not COMMIT_SHA_RE.match(commit_sha):
                    return {"ok": False, "message": "上游提交指纹异常，已拒绝更新"}
                r_rel = sess.get(f"https://api.github.com/repos/{repo}/releases/latest", headers=gh_headers, timeout=15)
                release_tag = str(_safe_json_dict(r_rel).get("tag_name") or "") if r_rel.status_code == 200 else ""

                fetched_texts = {}
                for fname in grp["files"]:
                    r_code = sess.get(
                        f"https://api.github.com/repos/{repo}/contents/{fname}?ref={commit_sha}",
                        headers={"Accept": "application/vnd.github.raw", "User-Agent": "checkin-hub"},
                        timeout=30,
                    )
                    if r_code.status_code != 200:
                        return {"ok": False, "message": f"拉取 {fname} 失败：{_describe_github_http_error(r_code)}"}
                    if "text/html" in str(r_code.headers.get("Content-Type") or "").lower():
                        return {"ok": False, "message": f"上游返回异常网页而非源码（{fname}），已拒绝替换"}
                    code_text = r_code.text.replace("\r\n", "\n").replace("\r", "\n")
                    if len(code_text) < 3000 or "def main(" not in code_text:
                        return {"ok": False, "message": f"源码完整性校验未通过（{fname}），已拒绝替换"}
                    fetched_texts[fname] = code_text

            pyc_fd, tmp_pyc = tempfile.mkstemp(prefix=".eng-pyc-", suffix=".pyc", dir=str(target_dir))
            os.close(pyc_fd)
            try:
                for fname, code_text in fetched_texts.items():
                    fd, tmp_p = tempfile.mkstemp(prefix=".eng-upd-", suffix=".py", dir=str(target_dir))
                    with os.fdopen(fd, "wb") as fp:
                        fp.write(code_text.encode("utf-8"))
                        fp.flush()
                        os.fsync(fp.fileno())
                    py_compile.compile(tmp_p, cfile=tmp_pyc, doraise=True)
                    staged_tmps[fname] = tmp_p

                with self._state_lock:
                    if self._current_run_id is not None:
                        raise RuntimeError("检测到有新任务正在执行，已中止替换")
                    for fname, tmp_p in staged_tmps.items():
                        dst = target_dir / fname
                        if dst.exists():
                            backups[fname] = dst.read_bytes()
                        _replace_with_retry(tmp_p, str(dst))
                        replaced_files.append(fname)
                        try:
                            os.chmod(str(dst), 0o644)
                        except OSError:
                            pass
            finally:
                try:
                    if os.path.exists(tmp_pyc):
                        os.unlink(tmp_pyc)
                except OSError:
                    pass
                for tmp_p in staged_tmps.values():
                    if os.path.exists(tmp_p):
                        try:
                            os.unlink(tmp_p)
                        except OSError:
                            pass

            _atomic_write_json(
                target_dir / "upstream_meta.json",
                {
                    "upstream_repo": repo,
                    "release_tag": release_tag,
                    "commit_sha": commit_sha,
                    "synced_at": now_str(),
                },
                mode=0o644,
            )
            updated_info = next((x for x in self.get_all_engines_info() if x["id"] == gid), {})
            return {
                "ok": True,
                "message": f"{grp['name']}已同步至 {release_tag or commit_sha[:8]}",
                "engine": updated_info,
            }
        except Exception as exc:
            for fname in replaced_files:
                dst = target_dir / fname
                if fname in backups:
                    try:
                        dst.write_bytes(backups[fname])
                    except OSError:
                        pass
            return {"ok": False, "message": f"更新 {grp['name']} 失败，已保留原版本：{_describe_github_net_error(exc)}"}
        finally:
            with self._state_lock:
                self._updating_engine = False

    def check_upstream_update(self) -> dict:
        """查询上游仓库最新提交与发行版标签，对比本地版本。"""
        local = self.get_engine_info()
        repo = local["upstream_repo"]
        gh_headers = {"Accept": "application/vnd.github+json", "User-Agent": "checkin-hub"}
        try:
            with requests.Session() as sess:
                r_commit = sess.get(
                    f"https://api.github.com/repos/{repo}/commits/main",
                    headers=gh_headers,
                    timeout=15,
                )
                if r_commit.status_code != 200:
                    return {"ok": False, "message": _describe_github_http_error(r_commit), "local": local}
                commit_data = _safe_json_dict(r_commit)
                latest_sha = str(commit_data.get("sha") or "").strip()
                if not COMMIT_SHA_RE.match(latest_sha):
                    return {"ok": False, "message": "上游返回了无效的提交摘要，已拒绝解析", "local": local}
                commit_obj = commit_data.get("commit") if isinstance(commit_data.get("commit"), dict) else {}
                raw_msg = str(commit_obj.get("message") or "")
                latest_msg = (raw_msg.splitlines() or [""])[0]
                author_obj = commit_obj.get("author") if isinstance(commit_obj.get("author"), dict) else {}
                latest_date = str(author_obj.get("date") or "")

                latest_tag = ""
                r_rel = sess.get(
                    f"https://api.github.com/repos/{repo}/releases/latest",
                    headers=gh_headers,
                    timeout=15,
                )
                if r_rel.status_code == 200:
                    latest_tag = str(_safe_json_dict(r_rel).get("tag_name") or "")

                # 顺手读取上游脚本头部解析脚本版本号（走 raw 通道不耗接口小时配额，失败静默忽略）
                latest_script_ver = ""
                try:
                    r_raw = sess.get(
                        f"https://raw.githubusercontent.com/{repo}/{latest_sha}/workbuddy_daily.py",
                        headers={"Range": "bytes=0-4095", "User-Agent": "checkin-hub"},
                        timeout=8,
                    )
                    if r_raw.status_code in (200, 206):
                        raw_ctype = str(r_raw.headers.get("Content-Type") or "").lower()
                        if "text/html" not in raw_ctype:
                            m_sv = ENGINE_VERSION_RE.search(str(r_raw.text or "")[:2048])
                            if m_sv:
                                latest_script_ver = m_sv.group(1)
                except Exception:
                    latest_script_ver = ""

            has_update = bool(latest_sha and not latest_sha.startswith(local["commit_sha"] or "NONE"))
            return {
                "ok": True,
                "has_update": has_update,
                "local": local,
                "remote": {
                    "release_tag": latest_tag,
                    "script_version": latest_script_ver,
                    "commit_sha": latest_sha[:8],
                    "commit_message": latest_msg,
                    "commit_date": latest_date,
                },
            }
        except Exception as exc:
            return {"ok": False, "message": f"检查上游更新失败：{_describe_github_net_error(exc)}", "local": local}

    def update_upstream_engine(self) -> dict:
        """安全拉取上游最新国内版签到脚本，经语法与特征双重校验后原子替换（全程互斥且失败完整回滚）。"""
        with self._state_lock:
            if self._current_run_id is not None:
                return {"ok": False, "message": "当前有签到任务正在执行，请等待结束后再更新引擎"}
            if self._updating_engine:
                return {"ok": False, "message": "已有引擎更新正在进行中，请稍候"}
            self._updating_engine = True

        local = self.get_engine_info()
        repo = local["upstream_repo"]
        target_file = self.engine_dir / "workbuddy_daily.py"
        intl_target_file = self.engine_dir / "workbuddy_intl_daily.py"
        meta_file = self.engine_dir / "upstream_meta.json"
        backup_file = self.engine_dir / "workbuddy_daily.py.bak"
        intl_backup_file = self.engine_dir / "workbuddy_intl_daily.py.bak"
        gh_headers = {"Accept": "application/vnd.github+json", "User-Agent": "checkin-hub"}
        replaced_target = False
        replaced_intl = False
        had_original = target_file.exists()
        had_intl_original = intl_target_file.exists()

        try:
            self.engine_dir.mkdir(parents=True, exist_ok=True)
            intl_code_text = ""
            with requests.Session() as sess:
                r_meta = sess.get(
                    f"https://api.github.com/repos/{repo}/commits/main",
                    headers=gh_headers,
                    timeout=15,
                )
                if r_meta.status_code != 200:
                    return {"ok": False, "message": _describe_github_http_error(r_meta)}
                commit_sha = str(_safe_json_dict(r_meta).get("sha") or "").strip()
                if not COMMIT_SHA_RE.match(commit_sha):
                    return {"ok": False, "message": "上游提交指纹异常，已拒绝更新"}

                r_rel = sess.get(
                    f"https://api.github.com/repos/{repo}/releases/latest",
                    headers=gh_headers,
                    timeout=15,
                )
                release_tag = str(_safe_json_dict(r_rel).get("tag_name") or "") if r_rel.status_code == 200 else ""

                r_code = sess.get(
                    f"https://api.github.com/repos/{repo}/contents/workbuddy_daily.py?ref={commit_sha}",
                    headers={"Accept": "application/vnd.github.raw", "User-Agent": "checkin-hub"},
                    timeout=30,
                )
                if r_code.status_code != 200:
                    return {"ok": False, "message": _describe_github_http_error(r_code)}
                ctype = str(r_code.headers.get("Content-Type") or "").lower()
                if "text/html" in ctype:
                    return {"ok": False, "message": "上游返回了网页错误内容而非脚本源码，已拒绝替换"}
                code_text = r_code.text.replace("\r\n", "\n").replace("\r", "\n")

                # 同步拉取上游国际版脚本（若存在则一同做语法门禁与原子替换）
                try:
                    r_intl = sess.get(
                        f"https://api.github.com/repos/{repo}/contents/workbuddy_intl_daily.py?ref={commit_sha}",
                        headers={"Accept": "application/vnd.github.raw", "User-Agent": "checkin-hub"},
                        timeout=30,
                    )
                    if r_intl.status_code == 200 and "text/html" not in str(r_intl.headers.get("Content-Type") or "").lower():
                        cand_intl = r_intl.text.replace("\r\n", "\n").replace("\r", "\n")
                        if len(cand_intl) >= 5000 and "def main(" in cand_intl and "parse_accounts" in cand_intl:
                            intl_code_text = cand_intl
                except Exception:
                    intl_code_text = ""

            if len(code_text) < 20000 or "def auto_refresh" not in code_text or "def main(" not in code_text:
                return {"ok": False, "message": "拉取到的脚本内容异常或缺少关键入口，已拒绝替换"}

            fd, tmp_path = tempfile.mkstemp(prefix=".engine-upd-", suffix=".py", dir=str(self.engine_dir))
            pyc_fd, tmp_pyc = tempfile.mkstemp(prefix=".engine-pyc-", suffix=".pyc", dir=str(self.engine_dir))
            os.close(pyc_fd)
            intl_tmp_path = ""
            try:
                with os.fdopen(fd, "wb") as fp:
                    fp.write(code_text.encode("utf-8"))
                    fp.flush()
                    os.fsync(fp.fileno())
                # 语法编译门禁校验（字节码输出至临时文件，避免污染 engine/__pycache__）
                py_compile.compile(tmp_path, cfile=tmp_pyc, doraise=True)

                if intl_code_text:
                    i_fd, intl_tmp_path = tempfile.mkstemp(prefix=".engine-intl-upd-", suffix=".py", dir=str(self.engine_dir))
                    with os.fdopen(i_fd, "wb") as fp_i:
                        fp_i.write(intl_code_text.encode("utf-8"))
                        fp_i.flush()
                        os.fsync(fp_i.fileno())
                    py_compile.compile(intl_tmp_path, cfile=tmp_pyc, doraise=True)

                with self._state_lock:
                    if self._current_run_id is not None:
                        raise RuntimeError("检测到有新任务正在执行，已中止引擎替换")
                    if had_original and target_file.exists():
                        backup_file.write_bytes(target_file.read_bytes())
                    _replace_with_retry(tmp_path, str(target_file))
                    replaced_target = True
                    try:
                        os.chmod(str(target_file), 0o644)
                    except OSError:
                        pass
                    if intl_tmp_path:
                        if had_intl_original and intl_target_file.exists():
                            intl_backup_file.write_bytes(intl_target_file.read_bytes())
                        _replace_with_retry(intl_tmp_path, str(intl_target_file))
                        replaced_intl = True
                        try:
                            os.chmod(str(intl_target_file), 0o644)
                        except OSError:
                            pass
            except Exception:
                for p_clean in (tmp_path, intl_tmp_path):
                    try:
                        if p_clean and os.path.exists(p_clean):
                            os.unlink(p_clean)
                    except OSError:
                        pass
                raise
            finally:
                try:
                    if os.path.exists(tmp_pyc):
                        os.unlink(tmp_pyc)
                except OSError:
                    pass

            new_meta = {
                "upstream_repo": repo,
                "release_tag": release_tag,
                "commit_sha": commit_sha,
                "synced_at": now_str(),
            }
            _atomic_write_json(meta_file, new_meta, mode=0o644)
            updated_info = self.get_engine_info()
            return {
                "ok": True,
                "message": f"双引擎已同步至 {updated_info['script_version']}（{updated_info['commit_sha']}）",
                "engine": updated_info,
            }
        except Exception as exc:
            if replaced_target and had_original and backup_file.exists():
                try:
                    target_file.write_bytes(backup_file.read_bytes())
                except OSError:
                    pass
            elif replaced_target and not had_original and target_file.exists():
                try:
                    target_file.unlink()
                except OSError:
                    pass
            if replaced_intl and had_intl_original and intl_backup_file.exists():
                try:
                    intl_target_file.write_bytes(intl_backup_file.read_bytes())
                except OSError:
                    pass
            elif replaced_intl and not had_intl_original and intl_target_file.exists():
                try:
                    intl_target_file.unlink()
                except OSError:
                    pass
            return {"ok": False, "message": f"更新上游引擎失败，已保留原版本：{_describe_github_net_error(exc)}"}
        finally:
            with self._state_lock:
                self._updating_engine = False

    @staticmethod
    def _build_heartbeat_snapshot_locked(ctx: dict, now_mono: float) -> dict:
        """在持锁状态下计算单个活跃任务的真实存活心跳、已运行耗时与静默输出秒数。"""
        meta = ctx.get("meta") or {}
        started_mono = float(ctx.get("started_mono") or now_mono)
        last_output_mono = float(ctx.get("last_output_mono") or started_mono)
        proc = ctx.get("proc")
        worker = ctx.get("worker")
        if proc is not None:
            process_alive = proc.poll() is None
        elif worker is not None:
            process_alive = bool(worker.is_alive())
        else:
            process_alive = True
        return {
            "elapsed_sec": max(0, int(now_mono - started_mono)),
            "idle_sec": max(0, int(now_mono - last_output_mono)),
            "last_output_at": str(ctx.get("last_output_at") or meta.get("started_at") or ""),
            "process_alive": bool(process_alive),
            "stopping": bool(ctx.get("cancel_requested")),
            "line_count": int(ctx.get("live_base_offset") or 0) + len(ctx.get("live_lines") or []),
        }

    def get_active_state(self) -> dict:
        """返回当前全部活跃运行任务状态，顶层保留最近任务的兼容字段，并附带 active_count 与 runs 清单。"""
        with self._state_lock:
            if not self._active_runs:
                return {"running": False, "run_id": None, "active_count": 0, "runs": []}
            now_mono = time.monotonic()
            runs_list = []
            for rid in sorted(self._active_runs.keys(), reverse=True):
                ctx = self._active_runs[rid]
                meta = ctx.get("meta") or {}
                account_ids = list(ctx.get("account_ids") or [])
                hb = self._build_heartbeat_snapshot_locked(ctx, now_mono)
                runs_list.append(
                    {
                        "run_id": int(rid),
                        "edition": str(ctx.get("edition") or meta.get("edition") or "cn"),
                        "trigger_type": str(meta.get("trigger_type") or "manual"),
                        "mode": str(meta.get("mode") or "full"),
                        "target_masked": str(meta.get("target_masked") or ""),
                        "target_account": str(meta.get("target_account") or ""),
                        "only_unsuccessful": bool(meta.get("only_unsuccessful")),
                        "account_keys": account_ids,
                        "account_ids": account_ids,
                        "started_at": str(meta.get("started_at") or ""),
                        "total_accounts": int(meta.get("total_accounts") or 0),
                        "line_count": hb["line_count"],
                        "stopping": hb["stopping"],
                        "elapsed_sec": hb["elapsed_sec"],
                        "idle_sec": hb["idle_sec"],
                        "last_output_at": hb["last_output_at"],
                        "process_alive": hb["process_alive"],
                    }
                )
            latest = runs_list[0]
            return {
                "running": True,
                "run_id": latest["run_id"],
                "active_count": len(runs_list),
                "edition": latest["edition"],
                "trigger_type": latest["trigger_type"],
                "mode": latest["mode"],
                "target_masked": latest["target_masked"],
                "target_account": latest["target_account"],
                "only_unsuccessful": latest["only_unsuccessful"],
                "started_at": latest["started_at"],
                "total_accounts": latest["total_accounts"],
                "line_count": latest["line_count"],
                "stopping": latest["stopping"],
                "elapsed_sec": latest["elapsed_sec"],
                "idle_sec": latest["idle_sec"],
                "last_output_at": latest["last_output_at"],
                "process_alive": latest["process_alive"],
                "runs": runs_list,
            }

    def get_live_slice(self, run_id: int, offset: int = 0) -> dict:
        """获取指定任务的增量日志片段；若已结束则从数据库返回完整记录。"""
        offset = max(0, int(offset))
        rid = int(run_id)
        with self._state_lock:
            ctx = self._active_runs.get(rid)
            if ctx is not None:
                base_off = int(ctx.get("live_base_offset") or 0)
                live_lines = ctx.get("live_lines") or []
                rel = max(0, offset - base_off)
                chunk = list(live_lines[rel:])
                next_off = base_off + len(live_lines)
                hb = self._build_heartbeat_snapshot_locked(ctx, time.monotonic())
                meta_copy = dict(ctx.get("meta") or {})
                meta_copy.update(hb)
                return {
                    "running": True,
                    "run_id": rid,
                    "next_offset": next_off,
                    "lines": chunk,
                    "meta": meta_copy,
                    "heartbeat": hb,
                }
        detail = self.store.get_run_detail(rid)
        if not detail:
            return {"running": False, "not_found": True}
        all_lines = (detail.get("log_text") or "").splitlines()
        return {
            "running": False,
            "run_id": rid,
            "next_offset": len(all_lines),
            "lines": all_lines[offset:],
            "run": detail,
        }

    def start_run(
        self,
        trigger_type: str = "manual",
        mode: str = "full",
        target_account: str = "",
        edition: str = "cn",
        only_unsuccessful: bool = False,
    ) -> tuple:
        """异步启动一轮多平台签到任务（支持跨平台真并发、同平台不相交账号真并发与一键精准补签），返回 (是否成功启动, 结果字典, HTTP 状态码)。"""
        ed = str(edition or "cn").strip().lower()
        if not is_valid_platform(ed):
            return False, {"message": f"不支持的平台或版区：{edition}"}, 400

        valid_modes = get_platform_valid_modes(ed)
        if mode not in valid_modes:
            return False, {"message": f"不支持的运行模式：{mode}"}, 400

        generic_mode = is_generic_platform(ed)
        if ed == "intl":
            script_path = self.engine_dir / "workbuddy_intl_daily.py"
            if not script_path.exists():
                return False, {"message": "找不到国际版签到引擎文件 engine/workbuddy_intl_daily.py"}, 500
        elif ed == "cn":
            script_path = self.engine_dir / "workbuddy_daily.py"
            if not script_path.exists():
                return False, {"message": "找不到国内版签到引擎文件 engine/workbuddy_daily.py"}, 500
        else:
            grp = UPSTREAM_ENGINE_GROUPS[PLATFORM_REGISTRY[ed]["engine_group"]]
            primary_file = self.engine_dir / grp["subdir"] / grp["primary_file"]
            if not primary_file.exists():
                return False, {"message": f"找不到 {PLATFORM_REGISTRY[ed]['name']} 引擎脚本 {grp['subdir']}/{grp['primary_file']}"}, 500

        only_unsucc = bool(only_unsuccessful)

        with self._state_lock:
            if self._updating_engine:
                return False, {"message": "正在更新上游签到引擎，请稍后再启动任务"}, 409

            max_runs = self._get_max_concurrent_runs()
            if len(self._active_runs) >= max_runs:
                latest_id = max(self._active_runs.keys())
                return False, {
                    "message": f"当前并发任务数已达上限（{len(self._active_runs)}/{max_runs}），请等待任一任务结束或中止后再启动",
                    "active_run_id": latest_id,
                }, 409

            # 收集同一平台当前正在运行的全部账号键，防止同一账号一次性刷新令牌被并发双消费作废
            busy_keys_same_ed = set()
            key_to_busy_run_id = {}
            for ctx in self._active_runs.values():
                if ctx["edition"] != ed:
                    continue
                for acc_k in ctx["account_keys"]:
                    busy_keys_same_ed.add(acc_k)
                    key_to_busy_run_id[acc_k] = ctx["run_id"]

            if generic_mode:
                p_name = PLATFORM_REGISTRY[ed]["name"]
                ed_cn = p_name
                all_base_records = self.store.platforms.select_accounts_for_run(ed, target_account=target_account)
                if not all_base_records:
                    tip = f"指定的 {p_name} 账号不存在" if target_account else f"暂无已启用的 {p_name} 账号，请先扫码/授权或导入凭据添加"
                    return False, {"message": tip}, 400
                if only_unsucc:
                    unsucc_records = self.store.platforms.select_accounts_for_run(
                        ed, target_account=target_account, only_unsuccessful=True
                    )
                    if not unsucc_records:
                        return False, {
                            "message": f"{p_name} 全部启用账号今日均已签到成功（或仅剩凭据失效账号），无需补签"
                        }, 400
                    candidate_records = [(aid, ent) for aid, ent in unsucc_records if aid not in busy_keys_same_ed]
                    if not candidate_records:
                        conflict_rid = key_to_busy_run_id.get(unsucc_records[0][0], max(self._active_runs.keys()))
                        return False, {
                            "message": f"{p_name} 待补签账号已在任务 #{conflict_rid} 中运行，请等待完成或切换日志查看",
                            "active_run_id": conflict_rid,
                        }, 409
                    generic_records = candidate_records
                else:
                    candidate_keys = [aid for aid, _ in all_base_records]
                    overlap = [k for k in candidate_keys if k in busy_keys_same_ed]
                    if overlap:
                        conflict_rid = key_to_busy_run_id[overlap[0]]
                        msg = (
                            f"该账号已在任务 #{conflict_rid} 中运行（为防刷新令牌并发双消费作废已拦截），请等待完成或先中止"
                            if target_account
                            else f"当前已有同平台任务（编号 #{conflict_rid}）正在执行重叠账号（为防刷新令牌并发竞态已拦截），请等待完成或先中止"
                        )
                        return False, {"message": msg, "active_run_id": conflict_rid}, 409
                    generic_records = all_base_records
                selected_keys = [aid for aid, _ in generic_records]
                if target_account:
                    ent0 = generic_records[0][1]
                    target_masked = str(ent0.get("remark") or ent0.get("label") or target_account)
                elif only_unsucc:
                    target_masked = f"补签 {PLATFORM_REGISTRY[ed]['short_name']}（{len(selected_keys)} 个）"
                else:
                    target_masked = f"全部启用 {PLATFORM_REGISTRY[ed]['short_name']} 账号"
            elif ed == "intl":
                ed_cn = "国际版"
                generic_records = []
                all_base_keys = self.store.select_intl_accounts_for_run(target_uid=target_account)
                if not all_base_keys:
                    tip = "指定国际版账号不存在" if target_account else "暂无已启用的国际版账号，请先通过网页授权登录或导入凭据添加"
                    return False, {"message": tip}, 400
                if only_unsucc:
                    unsucc_keys = self.store.select_intl_accounts_for_run(
                        target_uid=target_account, only_unsuccessful=True
                    )
                    if not unsucc_keys:
                        return False, {
                            "message": "国际版全部启用账号今日均已签到成功（或仅剩凭据失效账号），无需补签"
                        }, 400
                    selected_keys = [k for k in unsucc_keys if k not in busy_keys_same_ed]
                    if not selected_keys:
                        conflict_rid = key_to_busy_run_id.get(unsucc_keys[0], max(self._active_runs.keys()))
                        return False, {
                            "message": f"国际版待补签账号已在任务 #{conflict_rid} 中运行，请等待完成或切换日志查看",
                            "active_run_id": conflict_rid,
                        }, 409
                else:
                    overlap = [k for k in all_base_keys if k in busy_keys_same_ed]
                    if overlap:
                        conflict_rid = key_to_busy_run_id[overlap[0]]
                        msg = (
                            f"该国际版账号已在任务 #{conflict_rid} 中运行（为防刷新令牌并发双消费作废已拦截），请等待完成或先中止"
                            if target_account
                            else f"当前已有国际版任务（编号 #{conflict_rid}）正在执行重叠账号（为防刷新令牌并发竞态已拦截），请等待完成或先中止"
                        )
                        return False, {"message": msg, "active_run_id": conflict_rid}, 409
                    selected_keys = all_base_keys
                if target_account:
                    target_masked = mask_intl_uid(target_account)
                elif only_unsucc:
                    target_masked = f"补签国际号（{len(selected_keys)} 个）"
                else:
                    target_masked = "全部启用国际号"
            else:
                ed_cn = "国内版"
                generic_records = []
                all_base_keys = self.store.select_cn_accounts_for_run(target_phone=target_account)
                if not all_base_keys:
                    tip = "指定账号不存在" if target_account else "暂无已启用的账号，请先在账号管理中短信登录添加账号"
                    return False, {"message": tip}, 400
                if only_unsucc:
                    unsucc_keys = self.store.select_cn_accounts_for_run(
                        target_phone=target_account, only_unsuccessful=True
                    )
                    if not unsucc_keys:
                        return False, {
                            "message": "国内版全部启用账号今日均已签到成功（或仅剩凭据失效账号），无需补签"
                        }, 400
                    selected_keys = [k for k in unsucc_keys if k not in busy_keys_same_ed]
                    if not selected_keys:
                        conflict_rid = key_to_busy_run_id.get(unsucc_keys[0], max(self._active_runs.keys()))
                        return False, {
                            "message": f"国内版待补签账号已在任务 #{conflict_rid} 中运行，请等待完成或切换日志查看",
                            "active_run_id": conflict_rid,
                        }, 409
                else:
                    overlap = [k for k in all_base_keys if k in busy_keys_same_ed]
                    if overlap:
                        conflict_rid = key_to_busy_run_id[overlap[0]]
                        msg = (
                            f"该账号已在任务 #{conflict_rid} 中运行（为防刷新令牌并发双消费作废已拦截），请等待完成或先中止"
                            if target_account
                            else f"当前已有任务（编号 #{conflict_rid}）正在执行重叠账号（为防刷新令牌并发竞态已拦截），请等待完成或先中止"
                        )
                        return False, {"message": msg, "active_run_id": conflict_rid}, 409
                    selected_keys = all_base_keys
                if target_account:
                    target_masked = mask_phone(target_account)
                elif only_unsucc:
                    target_masked = f"补签国内号（{len(selected_keys)} 个）"
                else:
                    target_masked = "全部启用账号"

            initial_summary = (
                {"only_unsuccessful": True, "target_label": target_masked}
                if (only_unsucc and not target_account)
                else None
            )
            run_id = self.store.create_run(
                trigger_type=trigger_type,
                mode=mode,
                target_account=target_account,
                total_accounts=len(selected_keys),
                edition=ed,
                initial_summary=initial_summary,
            )

            # 为国内版与国际版分配单次运行独占隔离目录，彻底消除同平台并发文件踩踏
            run_state_dir = None
            intl_env_tokens = ""
            try:
                if ed == "intl":
                    run_state_dir = self.store.intl_state_dir / f".run-{run_id}"
                    selected_keys, intl_env_tokens = self.store.prepare_intl_engine_state(
                        target_uid=target_account,
                        only_unsuccessful=only_unsucc,
                        state_dir=run_state_dir,
                        exclude_keys=busy_keys_same_ed if only_unsucc else None,
                    )
                elif ed == "cn":
                    run_state_dir = self.store.state_dir / f".run-{run_id}"
                    selected_keys = self.store.prepare_engine_state(
                        target_phone=target_account,
                        only_unsuccessful=only_unsucc,
                        state_dir=run_state_dir,
                        exclude_keys=busy_keys_same_ed if only_unsucc else None,
                    )
            except Exception as exc:
                _rmtree_with_retry(run_state_dir)
                self.store.finish_run(
                    run_id=run_id,
                    status="failed",
                    duration_sec=0.0,
                    exit_code=-1,
                    ok_accounts=0,
                    fail_accounts=len(selected_keys),
                    summary_dict={"edition": ed, "mode": mode, "status": "failed", "accounts": []},
                    log_text=f"[{now_str()}] [面板异常] 准备并发隔离运行目录失败：{exc}",
                )
                return False, {"message": "准备任务隔离运行目录失败"}, 500

            started_at = now_str()
            mode_tip = f"{mode}（仅补签未成功）" if only_unsucc else mode
            init_line = (
                f"[{started_at}] 启动{ed_cn}任务 #{run_id} | 触发来源：{trigger_type} | 模式：{mode_tip} | 目标账号数：{len(selected_keys)}"
            )
            meta = {
                "edition": ed,
                "trigger_type": trigger_type,
                "mode": mode,
                "target_account": target_account,
                "target_masked": target_masked,
                "started_at": started_at,
                "total_accounts": len(selected_keys),
                "only_unsuccessful": only_unsucc,
            }
            ctx = self._make_run_ctx(
                run_id=run_id,
                edition=ed,
                meta=meta,
                account_keys=selected_keys,
                run_state_dir=run_state_dir,
                live_lines=[init_line],
                live_base_offset=0,
            )
            self._active_runs[run_id] = ctx

            worker = threading.Thread(
                target=self._execute_worker,
                args=(run_id, mode, selected_keys, ed, intl_env_tokens, generic_records),
                daemon=True,
                name=f"wb-run-{run_id}",
            )
            ctx["worker"] = worker
            try:
                worker.start()
            except Exception as exc:
                self._active_runs.pop(run_id, None)
                _rmtree_with_retry(run_state_dir)
                self.store.finish_run(
                    run_id=run_id,
                    status="failed",
                    duration_sec=0.0,
                    exit_code=-1,
                    ok_accounts=0,
                    fail_accounts=len(selected_keys),
                    summary_dict={"edition": ed, "mode": mode, "status": "failed", "accounts": []},
                    log_text=f"[{now_str()}] [面板异常] 启动后台执行线程失败：{exc}",
                )
                return False, {"message": "启动任务执行线程失败"}, 500
        return True, {
            "run_id": run_id,
            "edition": ed,
            "total_accounts": len(selected_keys),
            "only_unsuccessful": only_unsucc,
            "message": f"{ed_cn}任务 #{run_id} 已启动",
        }, 202

    def stop_current_run(self, run_id: int = None, stop_all: bool = False) -> tuple:
        """优雅中止指定运行中任务或全部运行中任务，超时未退则自动强杀防卡死（重复调用幂等）。"""
        to_terminate = []
        stopped_ids = []
        all_already_stopping = True

        with self._state_lock:
            if not self._active_runs:
                return False, {"message": "当前没有运行中的任务"}, 404

            if run_id is not None and not stop_all:
                rid = int(run_id)
                ctx = self._active_runs.get(rid)
                if ctx is None:
                    return False, {"message": f"任务 #{rid} 当前未在运行中"}, 404
                targets = [ctx]
            else:
                targets = [self._active_runs[k] for k in sorted(self._active_runs.keys())]

            for ctx in targets:
                rid = ctx["run_id"]
                stopped_ids.append(rid)
                already_stopping = bool(ctx["cancel_requested"])
                if not already_stopping:
                    all_already_stopping = False
                    ctx["cancel_requested"] = True
                    self._append_live_line_locked(
                        f"[{now_str()}] [面板提示] 收到人工中止指令，正在停止子进程...",
                        run_id=rid,
                    )
                proc = ctx["proc"]
                if proc is not None and proc.poll() is None:
                    if ctx["cancel_kill_timer"] is None:
                        self._schedule_force_kill_locked(rid, proc, delay=3.0)
                    to_terminate.append(proc)

        for proc in to_terminate:
            if proc.poll() is None:
                _terminate_process_tree(proc, force=False)

        if len(stopped_ids) == 1:
            rid = stopped_ids[0]
            msg = (
                f"已向任务 #{rid} 发送中止信号，正在等待进程退出"
                if all_already_stopping
                else f"已向任务 #{rid} 发送中止信号"
            )
        else:
            msg = (
                f"已向全部 {len(stopped_ids)} 个运行中任务发送中止信号，正在等待进程退出"
                if all_already_stopping
                else f"已向全部 {len(stopped_ids)} 个运行中任务发送中止信号"
            )
        return True, {"run_id": stopped_ids[-1], "stopped_run_ids": stopped_ids, "message": msg}, 200

    def wait_pending_notifications(self, timeout: float = 5.0) -> None:
        """等待正在异步派发的后台战报通知守护线程完成（不影响并发运行槽位）。"""
        deadline = time.monotonic() + max(0.1, float(timeout))
        while True:
            with self._state_lock:
                pending = [th for th in self._notify_threads if th.is_alive()]
            if not pending:
                return
            rem = deadline - time.monotonic()
            if rem <= 0:
                return
            pending[0].join(timeout=min(0.5, rem))

    def shutdown(self, timeout: float = 5.0) -> None:
        """服务关闭时并发终止全部活跃引擎子进程并等待所有工作线程收尾，杜绝孤儿进程。"""
        procs = []
        workers = []
        with self._state_lock:
            for ctx in self._active_runs.values():
                ctx["cancel_requested"] = True
                if ctx["proc"] is not None:
                    procs.append(ctx["proc"])
                if ctx["worker"] is not None:
                    workers.append(ctx["worker"])
            self._cancel_force_kill_timer_locked()

        for proc in procs:
            if proc.poll() is None:
                _terminate_process_tree(proc, force=False)

        deadline = time.monotonic() + max(0.5, float(timeout))
        while any(p.poll() is None for p in procs) and time.monotonic() < deadline:
            time.sleep(0.1)
        for proc in procs:
            if proc.poll() is None:
                _terminate_process_tree(proc, force=True)

        worker_deadline = time.monotonic() + max(1.0, float(timeout))
        for worker in workers:
            if worker.is_alive():
                rem = max(0.1, worker_deadline - time.monotonic())
                worker.join(timeout=rem)
        self.wait_pending_notifications(timeout=min(3.0, max(0.5, float(timeout))))

    def _build_subprocess_cmd_and_env(self, mode: str, state_dir: Path = None) -> tuple:
        cfg = self.store.load_config()
        opts = cfg.get("task_options") or {}
        notify = cfg.get("notify") or {}

        cn_proxy_val = str(opts.get("cn_proxy") or "").strip()
        if cn_proxy_val:
            cn_bootstrap = Path(__file__).resolve().parent / "cn_bootstrap.py"
            cmd = [sys.executable, "-u", str(cn_bootstrap)]
        else:
            cmd = [sys.executable, "-u", str(self.engine_dir / "workbuddy_daily.py")]
        if mode == "query":
            cmd.append("--query")
        elif mode == "refresh":
            cmd.append("--refresh")
        elif mode == "sign_retry":
            cmd.append("--sign-retry-only")
        else:
            if opts.get("no_desktop"):
                cmd.append("--no-desktop")
            if opts.get("activity_force_chat"):
                cmd.append("--activity-force-chat")
            gap_val = float(opts.get("action_gap", 1.5))
            if gap_val >= 1.0:
                cmd.extend(["--gap", str(gap_val)])

        env = os.environ.copy()
        # 彻底清除外部可能遗留的旧环境变量令牌、任务别名与外置状态路径，保证面板状态目录为唯一真相源
        for bad_key in (
            "WORKBUDDY_REFRESH_TOKEN",
            "WORKBUDDY_ACCESS_TOKEN",
            "WORKBUDDY_ONLY_TASKS",
            "WORKBUDDY_ACTIVITY_STATE",
            "WORKBUDDY_BENEFIT_STATE",
            "WORKBUDDY_SIGN_RETRY",
        ):
            env.pop(bad_key, None)

        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["TZ"] = "Asia/Shanghai"
        effective_state_dir = Path(state_dir).resolve() if state_dir is not None else self.store.state_dir
        env["WORKBUDDY_STATE_DIR"] = str(effective_state_dir)
        # 显式解除上游 v3.67 默认 480 秒时间预算截断，交由面板 run_timeout_minutes 统一管控，防尾部账号被跳过
        env["WORKBUDDY_TIME_BUDGET"] = "0"
        if cn_proxy_val:
            env["WBPANEL_CN_SCRIPT"] = str(self.engine_dir / "workbuddy_daily.py")
            env["WBPANEL_CN_PROXY"] = cn_proxy_val
        else:
            env.pop("WBPANEL_CN_SCRIPT", None)
            env.pop("WBPANEL_CN_PROXY", None)

        if opts.get("tasks"):
            env["WORKBUDDY_TASKS"] = str(opts["tasks"])
        else:
            env.pop("WORKBUDDY_TASKS", None)

        skip_parts = [p.strip() for p in str(opts.get("skip_tasks") or "").split(",") if p.strip()]
        if opts.get("skip_campaign") and not any(p.lower() == "campaign" for p in skip_parts):
            skip_parts.append("campaign")
        if skip_parts:
            env["WORKBUDDY_SKIP_TASKS"] = ",".join(skip_parts)
        else:
            env.pop("WORKBUDDY_SKIP_TASKS", None)

        if opts.get("skip_campaign_app"):
            env["WORKBUDDY_SKIP_CAMPAIGN_APP"] = "1"
        else:
            env.pop("WORKBUDDY_SKIP_CAMPAIGN_APP", None)

        env["WORKBUDDY_MP_GAP"] = str(int(opts.get("mp_gap", 45)))
        makeup_max = int(opts.get("makeup_max_per_run", 0))
        if makeup_max > 0:
            env["WORKBUDDY_MAKEUP_MAX_PER_RUN"] = str(makeup_max)
        else:
            env.pop("WORKBUDDY_MAKEUP_MAX_PER_RUN", None)
        env["WORKBUDDY_ACTIVITY_CHAT_FALLBACK"] = "1" if opts.get("activity_chat_fallback", True) else "0"
        env["WORKBUDDY_ACTIVITY_FORCE_CHAT"] = "1" if opts.get("activity_force_chat", False) else "0"

        # 通知策略与密钥透传（仅全流程与补签按策略推送，只读查询和手动刷新默认静默）
        if mode in ("query", "refresh"):
            env["WORKBUDDY_NOTIFY"] = "off"
        else:
            env["WORKBUDDY_NOTIFY"] = str(notify.get("policy") or "fail")

        env_map = {
            "PUSHPLUS_TOKEN": notify.get("pushplus_token", ""),
            "BARK_URL": notify.get("bark_url", ""),
            "WXPUSHER_APP_TOKEN": notify.get("wxpusher_app_token", ""),
            "WXPUSHER_UID": notify.get("wxpusher_uid", ""),
            "SERVERCHAN_SENDKEY": notify.get("serverchan_sendkey", ""),
            "WECOM_WEBHOOK": notify.get("wecom_webhook", ""),
            "DINGTALK_WEBHOOK": notify.get("dingtalk_webhook", ""),
            "DINGTALK_SECRET": notify.get("dingtalk_secret", ""),
        }
        extra_secrets = []
        if cn_proxy_val and len(cn_proxy_val) >= 8:
            extra_secrets.append(cn_proxy_val)
        for env_key, val in env_map.items():
            clean_val = str(val or "").strip()
            if clean_val:
                env[env_key] = clean_val
                if len(clean_val) >= 8:
                    extra_secrets.append(clean_val)
            else:
                env.pop(env_key, None)

        # 电报通知由面板侧直接发送（不注入引擎子进程环境），但非空密钥与代理须纳入日志脱敏清单
        for tg_field in ("telegram_bot_token", "telegram_proxy"):
            tg_secret = str(notify.get(tg_field) or "").strip()
            if tg_secret and len(tg_secret) >= 8:
                extra_secrets.append(tg_secret)

        timeout_sec = max(300, int(opts.get("run_timeout_minutes", 45)) * 60)
        return cmd, env, timeout_sec, extra_secrets

    def _build_intl_subprocess_cmd_and_env(self, mode: str, intl_env_tokens: str, state_dir: Path = None) -> tuple:
        """构造国际版隔离启动命令、环境变量与敏感脱敏清单。"""
        cfg = self.store.load_config()
        intl_opts = cfg.get("intl_options") or {}
        notify = cfg.get("notify") or {}

        bootstrap_path = Path(__file__).resolve().parent / "intl_bootstrap.py"
        cmd = [sys.executable, "-u", str(bootstrap_path), "--panel-mode", mode]
        if mode == "full":
            if intl_opts.get("no_keepalive"):
                cmd.append("--no-keepalive")
            if intl_opts.get("no_tasks"):
                cmd.append("--no-tasks")

        env = os.environ.copy()
        for bad_key in (
            "WORKBUDDY_REFRESH_TOKEN",
            "WORKBUDDY_ACCESS_TOKEN",
            "WORKBUDDY_TOKEN",
            "QYWX_TOKEN",
            "WECHAT_WEBHOOK",
            "PLUSPLUS_TOKEN",
            "PUSHPLUS_TOKEN",
        ):
            env.pop(bad_key, None)

        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["TZ"] = "Asia/Shanghai"
        env["NO_NOTIFY"] = "1"
        env["WBPANEL_INTL_SCRIPT"] = str(self.engine_dir / "workbuddy_intl_daily.py")
        effective_intl_dir = Path(state_dir).resolve() if state_dir is not None else self.store.intl_state_dir
        env["WBPANEL_INTL_STATE_DIR"] = str(effective_intl_dir)
        env["WORKBUDDY_INTL_TOKENS"] = str(intl_env_tokens or "")

        models_val = str(intl_opts.get("models") or "").strip()
        if models_val:
            env["WORKBUDDY_INTL_MODELS"] = models_val
        else:
            env.pop("WORKBUDDY_INTL_MODELS", None)

        extra_secrets = []
        proxy_val = str(intl_opts.get("proxy") or "").strip()
        if proxy_val:
            env["WBPANEL_INTL_PROXY"] = proxy_val
            if len(proxy_val) >= 8:
                extra_secrets.append(proxy_val)
        else:
            env.pop("WBPANEL_INTL_PROXY", None)

        # 将参与运行的国际版令牌与面板通知密钥全部纳入日志脱敏清单
        for ln in str(intl_env_tokens or "").splitlines():
            parts = ln.split("|")
            for p_idx in (1, 3):
                if len(parts) > p_idx and len(parts[p_idx].strip()) >= 12:
                    extra_secrets.append(parts[p_idx].strip())
        for k, v in notify.items():
            if k != "policy" and len(str(v or "").strip()) >= 8:
                extra_secrets.append(str(v).strip())

        timeout_sec = max(300, int(intl_opts.get("run_timeout_minutes", 30)) * 60)
        return cmd, env, timeout_sec, extra_secrets

    def _build_generic_platform_cmd_and_env(
        self,
        run_id: int,
        platform_id: str,
        mode: str,
        generic_records: list,
    ) -> tuple:
        """构造 6 大新平台受控子进程命令、受限 0600 任务文件、环境变量与敏感脱敏清单。"""
        cfg = self.store.load_config()
        notify = cfg.get("notify") or {}
        opts = self.store.platforms.load_options(platform_id)
        state_dir = self.store.platforms.state_dir(platform_id)

        job_payload = {
            "platform": platform_id,
            "mode": mode,
            "isolated_run": True,
            "options": opts,
            "accounts": [
                {
                    "account_id": aid,
                    "display_name": str(ent.get("remark") or ent.get("label") or aid),
                    "site": str(ent.get("site") or ""),
                    "credentials": ent.get("credentials") or {},
                }
                for aid, ent in generic_records
            ],
        }

        job_file = state_dir / f".job-{run_id}-{int(time.time() * 1000)}.json"
        sync_file = state_dir / f".sync-{run_id}-{int(time.time() * 1000)}.json"
        _atomic_write_json(job_file, job_payload, mode=0o600)

        bootstrap_path = Path(__file__).resolve().parent / "platform_bootstrap.py"
        cmd = [sys.executable, "-u", str(bootstrap_path), "--platform", platform_id, "--mode", mode]

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        env["PYTHONUTF8"] = "1"
        env["PYTHONIOENCODING"] = "utf-8"
        env["TZ"] = "Asia/Shanghai"
        env["WBPANEL_PLATFORM_JOB_FILE"] = str(job_file)
        env["WBPANEL_PLATFORM_SYNC_FILE"] = str(sync_file)
        env["WBPANEL_ENGINE_DIR"] = str(self.engine_dir)
        env["WBPANEL_PLATFORM_STATE_DIR"] = str(state_dir)

        extra_secrets = []
        for _aid, ent in generic_records:
            for cv in (ent.get("credentials") or {}).values():
                if isinstance(cv, str) and len(cv.strip()) >= 12:
                    extra_secrets.append(cv.strip())
        for ok_k in ("proxy", "machine_token", "machine_code", "device_key_pem"):
            val = str(opts.get(ok_k) or "").strip()
            if len(val) >= 8:
                extra_secrets.append(val)
        for k, v in notify.items():
            if k != "policy" and len(str(v or "").strip()) >= 8:
                extra_secrets.append(str(v).strip())

        timeout_sec = max(180, int(opts.get("run_timeout_minutes", 15)) * 60)
        return cmd, env, timeout_sec, extra_secrets, state_dir, job_file, sync_file

    def _dispatch_run_notification_async(
        self,
        run_id: int,
        mode: str,
        edition: str,
        parsed: dict,
        duration: float,
        extra_secrets: list,
        extra_phones: list,
    ) -> None:
        """在释放任务活跃槽位后的后台守护线程中异步派发战报通知，并将脱敏回执追加落库。"""
        is_intl = edition == "intl"
        is_generic = is_generic_platform(edition)
        try:
            latest_notify = self.store.load_config().get("notify") or {}
            policy = str(latest_notify.get("policy") or "fail").strip().lower()
            if not should_trigger_run_telegram(mode, policy, parsed.get("overall_status", "failed")):
                return
            rpt_title, rpt_body = build_run_telegram_report(mode, parsed, duration, edition=edition)
            if is_intl or is_generic:
                has_any_ch = any(
                    str(latest_notify.get(k) or "").strip()
                    for k in latest_notify
                    if k != "policy"
                )
                if not has_any_ch:
                    return
                send_res = send_panel_notification(latest_notify, rpt_title, rpt_body)
                ch_details = send_res.get("results") or []
                ok_chs = [x["channel"] for x in ch_details if x.get("ok")]
                fail_chs = [f"{x['channel']}({x.get('message', '')})" for x in ch_details if not x.get("ok")]
                summary_bits = []
                if ok_chs:
                    summary_bits.append("已送达：" + "、".join(ok_chs))
                if fail_chs:
                    summary_bits.append("未送达：" + "、".join(fail_chs))
                safe_rcpt = sanitize_log_line(
                    "；".join(summary_bits) or str(send_res.get("message") or ""),
                    extra_secrets=extra_secrets,
                    extra_phones=extra_phones,
                )
                tag_label = "[面板通知]" if send_res.get("ok") else "[面板告警]"
                plat_title = PLATFORM_REGISTRY.get(edition, {}).get("name", edition)
                notice_line = f"[{now_str()}] {tag_label} {plat_title}多渠道战报推送：{safe_rcpt}"
                self.store.append_run_log(run_id, notice_line)
            else:
                tg_tok = str(latest_notify.get("telegram_bot_token") or "").strip()
                tg_chat = str(latest_notify.get("telegram_chat_id") or "").strip()
                if not tg_tok and not tg_chat:
                    return
                tg_res = send_telegram_message(latest_notify, rpt_title, rpt_body)
                tg_secrets = [
                    s
                    for s in (tg_tok, str(latest_notify.get("telegram_proxy") or "").strip())
                    if s and len(s) >= 8
                ]
                safe_receipt = sanitize_log_line(
                    str(tg_res.get("message") or ""),
                    extra_secrets=list(extra_secrets) + tg_secrets,
                    extra_phones=extra_phones,
                )
                if tg_res.get("ok"):
                    notice_line = f"[{now_str()}] [面板通知] Telegram 机器人推送已送达（{safe_receipt}）"
                else:
                    notice_line = f"[{now_str()}] [面板告警] Telegram 机器人推送未送达：{safe_receipt}"
                self.store.append_run_log(run_id, notice_line)
        except Exception as exc:
            safe_tg_err = sanitize_log_line(str(exc), extra_secrets=extra_secrets, extra_phones=extra_phones)
            err_line = f"[{now_str()}] [面板告警] 战报推送执行异常：{safe_tg_err}"
            try:
                self.store.append_run_log(run_id, err_line)
            except Exception:
                pass
        finally:
            cur_th = threading.current_thread()
            with self._state_lock:
                self._notify_threads.discard(cur_th)

    def _execute_worker(
        self,
        run_id: int,
        mode: str,
        selected_keys: list,
        edition: str = "cn",
        intl_env_tokens: str = "",
        generic_records: list = None,
    ) -> None:
        t0 = time.monotonic()
        exit_code = -1
        timed_out = False
        extra_secrets = []
        extra_phones = [
            str(k).strip()
            for k in (selected_keys or [])
            if CN_MOBILE_11_RE.match(str(k or "").strip())
        ]
        is_intl = edition == "intl"
        is_generic = is_generic_platform(edition)
        cleanup_files = []
        sync_file_path = None
        full_log_path = None
        full_log_fp = None
        full_log_bytes = 0
        full_log_capped = False
        full_log_lock = threading.Lock()
        notify_dispatch_args = None

        with self._state_lock:
            run_ctx = self._active_runs.get(run_id)
            run_state_dir = run_ctx.get("run_state_dir") if run_ctx is not None else None

        def _record_full_log_line(safe_line: str) -> None:
            nonlocal full_log_bytes, full_log_capped
            if full_log_fp is None:
                return
            with full_log_lock:
                if full_log_capped:
                    return
                raw_chunk = (safe_line + "\n").encode("utf-8", errors="replace")
                if full_log_bytes + len(raw_chunk) > MAX_FULL_LOG_BYTES:
                    cap_note = "...[完整日志已达 16 MB 磁盘安全封顶，后续输出仅保留于内存环形缓冲]...\n".encode("utf-8")
                    try:
                        full_log_fp.write(cap_note)
                        full_log_fp.flush()
                    except OSError:
                        pass
                    full_log_capped = True
                    return
                try:
                    full_log_fp.write(raw_chunk)
                    full_log_fp.flush()
                    full_log_bytes += len(raw_chunk)
                except OSError:
                    pass

        try:
            # 创建受控临时完整日志文件（0600 权限，受 16 MB 封顶保护，finally 必清理）
            try:
                log_fd, tmp_log_name = tempfile.mkstemp(
                    prefix=f".runlog-{run_id}-",
                    suffix=".log",
                    dir=str(self.store.data_dir),
                )
                try:
                    os.fchmod(log_fd, 0o600)
                except (AttributeError, OSError):
                    pass
                full_log_path = Path(tmp_log_name)
                cleanup_files.append(full_log_path)
                full_log_fp = os.fdopen(log_fd, "wb")
                with self._state_lock:
                    ctx_init = self._active_runs.get(run_id)
                    init_lines = list(ctx_init["live_lines"]) if ctx_init is not None else []
                for init_ln in init_lines:
                    _record_full_log_line(init_ln)
            except OSError:
                full_log_path = None
                full_log_fp = None

            try:
                if is_generic:
                    (
                        cmd,
                        env,
                        timeout_sec,
                        extra_secrets,
                        p_state_dir,
                        job_file_path,
                        sync_file_path,
                    ) = self._build_generic_platform_cmd_and_env(
                        run_id, edition, mode, generic_records or []
                    )
                    cleanup_files.extend([job_file_path, sync_file_path])
                    run_cwd = str(p_state_dir)
                elif is_intl:
                    cmd, env, timeout_sec, extra_secrets = self._build_intl_subprocess_cmd_and_env(
                        mode, intl_env_tokens, state_dir=run_state_dir
                    )
                    run_cwd = str(run_state_dir or self.store.intl_state_dir)
                else:
                    cmd, env, timeout_sec, extra_secrets = self._build_subprocess_cmd_and_env(
                        mode, state_dir=run_state_dir
                    )
                    run_cwd = str(run_state_dir or self.store.state_dir)
                with self._state_lock:
                    ctx_cur = self._active_runs.get(run_id)
                    if ctx_cur is not None and ctx_cur["cancel_requested"]:
                        abort_line = f"[{now_str()}] [面板提示] 任务在子进程启动前已中止"
                        self._append_live_line_locked(abort_line, run_id=run_id)
                        _record_full_log_line(abort_line)
                        cmd = None

                if cmd is not None:
                    popen_kwargs = {
                        "cwd": run_cwd,
                        "env": env,
                        "stdout": subprocess.PIPE,
                        "stderr": subprocess.STDOUT,
                        "bufsize": 0,
                    }
                    if os.name == "nt":
                        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
                    else:
                        popen_kwargs["start_new_session"] = True
                    proc = subprocess.Popen(cmd, **popen_kwargs)
                    cancel_now = False
                    with self._state_lock:
                        ctx_cur = self._active_runs.get(run_id)
                        if ctx_cur is not None:
                            ctx_cur["proc"] = proc
                            cancel_now = bool(ctx_cur["cancel_requested"])
                            if cancel_now:
                                self._schedule_force_kill_locked(run_id, proc, delay=3.0)
                    if cancel_now:
                        _terminate_process_tree(proc, force=False)

                    def _watch_timeout():
                        nonlocal timed_out
                        if proc.poll() is None:
                            timed_out = True
                            timeout_line = f"[{now_str()}] [面板提示] 任务执行超过超时上限（{timeout_sec // 60} 分钟），正在强制终止..."
                            with self._state_lock:
                                self._append_live_line_locked(timeout_line, run_id=run_id)
                            _record_full_log_line(timeout_line)
                            _terminate_process_tree(proc, force=False)
                            time.sleep(3)
                            if proc.poll() is None:
                                _terminate_process_tree(proc, force=True)

                    timer = threading.Timer(timeout_sec, _watch_timeout)
                    timer.daemon = True
                    timer.start()

                    try:
                        assert proc.stdout is not None
                        for raw_bytes in iter(proc.stdout.readline, b""):
                            text_line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                            safe_line = sanitize_log_line(
                                text_line,
                                extra_secrets=extra_secrets,
                                extra_phones=extra_phones,
                            )
                            with self._state_lock:
                                self._append_live_line_locked(safe_line, run_id=run_id)
                            _record_full_log_line(safe_line)
                    finally:
                        timer.cancel()
                        if proc.stdout is not None:
                            try:
                                proc.stdout.close()
                            except OSError:
                                pass
                        try:
                            proc.wait(timeout=10)
                        except subprocess.TimeoutExpired:
                            _terminate_process_tree(proc, force=True)
                            try:
                                proc.wait(timeout=5)
                            except subprocess.TimeoutExpired:
                                pass
                        exit_code = int(proc.returncode if proc.returncode is not None else -1)
            except Exception as exc:
                safe_err = sanitize_log_line(
                    f"启动签到引擎失败：{exc}",
                    extra_secrets=extra_secrets,
                    extra_phones=extra_phones,
                )
                err_line = f"[{now_str()}] [面板异常] {safe_err}"
                with self._state_lock:
                    self._append_live_line_locked(err_line, run_id=run_id)
                _record_full_log_line(err_line)
                exit_code = -1

            duration = time.monotonic() - t0
            if full_log_fp is not None:
                with full_log_lock:
                    try:
                        full_log_fp.flush()
                        full_log_fp.close()
                    except OSError:
                        pass
                full_log_fp = None

            with self._state_lock:
                ctx_end = self._active_runs.get(run_id)
                cancelled = bool((ctx_end["cancel_requested"] if ctx_end is not None else False) or timed_out)
                live_fallback = "\n".join(ctx_end["live_lines"]) if ctx_end is not None else ""

            full_log = live_fallback
            if full_log_path is not None and full_log_path.is_file():
                try:
                    full_log = full_log_path.read_text(encoding="utf-8", errors="replace").rstrip("\n")
                except OSError:
                    full_log = live_fallback

            try:
                if is_generic:
                    parsed = parse_platform_run_output(
                        platform_id=edition,
                        log_text=full_log,
                        selected_records=generic_records or [],
                        mode=mode,
                        exit_code=exit_code,
                        cancelled=cancelled,
                        timed_out=timed_out,
                    )
                elif is_intl:
                    parsed = parse_intl_run_output(
                        log_text=full_log,
                        selected_keys=selected_keys,
                        mode=mode,
                        exit_code=exit_code,
                        cancelled=cancelled,
                        timed_out=timed_out,
                    )
                else:
                    parsed = parse_run_output(
                        log_text=full_log,
                        selected_keys=selected_keys,
                        mode=mode,
                        exit_code=exit_code,
                        cancelled=cancelled,
                        timed_out=timed_out,
                    )
            except Exception as exc:
                full_log += f"\n[{now_str()}] [面板告警] 解析任务结果异常：{exc}"
                parsed = {
                    "overall_status": "cancelled" if cancelled else "failed",
                    "ok_accounts": 0,
                    "fail_accounts": len(selected_keys),
                    "account_results": {},
                    "summary_public": {"edition": edition, "mode": mode, "status": "failed", "accounts": []},
                }

            # 无论成功还是失败，只要引擎中途轮换了任何账号的令牌，都立刻原子回写对应保险库并合并隔离辅助状态
            try:
                if is_generic:
                    synced_creds = {}
                    if sync_file_path is not None and sync_file_path.exists():
                        try:
                            synced_creds = json.loads(sync_file_path.read_text(encoding="utf-8"))
                        except Exception:
                            synced_creds = {}
                    self.store.platforms.sync_back_after_run(
                        edition,
                        parsed["account_results"],
                        synced_creds,
                        mode=mode,
                        run_id=run_id,
                    )
                elif is_intl:
                    self.store.sync_back_from_intl_engine_state(
                        selected_keys,
                        parsed["account_results"],
                        mode=mode,
                        run_id=run_id,
                        state_dir=run_state_dir,
                    )
                else:
                    self.store.sync_back_from_engine_state(
                        selected_keys,
                        parsed["account_results"],
                        mode=mode,
                        run_id=run_id,
                        state_dir=run_state_dir,
                    )
            except Exception as exc:
                full_log += f"\n[{now_str()}] [面板告警] 回写令牌保险库异常：{exc}"

            # 解析并回写保险库后立刻落库，不等慢速推送通道，确保前端与调度器即时可见终态
            summary_to_save = dict(parsed["summary_public"] or {})
            with self._state_lock:
                ctx_meta_for_save = dict((self._active_runs.get(run_id) or {}).get("meta") or {})
            if ctx_meta_for_save.get("only_unsuccessful") and not ctx_meta_for_save.get("target_account"):
                summary_to_save["only_unsuccessful"] = True
                if ctx_meta_for_save.get("target_masked"):
                    summary_to_save["target_label"] = str(ctx_meta_for_save["target_masked"])
            try:
                self.store.finish_run(
                    run_id=run_id,
                    status=parsed["overall_status"],
                    duration_sec=duration,
                    exit_code=exit_code,
                    ok_accounts=parsed["ok_accounts"],
                    fail_accounts=parsed["fail_accounts"],
                    summary_dict=summary_to_save,
                    log_text=full_log,
                )
            except Exception:
                pass

            if mode not in ("query", "refresh"):
                notify_dispatch_args = (
                    run_id,
                    mode,
                    edition,
                    parsed,
                    duration,
                    list(extra_secrets),
                    list(extra_phones),
                )
        finally:
            if full_log_fp is not None:
                try:
                    full_log_fp.close()
                except OSError:
                    pass
            for tmp_f in cleanup_files:
                try:
                    if tmp_f is not None and tmp_f.exists():
                        tmp_f.unlink()
                except OSError:
                    pass
            if run_state_dir is not None and run_state_dir not in (self.store.state_dir, self.store.intl_state_dir):
                _rmtree_with_retry(run_state_dir)
            # 无论中间出现何种异常，必须取消本任务的兜底定时器并立即释放本任务并发槽位，绝不影响其他并行任务
            with self._state_lock:
                self._cancel_force_kill_timer_locked(run_id)
                popped_ctx = self._active_runs.pop(run_id, None)
                if popped_ctx is not None:
                    self._last_live_lines = list(popped_ctx.get("live_lines") or [])
                    self._last_live_base_offset = int(popped_ctx.get("live_base_offset") or 0)

            # 在释放本任务并发槽位之后异步派发战报通知，发送回执安全追加至对应 run_id 日志末尾
            if notify_dispatch_args is not None:
                try:
                    notify_th = threading.Thread(
                        target=self._dispatch_run_notification_async,
                        args=notify_dispatch_args,
                        daemon=True,
                        name=f"wb-notify-{run_id}",
                    )
                    with self._state_lock:
                        self._notify_threads.add(notify_th)
                    notify_th.start()
                except Exception:
                    with self._state_lock:
                        self._notify_threads.discard(notify_th)
