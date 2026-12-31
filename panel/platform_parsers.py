# -*- coding: utf-8 -*-
"""6 大扩展平台严格日志解析模块：支持时间戳前缀截断、Qoder 仅续期逐号解析与结构化界标兼容，严禁假绿。"""

import json
import re

from .credential_formats import clean_points_number

# 商汤小浣熊官方每日积分页面（仅用于合规提示人工点击，严禁绕过任何验证）
RACCOON_OFFICIAL_HOME_URL = "https://xiaohuanxiong.com/work/home"

# 可选 [HH:MM:SS] 或 [YYYY-MM-DD HH:MM:SS] 时间戳前缀剥离正则
_TS_PREFIX_RE = re.compile(r"^(?:\[(?:\d{4}-\d{2}-\d{2}\s+)?[\d:]+\]\s*)?")
_ACCOUNT_TAG_PREFIX_RE = re.compile(r"^\[账号\d+\]\s*")
_LEADING_STATUS_ICON_RE = re.compile(r"^[❌⚠️⛔🚫ℹ️🔄⏳✅☑️🔑💰📊🌱🏁\s]+")

# 异常终行识别正则（Python Traceback 末尾异常类型与消息）
_PY_EXC_LINE_RE = re.compile(
    r"^(?:[A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Warning|Timeout|Interrupt))\s*:\s*(.+)$"
)

# 常见网络/运行错误关键词匹配正则
_ERROR_SIGNAL_RE = re.compile(
    r"(?:❌|⛔|🚫|ProxyError|SSLError|ConnectionError|ConnectTimeout|ReadTimeout|TimeoutError|"
    r"NewConnectionError|NameResolutionError|HTTPError|HTTP\s*[45]\d\d|JSONDecodeError|"
    r"ModuleNotFoundError|ImportError|SyntaxError|RuntimeError|OSError|FATAL|"
    r"风控|限流|超时|失败|异常|拒绝|断开|无法连接|受限|拦截)",
    re.IGNORECASE,
)

# 非真正错误的误报短语（正常统计/跳过通知/诊断行）
_BENIGN_LINE_HINTS = (
    "无异常",
    "失败 0",
    "失败: 0",
    "失败：0",
    "WORKBUDDY_NOTIFY=fail",
    "跳过推送",
    "🩺",
    "各账号运行报告",
)

# 各平台尾部汇总报告截断正则（兼容可选 [HH:MM:SS] 时间戳前缀，根治尾部汇总污染末尾账号）
_RACCOON_REPORT_HDR_RE = re.compile(r"^(?:\[[\d:]+\]\s*)?🐻\s*小浣熊签到报告")
_QODER_REPORT_HDR_RE = re.compile(r"^(?:\[[\d:]+\]\s*)?🧭\s*Qoder\s*签到报告")
_DOUBAO_REPORT_HDR_RE = re.compile(r"^(?:\[[\d:]+\]\s*)?🫘\s*豆包工作每日奖励")

# 报告区单账号明细行匹配（用于 Qoder 仅续期模式等尾部报告逐号提取）
_REPORT_ACCOUNT_ROW_RE = re.compile(r"^(?:\[[\d:]+\]\s*)?账号(\d+)\s+(.+?):\s*(.+)$")

# 启动器标准化结构界标行匹配（100% 向后兼容无界标的纯文本日志）
_WB_ACCOUNT_MAP_RE = re.compile(r"^(?:\[[\d:]+\]\s*)?\[WB_ACCOUNT_MAP\]\s*(\{.*\})\s*$")
_WB_RUN_END_RE = re.compile(r"^(?:\[[\d:]+\]\s*)?\[WB_RUN_END\]\s*(\{.*\})\s*$")


def _strip_ts(line: str) -> str:
    """剥离行首可选 [HH:MM:SS] 或 [YYYY-MM-DD HH:MM:SS] 时间戳前缀并去除首尾空白。"""
    return _TS_PREFIX_RE.sub("", str(line or "").strip()).strip()


def _clean_reason_text(line: str, max_len: int = 180) -> str:
    """清洗单条日志行为简洁、可读的中文失败原因正文。"""
    text = _strip_ts(line)
    text = _ACCOUNT_TAG_PREFIX_RE.sub("", text).strip()
    text = _LEADING_STATUS_ICON_RE.sub("", text).strip()
    text = re.sub(r"\s+", " ", text)
    return text[:max_len]


def _humanize_exception_line(line: str) -> str:
    """将常见 Python/requests 网络或运行异常润色为带清晰中文解释的原因描述。"""
    clean = _clean_reason_text(line, max_len=200)
    if not clean:
        return ""
    low = clean.lower()
    if "proxyerror" in low or "cannot connect to proxy" in low:
        return f"代理连接失败（ProxyError）：{clean}"[:200] if not clean.startswith("代理连接失败") else clean
    if "sslerror" in low or "certificate verify failed" in low or "tlsv1" in low:
        return f"HTTPS/TLS 握手失败（SSLError）：{clean}"[:200] if not clean.startswith("HTTPS") else clean
    if "connecttimeout" in low or "readtimeout" in low or "timed out" in low or "timeouterror" in low:
        return f"请求上游接口超时：{clean}"[:200] if not clean.startswith("请求上游") else clean
    if (
        "connectionerror" in low
        or "newconnectionerror" in low
        or "nameresolutionerror" in low
        or "failed to resolve" in low
        or "connection aborted" in low
        or "connectionreseterror" in low
        or "remotedisconnected" in low
    ):
        return f"网络连接失败（无法连通上游接口）：{clean}"[:200] if not clean.startswith("网络连接失败") else clean
    if "jsondecodeerror" in low:
        return f"上游返回非预期数据格式（JSON 解析失败）：{clean}"[:200]
    if "modulenotfounderror" in low or "importerror" in low:
        return f"运行环境缺少 Python 依赖模块：{clean}"[:200]
    if "syntaxerror" in low:
        return f"引擎脚本存在语法错误：{clean}"[:200]
    return clean


def _is_benign_log_line(line: str) -> bool:
    s = str(line or "").strip()
    if not s:
        return True
    if any(hint in s for hint in _BENIGN_LINE_HINTS):
        return True
    if _WB_ACCOUNT_MAP_RE.match(s) or _WB_RUN_END_RE.match(s):
        return True
    return False


def extract_global_error_hint(log_text: str) -> str:
    """从完整运行日志中提取最具诊断价值的全局致命报错（面板异常 / Traceback 终行 / 全局网络错）。"""
    lines = str(log_text or "").splitlines()
    if not lines:
        return ""

    # 1. 优先提取面板自身捕获的启动/执行异常
    for raw in reversed(lines):
        if "[面板异常]" in raw:
            msg = raw.split("[面板异常]", 1)[1].strip()
            if msg:
                return _humanize_exception_line(msg)

    # 2. 提取最后一个 Python Traceback 对应的终行异常类型与消息
    tb_indices = [i for i, ln in enumerate(lines) if "Traceback (most recent call last):" in ln]
    for tb_idx in reversed(tb_indices):
        for follow in lines[tb_idx + 1:]:
            stripped = follow.strip()
            if not stripped:
                continue
            # 跳过缩进的 File/代码帧行，匹配第一条顶格异常行
            if not follow.startswith((" ", "\t")) and _PY_EXC_LINE_RE.match(stripped):
                return _humanize_exception_line(stripped)
            # 某些日志器会给堆栈每行加时间戳前缀，此时检查剥离时间戳后是否命中异常类
            no_ts = _strip_ts(follow)
            if _PY_EXC_LINE_RE.match(no_ts) and not no_ts.startswith("File "):
                return _humanize_exception_line(no_ts)

    # 3. 扫描无账号归属的全局报错行（排除面板常规提示与单账号行）
    global_candidates = []
    for raw in lines:
        s = raw.strip()
        if not s or _is_benign_log_line(s):
            continue
        if any(tag in s for tag in ("[面板提示]", "[面板通知]", "[面板告警]")):
            continue
        if re.search(r"\[账号\d+\]", s) or "👤" in s:
            continue
        if _REPORT_ACCOUNT_ROW_RE.match(s):
            continue
        if _ERROR_SIGNAL_RE.search(s):
            cleaned = _humanize_exception_line(s)
            if cleaned:
                global_candidates.append(cleaned)
    if global_candidates:
        # 优先选择含网络/异常类关键字的行，其次取最后一条
        for cand in reversed(global_candidates):
            if any(
                kw in cand
                for kw in ("ProxyError", "SSLError", "超时", "网络连接失败", "HTTP 4", "HTTP 5", "依赖模块", "语法错误")
            ):
                return cand
        return global_candidates[-1]
    return ""


def extract_account_error_hint(lines: list) -> str:
    """从单个账号的日志行切片中挑选最具代表性的具体失败原因。"""
    candidates = []
    for raw in lines or []:
        s = str(raw or "").strip()
        if not s or _is_benign_log_line(s):
            continue
        if _ERROR_SIGNAL_RE.search(s):
            cleaned = _humanize_exception_line(s)
            if cleaned:
                candidates.append(cleaned)
    if not candidates:
        return ""
    for cand in reversed(candidates):
        if any(
            kw in cand
            for kw in ("ProxyError", "SSLError", "超时", "网络连接失败", "HTTP 4", "HTTP 5", "风控", "限流", "受限", "拦截")
        ):
            return cand
    return candidates[-1]


def _safe_float_points(raw: str):
    """安全将含千分位逗号的数字文本转为规整积分值，异常返回空。"""
    try:
        return clean_points_number(float(str(raw or "").replace(",", "").strip()))
    except (TypeError, ValueError):
        return None


def _extract_first_number(text: str, patterns: tuple):
    for pat in patterns:
        m = re.search(pat, text)
        if m:
            val = _safe_float_points(m.group(1))
            if val is not None:
                return val
    return None


def _parse_structured_markers(log_text: str) -> tuple:
    """提取启动器输出的标准化结构界标（账号映射表与运行结束回执），缺失时返回空字典。"""
    index_to_aid = {}
    name_to_aid = {}
    run_end_info = {}
    for raw_line in str(log_text or "").splitlines():
        s = raw_line.strip()
        m_map = _WB_ACCOUNT_MAP_RE.match(s)
        if m_map:
            try:
                obj = json.loads(m_map.group(1))
                for acc in obj.get("accounts") or []:
                    if not isinstance(acc, dict):
                        continue
                    aid = str(acc.get("account_id") or "").strip()
                    if not aid:
                        continue
                    idx_raw = acc.get("index")
                    if isinstance(idx_raw, int) and idx_raw > 0:
                        index_to_aid[idx_raw] = aid
                    disp = str(acc.get("display_name") or "").strip()
                    if disp:
                        name_to_aid[disp] = aid
                    uid_val = str(acc.get("uid") or "").strip()
                    if uid_val:
                        name_to_aid[uid_val] = aid
            except Exception:
                pass
            continue
        m_end = _WB_RUN_END_RE.match(s)
        if m_end:
            try:
                obj = json.loads(m_end.group(1))
                if isinstance(obj, dict):
                    run_end_info = obj
            except Exception:
                pass
    return index_to_aid, name_to_aid, run_end_info


def _resolve_index_for_record(default_idx: int, aid: str, index_to_aid: dict) -> int:
    """若日志携带结构化账号映射，优先反查真实序号，否则沿用传入顺序号。"""
    for idx_k, mapped_aid in index_to_aid.items():
        if mapped_aid == aid:
            return idx_k
    return default_idx


def _finalize_platform_account_results(
    selected_records: list,
    acc_results: dict,
    log_text: str,
    exit_code: int,
    cancelled: bool,
    timed_out: bool,
) -> dict:
    """统一精修 6 大扩展平台逐账号结果：区分超时/执行中中止/未轮到中止，并用全局报错兜底消灭模糊文案。"""
    global_err = extract_global_error_hint(log_text)
    finalized = {}
    for aid, _ent in selected_records:
        raw_res = acc_results.get(aid)
        if not isinstance(raw_res, dict):
            res = {"status": "error", "message": "", "_seen": False, "_fallback": True}
        else:
            res = dict(raw_res)

        seen = bool(res.pop("_seen", True))
        is_fallback = bool(res.pop("_fallback", False))
        block_err = str(res.pop("_block_err", "") or "").strip()
        st = str(res.get("status") or "error").strip().lower()

        if is_fallback:
            if timed_out:
                reason = "执行超时被自动终止（超出单次运行时间上限），该账号未完成签到"
                res["status"] = "cancelled"
                res["checkin_state"] = "cancelled"
                res["message"] = reason
                res["reason"] = reason
            elif cancelled:
                reason = (
                    "任务在执行该账号期间被手动中止，签到未完成"
                    if seen
                    else "任务在前面账号阶段被手动中止，尚未轮到该账号执行"
                )
                res["status"] = "cancelled"
                res["checkin_state"] = "cancelled"
                res["message"] = reason
                res["reason"] = reason
            else:
                if block_err:
                    reason = (
                        f"执行失败（退出码 {exit_code}）：{block_err}"
                        if exit_code not in (0, None)
                        else block_err
                    )
                elif global_err:
                    reason = (
                        f"脚本异常退出（退出码 {exit_code}）：{global_err}"
                        if exit_code not in (0, None)
                        else f"上游接口或脚本异常：{global_err}"
                    )
                elif exit_code not in (0, None):
                    reason = f"脚本异常退出（退出码 {exit_code}），未输出该账号结果，请点击「看日志」查看详细报错"
                else:
                    reason = "引擎正常退出但未输出该账号签到回执（可能被上游跳过或接口无响应，点击「看日志」定位）"
                res["status"] = "error"
                res["message"] = reason[:180]
                res["reason"] = reason[:260]
        else:
            if st in ("ok", "already"):
                res["reason"] = ""
            else:
                res["reason"] = str(res.get("reason") or res.get("message") or "")[:260]
        finalized[aid] = res
    return finalized


def _build_platform_summary(
    pid: str,
    mode: str,
    selected_records: list,
    acc_results: dict,
    cancelled: bool,
    exit_code: int,
    timed_out: bool = False,
    log_text: str = "",
) -> dict:
    refined = _finalize_platform_account_results(
        selected_records=selected_records,
        acc_results=acc_results,
        log_text=log_text,
        exit_code=exit_code,
        cancelled=cancelled,
        timed_out=timed_out,
    )
    ok_cnt = 0
    fail_cnt = 0
    pub_accounts = []
    for aid, ent in selected_records:
        display = str(ent.get("remark") or ent.get("label") or aid)
        res = refined.get(aid) or {
            "status": "error",
            "message": "引擎未返回该账号执行回执，请点击「看日志」定位",
            "reason": "引擎未返回该账号执行回执，请点击「看日志」定位",
        }
        st = str(res.get("status") or "error")
        if st in ("ok", "already", "pending"):
            ok_cnt += 1
        else:
            fail_cnt += 1
        if st in ("ok", "already", "pending"):
            pub_st = "ok"
        elif st == "auth_failed":
            pub_st = "auth_failed"
        elif st == "cancelled":
            pub_st = "cancelled"
        else:
            pub_st = "error"
        pub_accounts.append({
            "account_id": aid,
            "masked_phone": display,
            "status": pub_st,
            "detail_status": st,
            "message": str(res.get("message") or "")[:180],
            "reason": str(res.get("reason") or "")[:260],
            "needs_manual_action": bool(res.get("needs_manual_action", False)),
            "manual_action_url": str(res.get("manual_action_url") or ""),
            "summary": {
                "credits_num": res.get("credits_num"),
                "credits_text": str(res.get("credits_text") or ""),
                "checkin_streak": str(res.get("streak") or ""),
                "expiry_text": str(res.get("expiry_text") or ""),
            },
        })

    if cancelled or timed_out:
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
        "account_results": refined,
        "summary_public": {
            "edition": pid,
            "mode": mode,
            "status": overall,
            "accounts": pub_accounts,
        },
    }


def _parse_raccoon_log(log_text: str, selected_records: list) -> dict:
    """解析商汤小浣熊日志：区分每日积分到账、旧额度可用、需人工滑块提示与登录失效。"""
    index_to_aid, _name_to_aid, _end_info = _parse_structured_markers(log_text)
    results = {}
    blocks = {}
    cur_idx = None
    for line in str(log_text or "").splitlines():
        s = line.strip()
        if _WB_ACCOUNT_MAP_RE.match(s) or _WB_RUN_END_RE.match(s):
            cur_idx = None
            continue
        if _RACCOON_REPORT_HDR_RE.match(s):
            cur_idx = None
            continue
        m_hdr = re.search(r"👤\s*\[(\d+)\]", line)
        if m_hdr:
            cur_idx = int(m_hdr.group(1))
            blocks.setdefault(cur_idx, []).append(line)
            continue
        if cur_idx is not None:
            blocks.setdefault(cur_idx, []).append(line)

    for default_idx, (aid, _ent) in enumerate(selected_records, 1):
        idx = _resolve_index_for_record(default_idx, aid, index_to_aid)
        lines = blocks.get(idx) or []
        chunk = "\n".join(lines)
        if not chunk.strip():
            results[aid] = {
                "status": "error",
                "message": "未采集到小浣熊账号运行回执",
                "_seen": False,
                "_fallback": True,
            }
            continue
        if any(
            kw in chunk
            for kw in (
                "登录状态失效",
                "refresh_token 已失效",
                "access_token 已过期",
                "没有 refresh_token",
                "200003",
            )
        ):
            reason = "登录态或刷新令牌已失效，请重新微信扫码或导入 auth.json"
            results[aid] = {"status": "auth_failed", "message": reason, "reason": reason, "_seen": True}
            continue
        if "❌ 异常" in chunk or "❌" in chunk:
            err_line = next((ln for ln in lines if "❌" in ln), lines[-1])
            reason = _humanize_exception_line(err_line) or _strip_ts(err_line)[:140]
            results[aid] = {"status": "error", "message": reason[:160], "reason": reason, "_seen": True}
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
            ok_line = next((ln for ln in lines if "✅" in ln), "")
            msg = _strip_ts(ok_line).replace("✅", "").strip()
            results[aid] = {
                "status": "ok",
                "message": msg[:150] or "今日每日积分与任务已完成",
                "reason": "",
                "credits_num": credits_num,
                "credits_text": f"{credits_num} 积分" if credits_num is not None else "",
                "streak": streak,
                "expiry_text": expiry_text,
                "needs_manual_action": False,
                "manual_action_url": "",
                "_seen": True,
            }
        elif "上游今日每日积分尚未发放" in chunk or "上游今日每日积分尚未同步" in chunk:
            info_line = next((ln for ln in lines if "ℹ️" in ln), "")
            msg = _strip_ts(info_line).replace("ℹ️", "").strip()
            reason = f"{msg[:110]}（2026-12-09 新规可能需人工前往官网完成滑块领取）"
            results[aid] = {
                "status": "pending",
                "message": reason,
                "reason": reason,
                "credits_num": credits_num,
                "streak": streak,
                "expiry_text": expiry_text,
                "needs_manual_action": True,
                "manual_action_url": RACCOON_OFFICIAL_HOME_URL,
                "_seen": True,
            }
        else:
            block_err = extract_account_error_hint(lines)
            results[aid] = {
                "status": "error",
                "message": block_err or "未识别到明确的签到成功状态",
                "reason": block_err or "未识别到明确的签到成功状态",
                "_seen": True,
                "_fallback": True,
                "_block_err": block_err,
            }
    return results


def _parse_qoder_log(log_text: str, selected_records: list, mode: str) -> dict:
    """解析 Qoder 双区日志：支持时间戳截断报告、仅续期逐号成败判定、未开窗中性态与凭据失效。"""
    index_to_aid, _name_to_aid, _end_info = _parse_structured_markers(log_text)
    results = {}
    blocks = {}
    report_rows = {}
    cur_idx = None
    in_report = False

    for line in str(log_text or "").splitlines():
        s = line.strip()
        if _WB_ACCOUNT_MAP_RE.match(s) or _WB_RUN_END_RE.match(s):
            cur_idx = None
            in_report = False
            continue
        if _QODER_REPORT_HDR_RE.match(s):
            cur_idx = None
            in_report = True
            continue
        if in_report:
            m_rep = _REPORT_ACCOUNT_ROW_RE.match(s)
            if m_rep:
                rep_idx = int(m_rep.group(1))
                report_rows.setdefault(rep_idx, []).append(m_rep.group(3).strip())
            continue
        m_hdr = re.search(r"👤\s*\[(\d+)\]", line)
        if m_hdr:
            cur_idx = int(m_hdr.group(1))
            blocks.setdefault(cur_idx, []).append(line)
            continue
        if cur_idx is not None:
            blocks.setdefault(cur_idx, []).append(line)

    auth_keywords = (
        "HTTP 401",
        "HTTP 403",
        "10019901001",
        "业务码 105",
        "重新登录",
        "鉴权失败",
        "刷新令牌已失效",
        "没有 refresh_token",
    )

    for default_idx, (aid, _ent) in enumerate(selected_records, 1):
        idx = _resolve_index_for_record(default_idx, aid, index_to_aid)
        lines = blocks.get(idx) or []
        rep_lines = report_rows.get(idx) or []

        # 仅续期模式（--refresh-only）：融合块内正文与报告区专属行，精准区分逐号成功与失败
        if mode == "refresh":
            body_lines = [ln for ln in lines if not re.search(r"👤\s*\[\d+\]", ln)]
            combined_lines = body_lines + rep_lines
            combined_chunk = "\n".join(combined_lines)
            if not combined_chunk.strip():
                results[aid] = {
                    "status": "error",
                    "message": "未采集到 Qoder 令牌续期回执",
                    "_seen": bool(lines or rep_lines),
                    "_fallback": True,
                }
                continue
            if any(kw in combined_chunk for kw in auth_keywords) or "token 续期失败" in combined_chunk:
                err_src = next(
                    (ln for ln in combined_lines if "❌" in ln or "续期失败" in ln or any(kw in ln for kw in auth_keywords)),
                    combined_lines[-1],
                )
                clean_err = _humanize_exception_line(err_src) or _strip_ts(err_src).replace("❌", "").strip()
                is_auth = any(
                    kw in combined_chunk
                    for kw in ("HTTP 401", "HTTP 403", "已失效", "重新登录", "不符", "没有 refresh_token", "鉴权失败")
                )
                reason = clean_err[:180] or "Qoder 登录态或刷新令牌失效，请重新网页设备授权"
                results[aid] = {
                    "status": "auth_failed" if is_auth else "error",
                    "message": reason,
                    "reason": reason,
                    "_seen": True,
                }
                continue
            if "❌" in combined_chunk:
                err_src = next((ln for ln in combined_lines if "❌" in ln), combined_lines[-1])
                reason = _humanize_exception_line(err_src) or _strip_ts(err_src).replace("❌", "").strip()[:160]
                results[aid] = {"status": "error", "message": reason[:160], "reason": reason, "_seen": True}
                continue
            if "续期成功" in combined_chunk or "token 已刷新" in combined_chunk or "✅" in combined_chunk:
                results[aid] = {"status": "ok", "message": "Qoder 令牌续期成功并已同步回保险库", "reason": "", "_seen": True}
                continue
            block_err = extract_account_error_hint(combined_lines)
            results[aid] = {
                "status": "error",
                "message": block_err or "未识别到 Qoder 明确续期成功回执",
                "reason": block_err or "未识别到 Qoder 明确续期成功回执",
                "_seen": True,
                "_fallback": True,
                "_block_err": block_err,
            }
            continue

        chunk = "\n".join(lines)
        if not chunk.strip():
            if rep_lines:
                lines = rep_lines
                chunk = "\n".join(rep_lines)
            else:
                results[aid] = {
                    "status": "error",
                    "message": "未采集到 Qoder 账号运行回执",
                    "_seen": False,
                    "_fallback": True,
                }
                continue

        if any(kw in chunk for kw in auth_keywords) or "token 续期失败" in chunk:
            reason = "Qoder 登录态或刷新令牌失效，请重新网页设备授权"
            results[aid] = {"status": "auth_failed", "message": reason, "reason": reason, "_seen": True}
            continue
        if "❌" in chunk:
            err_line = next((ln for ln in lines if "❌" in ln), lines[-1])
            reason = _humanize_exception_line(err_line) or _strip_ts(err_line)[:150]
            results[aid] = {"status": "error", "message": reason[:160], "reason": reason, "_seen": True}
            continue

        # 提取额度数字（例如：额度回读 +100（500 → 600））
        credits_num = _extract_first_number(
            chunk,
            (
                r"→\s*([\d,.]+)",
                r"额度回读\s*\+([\d,.]+)",
            ),
        )
        if "签到成功" in chunk or "旧版签到成功" in chunk or "Pro 升级包领取成功" in chunk or "✅" in chunk:
            ok_line = next((ln for ln in lines if "✅" in ln), lines[-1])
            results[aid] = {
                "status": "ok",
                "message": _strip_ts(ok_line).replace("✅", "").strip()[:150],
                "reason": "",
                "credits_num": credits_num,
                "credits_text": f"{credits_num} 额度" if credits_num is not None else "",
                "_seen": True,
            }
            continue
        if "今日已领取" in chunk or "今日已签到" in chunk:
            results[aid] = {
                "status": "already",
                "message": "今日每日额度已领取",
                "reason": "",
                "credits_num": credits_num,
                "_seen": True,
            }
            continue
        if any(kw in chunk for kw in ("10:00（UTC+8）才刷新", "暂未给该账号下发每日积分活动", "签到已受理")):
            info_line = next((ln for ln in lines if "ℹ️" in ln), lines[-1])
            reason = _strip_ts(info_line).replace("ℹ️", "").strip()[:150]
            results[aid] = {
                "status": "pending",
                "message": reason,
                "reason": reason,
                "credits_num": credits_num,
                "_seen": True,
            }
            continue
        if "设备身份（UMID）" in chunk or "设备风控未通过" in chunk:
            info_line = next((ln for ln in lines if "ℹ️" in ln or "未领取" in ln), lines[-1])
            reason = _strip_ts(info_line).replace("ℹ️", "").strip()[:150]
            results[aid] = {
                "status": "error",
                "message": reason,
                "reason": reason,
                "_seen": True,
            }
            continue
        block_err = extract_account_error_hint(lines)
        results[aid] = {
            "status": "error",
            "message": block_err or "未识别到 Qoder 明确领取回执",
            "reason": block_err or "未识别到 Qoder 明确领取回执",
            "_seen": True,
            "_fallback": True,
            "_block_err": block_err,
        }
    return results


def _parse_minimax_log(log_text: str, selected_records: list) -> dict:
    """解析 MiniMax 结构化单账号回执行 [MM_ACCOUNT:<aid>] {...}。"""
    results = {}
    parsed_by_id = {}
    for line in str(log_text or "").splitlines():
        m = re.search(r"\[MM_ACCOUNT:([^\]]+)\]\s*(\{.*\})$", line.strip())
        if not m:
            continue
        aid = m.group(1).strip()
        try:
            parsed_by_id[aid] = json.loads(m.group(2))
        except Exception:
            continue

    raw_log_text = str(log_text or "")
    for aid, ent in selected_records:
        obj = parsed_by_id.get(aid)
        if not isinstance(obj, dict):
            display = str((ent or {}).get("remark") or (ent or {}).get("label") or "").strip()
            seen = bool(
                f"MM_ACCOUNT:{aid}" in raw_log_text
                or (display and f"👤" in raw_log_text and display in raw_log_text)
            )
            results[aid] = {
                "status": "error",
                "message": "未采集到 MiniMax 账号结构化回执",
                "_seen": seen,
                "_fallback": True,
            }
            continue
        code = str(obj.get("result") or "ERROR").upper()
        report = str(obj.get("report") or "").strip()[:180]
        credits = _safe_float_points(obj.get("credits")) if obj.get("credits") is not None else None
        day_no = obj.get("day_no")
        streak = f"第 {day_no} 天" if day_no else ""
        if code == "CLAIMED":
            results[aid] = {"status": "ok", "message": report or "今日积分领取成功", "reason": "", "credits_num": credits, "streak": streak, "_seen": True}
        elif code == "ALREADY":
            results[aid] = {"status": "already", "message": report or "今日已签到", "reason": "", "credits_num": credits, "streak": streak, "_seen": True}
        elif code in ("PENDING", "INACTIVE"):
            results[aid] = {"status": "pending", "message": report or "查询完成", "reason": report or "待后续重试", "credits_num": credits, "streak": streak, "_seen": True}
        elif code in ("NO_SESSION", "NO_AUTH"):
            reason = report or "登录态失效，请重新网页授权或导入 auth.json"
            results[aid] = {"status": "auth_failed", "message": reason, "reason": reason, "_seen": True}
        else:
            reason = report or f"执行异常（{code}）"
            results[aid] = {"status": "error", "message": reason, "reason": reason, "_seen": True}
    return results


def _parse_trae_log(log_text: str, selected_records: list, mode: str) -> dict:
    """解析 Trae 签到（trae_checkin.py）或积分监控（trae_credit_monitor.py）日志。"""
    _index_to_aid, marker_name_to_aid, _end_info = _parse_structured_markers(log_text)
    results = {}
    name_to_aid = dict(marker_name_to_aid)
    for idx, (aid, ent) in enumerate(selected_records, 1):
        display = str(ent.get("remark") or ent.get("label") or aid)
        name_to_aid.setdefault(display, aid)
        name_to_aid.setdefault(f"账号{idx}", aid)
        uid = str((ent.get("credentials") or {}).get("uid") or "").strip()
        if uid:
            name_to_aid.setdefault(uid, aid)

    if mode == "query":
        for raw_line in str(log_text or "").splitlines():
            s = _strip_ts(raw_line)
            if not s or _WB_ACCOUNT_MAP_RE.match(s) or _WB_RUN_END_RE.match(s):
                continue
            m_bal = re.match(r"^💰\s*(.+?)：已用\s*([\d,.]+)\s*·\s*剩余\s*([\d,.]+)", s)
            if m_bal:
                aid = name_to_aid.get(m_bal.group(1).strip())
                if aid:
                    rem = _safe_float_points(m_bal.group(3))
                    results[aid] = {
                        "status": "ok",
                        "message": f"已用 {m_bal.group(2)} · 剩余 {m_bal.group(3)}",
                        "credits_num": rem,
                        "credits_text": f"剩余 {rem} 积分" if rem is not None else "",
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
                    results[aid] = {"status": st, "message": detail[:150], "reason": detail[:200], "_seen": True}
        raw_log_text = str(log_text or "")
        for idx, (aid, ent) in enumerate(selected_records, 1):
            if aid not in results:
                display = str(ent.get("remark") or ent.get("label") or aid)
                seen = bool(display in raw_log_text or f"账号{idx}" in raw_log_text)
                results[aid] = {
                    "status": "error",
                    "message": "未采集到 Trae 积分查询回执",
                    "_seen": seen,
                    "_fallback": True,
                }
        return results

    # full 签到模式：读取逐账号终态行（兼容可选时间戳前缀）
    for raw_line in str(log_text or "").splitlines():
        s = _strip_ts(raw_line)
        if not s or _WB_ACCOUNT_MAP_RE.match(s) or _WB_RUN_END_RE.match(s):
            continue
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
            results[aid] = {"status": "ok", "message": detail[:150], "reason": "", "credits_num": credits_num, "_seen": True}
        elif st_cn == "已签到":
            results[aid] = {"status": "already", "message": detail[:150], "reason": "", "credits_num": credits_num, "_seen": True}
        elif st_cn in ("待重试", "待确认"):
            results[aid] = {"status": "rate_limited", "message": detail[:150], "reason": detail[:200], "credits_num": credits_num, "_seen": True}
        elif st_cn in ("鉴权失败", "token失效", "无token"):
            results[aid] = {"status": "auth_failed", "message": detail[:150], "reason": detail[:200], "_seen": True}
        else:
            reason = f"[{st_cn}] {detail}"[:180]
            results[aid] = {"status": "error", "message": reason, "reason": reason, "_seen": True}

    # 捕获当日冷却跳过的账号（增加空白/行尾边界防前缀误命中）
    raw_log_text = str(log_text or "")
    for idx, (aid, ent) in enumerate(selected_records, 1):
        if aid in results:
            continue
        display = str(ent.get("remark") or ent.get("label") or aid)
        candidates = [display]
        for mapped_disp, mapped_aid in marker_name_to_aid.items():
            if mapped_aid == aid and mapped_disp not in candidates:
                candidates.append(mapped_disp)
        if any(re.search(rf"\[冷却\]\s*{re.escape(cand)}(?:\s|$)", raw_log_text) for cand in candidates):
            reason = "9074 限流冷却中，本轮跳过等待下次补签"
            results[aid] = {"status": "rate_limited", "message": reason, "reason": reason, "_seen": True}
        else:
            seen = any(
                re.search(rf"(?:👤|\[账号{idx}\]|开始处理)\s*.*{re.escape(cand)}", raw_log_text)
                for cand in candidates
            )
            results[aid] = {
                "status": "error",
                "message": "未采集到 Trae 签到终态回执",
                "_seen": seen,
                "_fallback": True,
            }
    return results


def _parse_doubaowork_log(log_text: str, selected_records: list) -> dict:
    """解析豆包工作纯接口日志（兼容时间戳前缀截断报告并排除诊断行干扰）。"""
    index_to_aid, _name_to_aid, _end_info = _parse_structured_markers(log_text)
    results = {}
    blocks = {}
    cur_idx = None
    for line in str(log_text or "").splitlines():
        s = line.strip()
        if _WB_ACCOUNT_MAP_RE.match(s) or _WB_RUN_END_RE.match(s):
            cur_idx = None
            continue
        if _DOUBAO_REPORT_HDR_RE.match(s):
            cur_idx = None
            continue
        m_hdr = re.search(r"👤\s*账号(\d+)", line)
        if m_hdr:
            cur_idx = int(m_hdr.group(1))
            blocks.setdefault(cur_idx, []).append(line)
            continue
        if cur_idx is not None:
            # 跳过纯诊断行，避免诊断元数据中的字段误触发错误关键词
            if "🩺" in s and "诊断" in s:
                continue
            blocks.setdefault(cur_idx, []).append(line)

    for default_idx, (aid, _ent) in enumerate(selected_records, 1):
        idx = _resolve_index_for_record(default_idx, aid, index_to_aid)
        lines = blocks.get(idx) or []
        chunk = "\n".join(lines)
        if not chunk.strip():
            results[aid] = {
                "status": "error",
                "message": "未采集到豆包工作账号运行回执",
                "_seen": False,
                "_fallback": True,
            }
            continue
        if "⛔ 登录态失效" in chunk or re.search(r"^(?:\[[\d:]+\]\s*)?\s*auth\s*:", chunk, re.M):
            err_line = next((ln for ln in lines if "⛔" in ln or re.search(r"auth\s*:", ln)), lines[-1])
            reason = _strip_ts(err_line)[:160]
            results[aid] = {"status": "auth_failed", "message": reason, "reason": reason, "_seen": True}
            continue
        if "⏳ 限流" in chunk:
            err_line = next((ln for ln in lines if "⏳" in ln), lines[-1])
            reason = _strip_ts(err_line)[:160]
            results[aid] = {"status": "rate_limited", "message": reason, "reason": reason, "_seen": True}
            continue
        if "❌" in chunk or re.search(r"^(?:\[[\d:]+\]\s*)?\s*error\s*:", chunk, re.M):
            err_line = next((ln for ln in lines if "❌" in ln or re.search(r"error\s*:", ln)), lines[-1])
            reason = _humanize_exception_line(err_line) or _strip_ts(err_line)[:160]
            results[aid] = {"status": "error", "message": reason[:160], "reason": reason, "_seen": True}
            continue

        credits_num = _extract_first_number(chunk, (r"奖励额度:\s*([\d,.]+)",))
        m_streak = re.search(r"连签:\s*(\d+)\s*天", chunk)
        streak = m_streak.group(1) if m_streak else ""
        m_st = re.search(r"^(?:\[[\d:]+\]\s*)?\s*(claimed|already|pending|inactive|ok|confirming)\s*:\s*(.+)$", chunk, re.M)
        if m_st:
            st_key = m_st.group(1).lower()
            st_msg = m_st.group(2).strip()[:150]
            mapped = "ok" if st_key in ("claimed", "ok") else ("already" if st_key == "already" else "pending")
            results[aid] = {
                "status": mapped,
                "message": st_msg,
                "reason": "" if mapped in ("ok", "already") else st_msg,
                "credits_num": credits_num,
                "streak": streak,
                "_seen": True,
            }
            continue
        block_err = extract_account_error_hint(lines)
        results[aid] = {
            "status": "error",
            "message": block_err or "未识别到豆包工作明确签到回执",
            "reason": block_err or "未识别到豆包工作明确签到回执",
            "_seen": True,
            "_fallback": True,
            "_block_err": block_err,
        }
    return results


def parse_platform_run_output(
    platform_id: str,
    log_text: str,
    selected_records: list,
    mode: str,
    exit_code: int,
    cancelled: bool = False,
    timed_out: bool = False,
) -> dict:
    """统一入口：解析 6 大扩展平台运行日志，严格遵循绝不假绿原则。"""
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
    return _build_platform_summary(
        pid,
        mode,
        selected_records,
        acc_res,
        cancelled=cancelled,
        exit_code=exit_code,
        timed_out=timed_out,
        log_text=log_text,
    )
