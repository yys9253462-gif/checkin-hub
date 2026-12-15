# -*- coding: utf-8 -*-
"""国际版引擎安全启动包装器：零改动上游源码，实现状态目录隔离、代理精准注入与查资产/续期模式。"""

import argparse
import datetime
import importlib.util
import os
import sys
import time
import urllib.parse
from pathlib import Path

import requests


def _install_intl_proxy_hook(proxy_url: str) -> None:
    """仅对目标主机为 workbuddy.ai（含子域）的请求注入代理，绕过上游脚本的 trust_env=False。"""
    clean = str(proxy_url or "").strip()
    if not clean:
        return
    orig_request = requests.Session.request

    def _wrapped_request(self, method, url, *args, **kwargs):
        try:
            host = (urllib.parse.urlsplit(str(url)).hostname or "").lower()
        except Exception:
            host = ""
        if host == "workbuddy.ai" or host.endswith(".workbuddy.ai"):
            if not kwargs.get("proxies"):
                kwargs["proxies"] = {"http": clean, "https": clean}
        return orig_request(self, method, url, *args, **kwargs)

    requests.Session.request = _wrapped_request


def _load_intl_module(script_path: Path, state_dir: Path):
    """动态加载上游 workbuddy_intl_daily.py 并将令牌状态目录重定向到面板受控数据目录。"""
    state_dir.mkdir(parents=True, exist_ok=True)
    spec = importlib.util.spec_from_file_location("wb_intl_daily_mod", str(script_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"无法加载国际版引擎脚本：{script_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    # 强制把令牌池与回收文件重定向至面板数据隔离目录，绝不污染 engine/ 源码目录
    mod.TOKEN_STORE = str(state_dir / "wb_intl_tokens.json")
    mod.TOKEN_FILE = str(state_dir / "WORKBUDDY_INTL_ACCESS_TOKEN.txt")
    return mod


def _format_intl_credit_expiry(accounts_rows: list) -> str:
    """尝试把国际版计费资源包格式化为与国内版一致的 ⏰ 积分到期摘要行。"""
    if not isinstance(accounts_rows, list) or not accounts_rows:
        return ""
    now_dt = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).replace(tzinfo=None)
    live = []
    for item in accounts_rows:
        if not isinstance(item, dict):
            continue
        cap_type = item.get("CapacityType")
        monthly = False
        try:
            monthly = int(float(cap_type)) == 4
        except (TypeError, ValueError):
            monthly = False

        remain = None
        keys = ("CycleCapacityRemainPrecise", "CycleCapacityRemain") if (
            "CycleCapacityRemain" in item or "CycleCapacityRemainPrecise" in item
        ) else (("CapacityRemainPrecise", "CapacityRemain") if not monthly else ())
        for k in keys:
            if k in item:
                try:
                    v = float(item.get(k))
                    if v == v and v > 0:
                        remain = v
                        break
                except (TypeError, ValueError):
                    continue
        if remain is None or remain <= 0:
            continue

        end_raw = (
            (item.get("CycleEndTime") or item.get("DeductionEndTime"))
            if monthly
            else (item.get("ExpiredTime") or item.get("CycleEndTime"))
        )
        end_dt = None
        if end_raw:
            try:
                end_dt = datetime.datetime.strptime(str(end_raw).strip().replace("T", " ")[:19], "%Y-%m-%d %H:%M:%S")
            except (TypeError, ValueError):
                end_dt = None
        if not end_dt or (not monthly and end_dt <= now_dt):
            continue
        live.append((remain, monthly, end_dt))

    if not live:
        return ""
    live.sort(key=lambda x: x[2])
    buckets = []
    for remain, monthly, end_dt in live:
        if buckets and buckets[-1][0] == end_dt:
            buckets[-1][1] += remain
            buckets[-1][2] = buckets[-1][2] or monthly
        else:
            buckets.append([end_dt, remain, monthly])

    horizon = now_dt + datetime.timedelta(days=7)

    def _seg(b):
        end_dt, remain, monthly = b
        left = (end_dt.date() - now_dt.date()).days
        when = "今天" if left <= 0 else f"{left} 天后"
        tag = "月包清零" if monthly else "到期"
        return f"{end_dt.strftime('%m-%d')} {tag} {remain:g} 分（{when}）"

    soon = [b for b in buckets if b[0] <= horizon]
    later = [b for b in buckets if b[0] > horizon]
    parts = [_seg(b) for b in soon[:2]]
    if len(soon) > 2:
        parts.append(f"7 天内共 {len(soon)} 批 {sum(b[1] for b in soon):g} 分")
    shown = [b[0] for b in soon[:2]]
    if later:
        next_promo = next((b for b in later if not b[2]), None)
        if next_promo and next_promo[0] not in shown:
            parts.append(_seg(next_promo))
            shown.append(next_promo[0])
        for b in later:
            if b[2] and b[0] not in shown:
                parts.append(_seg(b))
                shown.append(b[0])
                break
    return "⏰ " + "｜".join(parts) if parts else ""


def _probe_intl_expiry_line(mod, token: str, uid: str) -> str:
    """只读探测国际版积分套餐到期时间（若接口不支持或异常则静默返回空串）。"""
    try:
        now_dt = datetime.datetime.now(datetime.timezone(datetime.timedelta(hours=8))).replace(tzinfo=None)
        end_dt = now_dt + datetime.timedelta(days=365 * 5)
        body = {
            "PageNumber": 1,
            "PageSize": 100,
            "ProductCode": "p_tcaca",
            "Status": [0, 3],
            "PackageEndTimeRangeBegin": now_dt.strftime("%Y-%m-%d %H:%M:%S"),
            "PackageEndTimeRangeEnd": end_dt.strftime("%Y-%m-%d %H:%M:%S"),
        }
        sess = requests.Session()
        sess.trust_env = False
        resp = sess.post(
            mod.BASE + "/billing/meter/get-user-resource",
            headers=mod.api_headers(token, uid),
            json=body,
            timeout=15,
            verify=False,
        )
        if resp.status_code != 200:
            return ""
        payload = resp.json()
        data = payload.get("data") if isinstance(payload, dict) else None
        if not isinstance(data, dict):
            return ""
        inner = (data.get("Response") or {}).get("Data") if isinstance(data.get("Response"), dict) else None
        rows = (inner.get("Accounts") if isinstance(inner, dict) else None) or data.get("Accounts")
        return _format_intl_credit_expiry(rows)
    except Exception:
        return ""


def _query_intl_streak(mod, token: str, uid: str) -> str:
    """只读查询国际版成长连登天数。"""
    try:
        sess = requests.Session()
        sess.trust_env = False
        resp = sess.get(
            mod.BASE + mod.STREAK_PATH,
            headers=mod.growth_headers(token, uid),
            timeout=15,
            verify=False,
        )
        if resp.status_code != 200:
            return "?"
        payload = resp.json()
        data = payload.get("data") if isinstance(payload, dict) else {}
        streak_obj = data.get("streak") if isinstance(data, dict) else {}
        if isinstance(streak_obj, dict) and streak_obj.get("days") is not None:
            return str(streak_obj.get("days"))
        if isinstance(data, dict) and data.get("days") is not None:
            return str(data.get("days"))
    except Exception:
        pass
    return "?"


def _run_query_mode(mod) -> int:
    """面板专属国际版「仅查询资产」模式：不发保活对话，不领取任务，仅查询积分/签到状态/连登/到期。"""
    raw = os.environ.get("WORKBUDDY_INTL_TOKENS", "").strip()
    accounts = mod.parse_accounts(raw)
    if not accounts:
        mod.log("❌ 未配置国际版账号凭据。")
        return 1

    mod.log("╔══════════════════════════════════════════╗")
    mod.log("║ 🤖 WorkBuddy AI 国际版 仅查询资产与状态   ║")
    mod.log("╚══════════════════════════════════════════╝")
    mod.log(f"👥 账号数: {len(accounts)}")

    for idx, acc in enumerate(accounts, 1):
        mod.log(f"👤 [{idx}] {acc['note']}  token={mod.mask(acc['token'])}")
        try:
            hydrated = mod._hydrate_account_from_store(acc, mod.log)
            mod._prepare_account_for_run(acc, hydrated, mod.log)
            credits_val, credits_err = mod.query_credit_total(acc["token"], acc["uid"])
            if credits_val is None:
                mod.log(f"   ❌ 积分回读失败: {credits_err or '未知原因'}")
            else:
                mod.log(f"   💰 积分 {credits_val:g} → {credits_val:g}（仅查询）")
                exp_line = _probe_intl_expiry_line(mod, acc["token"], acc["uid"])
                if exp_line:
                    mod.log(f"   {exp_line}")
            _avail, _active, _checked, note = mod.detect_activity(acc["token"], acc["uid"])
            mod.log(f"   探测: {note}")
            streak_days = _query_intl_streak(mod, acc["token"], acc["uid"])
            if streak_days != "?":
                mod.log(f"   🌱 成长: 连登 {streak_days} 天")
        except mod.UnapprovedChannel as exc:
            mod.log(f"   🚫 {exc}")
        except mod.AccountRestricted as exc:
            mod.log(f"   🚫 {exc}")
        except Exception as exc:
            mod.log(f"   ❌ 异常: {exc}")
        time.sleep(0.5)
    return 0


def _run_refresh_mode(mod) -> int:
    """面板专属国际版「刷新全部令牌」模式：调用上游带锁原子续期逻辑换发新凭据。"""
    raw = os.environ.get("WORKBUDDY_INTL_TOKENS", "").strip()
    accounts = mod.parse_accounts(raw)
    if not accounts:
        mod.log("❌ 未配置国际版账号凭据。")
        return 1

    mod.log("╔══════════════════════════════════════════╗")
    mod.log("║ 🔑 WorkBuddy AI 国际版 令牌续期检查       ║")
    mod.log("╚══════════════════════════════════════════╝")
    mod.log(f"👥 账号数: {len(accounts)}")

    any_ok = False
    for idx, acc in enumerate(accounts, 1):
        mod.log(f"👤 [{idx}] {acc['note']}  token={mod.mask(acc['token'])}")
        try:
            mod._hydrate_account_from_store(acc, mod.log)
            if not acc.get("refresh_token"):
                mod.log("   ❌ 缺少 refresh token，无法续期")
                continue
            ok = mod._refresh_account_once(acc, mod.log)
            if ok:
                any_ok = True
            else:
                mod.log("   ❌ 令牌续期失败")
        except Exception as exc:
            mod.log(f"   ❌ 续期异常: {exc}")
        time.sleep(0.5)
    return 0 if any_ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="WorkBuddy 国际版面板受控执行入口")
    parser.add_argument("--panel-mode", choices=["full", "query", "refresh", "report_only"], default="full")
    parser.add_argument("--no-keepalive", action="store_true")
    parser.add_argument("--no-tasks", action="store_true")
    args = parser.parse_args()

    script_path = Path(os.environ.get("WBPANEL_INTL_SCRIPT", "")).resolve()
    state_dir = Path(os.environ.get("WBPANEL_INTL_STATE_DIR", ".")).resolve()
    proxy_url = os.environ.get("WBPANEL_INTL_PROXY", "").strip()

    if not script_path.is_file():
        print(f"找不到国际版引擎脚本：{script_path}", flush=True)
        return 1

    _install_intl_proxy_hook(proxy_url)
    mod = _load_intl_module(script_path, state_dir)

    if args.panel_mode == "query":
        return _run_query_mode(mod)
    if args.panel_mode == "refresh":
        return _run_refresh_mode(mod)

    # 在 full / report_only 下先对上游 query_credit_total 做极轻观测，附带探测积分到期行（不改变返回值）
    orig_query_credit = getattr(mod, "query_credit_total", None)
    if callable(orig_query_credit):
        seen_expiry_uids = set()

        def _wrapped_query_credit(token, uid):
            val, err = orig_query_credit(token, uid)
            if val is not None:
                key = str(uid or token[:16])
                if key not in seen_expiry_uids:
                    seen_expiry_uids.add(key)
                    exp_line = _probe_intl_expiry_line(mod, token, uid)
                    if exp_line:
                        log_fn = getattr(mod, "log", print)
                        log_fn(f"   {exp_line}")
            return val, err

        mod.query_credit_total = _wrapped_query_credit

    argv = [str(script_path)]
    if args.panel_mode == "report_only":
        argv.append("--report-only")
    else:
        if args.no_keepalive:
            argv.append("--no-keepalive")
        if args.no_tasks:
            argv.append("--no-tasks")

    # 强制关闭上游简易通知，统一交由面板侧 7 渠道告警与战报系统发送
    os.environ["NO_NOTIFY"] = "1"
    sys.argv = argv
    return int(mod.main() or 0)


if __name__ == "__main__":
    sys.exit(main())
