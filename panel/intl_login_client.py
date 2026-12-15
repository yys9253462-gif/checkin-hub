# -*- coding: utf-8 -*-
"""国际版（workbuddy.ai）设备授权登录、单账号令牌刷新与代理连通性探测。"""

import time
import urllib.parse

import requests

from .storage import decode_jwt_payload, validate_intl_credential_pair

# 国际版官方认证接口常量（严格对齐上游 engine/workbuddy_intl_login.py）
INTL_BASE = "https://www.workbuddy.ai"
INTL_DOMAIN = "www.workbuddy.ai"
INTL_PLATFORM = "workbuddy-ai"
INTL_UA = "WorkBuddy/5.5.2"

INTL_STATE_PATH = "/v2/plugin/auth/state"
INTL_TOKEN_PATH = "/v2/plugin/auth/token"
INTL_REFRESH_PATH = "/v2/plugin/auth/token/refresh"
INTL_ACCOUNT_PATH = "/v2/plugin/login/account"
INTL_RETRY_CODE = 11217  # 官方服务端“等待用户在浏览器确认授权”的应答码


def _anon_headers() -> dict:
    """国际版匿名认证请求头。"""
    return {
        "User-Agent": INTL_UA,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Domain": INTL_DOMAIN,
        "X-No-Authorization": "true",
        "X-No-User-Id": "true",
        "X-No-Enterprise-Id": "true",
        "X-No-Department-Info": "true",
    }


def _new_intl_session(proxy: str = "") -> requests.Session:
    """构造隔离系统环境变量的会话，仅在用户显式配置时启用国际版代理。"""
    sess = requests.Session()
    sess.trust_env = False
    clean_proxy = str(proxy or "").strip()
    if clean_proxy:
        sess.proxies = {"http": clean_proxy, "https": clean_proxy}
    return sess


def _sanitize_net_err(exc: Exception, proxy: str = "") -> str:
    """格式化网络层异常为简洁中文提示，并抹除代理账密防止外泄。"""
    if isinstance(exc, requests.Timeout):
        return "请求超时，若为大陆服务器请为国际版配置可用代理"
    if isinstance(exc, requests.ConnectionError):
        return "无法连接到 workbuddy.ai，请检查网络或配置国际版代理"
    raw = str(exc)
    clean_proxy = str(proxy or "").strip()
    if clean_proxy and clean_proxy in raw:
        raw = raw.replace(clean_proxy, "<代理地址已脱敏>")
    if "@" in raw and "://" in raw:
        try:
            parsed = urllib.parse.urlsplit(clean_proxy)
            if parsed.password:
                raw = raw.replace(parsed.password, "***")
        except Exception:
            pass
    return raw[:120]


def _parse_json_dict(resp: requests.Response) -> tuple:
    try:
        data = resp.json()
    except Exception:
        return None, f"接口返回非预期响应（状态码 {resp.status_code}）"
    if not isinstance(data, dict):
        return None, f"接口返回格式异常（状态码 {resp.status_code}）"
    return data, ""


def start_intl_device_login(proxy: str = "") -> dict:
    """第一步：向国际版申请设备授权会话，返回 state 与浏览器授权地址。"""
    url = f"{INTL_BASE}{INTL_STATE_PATH}?platform={INTL_PLATFORM}"
    try:
        with _new_intl_session(proxy) as sess:
            resp = sess.post(url, headers=_anon_headers(), json={}, timeout=20)
        data, err = _parse_json_dict(resp)
        if err:
            return {"ok": False, "message": f"申请国际版授权链接失败：{err}"}
    except Exception as exc:
        return {"ok": False, "message": f"申请国际版授权链接异常：{_sanitize_net_err(exc, proxy)}"}

    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    state = str(inner.get("state") or "").strip()
    auth_url = str(inner.get("authUrl") or "").strip()
    if not state or not auth_url:
        msg = str(data.get("msg") or data.get("message") or f"状态码 {resp.status_code}")[:100]
        return {"ok": False, "message": f"国际版未返回有效授权链接：{msg}"}

    return {
        "ok": True,
        "state": state,
        "auth_url": auth_url,
        "message": "已生成国际版授权链接，请在新标签页用海外账号登录并同意授权",
    }


def fetch_intl_account_info(state: str, access_token: str, proxy: str = "") -> dict:
    """授权成功后读取国际版账号编号（uid）与昵称（非关键步骤失败时安全降级）。"""
    clean_state = str(state or "").strip()
    clean_at = str(access_token or "").strip()
    if not clean_state or not clean_at:
        return {}
    url = f"{INTL_BASE}{INTL_ACCOUNT_PATH}?state={urllib.parse.quote(clean_state, safe='')}"
    headers = {
        "User-Agent": INTL_UA,
        "Accept": "application/json",
        "Authorization": f"Bearer {clean_at}",
        "X-Domain": INTL_DOMAIN,
        "X-No-User-Id": "true",
        "X-No-Enterprise-Id": "true",
        "X-No-Department-Info": "true",
    }
    try:
        with _new_intl_session(proxy) as sess:
            for _ in range(3):
                resp = sess.get(url, headers=headers, timeout=12)
                data, err = _parse_json_dict(resp)
                if not err:
                    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
                    if inner.get("uid") or inner.get("nickname"):
                        return inner
                time.sleep(0.6)
    except Exception:
        pass
    return {}


def poll_intl_device_login(state: str, proxy: str = "") -> dict:
    """第二步：非阻塞单次轮询授权状态，返回 pending / done / error。"""
    clean_state = str(state or "").strip()
    if not clean_state:
        return {"ok": False, "status": "error", "message": "缺少授权会话标识"}

    url = f"{INTL_BASE}{INTL_TOKEN_PATH}?state={urllib.parse.quote(clean_state, safe='')}"
    try:
        with _new_intl_session(proxy) as sess:
            resp = sess.get(url, headers=_anon_headers(), timeout=15)
        data, err = _parse_json_dict(resp)
        if err:
            return {"ok": False, "status": "error", "message": f"轮询授权结果失败：{err}"}
    except Exception as exc:
        return {"ok": False, "status": "error", "message": f"轮询授权结果异常：{_sanitize_net_err(exc, proxy)}"}

    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    access_token = str(inner.get("accessToken") or inner.get("access_token") or "").strip()
    if access_token:
        refresh_token = str(inner.get("refreshToken") or inner.get("refresh_token") or "").strip()
        uid = str(decode_jwt_payload(access_token).get("sub") or "").strip()
        account_info = fetch_intl_account_info(clean_state, access_token, proxy=proxy)
        if account_info.get("uid"):
            uid = str(account_info.get("uid")).strip()
        nickname = str(account_info.get("nickname") or "").strip()
        errs = validate_intl_credential_pair(access_token, refresh_token)
        if errs:
            return {"ok": False, "status": "error", "message": "获取到的国际版凭据校验未通过：" + "；".join(errs)}
        return {
            "ok": True,
            "status": "done",
            "access_token": access_token,
            "refresh_token": refresh_token,
            "uid": uid,
            "nickname": nickname,
            "expires_in": inner.get("expiresIn"),
            "refresh_expires_in": inner.get("refreshExpiresIn"),
            "message": "国际版账号授权成功",
        }

    code = data.get("code")
    if code in (INTL_RETRY_CODE, 0, None):
        return {"ok": True, "status": "pending", "message": "正在等待您在浏览器中完成授权..."}

    raw_msg = str(data.get("msg") or data.get("message") or f"状态码 {resp.status_code}")[:120]
    return {"ok": False, "status": "error", "message": f"授权未完成或已过期：{raw_msg}"}


def refresh_intl_token(refresh_token: str, access_token: str = "", proxy: str = "") -> dict:
    """用国际版刷新令牌向 workbuddy.ai 换发一对最新令牌。"""
    rt = str(refresh_token or "").strip()
    at = str(access_token or "").strip()
    if not rt:
        return {"ok": False, "message": "该国际版账号缺少刷新令牌，无法续期，请重新网页授权登录"}
    headers = {
        "User-Agent": INTL_UA,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Refresh-Token": rt,
        "X-Auth-Refresh-Source": "plugin",
        "X-Domain": INTL_DOMAIN,
    }
    if at:
        headers["Authorization"] = f"Bearer {at}"
    try:
        with _new_intl_session(proxy) as sess:
            resp = sess.post(f"{INTL_BASE}{INTL_REFRESH_PATH}", headers=headers, json={}, timeout=20)
        data, err = _parse_json_dict(resp)
        if err:
            return {"ok": False, "message": f"国际版刷新失败：{err}"}
    except Exception as exc:
        return {"ok": False, "message": f"国际版刷新请求异常：{_sanitize_net_err(exc, proxy)}"}

    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    new_at = str(inner.get("accessToken") or inner.get("access_token") or "").strip()
    if data.get("code") == 0 and new_at:
        new_rt = str(inner.get("refreshToken") or inner.get("refresh_token") or rt).strip()
        errs = validate_intl_credential_pair(new_at, new_rt)
        if errs:
            return {"ok": False, "message": "刷新后的国际版凭据校验未通过：" + "；".join(errs)}
        return {
            "ok": True,
            "access_token": new_at,
            "refresh_token": new_rt,
            "message": "国际版令牌已成功续期",
        }
    msg = str(data.get("msg") or data.get("message") or f"状态码 {resp.status_code}")[:120]
    return {"ok": False, "message": f"国际版刷新失败：{msg}"}


def probe_intl_connectivity(proxy: str = "") -> dict:
    """探测当前网络（或所配代理）访问 workbuddy.ai 认证网关的连通性与延迟。"""
    t0 = time.monotonic()
    clean_proxy = str(proxy or "").strip()
    mode_label = "通过代理" if clean_proxy else "直连"
    try:
        with _new_intl_session(clean_proxy) as sess:
            resp = sess.get(f"{INTL_BASE}/", headers={"User-Agent": INTL_UA}, timeout=12, allow_redirects=True)
        cost_ms = int((time.monotonic() - t0) * 1000)
        if resp.status_code < 500:
            return {
                "ok": True,
                "mode": "proxy" if clean_proxy else "direct",
                "latency_ms": cost_ms,
                "status_code": resp.status_code,
                "message": f"{mode_label}访问 workbuddy.ai 正常（状态码 {resp.status_code}，延迟 {cost_ms} 毫秒）",
            }
        return {
            "ok": False,
            "mode": "proxy" if clean_proxy else "direct",
            "latency_ms": cost_ms,
            "status_code": resp.status_code,
            "message": f"{mode_label}返回服务端异常（状态码 {resp.status_code}，延迟 {cost_ms} 毫秒）",
        }
    except Exception as exc:
        cost_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False,
            "mode": "proxy" if clean_proxy else "direct",
            "latency_ms": cost_ms,
            "status_code": 0,
            "message": f"{mode_label}连接失败（{cost_ms} 毫秒）：{_sanitize_net_err(exc, clean_proxy)}",
        }
