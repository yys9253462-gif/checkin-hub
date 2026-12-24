# -*- coding: utf-8 -*-
"""国内版短信验证码登录与单账号令牌刷新接口封装（协议严格对齐上游 workbuddy_login.py 与引擎）。"""

import re
import secrets
import time
import urllib.parse
import requests

from .storage import decode_jwt_payload, validate_credential_pair

# 国内版官方登录与令牌刷新接口常量（严格对齐 engine/workbuddy_login.py v2.1 与官方网页设备授权协议）
CN_BASE = "https://www.workbuddy.cn"
REFRESH_DOMAIN = "www.workbuddy.cn"
SEND_SMS_URL = f"{CN_BASE}/v2/plugin/login/send-sms"
LOGIN_URL = f"{CN_BASE}/v2/plugin/login/token"
REFRESH_URL = "https://copilot.tencent.com/v2/plugin/auth/token/refresh"
CN_OAUTH_STATE_URL = f"{CN_BASE}/v2/plugin/auth/state"
CN_OAUTH_TOKEN_URL = f"{CN_BASE}/v2/plugin/auth/token"
CN_OAUTH_ACCOUNT_URL = f"{CN_BASE}/v2/plugin/login/account"
CN_OAUTH_PLATFORM = "workbuddy"
CN_OAUTH_UA = "WorkBuddy/5.7.0"
CN_OAUTH_RETRY_CODE = 11217
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.7204.251 Safari/537.36"
)

PHONE_RE = re.compile(r"^\+?\d{6,15}$")
CN_MOBILE_RE = re.compile(r"^1\d{10}$")
SMS_CODE_RE = re.compile(r"^\d{4,8}$")


def normalize_phone(phone: str) -> str:
    """清洗手机号输入：去除空格横杠，若带 +86/0086/86 前缀且后接 11 位国内手机号则剥离国家码。"""
    raw = re.sub(r"[\s\-()]+", "", str(phone or "").strip())
    if not raw:
        return ""
    for prefix in ("+86", "0086", "86"):
        if raw.startswith(prefix):
            rest = raw[len(prefix):]
            if CN_MOBILE_RE.match(rest):
                return rest
    return raw


def _headers() -> dict:
    return {
        "Content-Type": "application/json",
        "Accept": "application/json, text/plain, */*",
        "Origin": CN_BASE,
        "Referer": f"{CN_BASE}/",
        "User-Agent": DEFAULT_UA,
    }


def _new_request_id() -> str:
    """生成带毫秒时间戳前缀的 32 位十六进制请求标识。"""
    ts_hex = f"{int(time.time() * 1000):012x}"[-12:]
    return ts_hex + secrets.token_hex(10)


def _new_session(proxy: str = "") -> requests.Session:
    sess = requests.Session()
    sess.trust_env = False
    clean_proxy = str(proxy or "").strip()
    if clean_proxy:
        sess.proxies = {"http": clean_proxy, "https": clean_proxy}
    return sess


def _format_net_error(exc: Exception, has_proxy: bool = False) -> str:
    """将网络层异常转换为易读的简体中文提示。"""
    if isinstance(exc, requests.exceptions.ProxyError):
        return "国内版代理连接失败，请核对代理地址、端口或鉴权信息"
    if isinstance(exc, requests.Timeout):
        return "请求超时，请检查网络或代理连通性后重试"
    if isinstance(exc, requests.ConnectionError):
        if has_proxy:
            return "通过国内版代理连接官方认证服务失败，请确认代理可用"
        return "网络连接失败，无法访问官方认证服务"
    return str(exc)[:100]


def _parse_json_dict(resp: requests.Response) -> tuple:
    """安全解析响应体为字典，避免非 JSON 或数组/空值导致崩溃。"""
    try:
        data = resp.json()
    except Exception:
        return None, f"接口返回异常响应（状态码 {resp.status_code}）"
    if not isinstance(data, dict):
        return None, f"接口返回格式异常（状态码 {resp.status_code}）"
    return data, ""


def send_sms_code(phone: str, proxy: str = "") -> dict:
    """向国内版手机号发送短信验证码（可选透传国内版专属代理）。"""
    clean_phone = normalize_phone(phone)
    clean_proxy = str(proxy or "").strip()
    if not PHONE_RE.match(clean_phone):
        return {"ok": False, "message": "手机号格式不正确，请输入 11 位国内手机号"}
    try:
        with _new_session(clean_proxy) as sess:
            resp = sess.post(
                SEND_SMS_URL,
                headers=_headers(),
                json={"phone": clean_phone},
                timeout=20,
            )
        data, parse_err = _parse_json_dict(resp)
        if parse_err:
            return {"ok": False, "message": f"发送短信失败：{parse_err}"}
    except Exception as exc:
        return {"ok": False, "message": f"发送短信请求异常：{_format_net_error(exc, has_proxy=bool(clean_proxy))}"}

    if data.get("code") == 0:
        inner = data.get("data") if isinstance(data.get("data"), dict) else {}
        expires_in = inner.get("expires_in", 300)
        return {
            "ok": True,
            "expires_in": expires_in,
            "message": f"验证码已发送，有效期约 {expires_in} 秒，请尽快输入",
        }

    raw_msg = str(data.get("msg") or f"状态码 {resp.status_code}")
    low = raw_msg.lower()
    hint = raw_msg
    if "keycloak spi" in low or "400" in low:
        hint = f"{raw_msg}（手机号格式可能有误或暂不支持短信登录）"
    elif "12155" in raw_msg or "频繁" in raw_msg or "frequent" in low or "too many" in low:
        if clean_proxy:
            hint = f"{raw_msg}（发送过于频繁或当前代理出口 IP 触发风控，请稍后再试或更换纯净中国大陆出口代理）"
        else:
            hint = (
                f"{raw_msg}（若近期未发送过验证码仍报 12155，通常为海外机房出口 IP 触发国内短信防刷风控；"
                "可前往「定时与策略 → 签到任务运行策略」为国内版配置中国大陆代理，或在电脑端登录后点击「导入凭据」直接导入）"
            )
    return {"ok": False, "message": f"发送失败：{hint}"}


def verify_and_refresh_token(refresh_token: str, access_token: str = "", proxy: str = "") -> dict:
    """用刷新令牌向国内版接口换发一对新凭据并做结构校验（可选透传国内版专属代理）。"""
    rt = str(refresh_token or "").strip()
    at = str(access_token or "").strip()
    clean_proxy = str(proxy or "").strip()
    if not rt:
        return {"ok": False, "message": "缺少刷新令牌，无法续期"}
    headers = {
        "X-Refresh-Token": rt,
        "X-Auth-Refresh-Source": "plugin",
        "X-Request-ID": _new_request_id(),
        "X-Domain": REFRESH_DOMAIN,
        "Content-Type": "application/json",
        "Accept": "application/json, text/plain, */*",
        "Origin": CN_BASE,
        "Referer": f"{CN_BASE}/",
        "User-Agent": DEFAULT_UA,
    }
    uid = ""
    if at:
        headers["Authorization"] = f"Bearer {at}"
        uid = str(decode_jwt_payload(at).get("sub") or "").strip()
    if not uid:
        uid = str(decode_jwt_payload(rt).get("sub") or "").strip()
    if uid:
        headers["X-User-Id"] = uid
    try:
        with _new_session(clean_proxy) as sess:
            resp = sess.post(REFRESH_URL, headers=headers, json={}, timeout=20)
        data, parse_err = _parse_json_dict(resp)
        if parse_err:
            return {"ok": False, "message": f"刷新失败：{parse_err}"}
    except Exception as exc:
        return {"ok": False, "message": f"刷新请求异常：{_format_net_error(exc, has_proxy=bool(clean_proxy))}"}

    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    if data.get("code") == 0 and inner.get("accessToken"):
        new_at = str(inner["accessToken"]).strip()
        new_rt = str(inner.get("refreshToken") or rt).strip()
        errs = validate_credential_pair(new_at, new_rt)
        if errs:
            return {"ok": False, "message": "刷新后凭据校验未通过：" + "；".join(errs)}
        return {
            "ok": True,
            "access_token": new_at,
            "refresh_token": new_rt,
            "message": "刷新令牌有效，已换发最新凭据",
        }
    return {"ok": False, "message": f"刷新失败：{str(data.get('msg') or resp.status_code)[:120]}"}


def login_with_sms(phone: str, sms_code: str, verify_refresh: bool = False, proxy: str = "") -> dict:
    """使用手机号与短信验证码登录国内版，校验结构后返回新令牌对（可选透传国内版专属代理）。"""
    clean_phone = normalize_phone(phone)
    clean_code = str(sms_code or "").strip()
    clean_proxy = str(proxy or "").strip()
    if not PHONE_RE.match(clean_phone):
        return {"ok": False, "message": "手机号格式不正确"}
    if not SMS_CODE_RE.match(clean_code):
        return {"ok": False, "message": "验证码格式不正确，请输入短信中的数字验证码"}

    try:
        with _new_session(clean_proxy) as sess:
            resp = sess.post(
                LOGIN_URL,
                headers=_headers(),
                json={"login_method": "phone", "phone": clean_phone, "sms_code": clean_code},
                timeout=30,
            )
        data, parse_err = _parse_json_dict(resp)
        if parse_err:
            return {"ok": False, "message": f"登录失败：{parse_err}"}
    except Exception as exc:
        return {"ok": False, "message": f"登录请求异常：{_format_net_error(exc, has_proxy=bool(clean_proxy))}"}

    if data.get("code") != 0:
        raw_msg = str(data.get("msg") or f"状态码 {resp.status_code}")
        low = raw_msg.lower()
        if "code" in low or "验证码" in raw_msg or "expire" in low:
            raw_msg = f"{raw_msg}（验证码可能已过期或填错）"
        return {"ok": False, "message": f"登录失败：{raw_msg}"}

    body = data.get("data") if isinstance(data.get("data"), dict) else {}
    at = str(body.get("accessToken") or body.get("access_token") or "").strip()
    rt = str(body.get("refreshToken") or body.get("refresh_token") or "").strip()
    errs = validate_credential_pair(at, rt)
    if errs:
        return {"ok": False, "message": "服务端返回凭据校验未通过：" + "；".join(errs)}

    if verify_refresh:
        ref = verify_and_refresh_token(rt, at, proxy=clean_proxy)
        if not ref["ok"]:
            return {"ok": False, "message": f"登录成功但刷新自检未通过：{ref['message']}"}
        at = ref["access_token"]
        rt = ref["refresh_token"]

    resolved_phone = normalize_phone(str(decode_jwt_payload(at).get("preferred_username") or clean_phone))
    return {
        "ok": True,
        "phone": resolved_phone or clean_phone,
        "access_token": at,
        "refresh_token": rt,
        "message": "短信登录成功，凭据校验通过",
    }


def _cn_oauth_anon_headers() -> dict:
    """国内版官方网页设备授权匿名请求头。"""
    return {
        "User-Agent": CN_OAUTH_UA,
        "Accept": "application/json",
        "Content-Type": "application/json",
        "X-Domain": REFRESH_DOMAIN,
        "X-No-Authorization": "true",
        "X-No-User-Id": "true",
        "X-No-Enterprise-Id": "true",
        "X-No-Department-Info": "true",
    }


def start_cn_device_login(proxy: str = "") -> dict:
    """第一步：向国内版申请网页设备授权会话（支持浏览器微信扫码/官方网页登录，彻底规避机房 12155 短信风控）。"""
    clean_proxy = str(proxy or "").strip()
    url = f"{CN_OAUTH_STATE_URL}?platform={CN_OAUTH_PLATFORM}"
    try:
        with _new_session(clean_proxy) as sess:
            resp = sess.post(url, headers=_cn_oauth_anon_headers(), json={}, timeout=20)
        data, parse_err = _parse_json_dict(resp)
        if parse_err:
            return {"ok": False, "message": f"申请国内版网页授权链接失败：{parse_err}"}
    except Exception as exc:
        return {"ok": False, "message": f"申请国内版网页授权链接异常：{_format_net_error(exc, has_proxy=bool(clean_proxy))}"}

    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    state = str(inner.get("state") or "").strip()
    auth_url = str(inner.get("authUrl") or "").strip()
    if not state or not auth_url:
        msg = str(data.get("msg") or data.get("message") or f"状态码 {resp.status_code}")[:100]
        return {"ok": False, "message": f"国内版未返回有效授权链接：{msg}"}
    return {
        "ok": True,
        "state": state,
        "auth_url": auth_url,
        "expires_in": 300,
        "message": "已生成国内版官方授权链接，请在浏览器中完成微信扫码或官方网页登录",
    }


def fetch_cn_account_info(state: str, access_token: str, proxy: str = "") -> dict:
    """授权完成后查询国内版账号信息（获取手机号/昵称，非关键步骤失败安全降级）。"""
    clean_state = str(state or "").strip()
    clean_at = str(access_token or "").strip()
    if not clean_state or not clean_at:
        return {}
    url = f"{CN_OAUTH_ACCOUNT_URL}?state={urllib.parse.quote(clean_state, safe='')}"
    headers = {
        "User-Agent": CN_OAUTH_UA,
        "Accept": "application/json",
        "Authorization": f"Bearer {clean_at}",
        "X-Domain": REFRESH_DOMAIN,
        "X-No-User-Id": "true",
        "X-No-Enterprise-Id": "true",
        "X-No-Department-Info": "true",
    }
    try:
        with _new_session(proxy) as sess:
            for _ in range(2):
                resp = sess.get(url, headers=headers, timeout=12)
                data, err = _parse_json_dict(resp)
                if not err:
                    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
                    if inner:
                        return inner
                time.sleep(0.4)
    except Exception:
        pass
    return {}


def poll_cn_device_login(state: str, proxy: str = "", target_phone: str = "") -> dict:
    """第二步：单次轮询国内版网页设备授权结果，返回 pending / done / error。"""
    clean_state = str(state or "").strip()
    clean_proxy = str(proxy or "").strip()
    if not clean_state:
        return {"ok": False, "status": "error", "message": "缺少国内版授权会话标识"}

    url = f"{CN_OAUTH_TOKEN_URL}?state={urllib.parse.quote(clean_state, safe='')}"
    try:
        with _new_session(clean_proxy) as sess:
            resp = sess.get(url, headers=_cn_oauth_anon_headers(), timeout=15)
        data, parse_err = _parse_json_dict(resp)
        if parse_err:
            return {"ok": False, "status": "error", "message": f"轮询国内版授权结果失败：{parse_err}"}
    except Exception as exc:
        return {"ok": False, "status": "error", "message": f"轮询国内版授权异常：{_format_net_error(exc, has_proxy=bool(clean_proxy))}"}

    inner = data.get("data") if isinstance(data.get("data"), dict) else {}
    at = str(inner.get("accessToken") or inner.get("access_token") or "").strip()
    if at:
        rt = str(inner.get("refreshToken") or inner.get("refresh_token") or "").strip()
        errs = validate_credential_pair(at, rt)
        if errs:
            return {"ok": False, "status": "error", "message": "获取到的国内版凭据校验未通过：" + "；".join(errs)}

        jwt_pay = decode_jwt_payload(at)
        acct_info = fetch_cn_account_info(clean_state, at, proxy=clean_proxy)

        candidates = [
            jwt_pay.get("preferred_username"),
            jwt_pay.get("phone_number"),
            acct_info.get("phone"),
            acct_info.get("mobile"),
            acct_info.get("phoneNumber"),
            acct_info.get("username"),
        ]
        resolved_phone = ""
        for cand in candidates:
            norm = normalize_phone(str(cand or ""))
            if CN_MOBILE_RE.match(norm):
                resolved_phone = norm
                break
        if not resolved_phone:
            fallback_target = normalize_phone(target_phone)
            if fallback_target and PHONE_RE.match(fallback_target):
                resolved_phone = fallback_target
        if not resolved_phone:
            for cand in (
                jwt_pay.get("preferred_username"),
                acct_info.get("uid"),
                jwt_pay.get("sub"),
            ):
                s = str(cand or "").strip()
                if s:
                    resolved_phone = s[:32]
                    break
        nickname = str(acct_info.get("nickname") or acct_info.get("name") or "").strip()
        return {
            "ok": True,
            "status": "done",
            "phone": resolved_phone,
            "nickname": nickname,
            "access_token": at,
            "refresh_token": rt,
            "message": "国内版网页授权成功，凭据校验通过",
        }

    code = data.get("code")
    if code in (CN_OAUTH_RETRY_CODE, 0, None):
        return {"ok": True, "status": "pending", "message": "等待你在浏览器中完成国内版登录并同意授权..."}
    msg = str(data.get("msg") or data.get("message") or f"状态码 {resp.status_code}")[:120]
    return {"ok": False, "status": "error", "message": f"国内版网页授权失败：{msg}"}
