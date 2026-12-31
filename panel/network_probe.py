# -*- coding: utf-8 -*-
"""网络与代理中心真实探针：出口地址归属探测与 8 大平台 + 电报通道目标接口实测。"""

import re
import time
import urllib.parse

import requests

from .intl_login_client import probe_intl_connectivity
from .login_client import SEND_SMS_URL, _headers as _cn_headers
from .platform_auth import (
    RACCOON_AUTH_BASE,
    _is_raccoon_geo_blocked,
    _raccoon_headers,
)

# 全平台网络路由元数据（按控制中心展示顺序排列）
NETWORK_TARGETS = (
    {
        "id": "cn",
        "name": "WorkBuddy 国内版",
        "short_name": "WB 国内",
        "domain": "workbuddy.cn",
        "group": "cn_platforms",
        "recommend": "cn",
        "recommend_label": "推荐中国大陆出口",
        "supports_proxy": True,
        "desc": "短信登录、令牌续期与国内签到（海外机房走大陆代理可规避 12155 风控）",
    },
    {
        "id": "raccoon",
        "name": "商汤小浣熊",
        "short_name": "小浣熊",
        "domain": "xiaohuanxiong.com",
        "group": "cn_platforms",
        "recommend": "cn",
        "recommend_label": "推荐中国大陆出口",
        "supports_proxy": True,
        "desc": "微信扫码轮询、续期与每日余额巡检（海外出口易触发 403 地区拦截）",
    },
    {
        "id": "intl",
        "name": "WorkBuddy 国际版",
        "short_name": "WB 国际",
        "domain": "workbuddy.ai",
        "group": "global_platforms",
        "recommend": "global",
        "recommend_label": "推荐海外直连或代理",
        "supports_proxy": True,
        "desc": "国际版网页授权、活跃上报与积分保活（海外机房默认直连即可）",
    },
    {
        "id": "qoder_cn",
        "name": "Qoder 国内版",
        "short_name": "Qoder 国内",
        "domain": "qoder.com.cn",
        "group": "cn_platforms",
        "recommend": "cn",
        "recommend_label": "推荐中国大陆出口",
        "supports_proxy": True,
        "desc": "Qoder 中国版设备授权、每日额度领取与令牌续期",
    },
    {
        "id": "qoder_global",
        "name": "Qoder 国际版",
        "short_name": "Qoder 国际",
        "domain": "qoder.com",
        "group": "global_platforms",
        "recommend": "global",
        "recommend_label": "推荐海外直连或代理",
        "supports_proxy": True,
        "desc": "Qoder 国际版设备授权、每日额度领取与令牌续期",
    },
    {
        "id": "minimax",
        "name": "MiniMax 编程版",
        "short_name": "MiniMax",
        "domain": "agent.minimax.cn",
        "group": "cn_platforms",
        "recommend": "cn",
        "recommend_label": "按站点就近选择",
        "supports_proxy": True,
        "desc": "MiniMax Code 设备授权与每日签到（国内站推荐大陆出口，国际站推荐海外）",
    },
    {
        "id": "doubaowork",
        "name": "豆包工作",
        "short_name": "豆包工作",
        "domain": "doubao.com",
        "group": "cn_platforms",
        "recommend": "cn",
        "recommend_label": "推荐中国大陆出口",
        "supports_proxy": True,
        "desc": "基于会话 Cookie 的豆包工作纯接口每日奖励巡检",
    },
    {
        "id": "telegram",
        "name": "电报推送通道",
        "short_name": "电报通知",
        "domain": "api.telegram.org",
        "group": "global_platforms",
        "recommend": "global",
        "recommend_label": "推荐海外直连或代理",
        "supports_proxy": True,
        "desc": "签到战报推送通道（海外服务器直连即可，国内服务器可绑定海外代理）",
    },
    {
        "id": "trae",
        "name": "Trae 自动签到",
        "short_name": "Trae",
        "domain": "trae.cn",
        "group": "cn_platforms",
        "recommend": "cn",
        "recommend_label": "上游暂不透传代理",
        "supports_proxy": False,
        "desc": "当前上游 Trae 签到与监控引擎暂未开放代理参数，默认跟随本机网络直连",
    },
)

NETWORK_TARGET_MAP = {item["id"]: item for item in NETWORK_TARGETS}
PROXY_SUPPORTED_TARGETS = tuple(item["id"] for item in NETWORK_TARGETS if item["supports_proxy"])

NETWORK_GROUPS = {
    "cn_platforms": {
        "id": "cn_platforms",
        "label": "全部国内平台",
        "targets": tuple(
            item["id"]
            for item in NETWORK_TARGETS
            if item["supports_proxy"] and item["group"] == "cn_platforms"
        ),
    },
    "global_platforms": {
        "id": "global_platforms",
        "label": "全部海外平台与电报",
        "targets": tuple(
            item["id"]
            for item in NETWORK_TARGETS
            if item["supports_proxy"] and item["group"] == "global_platforms"
        ),
    },
    "all": {
        "id": "all",
        "label": "全部支持代理的目标",
        "targets": PROXY_SUPPORTED_TARGETS,
    },
}

IPIP_RE = re.compile(r"IP[：:]\s*([0-9a-fA-F.:]+)\s+来自于[：:]\s*(.+)")
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/138.0.0.0 Safari/537.36"
)


def _redact_proxy_error(exc: Exception, proxy_url: str = "") -> str:
    """将网络异常转为简明简体中文并彻底抹除代理鉴权信息。"""
    if isinstance(exc, requests.exceptions.SSLError):
        return "安全传输证书校验失败，请检查代理链路是否存在证书劫持或核对服务器系统时间与根证书"
    if isinstance(exc, requests.exceptions.ProxyError):
        raw = str(exc)
        if "407" in raw:
            return "代理服务器鉴权失败（HTTP 407），请核对代理用户名与密码"
        if "403" in raw:
            return "代理服务器拒绝转发该目标域名（HTTP 403，可能不在代理白名单内）"
        return "代理服务器连接失败，请检查代理地址、端口或隧道是否在线"
    if isinstance(exc, requests.Timeout):
        return "探测请求超时，请检查目标线路连通性"
    if isinstance(exc, requests.ConnectionError):
        return "无法建立网络连接，请检查网络或代理出口状态"
    text = str(exc)
    clean_p = str(proxy_url or "").strip()
    if clean_p and clean_p in text:
        text = text.replace(clean_p, "[代理地址已脱敏]")
    text = re.sub(r"(https?|socks[45][ah]?)://[^\s/]+@", r"\1://***@", text, flags=re.IGNORECASE)
    return text[:140]


def _make_probe_session(proxy_url: str = "") -> requests.Session:
    sess = requests.Session()
    sess.trust_env = False
    clean = str(proxy_url or "").strip()
    if clean:
        sess.proxies = {"http": clean, "https": clean}
    return sess


def _classify_cn_mainland(location: str) -> bool:
    loc = str(location or "").strip()
    if not loc or "中国" not in loc:
        return False
    for non_mainland in ("香港", "澳门", "台湾", "香港特别行政区", "澳门特别行政区"):
        if non_mainland in loc:
            return False
    return True


def probe_proxy_exit(proxy_url: str = "", timeout: int = 10) -> dict:
    """真实探测指定代理（或本机直连）的公网出口地址、归属地与往返延迟。"""
    clean_proxy = str(proxy_url or "").strip()
    t0 = time.monotonic()
    last_err = ""
    try:
        with _make_probe_session(clean_proxy) as sess:
            try:
                resp = sess.get(
                    "https://myip.ipip.net",
                    headers={"User-Agent": DEFAULT_UA},
                    timeout=timeout,
                )
                latency_ms = int((time.monotonic() - t0) * 1000)
                if resp.status_code == 200 and resp.text:
                    line = resp.text.strip().splitlines()[0].strip()
                    m = IPIP_RE.search(line)
                    if m:
                        exit_ip = m.group(1).strip()
                        loc = re.sub(r"\s+", " ", m.group(2).strip())
                        is_cn = _classify_cn_mainland(loc)
                        return {
                            "ok": True,
                            "exit_ip": exit_ip,
                            "location": loc,
                            "is_cn_mainland": is_cn,
                            "latency_ms": latency_ms,
                            "used_proxy": bool(clean_proxy),
                            "message": f"连通正常（{latency_ms} ms）· 出口 {exit_ip}（{loc}）",
                        }
            except Exception as exc:
                last_err = _redact_proxy_error(exc, clean_proxy)
                if isinstance(exc, requests.exceptions.ProxyError):
                    return {
                        "ok": False,
                        "exit_ip": "",
                        "location": "",
                        "is_cn_mainland": False,
                        "latency_ms": int((time.monotonic() - t0) * 1000),
                        "used_proxy": bool(clean_proxy),
                        "message": last_err,
                    }

            # 回落只读出口地址探测（不依赖单站）
            t1 = time.monotonic()
            resp2 = sess.get(
                "https://api.ipify.org?format=json",
                headers={"User-Agent": DEFAULT_UA},
                timeout=timeout,
            )
            latency_ms = int((time.monotonic() - t1) * 1000)
            if resp2.status_code == 200:
                data = resp2.json() if resp2.content else {}
                exit_ip = str((data or {}).get("ip") or "").strip()
                if exit_ip:
                    return {
                        "ok": True,
                        "exit_ip": exit_ip,
                        "location": "归属地待解析",
                        "is_cn_mainland": False,
                        "latency_ms": latency_ms,
                        "used_proxy": bool(clean_proxy),
                        "message": f"连通正常（{latency_ms} ms）· 出口 {exit_ip}",
                    }
    except Exception as exc:
        last_err = _redact_proxy_error(exc, clean_proxy)

    return {
        "ok": False,
        "exit_ip": "",
        "location": "",
        "is_cn_mainland": False,
        "latency_ms": int((time.monotonic() - t0) * 1000),
        "used_proxy": bool(clean_proxy),
        "message": last_err or "出口地址探测失败，请检查网络或代理配置",
    }


def probe_target_connectivity(
    target: str,
    proxy_url: str = "",
    extra_base_url: str = "",
    timeout: int = 12,
) -> dict:
    """对指定平台的真实业务入口执行只读连通探测（零发短信、零消耗额度、不绕过风控）。"""
    tid = str(target or "").strip().lower()
    meta = NETWORK_TARGET_MAP.get(tid)
    if not meta:
        return {"ok": False, "target": tid, "message": f"不支持的探测目标：{tid}"}
    if not meta["supports_proxy"]:
        return {
            "ok": True,
            "target": tid,
            "unsupported": True,
            "latency_ms": 0,
            "message": "该平台当前上游引擎暂不支持独立代理，默认走服务器本机直连",
        }

    clean_proxy = str(proxy_url or "").strip()
    t0 = time.monotonic()

    if tid == "intl":
        res = probe_intl_connectivity(proxy=clean_proxy)
        return {
            "ok": bool(res.get("ok")),
            "target": tid,
            "used_proxy": bool(clean_proxy),
            "latency_ms": int(res.get("latency_ms") or int((time.monotonic() - t0) * 1000)),
            "message": str(res.get("message") or ""),
        }

    try:
        with _make_probe_session(clean_proxy) as sess:
            if tid == "raccoon":
                resp = sess.post(
                    RACCOON_AUTH_BASE + "/login_with_qrcode_code",
                    headers=_raccoon_headers(),
                    json={"qrcode_code": "0123456789abcdef0123456789abcdef"},
                    timeout=timeout,
                )
                latency_ms = int((time.monotonic() - t0) * 1000)
                try:
                    payload = resp.json() if resp.content else {}
                except Exception:
                    payload = {}
                if _is_raccoon_geo_blocked(resp, payload):
                    return {
                        "ok": False,
                        "target": tid,
                        "blocked": True,
                        "http_status": resp.status_code,
                        "used_proxy": bool(clean_proxy),
                        "latency_ms": latency_ms,
                        "message": f"商汤小浣熊接口返回 HTTP 403 地区拦截（{latency_ms} ms），请切换为中国大陆代理线路",
                    }
                if resp.status_code == 200 and isinstance(payload, dict) and payload.get("code") == 0:
                    return {
                        "ok": True,
                        "target": tid,
                        "http_status": 200,
                        "used_proxy": bool(clean_proxy),
                        "latency_ms": latency_ms,
                        "message": f"商汤小浣熊扫码接口放行正常（HTTP 200 · {latency_ms} ms）",
                    }
                return {
                    "ok": False,
                    "target": tid,
                    "http_status": resp.status_code,
                    "used_proxy": bool(clean_proxy),
                    "latency_ms": latency_ms,
                    "message": f"商汤小浣熊接口返回异常状态（HTTP {resp.status_code} · {latency_ms} ms）",
                }

            if tid == "cn":
                resp = sess.post(
                    SEND_SMS_URL,
                    headers=_cn_headers(),
                    json={"phone": ""},
                    timeout=timeout,
                )
                latency_ms = int((time.monotonic() - t0) * 1000)
                try:
                    payload = resp.json() if resp.content else {}
                except Exception:
                    payload = {}
                if isinstance(payload, dict) and payload.get("code") is not None:
                    mode_txt = "经国内代理" if clean_proxy else "本机直连"
                    warn_tip = "" if clean_proxy else "（注意：若本机为海外机房，真实发码仍易触发 12155 风控）"
                    return {
                        "ok": True,
                        "target": tid,
                        "http_status": resp.status_code,
                        "used_proxy": bool(clean_proxy),
                        "latency_ms": latency_ms,
                        "message": f"WorkBuddy 国内版短信网关可达（{mode_txt} · {latency_ms} ms）{warn_tip}",
                    }
                return {
                    "ok": False,
                    "target": tid,
                    "http_status": resp.status_code,
                    "used_proxy": bool(clean_proxy),
                    "latency_ms": latency_ms,
                    "message": f"WorkBuddy 国内版接口响应异常（HTTP {resp.status_code} · {latency_ms} ms）",
                }

            # 其余平台与电报接口采用只读 HEAD/GET 探测
            url_map = {
                "qoder_cn": "https://qoder.com.cn/",
                "qoder_global": "https://qoder.com/",
                "minimax": "https://agent.minimax.cn/",
                "doubaowork": "https://www.doubao.com/",
                "telegram": (str(extra_base_url or "").strip().rstrip("/") or "https://api.telegram.org") + "/",
            }
            target_url = url_map[tid]
            resp = sess.get(
                target_url,
                headers={"User-Agent": DEFAULT_UA},
                timeout=timeout,
                allow_redirects=False,
            )
            latency_ms = int((time.monotonic() - t0) * 1000)
            # 电报根路径返回 200/302/404 均代表成功抵达电报网关；其余站点 < 500 且非 403 即判通
            if tid == "telegram":
                ok = resp.status_code < 500
            else:
                ok = resp.status_code < 500 and resp.status_code != 403
            host_show = urllib.parse.urlsplit(target_url).hostname or meta["domain"]
            if ok:
                return {
                    "ok": True,
                    "target": tid,
                    "http_status": resp.status_code,
                    "used_proxy": bool(clean_proxy),
                    "latency_ms": latency_ms,
                    "message": f"{meta['name']} 接口可达（{host_show} · HTTP {resp.status_code} · {latency_ms} ms）",
                }
            return {
                "ok": False,
                "target": tid,
                "http_status": resp.status_code,
                "used_proxy": bool(clean_proxy),
                "latency_ms": latency_ms,
                "message": f"{meta['name']} 返回受限或异常（{host_show} · HTTP {resp.status_code} · {latency_ms} ms）",
            }
    except Exception as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        return {
            "ok": False,
            "target": tid,
            "used_proxy": bool(clean_proxy),
            "latency_ms": latency_ms,
            "message": f"{meta['name']} 探测失败（{latency_ms} ms）：{_redact_proxy_error(exc, clean_proxy)}",
        }
