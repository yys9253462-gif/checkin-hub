# -*- coding: utf-8 -*-
"""WorkBuddy 自动签到管理面板 HTTP 服务端与命令行入口。"""

import argparse
import ipaddress
import json
import mimetypes
import os
import signal
import sys
import threading
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import PANEL_VERSION
from .auth import AuthManager, verify_password
from .intl_login_client import (
    poll_intl_device_login,
    probe_intl_connectivity,
    refresh_intl_token,
    start_intl_device_login,
)
from .login_client import (
    login_with_sms,
    poll_cn_device_login,
    send_sms_code,
    start_cn_device_login,
    verify_and_refresh_token,
)
from .network_probe import (
    NETWORK_TARGET_MAP,
    probe_proxy_exit,
    probe_target_connectivity,
)
from .platform_auth import (
    exchange_raccoon_web_callback,
    poll_minimax_device_login,
    poll_qoder_device_login,
    poll_raccoon_qr_login,
    refresh_minimax_credential,
    refresh_qoder_credential,
    refresh_raccoon_credential,
    start_minimax_device_login,
    start_qoder_device_login,
    start_raccoon_qr_login,
    start_raccoon_web_login,
)
from .platforms import (
    ALL_PLATFORM_IDS,
    GENERIC_PLATFORM_IDS,
    PLATFORM_ORDER,
    PLATFORM_REGISTRY,
    UPSTREAM_ENGINE_GROUPS,
    _normalize_platform_entry,
    export_platform_credentials,
    get_platform_export_formats,
    inspect_platform_import_preview_meta,
    is_generic_platform,
    parse_platform_import_payload,
)
from .runner import RunManager, send_direct_test_notification
from .scheduler import ScheduleManager
from .self_upgrade import PanelSelfUpgradeManager
from .version_checker import VersionCheckManager
from .storage import (
    CREDENTIAL_EXPORT_FORMATS,
    INTL_EXPORT_FORMATS,
    PanelStore,
    clean_points_number,
    inspect_token_meta,
    mask_intl_uid,
    mask_phone,
    now_str,
    parse_credential_payload,
    parse_intl_credential_payload,
    summarize_accounts_checkin_stats,
)

MAX_BODY_BYTES = 1024 * 1024 * 2  # 单次请求体上限 2 MB（兼容大批量账号凭据导入）
REQUEST_SOCKET_TIMEOUT = 30.0  # 防止慢速连接长期占用工作线程
DEFAULT_TRUSTED_PROXIES = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}

# 静态目录安全放行白名单扩展名及显式内容类型映射（兼容前端模块化拆分的脚本与样式，防系统注册表误判）
STATIC_ALLOWED_EXTENSIONS = frozenset({
    ".js",
    ".css",
    ".html",
    ".htm",
    ".svg",
    ".png",
    ".ico",
    ".webp",
    ".jpg",
    ".jpeg",
    ".woff2",
})
STATIC_MIME_OVERRIDES = {
    ".js": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".htm": "text/html; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".webp": "image/webp",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".woff2": "font/woff2",
}


def _normalize_ip_candidate(raw: str) -> str:
    """校验并规范化转发头中的单个网络地址候选值，拒绝非法或伪造字符串。"""
    text = str(raw or "").strip()
    if not text or len(text) > 64:
        return ""
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1 and "." in text:
        text = text.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return ""

# 严格本地零外链内容安全策略（兼容内联样式与本地静态资源）
STATIC_CSP_POLICY = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _load_trusted_proxies() -> set:
    """加载可信反向代理来源地址集合（默认仅信任本机环回地址）。"""
    proxies = set(DEFAULT_TRUSTED_PROXIES)
    extra = os.environ.get("WBPANEL_TRUSTED_PROXIES", "").strip()
    if extra:
        for item in extra.split(","):
            clean = item.strip()
            if clean:
                proxies.add(clean)
    return proxies


def _read_process_rss_mb() -> float:
    """读取当前面板进程常驻内存占用（兆字节，兼容不支持的平台）。"""
    try:
        status_file = Path("/proc/self/status")
        if status_file.exists():
            for line in status_file.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    kb = int(line.split()[1])
                    return round(kb / 1024.0, 1)
    except Exception:
        pass
    return 0.0


def _parse_single_account_id(path: str, prefix: str, suffix: str = "") -> str:
    """从单段账号路由中安全解析账号标识，禁止空值与多级路径。"""
    if not path.startswith(prefix):
        return ""
    if suffix:
        if not path.endswith(suffix):
            return ""
        raw_seg = path[len(prefix):-len(suffix)]
    else:
        raw_seg = path[len(prefix):]
    if not raw_seg or "/" in raw_seg:
        return ""
    decoded = urllib.parse.unquote(raw_seg).strip()
    if not decoded or "/" in decoded or "\\" in decoded or ".." in decoded:
        return ""
    return decoded


def _parse_query_int(query: dict, key: str, default: int, min_val: int, max_val: int, label: str) -> tuple:
    """安全解析查询参数整数，返回 (整数值, 错误信息)。"""
    raw_list = query.get(key)
    if not raw_list:
        return default, ""
    raw = str(raw_list[0]).strip()
    try:
        val = int(raw)
    except (TypeError, ValueError):
        return default, f"参数 {label} 格式无效，应为整数"
    return max(min_val, min(val, max_val)), ""


class PanelApp:
    """面板应用容器，统一持有存储、认证、执行器与调度器实例。"""

    def __init__(
        self,
        data_dir: str,
        engine_dir: str,
        static_dir: str = "",
        auto_version_check: bool = False,
    ):
        self.started_monotonic = time.monotonic()
        self.app_root = Path(__file__).resolve().parent.parent
        self.store = PanelStore(data_dir)
        self.store.mark_stale_runs_interrupted()
        self.store.ensure_all_active_platforms_scheduled()
        self.auth = AuthManager(self.store)
        self.runner = RunManager(self.store, engine_dir)
        self.scheduler = ScheduleManager(self.store, self.runner)
        self.version_checker = VersionCheckManager(
            self.runner,
            app_root=self.app_root,
            auto_enabled=bool(auto_version_check),
        )
        self.self_upgrader = PanelSelfUpgradeManager(self.app_root, self.store.data_dir)
        self.static_dir = Path(static_dir).resolve() if static_dir else (Path(__file__).resolve().parent / "static")
        self.trusted_proxies = _load_trusted_proxies()
        self._intl_oauth_lock = threading.Lock()
        self._intl_oauth_states = {}
        self._cn_oauth_lock = threading.Lock()
        self._cn_oauth_states = {}
        self._platform_auth_lock = threading.Lock()
        self._platform_auth_sessions = {}

    def register_platform_auth_session(self, auth_id: str, payload: dict) -> None:
        now_m = time.monotonic()
        with self._platform_auth_lock:
            expired = [k for k, v in self._platform_auth_sessions.items() if now_m - v.get("_ts", 0) > 660.0]
            for k in expired:
                self._platform_auth_sessions.pop(k, None)
            item = dict(payload or {})
            item["_ts"] = now_m
            self._platform_auth_sessions[auth_id] = item

    def get_platform_auth_session(self, auth_id: str):
        now_m = time.monotonic()
        with self._platform_auth_lock:
            item = self._platform_auth_sessions.get(auth_id)
            if not item:
                return None
            if now_m - item.get("_ts", 0) > 660.0:
                self._platform_auth_sessions.pop(auth_id, None)
                return None
            return dict(item)

    def consume_platform_auth_session(self, auth_id: str) -> None:
        with self._platform_auth_lock:
            self._platform_auth_sessions.pop(auth_id, None)

    def build_platforms_overview(self, cn_stats: dict = None, intl_stats: dict = None) -> list:
        """构建全部 8 大平台的统一元信息与统计汇总清单。"""
        engines_map = {e["id"]: e for e in self.runner.get_all_engines_info()}
        result = []
        for pid in PLATFORM_ORDER:
            meta = dict(PLATFORM_REGISTRY[pid])
            if pid == "cn":
                st = cn_stats or _calc_wb_account_stats(self.store.list_accounts_public())
            elif pid == "intl":
                st = intl_stats or _calc_wb_account_stats(self.store.list_intl_accounts_public())
            else:
                st = self.store.platforms.calc_platform_stats(pid)
            eng = engines_map.get(meta["engine_group"], {})
            meta["stats"] = st
            meta["engine"] = eng
            if is_generic_platform(pid):
                meta["export_formats"] = get_platform_export_formats(pid)
                meta["options"] = self.store.platforms.get_public_options(pid)
            result.append(meta)
        return result

    def register_intl_oauth_state(self, state_token: str) -> None:
        now_m = time.monotonic()
        with self._intl_oauth_lock:
            expired = [k for k, ts in self._intl_oauth_states.items() if now_m - ts > 660.0]
            for k in expired:
                self._intl_oauth_states.pop(k, None)
            self._intl_oauth_states[state_token] = now_m

    def has_valid_intl_oauth_state(self, state_token: str) -> bool:
        now_m = time.monotonic()
        with self._intl_oauth_lock:
            ts = self._intl_oauth_states.get(state_token)
            if ts is None:
                return False
            if now_m - ts > 660.0:
                self._intl_oauth_states.pop(state_token, None)
                return False
            return True

    def consume_intl_oauth_state(self, state_token: str) -> None:
        with self._intl_oauth_lock:
            self._intl_oauth_states.pop(state_token, None)

    def register_cn_oauth_state(self, state_token: str) -> None:
        now_m = time.monotonic()
        with self._cn_oauth_lock:
            expired = [k for k, ts in self._cn_oauth_states.items() if now_m - ts > 660.0]
            for k in expired:
                self._cn_oauth_states.pop(k, None)
            self._cn_oauth_states[state_token] = now_m

    def has_valid_cn_oauth_state(self, state_token: str) -> bool:
        now_m = time.monotonic()
        with self._cn_oauth_lock:
            ts = self._cn_oauth_states.get(state_token)
            if ts is None:
                return False
            if now_m - ts > 660.0:
                self._cn_oauth_states.pop(state_token, None)
                return False
            return True

    def consume_cn_oauth_state(self, state_token: str) -> None:
        with self._cn_oauth_lock:
            self._cn_oauth_states.pop(state_token, None)

    def get_cn_proxy(self) -> str:
        cfg = self.store.load_config()
        return str((cfg.get("task_options") or {}).get("cn_proxy") or "").strip()

    def get_intl_proxy(self) -> str:
        cfg = self.store.load_config()
        return str((cfg.get("intl_options") or {}).get("proxy") or "").strip()

    def uptime_seconds(self) -> int:
        return int(time.monotonic() - self.started_monotonic)


def _calc_wb_account_stats(acc_list: list) -> dict:
    """统计国内版/国际版账号健康度、积分与今日签到态势。"""
    h_cnt = sum(1 for a in acc_list if a["health"] == "healthy")
    ex_cnt = sum(1 for a in acc_list if a["health"] == "expiring")
    ed_cnt = sum(1 for a in acc_list if a["health"] == "expired")
    p_cnt = sum(1 for a in acc_list if a["health"] == "paused")
    en_cnt = sum(1 for a in acc_list if a["enabled"])
    tot_c = 0.0
    soon_c = 0.0
    soon_a = 0
    nd_list = []
    for acc in acc_list:
        sm = acc.get("last_summary") or {}
        c_num = sm.get("credits_num")
        if isinstance(c_num, (int, float)) and c_num > 0:
            tot_c += float(c_num)
        ed = sm.get("credits_expiry_detail") if isinstance(sm.get("credits_expiry_detail"), dict) else {}
        soon_pts = ed.get("soon_points")
        if isinstance(soon_pts, (int, float)) and soon_pts > 0:
            soon_c += float(soon_pts)
            soon_a += 1
        nd = str(ed.get("nearest_full_date") or "")
        n_left = ed.get("nearest_days_left")
        if nd and (n_left is None or n_left >= 0):
            nd_list.append(nd)
    ck_stats = summarize_accounts_checkin_stats(acc_list)
    return {
        "total_accounts": len(acc_list),
        "enabled_accounts": en_cnt,
        "healthy_accounts": h_cnt,
        "expiring_accounts": ex_cnt,
        "expired_accounts": ed_cnt,
        "paused_accounts": p_cnt,
        "total_credits": clean_points_number(tot_c),
        "expiring_soon_credits": clean_points_number(soon_c),
        "expiring_soon_accounts": soon_a,
        "nearest_credit_expiry_date": min(nd_list) if nd_list else "",
        **ck_stats,
    }


def make_handler(app: PanelApp):
    """构造绑定到指定 PanelApp 的请求处理器类。"""

    class PanelRequestHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            try:
                self.request.settimeout(REQUEST_SOCKET_TIMEOUT)
            except OSError:
                pass

        def handle_one_request(self):
            self._body_consumed = False
            try:
                return super().handle_one_request()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError):
                self.close_connection = True
            except Exception:
                self.close_connection = True

        def log_message(self, format_str, *args):
            # 静默常规访问日志，仅保留关键输出减少磁盘噪音
            return

        def _peer_ip(self) -> str:
            if self.client_address and len(self.client_address) >= 1:
                return str(self.client_address[0] or "unknown").strip()
            return "unknown"

        def _is_trusted_proxy(self) -> bool:
            return self._peer_ip() in app.trusted_proxies

        def _client_ip(self) -> str:
            """仅当对端属于可信反代时采信转发头：优先 X-Real-IP，回落 X-Forwarded-For 时从右向左防客户端伪造。"""
            peer = self._peer_ip()
            if self._is_trusted_proxy():
                real = _normalize_ip_candidate(self.headers.get("X-Real-IP", ""))
                if real:
                    return real[:64]
                fwd_raw = self.headers.get("X-Forwarded-For", "")
                if fwd_raw:
                    hops = []
                    for seg in fwd_raw.split(","):
                        ip_norm = _normalize_ip_candidate(seg)
                        if ip_norm:
                            hops.append(ip_norm)
                    # 从最右侧（可信反代追加侧）向左寻找第一个非可信代理的真实客户端地址
                    for hop in reversed(hops):
                        if hop not in app.trusted_proxies:
                            return hop[:64]
                    if hops:
                        return hops[-1][:64]
            return peer[:64]

        def _is_https(self) -> bool:
            if not self._is_trusted_proxy():
                return False
            proto = self.headers.get("X-Forwarded-Proto", "").strip().lower()
            return proto == "https"

        def _safe_content_length(self) -> tuple:
            """安全解析 Content-Length，返回 (字节数, 是否合法)。"""
            raw = self.headers.get("Content-Length")
            if raw is None or raw == "":
                return 0, True
            try:
                val = int(raw.strip())
                return (val, val >= 0)
            except ValueError:
                return -1, False

        def _send_bytes(
            self,
            status: int,
            payload: bytes,
            content_type: str,
            extra_headers: list = None,
            no_store: bool = False,
            with_csp: bool = False,
        ) -> None:
            # 提前拦截、存在未读完请求体或请求头畸形时主动关闭长连接，防止 HTTP/1.1 复用流错位
            length, length_valid = self._safe_content_length()
            has_chunked = "chunked" in str(self.headers.get("Transfer-Encoding") or "").lower()
            has_unread_body = (
                not length_valid
                or has_chunked
                or (length > 0 and not getattr(self, "_body_consumed", False))
            )
            if has_unread_body:
                self.close_connection = True
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(payload)))
            if has_unread_body:
                self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if with_csp:
                self.send_header("Content-Security-Policy", STATIC_CSP_POLICY)
            if no_store:
                self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for key, val in extra_headers:
                    self.send_header(key, val)
            self.end_headers()
            if self.command != "HEAD":
                try:
                    self.wfile.write(payload)
                except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                    self.close_connection = True

        def _send_json(self, status: int, data: dict, extra_headers: list = None) -> None:
            raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self._send_bytes(
                status,
                raw,
                "application/json; charset=utf-8",
                extra_headers=extra_headers,
                no_store=True,
                with_csp=False,
            )

        def _read_json_body(self) -> tuple:
            """读取并校验 JSON 对象请求体，返回 (对象或None, 错误消息, 状态码)。"""
            if "chunked" in str(self.headers.get("Transfer-Encoding") or "").lower():
                return None, "暂不支持分块传输请求，请提供明确的请求长度", HTTPStatus.LENGTH_REQUIRED
            length, valid = self._safe_content_length()
            if not valid:
                return None, "请求长度格式错误", HTTPStatus.BAD_REQUEST
            if length > MAX_BODY_BYTES:
                return None, "请求体过大，已拒绝处理", HTTPStatus.REQUEST_ENTITY_TOO_LARGE
            if length == 0:
                self._body_consumed = True
                return {}, "", HTTPStatus.OK
            raw = self.rfile.read(length)
            self._body_consumed = True
            if len(raw) < length:
                return None, "请求体传输不完整", HTTPStatus.BAD_REQUEST
            if not raw.strip():
                return {}, "", HTTPStatus.OK
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                return None, "请求内容不是合法的数据格式", HTTPStatus.BAD_REQUEST
            if not isinstance(parsed, dict):
                return None, "请求体根节点须为对象", HTTPStatus.BAD_REQUEST
            return parsed, "", HTTPStatus.OK

        def _require_auth(self, require_csrf: bool = False) -> bool:
            cookie_hdr = self.headers.get("Cookie", "")
            if not app.auth.is_authenticated(cookie_hdr):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"ok": False, "message": "未登录或登录态已过期，请重新登录"})
                return False
            if require_csrf:
                hdr = self.headers.get("X-Requested-With", "").strip().lower()
                if hdr != "fetch":
                    self._send_json(HTTPStatus.FORBIDDEN, {"ok": False, "message": "缺少安全校验请求头，操作已拦截"})
                    return False
            return True

        def _serve_static(self, rel_path: str) -> None:
            decoded = urllib.parse.unquote(str(rel_path or ""))
            if "\x00" in decoded or "\\" in decoded:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "非法文件路径"})
                return
            clean = decoded.lstrip("/") or "index.html"
            if ".." in Path(clean).parts or clean.startswith("/"):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "非法文件路径"})
                return
            file_path = (app.static_dir / clean).resolve()
            if not file_path.is_relative_to(app.static_dir):
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "非法文件路径"})
                return
            req_suffix = Path(clean).suffix.lower()
            if req_suffix:
                # 带扩展名的显式静态文件请求必须命中安全白名单且真实存在，绝不把缺失脚本兜底为首页
                if req_suffix not in STATIC_ALLOWED_EXTENSIONS or not file_path.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "静态资源不存在"})
                    return
            elif not file_path.is_file():
                # 无扩展名的单页应用路由兜底返回首页
                file_path = (app.static_dir / "index.html").resolve()
                if not file_path.is_relative_to(app.static_dir) or not file_path.is_file():
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "页面资源缺失"})
                    return
            ext = file_path.suffix.lower()
            if ext not in STATIC_ALLOWED_EXTENSIONS:
                self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "静态资源不存在"})
                return
            ctype = STATIC_MIME_OVERRIDES.get(ext)
            if not ctype:
                mime, _ = mimetypes.guess_type(str(file_path))
                ctype = mime or "application/octet-stream"
                if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
                    ctype = f"{ctype}; charset=utf-8"
            is_html = ext in (".html", ".htm")
            extra_hdrs = [("Cache-Control", "no-cache")] if (not is_html and ext in (".js", ".css")) else None
            self._send_bytes(
                HTTPStatus.OK,
                file_path.read_bytes(),
                ctype,
                extra_headers=extra_hdrs,
                no_store=(file_path.name == "index.html"),
                with_csp=is_html,
            )

        def _dispatch_safe(self, handler_fn) -> None:
            """统一拦截未预期异常，避免泄漏内部堆栈并保障响应完整。"""
            try:
                handler_fn()
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                self.close_connection = True
            except Exception:
                self.close_connection = True
                try:
                    self._send_json(
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        {"ok": False, "message": "服务端处理请求时发生内部异常，请稍后重试"},
                    )
                except Exception:
                    pass

        # ---------------- 路由分发 ----------------

        def do_HEAD(self):
            self._dispatch_safe(self._handle_get)

        def do_GET(self):
            self._dispatch_safe(self._handle_get)

        def do_POST(self):
            self._dispatch_safe(self._handle_post)

        def do_PUT(self):
            self._dispatch_safe(self._handle_put)

        def do_PATCH(self):
            self._dispatch_safe(self._handle_patch)

        def do_DELETE(self):
            self._dispatch_safe(self._handle_delete)

        def _handle_get(self):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if path == "/api/health":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "service": "workbuddy-checkin-panel",
                        "version": PANEL_VERSION,
                        "uptime_sec": app.uptime_seconds(),
                    },
                )
                return

            if path == "/api/auth/status":
                authed = app.auth.is_authenticated(self.headers.get("Cookie", ""))
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "authenticated": authed,
                        "initialized": app.auth.is_initialized(),
                        "version": PANEL_VERSION,
                    },
                )
                return

            if not path.startswith("/api/"):
                self._serve_static(path)
                return

            if not self._require_auth(require_csrf=False):
                return

            if path == "/api/overview":
                accounts = app.store.list_accounts_public()
                intl_accounts = app.store.list_intl_accounts_public()
                runs = app.store.list_runs(limit=15)

                pub_cfg = app.store.get_public_config()
                sch_info = app.scheduler.get_next_run_info()
                sch_info["schedules"] = (pub_cfg.get("scheduler") or {}).get("schedules") or []
                cn_stats = _calc_wb_account_stats(accounts)
                intl_stats = _calc_wb_account_stats(intl_accounts)
                platforms_overview = app.build_platforms_overview(cn_stats=cn_stats, intl_stats=intl_stats)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "version": PANEL_VERSION,
                        "uptime_sec": app.uptime_seconds(),
                        "rss_mb": _read_process_rss_mb(),
                        "disk_usage_kb": app.store.get_disk_usage_kb(),
                        "stats": cn_stats,
                        "intl_stats": intl_stats,
                        "accounts": accounts,
                        "intl_accounts": intl_accounts,
                        "platforms": platforms_overview,
                        "engines": app.runner.get_all_engines_info(),
                        "active_run": app.runner.get_active_state(),
                        "scheduler": sch_info,
                        "recent_runs": runs,
                        "daily_trend": app.store.get_daily_trend(days=7),
                        "engine": app.runner.get_engine_info(),
                        "panel_meta": app.version_checker.get_local_panel_info(),
                        "version_check": app.version_checker.get_snapshot(trigger_if_stale=True),
                        "panel_upgrade": app.self_upgrader.get_status(
                            local_info=app.version_checker.get_local_panel_info()
                        ),
                        "notify_configured": pub_cfg["notify"]["configured_channels"],
                    },
                )
                return

            if path == "/api/platforms":
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "platforms": app.build_platforms_overview(),
                        "engines": app.runner.get_all_engines_info(),
                    },
                )
                return

            if path == "/api/engines":
                self._send_json(HTTPStatus.OK, {"ok": True, "engines": app.runner.get_all_engines_info()})
                return

            if path.startswith("/api/platforms/"):
                segs = [s for s in path[len("/api/platforms/"):].split("/") if s]
                if len(segs) >= 2 and is_generic_platform(segs[0]):
                    pid = segs[0].lower()
                    if segs[1] == "accounts" and len(segs) == 2:
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "ok": True,
                                "platform": pid,
                                "accounts": app.store.platforms.list_accounts_public(pid),
                                "stats": app.store.platforms.calc_platform_stats(pid),
                                "options": app.store.platforms.get_public_options(pid),
                            },
                        )
                        return
                    if segs[1] == "export-formats" and len(segs) == 2:
                        self._send_json(HTTPStatus.OK, {"ok": True, "formats": get_platform_export_formats(pid)})
                        return
                    if segs[1] == "options" and len(segs) == 2:
                        self._send_json(
                            HTTPStatus.OK,
                            {"ok": True, "platform": pid, "options": app.store.platforms.get_public_options(pid)},
                        )
                        return

            if path == "/api/version/status":
                trig_raw = str((query.get("trigger") or ["0"])[0] or "0").strip().lower()
                snap = app.version_checker.get_snapshot(trigger_if_stale=(trig_raw in ("1", "true", "yes")))
                snap = dict(snap)
                snap["panel_upgrade"] = app.self_upgrader.get_status(
                    local_info=app.version_checker.get_local_panel_info()
                )
                self._send_json(HTTPStatus.OK, snap)
                return

            if path == "/api/panel/upgrade/status":
                local_meta = app.version_checker.get_local_panel_info()
                upg = app.self_upgrader.get_status(local_info=local_meta)
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "upgrade": upg,
                        "panel_meta": local_meta,
                    },
                )
                return

            if path == "/api/diagnostics":
                accounts = app.store.list_accounts_public()
                pub_cfg = app.store.get_public_config()
                sch_cfg = pub_cfg.get("scheduler") or {}
                schedules = sch_cfg.get("schedules") or []
                sch_next = app.scheduler.get_next_run_info()
                trend = app.store.get_daily_trend(days=7)
                t_success = sum(d["success"] for d in trend)
                t_partial = sum(d["partial"] for d in trend)
                t_failed = sum(d["failed"] for d in trend)
                t_cancelled = sum(d["cancelled"] for d in trend)
                t_total = sum(d["total"] for d in trend)
                success_rate = round((t_success * 100.0) / t_total, 1) if t_total > 0 else 0.0
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "generated_at": now_str(),
                        "service": {
                            "name": "workbuddy-checkin-panel",
                            "version": PANEL_VERSION,
                            "uptime_sec": app.uptime_seconds(),
                            "rss_mb": _read_process_rss_mb(),
                            "python_version": sys.version.split()[0],
                            "platform": sys.platform,
                        },
                        "storage": app.store.get_storage_diagnostics(),
                        "engine": app.runner.get_engine_info(),
                        "scheduler": {
                            "enabled": bool(sch_cfg.get("enabled", True)),
                            "schedule_count": len(schedules),
                            "enabled_schedule_count": sum(1 for x in schedules if x.get("enabled", True)),
                            "schedules": schedules,
                            "next_run": sch_next.get("next_run"),
                            "queued_count": sch_next.get("queued_count", 0),
                        },
                        "accounts": {
                            "total": len(accounts),
                            "enabled": sum(1 for a in accounts if a["enabled"]),
                            "health_distribution": {
                                "healthy": sum(1 for a in accounts if a["health"] == "healthy"),
                                "expiring": sum(1 for a in accounts if a["health"] == "expiring"),
                                "expired": sum(1 for a in accounts if a["health"] == "expired"),
                                "paused": sum(1 for a in accounts if a["health"] == "paused"),
                            },
                        },
                        "runs_7d": {
                            "total": t_total,
                            "success": t_success,
                            "partial": t_partial,
                            "failed": t_failed,
                            "cancelled": t_cancelled,
                            "success_rate": success_rate,
                            "daily_trend": trend,
                        },
                        "notify": {
                            "policy": pub_cfg["notify"]["policy"],
                            "configured_channels": pub_cfg["notify"]["configured_channels"],
                        },
                        "active_run": app.runner.get_active_state(),
                    },
                )
                return

            if path == "/api/accounts":
                self._send_json(HTTPStatus.OK, {"ok": True, "accounts": app.store.list_accounts_public()})
                return

            if path == "/api/intl/accounts":
                self._send_json(HTTPStatus.OK, {"ok": True, "accounts": app.store.list_intl_accounts_public()})
                return

            if path == "/api/intl/accounts/export-formats":
                formats = [
                    {"id": k, "label": v["label"], "ext": v["ext"], "desc": v["desc"]}
                    for k, v in INTL_EXPORT_FORMATS.items()
                ]
                self._send_json(HTTPStatus.OK, {"ok": True, "formats": formats})
                return

            if path == "/api/accounts/export-formats":
                formats = [
                    {
                        "id": k,
                        "label": v["label"],
                        "ext": v["ext"],
                        "desc": v["desc"],
                    }
                    for k, v in CREDENTIAL_EXPORT_FORMATS.items()
                ]
                self._send_json(HTTPStatus.OK, {"ok": True, "formats": formats})
                return

            if path == "/api/runs":
                limit, qerr = _parse_query_int(query, "limit", 30, 1, 200, "条数上限")
                if qerr:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": qerr})
                    return
                ed_vals = query.get("edition") or [""]
                ed_filter = str(ed_vals[0] or "").strip().lower()
                if ed_filter and ed_filter != "all" and ed_filter not in ALL_PLATFORM_IDS:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "平台或版区筛选参数无效"})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "active_run": app.runner.get_active_state(),
                        "runs": app.store.list_runs(limit=limit, edition="" if ed_filter == "all" else ed_filter),
                    },
                )
                return

            if path == "/api/runs/active":
                active_state = app.runner.get_active_state()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "active_run": active_state,
                        **active_state,
                    },
                )
                return

            if path.startswith("/api/runs/"):
                tail = path[len("/api/runs/"):].strip("/")
                parts = tail.split("/")
                if not (parts[0].isascii() and parts[0].isdigit()):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "任务编号无效"})
                    return
                run_id = int(parts[0])
                if len(parts) == 1:
                    detail = app.store.get_run_detail(run_id)
                    if not detail:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "找不到该条运行记录"})
                        return
                    self._send_json(HTTPStatus.OK, {"ok": True, "run": detail})
                    return
                if len(parts) == 2 and parts[1] == "live":
                    offset, qerr = _parse_query_int(query, "offset", 0, 0, 10**9, "日志偏移量")
                    if qerr:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": qerr})
                        return
                    data = app.runner.get_live_slice(run_id, offset=offset)
                    if data.get("not_found"):
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "找不到该条运行记录"})
                        return
                    self._send_json(HTTPStatus.OK, {"ok": True, **data})
                    return
                if len(parts) == 2 and parts[1] == "export":
                    exported = app.runner.get_export_log(run_id)
                    if not exported:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "找不到该条运行记录"})
                        return
                    filename, text_body = exported
                    self._send_bytes(
                        HTTPStatus.OK,
                        text_body.encode("utf-8"),
                        "text/plain; charset=utf-8",
                        extra_headers=[("Content-Disposition", f'attachment; filename="{filename}"')],
                        no_store=True,
                        with_csp=False,
                    )
                    return

            if path == "/api/config":
                self._send_json(HTTPStatus.OK, {"ok": True, "config": app.store.get_public_config()})
                return

            if path == "/api/network":
                self._send_json(HTTPStatus.OK, {"ok": True, "network": app.store.get_public_network_config()})
                return

            if path == "/api/engine/info":
                self._send_json(HTTPStatus.OK, {"ok": True, "engine": app.runner.get_engine_info()})
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "接口地址不存在"})

        def _handle_post(self):
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if path == "/api/auth/login":
                body, err, code = self._read_json_body()
                if err:
                    self._send_json(code, {"ok": False, "message": err})
                    return
                ok, result, login_code = app.auth.login(
                    password=str(body.get("password") or ""),
                    client_ip=self._client_ip(),
                    user_agent=self.headers.get("User-Agent", ""),
                )
                if not ok:
                    self._send_json(login_code, {"ok": False, "message": result})
                    return
                cookie_val = app.auth.build_set_cookie_header(result, is_https=self._is_https())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": "登录成功"},
                    extra_headers=[("Set-Cookie", cookie_val)],
                )
                return

            if not self._require_auth(require_csrf=True):
                return

            body, err, code = self._read_json_body()
            if err:
                self._send_json(code, {"ok": False, "message": err})
                return

            if path == "/api/auth/logout":
                app.auth.logout(self.headers.get("Cookie", ""))
                clear_hdr = app.auth.build_clear_cookie_header(is_https=self._is_https())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": "已安全退出登录"},
                    extra_headers=[("Set-Cookie", clear_hdr)],
                )
                return

            if path == "/api/auth/logout-all":
                app.store.clear_all_sessions()
                clear_hdr = app.auth.build_clear_cookie_header(is_https=self._is_https())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": "已注销全部在线终端会话"},
                    extra_headers=[("Set-Cookie", clear_hdr)],
                )
                return

            if path == "/api/auth/password":
                old_pwd = str(body.get("old_password") or "")
                new_pwd = str(body.get("new_password") or "")
                ok_chg, msg_chg, chg_code = app.auth.change_password(
                    old_password=old_pwd,
                    new_password=new_pwd,
                    client_ip=self._client_ip(),
                )
                if not ok_chg:
                    self._send_json(chg_code, {"ok": False, "message": msg_chg})
                    return
                clear_hdr = app.auth.build_clear_cookie_header(is_https=self._is_https())
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "message": msg_chg},
                    extra_headers=[("Set-Cookie", clear_hdr)],
                )
                return

            if path == "/api/network/profiles":
                try:
                    res = app.store.create_network_profile(body)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return
                msg = (
                    f"已收编现有代理为线路「{res['profile']['name']}」（关联 {len(res['adopted_targets'])} 项）"
                    if body.get("adopt_from_target")
                    else f"代理线路「{res['profile']['name']}」已创建"
                )
                self._send_json(HTTPStatus.OK, {"ok": True, "message": msg, **res})
                return

            if path == "/api/network/apply-group":
                group_id = str(body.get("group") or "").strip().lower()
                profile_id = str(body.get("profile_id") or "").strip()
                try:
                    res = app.store.apply_network_group(group_id, profile_id)
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return
                cnt = len(res["applied_targets"])
                msg = f"已将线路批量套用至 {cnt} 个目标" if profile_id else f"已将 {cnt} 个目标批量恢复为本机直连"
                self._send_json(HTTPStatus.OK, {"ok": True, "message": msg, **res})
                return

            if path == "/api/network/probe":
                probe_mode = str(body.get("mode") or "").strip().lower()
                profile_id = str(body.get("profile_id") or "").strip()
                target = str(body.get("target") or "").strip().lower()
                raw_proxy = str(body.get("proxy") or "").strip()
                if raw_proxy:
                    from .storage import _validate_proxy_url
                    try:
                        _validate_proxy_url(raw_proxy, "待测代理地址")
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                        return

                if probe_mode == "direct":
                    res = probe_proxy_exit("")
                    self._send_json(HTTPStatus.OK, {"ok": True, "probe_type": "direct", "result": res})
                    return

                if profile_id:
                    prof_url = app.store.get_network_profile_url(profile_id)
                    if not prof_url:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "找不到该代理线路"})
                        return
                    exit_res = probe_proxy_exit(prof_url)
                    rc_res = probe_target_connectivity("raccoon", proxy_url=prof_url) if exit_res.get("ok") else None
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "probe_type": "profile",
                            "profile_id": profile_id,
                            "result": exit_res,
                            "raccoon_check": rc_res,
                        },
                    )
                    return

                if target:
                    if target not in NETWORK_TARGET_MAP:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": f"不支持的探测目标：{target}"})
                        return
                    use_proxy = raw_proxy if raw_proxy else app.store.get_target_proxy(target)
                    extra_base = ""
                    if target == "telegram":
                        extra_base = str((app.store.load_config().get("notify") or {}).get("telegram_api_base") or "")
                    res = probe_target_connectivity(target, proxy_url=use_proxy, extra_base_url=extra_base)
                    self._send_json(
                        HTTPStatus.OK,
                        {"ok": True, "probe_type": "target", "target": target, "result": res},
                    )
                    return

                if raw_proxy:
                    res = probe_proxy_exit(raw_proxy)
                    self._send_json(HTTPStatus.OK, {"ok": True, "probe_type": "proxy", "result": res})
                    return

                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "请指定要探测的线路、目标或代理地址"})
                return

            if path == "/api/accounts/oauth/start":
                res = start_cn_device_login(proxy=app.get_cn_proxy())
                if res.get("ok") and res.get("state"):
                    app.register_cn_oauth_state(res["state"])
                self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, res)
                return

            if path == "/api/accounts/oauth/poll":
                state_tok = str(body.get("state") or "").strip()
                remark = str(body.get("remark") or "").strip()
                target_phone = str(body.get("target_phone") or "").strip()
                if not state_tok or not app.has_valid_cn_oauth_state(state_tok):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "status": "error", "message": "授权会话不存在或已超时，请重新生成授权链接"},
                    )
                    return
                res = poll_cn_device_login(state_tok, proxy=app.get_cn_proxy(), target_phone=target_phone)
                if res.get("status") == "done":
                    app.consume_cn_oauth_state(state_tok)
                    phone_key = str(res.get("phone") or "").strip()
                    existed_before = phone_key in app.store.load_vault()
                    auto_created = []
                    try:
                        acc = app.store.upsert_account(
                            phone=phone_key,
                            access_token=res.get("access_token", ""),
                            refresh_token=res.get("refresh_token", ""),
                            remark=remark or res.get("nickname", ""),
                            enabled=True,
                            source="oauth",
                            auto_created_out=auto_created,
                        )
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "status": "error", "message": str(exc)})
                        return
                    msg = (
                        f"国内版账号 {acc['masked_phone']} 网页授权重新登录成功，凭据已恢复正常"
                        if existed_before
                        else f"国内版账号 {acc['masked_phone']} 网页授权登录并入库成功"
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "status": "done",
                            "relogin": existed_before,
                            "message": msg,
                            "account": acc,
                            "auto_schedules_created": [x["time"] for x in auto_created],
                        },
                    )
                    return
                if res.get("status") == "error":
                    app.consume_cn_oauth_state(state_tok)
                    self._send_json(HTTPStatus.BAD_REQUEST, res)
                    return
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/accounts/sms/send":
                res = send_sms_code(str(body.get("phone") or ""), proxy=app.get_cn_proxy())
                status = HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST
                self._send_json(status, res)
                return

            if path == "/api/accounts/sms/login":
                phone = str(body.get("phone") or "").strip()
                sms_code = str(body.get("sms_code") or "").strip()
                remark = str(body.get("remark") or "").strip()
                verify_ref = bool(body.get("verify_refresh", False))
                res = login_with_sms(phone, sms_code, verify_refresh=verify_ref, proxy=app.get_cn_proxy())
                if not res["ok"]:
                    self._send_json(HTTPStatus.BAD_REQUEST, res)
                    return
                existed_before = res["phone"] in app.store.load_vault()
                auto_created = []
                try:
                    acc = app.store.upsert_account(
                        phone=res["phone"],
                        access_token=res["access_token"],
                        refresh_token=res["refresh_token"],
                        remark=remark,
                        enabled=True,
                        source="sms",
                        auto_created_out=auto_created,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return
                msg = (
                    f"账号 {acc['masked_phone']} 重新登录成功，凭据已恢复正常"
                    if existed_before
                    else "账号登录并保存成功"
                )
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "relogin": existed_before,
                        "message": msg,
                        "account": acc,
                        "auto_schedules_created": [x["time"] for x in auto_created],
                    },
                )
                return

            if path == "/api/accounts/import":
                raw_text = str(body.get("raw_text") or "")
                filename = str(body.get("filename") or "").strip()[:120]
                remark = str(body.get("remark") or "").strip()
                conflict_mode = str(body.get("conflict_mode") or "merge").strip().lower()
                if conflict_mode not in ("merge", "skip"):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "message": "无效的冲突处理策略，请选用 merge 或 skip"},
                    )
                    return
                dry_run = bool(body.get("dry_run", False))

                parsed = parse_credential_payload(raw_text, filename=filename)
                valid_items = parsed["items"]
                errors = list(parsed["errors"])
                detected_format = parsed["detected_format"]
                duplicate_count = parsed["duplicate_count"]

                if not valid_items:
                    msg = "未解析到有效凭据" if not errors else "；".join(errors[:3])
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "ok": False,
                            "message": msg,
                            "detected_format": detected_format,
                            "errors": errors,
                            "preview": [],
                        },
                    )
                    return

                existing_vault = app.store.load_vault()
                if dry_run:
                    preview = []
                    create_cnt = 0
                    update_cnt = 0
                    skip_cnt = 0
                    for item in valid_items:
                        exists = item["phone"] in existing_vault
                        if exists and conflict_mode == "skip":
                            action = "skip"
                            skip_cnt += 1
                        elif exists:
                            action = "update"
                            update_cnt += 1
                        else:
                            action = "create"
                            create_cnt += 1
                        at_meta = inspect_token_meta(item["access_token"])
                        rt_meta = inspect_token_meta(item["refresh_token"])
                        eff_remark = remark if (len(valid_items) == 1 and remark) else item.get("remark", "")
                        preview.append(
                            {
                                "masked_phone": mask_phone(item["phone"]),
                                "action": action,
                                "remark": eff_remark,
                                "enabled": item.get("enabled"),
                                "has_at": at_meta["present"],
                                "has_rt": rt_meta["present"],
                                "at_exp": at_meta["exp_str"],
                                "rt_exp": rt_meta["exp_str"],
                                "rt_days_left": rt_meta["days_left"],
                            }
                        )
                    summary_parts = [f"识别格式：{detected_format}", f"有效 {len(valid_items)} 条"]
                    if create_cnt:
                        summary_parts.append(f"新增 {create_cnt}")
                    if update_cnt:
                        summary_parts.append(f"更新 {update_cnt}")
                    if skip_cnt:
                        summary_parts.append(f"跳过已存在 {skip_cnt}")
                    if duplicate_count:
                        summary_parts.append(f"批内去重 {duplicate_count}")
                    if errors:
                        summary_parts.append(f"拦截 {len(errors)}")
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "dry_run": True,
                            "detected_format": detected_format,
                            "message": "，".join(summary_parts),
                            "valid_count": len(valid_items),
                            "create_count": create_cnt,
                            "update_count": update_cnt,
                            "skip_count": skip_cnt,
                            "duplicate_count": duplicate_count,
                            "partial": bool(errors),
                            "error_count": len(errors),
                            "preview": preview,
                            "errors": errors,
                        },
                    )
                    return

                saved = []
                auto_created = []
                created_count = 0
                updated_count = 0
                skipped_count = 0
                for item in valid_items:
                    exists = item["phone"] in existing_vault
                    if exists and conflict_mode == "skip":
                        skipped_count += 1
                        continue
                    eff_remark = remark if (len(valid_items) == 1 and remark) else item.get("remark", "")
                    item_enabled = item.get("enabled")
                    try:
                        acc = app.store.upsert_account(
                            phone=item["phone"],
                            access_token=item["access_token"],
                            refresh_token=item["refresh_token"],
                            remark=eff_remark,
                            enabled=True if item_enabled is None else bool(item_enabled),
                            source="import",
                            explicit_enabled=item_enabled,
                            auto_created_out=auto_created,
                        )
                        saved.append(acc)
                        if exists:
                            updated_count += 1
                        else:
                            created_count += 1
                    except ValueError as exc:
                        errors.append(str(exc))

                if not saved and skipped_count == 0:
                    msg = "；".join(errors[:3]) if errors else "未成功导入任何账号"
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "message": msg, "detected_format": detected_format, "errors": errors},
                    )
                    return

                parts_msg = [f"识别为「{detected_format}」"]
                if saved:
                    parts_msg.append(f"成功导入 {len(saved)} 个账号（新增 {created_count} / 更新 {updated_count}）")
                if skipped_count:
                    parts_msg.append(f"跳过已存在 {skipped_count} 个")
                if duplicate_count:
                    parts_msg.append(f"批内去重 {duplicate_count} 条")
                if errors:
                    parts_msg.append(f"另有 {len(errors)} 条被拦截")
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "detected_format": detected_format,
                        "message": "，".join(parts_msg),
                        "imported": saved,
                        "created_count": created_count,
                        "updated_count": updated_count,
                        "skipped_count": skipped_count,
                        "duplicate_count": duplicate_count,
                        "partial": bool(errors),
                        "error_count": len(errors),
                        "errors": errors,
                        "auto_schedules_created": [x["time"] for x in auto_created],
                    },
                )
                return

            if path == "/api/accounts/export":
                fmt = str(body.get("format") or "lines").strip().lower()
                scope = str(body.get("scope") or "all").strip().lower()
                account_ids = body.get("account_ids")
                rt_only = bool(body.get("rt_only", False))
                default_inc_remark = fmt not in ("lines", "env")
                include_remark = bool(body.get("include_remark", default_inc_remark))
                download = bool(body.get("download", False))
                try:
                    exported = app.store.export_accounts_credentials(
                        fmt=fmt,
                        scope=scope,
                        account_ids=account_ids,
                        rt_only=rt_only,
                        include_remark=include_remark,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return

                if download:
                    self._send_bytes(
                        HTTPStatus.OK,
                        exported["download_bytes"],
                        exported["mime"],
                        extra_headers=[
                            ("Content-Disposition", f'attachment; filename="{exported["filename"]}"'),
                            ("Pragma", "no-cache"),
                        ],
                        no_store=True,
                        with_csp=False,
                    )
                    return

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "format": exported["format"],
                        "format_label": exported["format_label"],
                        "filename": exported["filename"],
                        "mime": exported["mime"],
                        "count": exported["count"],
                        "content": exported["content"],
                    },
                    extra_headers=[("Pragma", "no-cache")],
                )
                return

            if path.startswith("/api/accounts/") and path.endswith("/refresh"):
                account_id = _parse_single_account_id(path, "/api/accounts/", "/refresh")
                if not account_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "账号标识无效"})
                    return
                vault = app.store.load_vault()
                ent = vault.get(account_id)
                if not ent:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                    return
                ref = verify_and_refresh_token(
                    ent.get("refresh_token", ""),
                    ent.get("access_token", ""),
                    proxy=app.get_cn_proxy(),
                )
                if not ref["ok"]:
                    self._send_json(HTTPStatus.BAD_REQUEST, ref)
                    return
                try:
                    acc = app.store.upsert_account(
                        phone=account_id,
                        access_token=ref["access_token"],
                        refresh_token=ref["refresh_token"],
                        remark=ent.get("remark", ""),
                        enabled=ent.get("enabled", True),
                        source=ent.get("source", "sms"),
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "单账号令牌已刷新并保存", "account": acc})
                return

            if path == "/api/intl/auth/start":
                res = start_intl_device_login(proxy=app.get_intl_proxy())
                if res.get("ok") and res.get("state"):
                    app.register_intl_oauth_state(res["state"])
                self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, res)
                return

            if path == "/api/intl/auth/poll":
                state_tok = str(body.get("state") or "").strip()
                remark = str(body.get("remark") or "").strip()
                if not state_tok or not app.has_valid_intl_oauth_state(state_tok):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "status": "error", "message": "授权会话不存在或已超时，请重新生成授权链接"},
                    )
                    return
                res = poll_intl_device_login(state_tok, proxy=app.get_intl_proxy())
                if res.get("status") == "done":
                    app.consume_intl_oauth_state(state_tok)
                    auto_created = []
                    try:
                        acc = app.store.upsert_intl_account(
                            uid=res.get("uid", ""),
                            access_token=res.get("access_token", ""),
                            refresh_token=res.get("refresh_token", ""),
                            remark=remark or res.get("nickname", ""),
                            nickname=res.get("nickname", ""),
                            enabled=True,
                            source="oauth",
                            auto_created_out=auto_created,
                        )
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "status": "error", "message": str(exc)})
                        return
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "status": "done",
                            "message": f"国际版账号 {acc['display_name']} 授权成功并已加密入库",
                            "account": acc,
                            "auto_schedules_created": [x["time"] for x in auto_created],
                        },
                    )
                    return
                if res.get("status") == "error":
                    app.consume_intl_oauth_state(state_tok)
                    self._send_json(HTTPStatus.BAD_REQUEST, res)
                    return
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/intl/probe":
                force_direct = bool(body.get("force_direct", False))
                raw_probe_proxy = str(body.get("proxy") or "").strip() if "proxy" in body else ""
                use_proxy = "" if force_direct else (raw_probe_proxy or app.get_intl_proxy())
                if use_proxy:
                    from .storage import _validate_proxy_url
                    try:
                        _validate_proxy_url(use_proxy, "国际版代理地址")
                    except ValueError as exc:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                        return
                res = probe_intl_connectivity(proxy=use_proxy)
                self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)
                return

            if path == "/api/intl/accounts/import":
                raw_text = str(body.get("raw_text") or "")
                filename = str(body.get("filename") or "")
                default_remark = str(body.get("remark") or "")
                dry_run = bool(body.get("dry_run", False))
                conflict_mode = str(body.get("conflict_mode") or "merge").strip().lower()
                if conflict_mode not in ("merge", "skip"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "重复账号处理策略仅支持 merge 或 skip"})
                    return
                parsed_payload = parse_intl_credential_payload(raw_text, default_remark=default_remark, filename=filename)
                items = parsed_payload["items"]
                errors = list(parsed_payload["errors"])
                detected_format = parsed_payload["detected_format"]
                duplicate_count = parsed_payload["duplicate_count"]

                if not items:
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {
                            "ok": False,
                            "detected_format": detected_format,
                            "message": "未识别到可导入的国际版有效凭据",
                            "errors": errors or ["请核对粘贴内容是否为国际版格式（备注|AT|uid|RT / JSON / CSV / YAML）"],
                        },
                    )
                    return

                existing_vault = app.store.load_intl_vault()
                if dry_run:
                    preview_rows = []
                    create_cnt = update_cnt = skip_cnt = 0
                    for item in items:
                        uid_k = item["uid"]
                        existed = uid_k in existing_vault
                        if existed and conflict_mode == "skip":
                            action = "skip"
                            skip_cnt += 1
                        elif existed:
                            action = "update"
                            update_cnt += 1
                        else:
                            action = "create"
                            create_cnt += 1
                        at_m = inspect_token_meta(item["access_token"])
                        rt_m = inspect_token_meta(item["refresh_token"])
                        preview_rows.append(
                            {
                                "masked_phone": mask_intl_uid(uid_k),
                                "remark": item["remark"] or item["nickname"],
                                "action": action,
                                "has_at": bool(item["access_token"]),
                                "has_rt": bool(item["refresh_token"]),
                                "at_exp": at_m["exp_str"] if at_m["present"] else "",
                                "rt_exp": rt_m["exp_str"] if rt_m["present"] else "",
                                "enabled": item["enabled"],
                            }
                        )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "dry_run": True,
                            "detected_format": detected_format,
                            "valid_count": len(items),
                            "create_count": create_cnt,
                            "update_count": update_cnt,
                            "skip_count": skip_cnt,
                            "duplicate_count": duplicate_count,
                            "partial": bool(errors),
                            "error_count": len(errors),
                            "preview": preview_rows,
                            "errors": errors,
                        },
                    )
                    return

                saved = []
                auto_created = []
                created_count = updated_count = skipped_count = 0
                for item in items:
                    uid_k = item["uid"]
                    existed = uid_k in existing_vault
                    if existed and conflict_mode == "skip":
                        skipped_count += 1
                        continue
                    try:
                        acc = app.store.upsert_intl_account(
                            uid=uid_k,
                            access_token=item["access_token"],
                            refresh_token=item["refresh_token"],
                            remark=item["remark"],
                            nickname=item["nickname"],
                            enabled=True if item["enabled"] is None else bool(item["enabled"]),
                            source="import",
                            explicit_enabled=item["enabled"],
                            auto_created_out=auto_created,
                        )
                        saved.append(acc)
                        if existed:
                            updated_count += 1
                        else:
                            created_count += 1
                    except ValueError as exc:
                        errors.append(f"{mask_intl_uid(uid_k)}：{exc}")

                parts_msg = [f"识别为「{detected_format}」"]
                if created_count:
                    parts_msg.append(f"新增 {created_count} 个")
                if updated_count:
                    parts_msg.append(f"更新 {updated_count} 个")
                if skipped_count:
                    parts_msg.append(f"跳过已有 {skipped_count} 个")
                if duplicate_count:
                    parts_msg.append(f"批内去重 {duplicate_count} 条")
                if errors:
                    parts_msg.append(f"另有 {len(errors)} 条被拦截")
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "detected_format": detected_format,
                        "message": "，".join(parts_msg),
                        "imported": saved,
                        "created_count": created_count,
                        "updated_count": updated_count,
                        "skipped_count": skipped_count,
                        "duplicate_count": duplicate_count,
                        "partial": bool(errors),
                        "error_count": len(errors),
                        "errors": errors,
                        "auto_schedules_created": [x["time"] for x in auto_created],
                    },
                )
                return

            if path == "/api/intl/accounts/export":
                fmt = str(body.get("format") or "intl_lines").strip().lower()
                scope = str(body.get("scope") or "all").strip().lower()
                account_ids = body.get("account_ids")
                download = bool(body.get("download", False))
                try:
                    exported = app.store.export_intl_accounts_credentials(
                        fmt=fmt,
                        scope=scope,
                        account_ids=account_ids,
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return

                if download:
                    self._send_bytes(
                        HTTPStatus.OK,
                        exported["download_bytes"],
                        exported["mime"],
                        extra_headers=[
                            ("Content-Disposition", f'attachment; filename="{exported["filename"]}"'),
                            ("Pragma", "no-cache"),
                        ],
                        no_store=True,
                        with_csp=False,
                    )
                    return

                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "format": exported["format"],
                        "format_label": exported["format_label"],
                        "filename": exported["filename"],
                        "mime": exported["mime"],
                        "count": exported["count"],
                        "content": exported["content"],
                    },
                    extra_headers=[("Pragma", "no-cache")],
                )
                return

            if path.startswith("/api/intl/accounts/") and path.endswith("/refresh"):
                uid_id = _parse_single_account_id(path, "/api/intl/accounts/", "/refresh")
                if not uid_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "国际版账号标识无效"})
                    return
                vault = app.store.load_intl_vault()
                ent = vault.get(uid_id)
                if not ent:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "国际版账号不存在"})
                    return
                ref = refresh_intl_token(
                    ent.get("refresh_token", ""),
                    ent.get("access_token", ""),
                    proxy=app.get_intl_proxy(),
                )
                if not ref["ok"]:
                    self._send_json(HTTPStatus.BAD_REQUEST, ref)
                    return
                try:
                    acc = app.store.upsert_intl_account(
                        uid=uid_id,
                        access_token=ref["access_token"],
                        refresh_token=ref["refresh_token"],
                        remark=ent.get("remark", ""),
                        nickname=ent.get("nickname", ""),
                        enabled=ent.get("enabled", True),
                        source=ent.get("source", "oauth"),
                    )
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "国际版单账号令牌已刷新并保存", "account": acc})
                return

            if path == "/api/runs/start":
                mode = str(body.get("mode") or "full").strip()
                target = str(body.get("target_account") or "").strip()
                edition = str(body.get("edition") or "cn").strip().lower()
                only_unsuccessful = bool(body.get("only_unsuccessful", False))
                ok, payload, run_code = app.runner.start_run(
                    trigger_type="manual",
                    mode=mode,
                    target_account=target,
                    edition=edition,
                    only_unsuccessful=only_unsuccessful,
                )
                self._send_json(run_code, {"ok": ok, **payload})
                return

            if path == "/api/runs/stop":
                raw_rid = body.get("run_id")
                run_id = None
                if raw_rid not in (None, ""):
                    if isinstance(raw_rid, bool):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "任务编号格式无效"})
                        return
                    try:
                        run_id = int(raw_rid)
                        if run_id <= 0:
                            raise ValueError("non-positive")
                    except (TypeError, ValueError):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "任务编号格式无效"})
                        return
                stop_all = bool(body.get("stop_all", False))
                ok, payload, stop_code = app.runner.stop_current_run(run_id=run_id, stop_all=stop_all)
                self._send_json(stop_code, {"ok": ok, **payload})
                return

            if path == "/api/runs/clear":
                active_ids = app.runner.get_active_run_ids()
                deleted, kept_running = app.store.clear_finished_runs(active_run_ids=active_ids)
                if deleted == 0 and kept_running > 0:
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {
                            "ok": False,
                            "deleted": 0,
                            "kept_running": kept_running,
                            "message": "当前仅有运行中任务，严禁删除运行中记录",
                        },
                    )
                    return
                if kept_running > 0:
                    msg = f"已清空 {deleted} 条已完成历史记录（已保护 {kept_running} 条运行中记录）"
                elif deleted > 0:
                    msg = f"已清空 {deleted} 条历史运行记录"
                else:
                    msg = "当前没有可清空的历史记录"
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "deleted": deleted, "kept_running": kept_running, "message": msg},
                )
                return

            if path == "/api/scheduler/auto-arrange":
                res = app.store.auto_arrange_schedules()
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        **res,
                        "next_info": app.scheduler.get_next_run_info(),
                    },
                )
                return

            if path == "/api/notify/test":
                raw_ch = body.get("channel")
                if raw_ch is not None and not isinstance(raw_ch, str):
                    self._send_json(
                        HTTPStatus.BAD_REQUEST,
                        {"ok": False, "message": "推送渠道参数格式不正确", "results": []},
                    )
                    return
                channel = str(raw_ch or "").strip().lower()
                notify_cfg = app.store.load_config().get("notify") or {}
                res = send_direct_test_notification(notify_cfg, target_channel=channel)
                self._send_json(HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST, res)
                return

            if path == "/api/version/check":
                force = body.get("force", True)
                if not isinstance(force, bool):
                    force = True
                res = app.version_checker.check_now(force=force)
                if isinstance(res, dict):
                    res = dict(res)
                    res["panel_upgrade"] = app.self_upgrader.get_status(
                        local_info=app.version_checker.get_local_panel_info()
                    )
                self._send_json(HTTPStatus.OK, res)
                return

            if path == "/api/panel/upgrade/start":
                local_meta = app.version_checker.get_local_panel_info()
                snap = app.version_checker.get_snapshot(trigger_if_stale=False) or {}
                remote_meta = ((snap.get("panel") or {}).get("remote")) or {}
                ok, payload, status_code = app.self_upgrader.start_upgrade(
                    app.runner,
                    local_info=local_meta,
                    remote_info=remote_meta,
                )
                self._send_json(status_code, {"ok": ok, **payload})
                return

            if path == "/api/engine/check-update":
                res = app.runner.check_upstream_update()
                app.version_checker.sync_engine_check_result(res)
                self._send_json(HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_GATEWAY, res)
                return

            if path == "/api/engine/update":
                res = app.runner.update_upstream_engine()
                if res.get("ok"):
                    app.version_checker.notify_engine_updated(res.get("engine"))
                self._send_json(HTTPStatus.OK if res["ok"] else HTTPStatus.BAD_REQUEST, res)
                return

            if path.startswith("/api/engines/"):
                segs = [s for s in path[len("/api/engines/"):].split("/") if s]
                if len(segs) == 2 and segs[0] in UPSTREAM_ENGINE_GROUPS:
                    gid, action = segs[0], segs[1]
                    if action == "check-update":
                        res = app.runner.check_platform_engine_update(gid)
                        if gid == "workbuddy":
                            app.version_checker.sync_engine_check_result(res)
                        self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_GATEWAY, res)
                        return
                    if action == "update":
                        res = app.runner.update_platform_engine(gid)
                        if gid == "workbuddy" and res.get("ok"):
                            app.version_checker.notify_engine_updated(res.get("engine"))
                        self._send_json(HTTPStatus.OK if res.get("ok") else HTTPStatus.BAD_REQUEST, res)
                        return

            if path.startswith("/api/platforms/"):
                segs = [s for s in path[len("/api/platforms/"):].split("/") if s]
                if len(segs) >= 3 and is_generic_platform(segs[0]):
                    pid = segs[0].lower()
                    if segs[1] == "accounts" and segs[2] == "import" and len(segs) == 3:
                        raw_text = str(body.get("raw_text") or "")
                        filename = str(body.get("filename") or "").strip()[:120]
                        remark = str(body.get("remark") or "").strip()
                        dry_run = bool(body.get("dry_run", False))
                        conflict_mode = str(body.get("conflict_mode") or "merge").strip().lower()
                        if conflict_mode not in ("merge", "skip"):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "重复策略仅支持 merge 或 skip"})
                            return
                        parsed_res = parse_platform_import_payload(pid, raw_text, default_remark=remark, filename=filename)
                        items = parsed_res["items"]
                        errors = list(parsed_res["errors"])
                        if not items:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {
                                    "ok": False,
                                    "detected_format": parsed_res["detected_format"],
                                    "message": "；".join(errors[:2]) or "未识别到可导入的有效凭据",
                                    "errors": errors,
                                },
                            )
                            return
                        existing = app.store.platforms.load_vault(pid)
                        if dry_run:
                            preview = []
                            c_cnt = u_cnt = s_cnt = 0
                            for it in items:
                                existed = it["account_id"] in existing
                                if existed and conflict_mode == "skip":
                                    act = "skip"
                                    s_cnt += 1
                                elif existed:
                                    act = "update"
                                    u_cnt += 1
                                else:
                                    act = "create"
                                    c_cnt += 1
                                cred_meta = inspect_platform_import_preview_meta(pid, it)
                                preview.append({
                                    "account_id": it["account_id"],
                                    "masked_phone": it["label"],
                                    "remark": it["remark"],
                                    "action": act,
                                    "enabled": it.get("enabled"),
                                    "has_at": cred_meta["has_at"],
                                    "has_rt": cred_meta["has_rt"],
                                    "at_exp": cred_meta["at_exp"],
                                    "rt_exp": cred_meta["rt_exp"],
                                    "cred_type_label": cred_meta["cred_type_label"],
                                })
                            self._send_json(
                                HTTPStatus.OK,
                                {
                                    "ok": True,
                                    "dry_run": True,
                                    "detected_format": parsed_res["detected_format"],
                                    "valid_count": len(items),
                                    "create_count": c_cnt,
                                    "update_count": u_cnt,
                                    "skip_count": s_cnt,
                                    "duplicate_count": parsed_res["duplicate_count"],
                                    "partial": bool(errors),
                                    "error_count": len(errors),
                                    "preview": preview,
                                    "errors": errors,
                                },
                            )
                            return
                        saved = []
                        auto_created = []
                        c_cnt = u_cnt = s_cnt = 0
                        for it in items:
                            existed = it["account_id"] in existing
                            if existed and conflict_mode == "skip":
                                s_cnt += 1
                                continue
                            try:
                                acc = app.store.platforms.upsert_account(
                                    pid,
                                    it,
                                    source="import",
                                    explicit_enabled=it.get("enabled"),
                                    auto_created_out=auto_created,
                                )
                                saved.append(acc)
                                if existed:
                                    u_cnt += 1
                                else:
                                    c_cnt += 1
                            except ValueError as exc:
                                errors.append(str(exc))
                        if not saved and s_cnt == 0:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {
                                    "ok": False,
                                    "detected_format": parsed_res["detected_format"],
                                    "message": "；".join(errors[:3]) if errors else "未成功导入任何账号",
                                    "partial": False,
                                    "error_count": len(errors),
                                    "errors": errors,
                                },
                            )
                            return
                        parts = [f"识别为「{parsed_res['detected_format']}」"]
                        if c_cnt:
                            parts.append(f"新增 {c_cnt} 个")
                        if u_cnt:
                            parts.append(f"更新 {u_cnt} 个")
                        if s_cnt:
                            parts.append(f"跳过 {s_cnt} 个")
                        if parsed_res["duplicate_count"]:
                            parts.append(f"批内去重 {parsed_res['duplicate_count']} 条")
                        if errors:
                            parts.append(f"另有 {len(errors)} 条被拦截")
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "ok": True,
                                "detected_format": parsed_res["detected_format"],
                                "message": "，".join(parts),
                                "imported": saved,
                                "created_count": c_cnt,
                                "updated_count": u_cnt,
                                "skipped_count": s_cnt,
                                "duplicate_count": parsed_res["duplicate_count"],
                                "partial": bool(errors),
                                "error_count": len(errors),
                                "errors": errors,
                                "auto_schedules_created": [x["time"] for x in auto_created],
                            },
                        )
                        return

                    if segs[1] == "accounts" and segs[2] == "export" and len(segs) == 3:
                        fmt = str(body.get("format") or "json").strip().lower()
                        scope = str(body.get("scope") or "all").strip().lower()
                        account_ids = body.get("account_ids")
                        download = bool(body.get("download", False))
                        try:
                            exported = export_platform_credentials(
                                pid,
                                app.store.platforms.load_vault(pid),
                                fmt=fmt,
                                scope=scope,
                                account_ids=account_ids,
                            )
                        except ValueError as exc:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                            return
                        if download:
                            self._send_bytes(
                                HTTPStatus.OK,
                                exported["download_bytes"],
                                exported["mime"],
                                extra_headers=[
                                    ("Content-Disposition", f'attachment; filename="{exported["filename"]}"'),
                                    ("Pragma", "no-cache"),
                                ],
                                no_store=True,
                                with_csp=False,
                            )
                            return
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "ok": True,
                                "format": exported["format"],
                                "format_label": exported["format_label"],
                                "filename": exported["filename"],
                                "mime": exported["mime"],
                                "count": exported["count"],
                                "content": exported["content"],
                            },
                            extra_headers=[("Pragma", "no-cache")],
                        )
                        return

                    if segs[1] == "accounts" and len(segs) == 4 and segs[3] == "refresh":
                        aid = urllib.parse.unquote(segs[2]).strip()
                        vault = app.store.platforms.load_vault(pid)
                        ent = vault.get(aid)
                        if not isinstance(ent, dict):
                            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                            return
                        c = ent.get("credentials") or {}
                        opts = app.store.platforms.load_options(pid)
                        if pid == "raccoon":
                            ref = refresh_raccoon_credential(c.get("refresh_token", ""), proxy=opts.get("proxy", ""))
                            if not ref.get("ok"):
                                self._send_json(HTTPStatus.BAD_REQUEST, ref)
                                return
                            norm = _normalize_platform_entry(pid, {
                                "account_id": aid,
                                "remark": ent.get("remark", ""),
                                "access_token": ref["access_token"],
                                "refresh_token": ref["refresh_token"],
                                "office_identity": c.get("office_identity", ""),
                            })
                        elif pid in ("qoder_cn", "qoder_global"):
                            ref = refresh_qoder_credential(
                                pid,
                                c.get("access_token", ""),
                                c.get("refresh_token", ""),
                                proxy=opts.get("proxy", ""),
                            )
                            if not ref.get("ok"):
                                self._send_json(HTTPStatus.BAD_REQUEST, ref)
                                return
                            norm = _normalize_platform_entry(pid, {
                                "account_id": aid,
                                "remark": ent.get("remark", ""),
                                "access_token": ref["access_token"],
                                "refresh_token": ref["refresh_token"],
                                "uid": ref.get("uid") or c.get("uid", ""),
                            })
                        elif pid == "minimax":
                            site = str(c.get("site") or ent.get("site") or opts.get("default_site") or "cn")
                            ref = refresh_minimax_credential(c.get("refresh_token", ""), site=site, proxy=opts.get("proxy", ""))
                            if not ref.get("ok"):
                                self._send_json(HTTPStatus.BAD_REQUEST, ref)
                                return
                            norm = _normalize_platform_entry(pid, {
                                "account_id": aid,
                                "remark": ent.get("remark", ""),
                                "access_token": ref["access_token"],
                                "refresh_token": ref["refresh_token"],
                                "expires_at_ms": ref["expires_at_ms"],
                                "generation": int(c.get("generation") or 1) + 1,
                                "site": site,
                                "record_key": c.get("record_key", ""),
                            })
                        else:
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该平台暂不支持单独手动刷新令牌"})
                            return
                        acc = app.store.platforms.upsert_account(pid, norm, source=ent.get("source", "import"))
                        self._send_json(HTTPStatus.OK, {"ok": True, "message": ref.get("message", "续期成功"), "account": acc})
                        return

                    if segs[1] == "auth" and segs[2] == "start" and len(segs) == 3:
                        opts = app.store.platforms.load_options(pid)
                        auth_id = f"pa_{pid}_{os.urandom(12).hex()}"
                        if pid == "raccoon":
                            method = str(body.get("method") or "qr").strip().lower()
                            if method == "web":
                                res = start_raccoon_web_login()
                                app.register_platform_auth_session(auth_id, {"platform": pid, "method": "web", "state": res["state"]})
                                self._send_json(HTTPStatus.OK, {**res, "auth_id": auth_id})
                                return
                            res = start_raccoon_qr_login(proxy=opts.get("proxy", ""))
                            if not res.get("ok"):
                                self._send_json(HTTPStatus.BAD_REQUEST, res)
                                return
                            app.register_platform_auth_session(
                                auth_id,
                                {
                                    "platform": pid,
                                    "method": "qr",
                                    "qrcode_code": res["qrcode_code"],
                                    "qr_protocol": res.get("qr_protocol", "iam_v1"),
                                },
                            )
                            self._send_json(HTTPStatus.OK, {**res, "auth_id": auth_id})
                            return
                        if pid in ("qoder_cn", "qoder_global"):
                            res = start_qoder_device_login(pid, app.store.platforms.state_dir(pid))
                            if not res.get("ok"):
                                self._send_json(HTTPStatus.BAD_REQUEST, res)
                                return
                            app.register_platform_auth_session(auth_id, {"platform": pid, "poll_url": res["poll_url"]})
                            pub_res = {k: v for k, v in res.items() if k != "poll_url"}
                            pub_res["auth_id"] = auth_id
                            self._send_json(HTTPStatus.OK, pub_res)
                            return
                        if pid == "minimax":
                            site = str(body.get("site") or opts.get("default_site") or "cn").strip().lower()
                            res = start_minimax_device_login(site=site, proxy=opts.get("proxy", ""))
                            if not res.get("ok"):
                                self._send_json(HTTPStatus.BAD_REQUEST, res)
                                return
                            app.register_platform_auth_session(
                                auth_id,
                                {
                                    "platform": pid,
                                    "site": res["site"],
                                    "device_code": res["device_code"],
                                    "verifier": res["verifier"],
                                    "token_endpoint": res["token_endpoint"],
                                },
                            )
                            pub_res = {
                                "ok": True,
                                "auth_id": auth_id,
                                "auth_mode": "oauth",
                                "site": res["site"],
                                "authorize_url": res["authorize_url"],
                                "user_code": res["user_code"],
                                "expires_in": res["expires_in"],
                                "interval": res["interval"],
                                "message": res["message"],
                            }
                            self._send_json(HTTPStatus.OK, pub_res)
                            return
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "该平台请通过凭据导入接入"})
                        return

                    if segs[1] == "auth" and segs[2] == "poll" and len(segs) == 3:
                        auth_id = str(body.get("auth_id") or "").strip()
                        remark = str(body.get("remark") or "").strip()
                        sess_data = app.get_platform_auth_session(auth_id)
                        if not sess_data or sess_data.get("platform") != pid:
                            self._send_json(
                                HTTPStatus.BAD_REQUEST,
                                {"ok": False, "status": "error", "message": "登录会话已过期或不存在，请重新发起"},
                            )
                            return
                        opts = app.store.platforms.load_options(pid)
                        if pid == "raccoon":
                            res = poll_raccoon_qr_login(
                                sess_data["qrcode_code"],
                                proxy=opts.get("proxy", ""),
                                protocol=sess_data.get("qr_protocol", ""),
                            )
                            if res.get("status") == "done":
                                app.consume_platform_auth_session(auth_id)
                                auto_created = []
                                norm = _normalize_platform_entry(pid, {
                                    "remark": remark,
                                    "access_token": res["access_token"],
                                    "refresh_token": res["refresh_token"],
                                    "office_identity": res.get("office_identity", ""),
                                })
                                acc = app.store.platforms.upsert_account(pid, norm, source="qr", auto_created_out=auto_created)
                                self._send_json(
                                    HTTPStatus.OK,
                                    {
                                        "ok": True,
                                        "status": "done",
                                        "message": f"商汤小浣熊账号「{acc['display_name']}」扫码入库成功",
                                        "account": acc,
                                        "auto_schedules_created": [x["time"] for x in auto_created],
                                    },
                                )
                                return
                            if res.get("status") == "error":
                                app.consume_platform_auth_session(auth_id)
                                self._send_json(HTTPStatus.BAD_REQUEST, res)
                                return
                            if res.get("status") == "expired":
                                app.consume_platform_auth_session(auth_id)
                            self._send_json(HTTPStatus.OK, res)
                            return
                        if pid in ("qoder_cn", "qoder_global"):
                            res = poll_qoder_device_login(sess_data["poll_url"], proxy=opts.get("proxy", ""))
                            if res.get("status") == "done":
                                app.consume_platform_auth_session(auth_id)
                                auto_created = []
                                norm = _normalize_platform_entry(pid, {
                                    "remark": remark,
                                    "access_token": res["access_token"],
                                    "refresh_token": res["refresh_token"],
                                    "uid": res.get("uid", ""),
                                })
                                acc = app.store.platforms.upsert_account(pid, norm, source="oauth", auto_created_out=auto_created)
                                self._send_json(
                                    HTTPStatus.OK,
                                    {
                                        "ok": True,
                                        "status": "done",
                                        "message": f"{PLATFORM_REGISTRY[pid]['name']}账号「{acc['display_name']}」授权入库成功",
                                        "account": acc,
                                        "auto_schedules_created": [x["time"] for x in auto_created],
                                    },
                                )
                                return
                            if res.get("status") == "error":
                                app.consume_platform_auth_session(auth_id)
                                self._send_json(HTTPStatus.BAD_REQUEST, res)
                                return
                            self._send_json(HTTPStatus.OK, res)
                            return
                        if pid == "minimax":
                            res = poll_minimax_device_login(sess_data, proxy=opts.get("proxy", ""))
                            if res.get("status") == "done":
                                app.consume_platform_auth_session(auth_id)
                                auto_created = []
                                norm = _normalize_platform_entry(pid, {
                                    "remark": remark,
                                    "site": res.get("site", "cn"),
                                    "access_token": res["access_token"],
                                    "refresh_token": res["refresh_token"],
                                    "expires_at_ms": res["expires_at_ms"],
                                })
                                acc = app.store.platforms.upsert_account(pid, norm, source="oauth", auto_created_out=auto_created)
                                self._send_json(
                                    HTTPStatus.OK,
                                    {
                                        "ok": True,
                                        "status": "done",
                                        "message": f"MiniMax 账号「{acc['display_name']}」授权入库成功",
                                        "account": acc,
                                        "auto_schedules_created": [x["time"] for x in auto_created],
                                    },
                                )
                                return
                            if res.get("status") == "error":
                                app.consume_platform_auth_session(auth_id)
                                self._send_json(HTTPStatus.BAD_REQUEST, res)
                                return
                            self._send_json(HTTPStatus.OK, res)
                            return

                    if pid == "raccoon" and segs[1] == "auth" and segs[2] == "exchange" and len(segs) == 3:
                        auth_id = str(body.get("auth_id") or "").strip()
                        callback_url = str(body.get("callback_url") or "").strip()
                        remark = str(body.get("remark") or "").strip()
                        sess_data = app.get_platform_auth_session(auth_id) if auth_id else {}
                        expected_state = str((sess_data or {}).get("state") or "")
                        opts = app.store.platforms.load_options("raccoon")
                        res = exchange_raccoon_web_callback(callback_url, expected_state, proxy=opts.get("proxy", ""))
                        if not res.get("ok"):
                            self._send_json(HTTPStatus.BAD_REQUEST, res)
                            return
                        if auth_id:
                            app.consume_platform_auth_session(auth_id)
                        auto_created = []
                        norm = _normalize_platform_entry("raccoon", {
                            "remark": remark,
                            "access_token": res["access_token"],
                            "refresh_token": res["refresh_token"],
                            "office_identity": res.get("office_identity", ""),
                        })
                        acc = app.store.platforms.upsert_account("raccoon", norm, source="oauth", auto_created_out=auto_created)
                        self._send_json(
                            HTTPStatus.OK,
                            {
                                "ok": True,
                                "message": f"商汤小浣熊账号「{acc['display_name']}」回调入库成功",
                                "account": acc,
                                "auto_schedules_created": [x["time"] for x in auto_created],
                            },
                        )
                        return

            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "接口地址不存在"})

        def _handle_put(self):
            if not self._require_auth(require_csrf=True):
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            body, err, code = self._read_json_body()
            if err:
                self._send_json(code, {"ok": False, "message": err})
                return
            try:
                if path == "/api/config/scheduler":
                    enabled_raw = body.get("enabled", True)
                    if not isinstance(enabled_raw, bool):
                        raise ValueError("定时开关字段须为布尔值")
                    res = app.store.update_scheduler_config(
                        enabled=enabled_raw,
                        schedules=body.get("schedules", []),
                    )
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "ok": True,
                            "message": "定时计划已保存并立即生效",
                            "scheduler": res,
                            "next_info": app.scheduler.get_next_run_info(),
                        },
                    )
                    return
                if path == "/api/config/task-options":
                    res = app.store.update_task_options(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "任务策略参数已保存", "task_options": res})
                    return
                if path == "/api/config/intl-options":
                    res = app.store.update_intl_options(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "国际版执行与代理策略已保存", "intl_options": res})
                    return
                if path == "/api/config/notify":
                    res = app.store.update_notify_config(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "推送告警配置已保存", "notify": res})
                    return
                if path == "/api/network/routes":
                    res = app.store.update_network_route(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "平台网络路由已更新", **res})
                    return
                if path.startswith("/api/network/profiles/"):
                    pid = urllib.parse.unquote(path[len("/api/network/profiles/"):]).strip("/")
                    if not pid or "/" in pid:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "代理线路标识无效"})
                        return
                    try:
                        res = app.store.update_network_profile(pid, body)
                    except KeyError:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "找不到该代理线路"})
                        return
                    synced_cnt = len(res.get("synced_targets") or [])
                    extra_tip = f"（已自动同步 {synced_cnt} 个已绑定目标）" if synced_cnt else ""
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": f"代理线路已保存{extra_tip}", **res})
                    return
                if path.startswith("/api/platforms/"):
                    segs = [s for s in path[len("/api/platforms/"):].split("/") if s]
                    if len(segs) == 2 and is_generic_platform(segs[0]) and segs[1] == "options":
                        pid = segs[0].lower()
                        res = app.store.platforms.update_options(pid, body)
                        self._send_json(
                            HTTPStatus.OK,
                            {"ok": True, "message": f"{PLATFORM_REGISTRY[pid]['name']}运行与代理策略已保存", "options": res},
                        )
                        return
            except (ValueError, TypeError) as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "接口地址不存在"})

        def _handle_patch(self):
            if not self._require_auth(require_csrf=True):
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            body, err, code = self._read_json_body()
            if err:
                self._send_json(code, {"ok": False, "message": err})
                return
            if path.startswith("/api/platforms/"):
                segs = [s for s in path[len("/api/platforms/"):].split("/") if s]
                if len(segs) == 3 and is_generic_platform(segs[0]) and segs[1] == "accounts":
                    pid = segs[0].lower()
                    aid = urllib.parse.unquote(segs[2]).strip()
                    enabled_val = None
                    if "enabled" in body:
                        if not isinstance(body.get("enabled"), bool):
                            self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "启用状态字段须为布尔值"})
                            return
                        enabled_val = body.get("enabled")
                    remark_val = body.get("remark") if "remark" in body else None
                    try:
                        acc = app.store.platforms.set_account_meta(pid, aid, enabled=enabled_val, remark=remark_val)
                    except KeyError:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                        return
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "账号配置已更新", "account": acc})
                    return
            if path.startswith("/api/intl/accounts/"):
                uid_id = _parse_single_account_id(path, "/api/intl/accounts/")
                if not uid_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "国际版账号标识无效"})
                    return
                enabled_val = None
                if "enabled" in body:
                    if not isinstance(body.get("enabled"), bool):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "启用状态字段须为布尔值"})
                        return
                    enabled_val = body.get("enabled")
                remark_val = body.get("remark") if "remark" in body else None
                try:
                    acc = app.store.set_intl_account_meta(uid_id, enabled=enabled_val, remark=remark_val)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "国际版账号不存在"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "国际版账号配置已更新", "account": acc})
                return
            if path.startswith("/api/accounts/"):
                account_id = _parse_single_account_id(path, "/api/accounts/")
                if not account_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "账号标识无效"})
                    return
                enabled_val = None
                if "enabled" in body:
                    if not isinstance(body.get("enabled"), bool):
                        self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "启用状态字段须为布尔值"})
                        return
                    enabled_val = body.get("enabled")
                remark_val = body.get("remark") if "remark" in body else None
                try:
                    acc = app.store.set_account_meta(
                        account_id,
                        enabled=enabled_val,
                        remark=remark_val,
                    )
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "账号配置已更新", "account": acc})
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "接口地址不存在"})

        def _handle_delete(self):
            if not self._require_auth(require_csrf=True):
                return
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path
            if path.startswith("/api/network/profiles/"):
                pid = urllib.parse.unquote(path[len("/api/network/profiles/"):]).strip("/")
                if not pid or "/" in pid:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "代理线路标识无效"})
                    return
                try:
                    res = app.store.delete_network_profile(pid)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "找不到该代理线路"})
                    return
                except ValueError as exc:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": str(exc)})
                    return
                aff = len(res.get("affected_targets") or [])
                tip = f"（{aff} 个原绑定目标已自动恢复直连）" if aff else ""
                self._send_json(HTTPStatus.OK, {"ok": True, "message": f"代理线路已删除{tip}", **res})
                return
            if path.startswith("/api/platforms/"):
                segs = [s for s in path[len("/api/platforms/"):].split("/") if s]
                if len(segs) == 3 and is_generic_platform(segs[0]) and segs[1] == "accounts":
                    pid = segs[0].lower()
                    aid = urllib.parse.unquote(segs[2]).strip()
                    removed = app.store.platforms.delete_account(pid, aid)
                    if not removed:
                        self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                        return
                    self._send_json(HTTPStatus.OK, {"ok": True, "message": "账号已删除"})
                    return
            if path.startswith("/api/intl/accounts/"):
                uid_id = _parse_single_account_id(path, "/api/intl/accounts/")
                if not uid_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "国际版账号标识无效"})
                    return
                removed = app.store.delete_intl_account(uid_id)
                if not removed:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "国际版账号不存在"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "国际版账号已删除"})
                return
            if path.startswith("/api/accounts/"):
                account_id = _parse_single_account_id(path, "/api/accounts/")
                if not account_id:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "账号标识无效"})
                    return
                removed = app.store.delete_account(account_id)
                if not removed:
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "账号不存在"})
                    return
                self._send_json(HTTPStatus.OK, {"ok": True, "message": "账号已删除"})
                return
            if path.startswith("/api/runs/"):
                tail = path[len("/api/runs/"):].strip("/")
                if not tail or "/" in tail or not (tail.isascii() and tail.isdigit()):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"ok": False, "message": "任务编号无效"})
                    return
                run_id = int(tail)
                if app.runner.is_run_active(run_id):
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"ok": False, "message": "该任务正在运行中，严禁删除运行中记录"},
                    )
                    return
                outcome = app.store.delete_run(run_id)
                if outcome == "running":
                    self._send_json(
                        HTTPStatus.CONFLICT,
                        {"ok": False, "message": "该任务正在运行中，严禁删除运行中记录"},
                    )
                    return
                if outcome == "not_found":
                    self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "找不到该条运行记录"})
                    return
                self._send_json(
                    HTTPStatus.OK,
                    {"ok": True, "deleted": 1, "run_id": run_id, "message": f"运行记录 #{run_id} 已删除"},
                )
                return
            self._send_json(HTTPStatus.NOT_FOUND, {"ok": False, "message": "接口地址不存在"})

    return PanelRequestHandler


def create_server(app: PanelApp, host: str, port: int) -> ThreadingHTTPServer:
    """创建多线程面板服务器实例。"""
    server = ThreadingHTTPServer((host, int(port)), make_handler(app))
    server.daemon_threads = True
    return server


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="WorkBuddy 自动签到管理面板服务")
    base_dir = Path(__file__).resolve().parent.parent
    parser.add_argument("--host", default=os.environ.get("WBPANEL_HOST", "127.0.0.1"), help="监听地址")
    parser.add_argument("--port", type=int, default=int(os.environ.get("WBPANEL_PORT", "8765")), help="监听端口")
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("WBPANEL_DATA_DIR", str(base_dir / "data")),
        help="数据与令牌保险库存放目录",
    )
    parser.add_argument(
        "--engine-dir",
        default=os.environ.get("WBPANEL_ENGINE_DIR", str(base_dir / "engine")),
        help="上游国内版签到引擎目录",
    )
    parser.add_argument("--init-password", default="", help="仅初始化或覆盖管理员密码后退出")
    parser.add_argument("--init-if-empty", action="store_true", help="仅在尚未设置密码时生成初始密码并输出")
    args = parser.parse_args(argv)

    auto_ver_env = str(os.environ.get("WBPANEL_AUTO_VERSION_CHECK", "1") or "1").strip().lower()
    auto_ver_enabled = auto_ver_env not in ("0", "false", "no", "off")
    app = PanelApp(
        data_dir=args.data_dir,
        engine_dir=args.engine_dir,
        auto_version_check=auto_ver_enabled,
    )

    if args.init_password:
        try:
            app.auth.set_password(args.init_password, clear_sessions=True)
            print("管理员密码已更新。")
            return 0
        except ValueError as exc:
            print(f"设置密码失败：{exc}")
            return 1

    if args.init_if_empty:
        created, pwd = app.auth.ensure_initial_password()
        if created:
            print(f"INITIAL_PASSWORD={pwd}")
        else:
            print("ALREADY_INITIALIZED")
        return 0

    created, pwd = app.auth.ensure_initial_password()
    if created:
        print(f"首次启动已自动生成随机管理员密码：{pwd}")

    app.scheduler.start()
    app.version_checker.start_background_loop()
    server = create_server(app, args.host, args.port)
    print(f"WorkBuddy 自动签到面板 v{PANEL_VERSION} 已启动：http://{args.host}:{args.port}")

    def _handle_stop(signum, _frame):
        print(f"收到停止信号（{signum}），正在安全关闭面板服务...")
        app.scheduler._stop_event.set()
        # server.shutdown() 必须在非 serve_forever 线程调用，否则在信号处理器内会死锁
        threading.Thread(target=server.shutdown, daemon=True).start()

    try:
        signal.signal(signal.SIGTERM, _handle_stop)
        signal.signal(signal.SIGINT, _handle_stop)
    except Exception:
        pass

    try:
        server.serve_forever(poll_interval=0.5)
    finally:
        app.version_checker.stop()
        app.scheduler.stop()
        app.runner.shutdown(timeout=5.0)
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
