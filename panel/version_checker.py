# -*- coding: utf-8 -*-
"""面板与上游引擎双源版本识别、自动定时巡检与限流保护缓存器。"""

import datetime
import json
import os
import re
import threading
import time
from pathlib import Path

import requests

from . import PANEL_REF_DEFAULT, PANEL_REPO_DEFAULT, PANEL_VERSION
from .runner import (
    COMMIT_SHA_RE,
    REPO_SLUG_RE,
    RunManager,
    _describe_github_http_error,
    _describe_github_net_error,
    _safe_json_dict,
)
from .storage import TZ_SHANGHAI, now_str

# 分支或标签名称安全字符集（禁止路径穿越与控制字符）
SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,80}$")
PANEL_VERSION_LINE_RE = re.compile(r"""PANEL_VERSION\s*=\s*["']([^"'\r\n]+)["']""")
VER_NUM_RE = re.compile(r"\d+")
# 语义版本号解析：拆分核心数字段与可选预发布标识（兼容 v 前缀与 + 构建元数据）
SEMVER_SPLIT_RE = re.compile(r"^[vV]?\s*(\d+(?:\.\d+)*)(?:[-._]?(.*))?$")
PRERELEASE_TOKEN_RE = re.compile(r"\d+|[A-Za-z]+")
# 预发布阶段词优先级映射（数值越大越接近正式版；正式版排序优先于所有预发布版）
PRERELEASE_STAGE_RANKS = {
    "dev": 10,
    "snapshot": 12,
    "nightly": 15,
    "alpha": 20,
    "a": 20,
    "beta": 30,
    "b": 30,
    "pre": 35,
    "preview": 35,
    "rc": 40,
}

# 限流保护与自动巡检周期常量（秒）
SUCCESS_TTL_SECONDS = 1800  # 成功检查结果缓存 30 分钟，避免触发远端匿名限流
ERROR_TTL_SECONDS = 180  # 失败检查结果短缓存 3 分钟，防网络抖动雪崩
MANUAL_COOLDOWN_SECONDS = 15  # 手动点击复检最小间隔 15 秒
STARTUP_DELAY_SECONDS = 2.5  # 服务启动后延后首次后台检查，避免与启动探针争抢


def _tokenize_prerelease(suffix: str) -> tuple:
    """将预发布后缀拆分为可安全比较的标准化令牌元组（避免数字与文本跨类型比较异常）。"""
    cleaned = str(suffix or "").strip()
    if not cleaned:
        return ()
    tokens = []
    for raw_tok in PRERELEASE_TOKEN_RE.findall(cleaned):
        if raw_tok.isdigit():
            tokens.append((0, int(raw_tok), ""))
        else:
            low = raw_tok.lower()
            rank = PRERELEASE_STAGE_RANKS.get(low)
            if rank is not None:
                tokens.append((rank, 0, ""))
            else:
                tokens.append((50, 0, low))
    return tuple(tokens)


def _parse_version_tuple(raw: str) -> tuple:
    """从版本号文本解析语义化比较元组：(核心数字段, 是否正式版标记, 预发布令牌元组)。

    其中正式版标记为 1、预发布版标记为 0，确保 2.2.0 > 2.2.0-rc1 > 2.2.0-beta1 > 2.2.0-alpha1。
    """
    text = str(raw or "").strip()
    if not text:
        return ()
    # 按语义化版本规范，忽略 + 号后的构建元数据
    core_and_pre = text.split("+", 1)[0].strip()
    if not core_and_pre:
        return ()
    m = SEMVER_SPLIT_RE.match(core_and_pre)
    if m:
        core_nums = tuple(int(x) for x in m.group(1).split("."))
        pre_raw = str(m.group(2) or "").strip()
        pre_tokens = _tokenize_prerelease(pre_raw)
        is_release = 0 if pre_tokens else 1
        return (core_nums, is_release, pre_tokens)
    nums = [int(x) for x in VER_NUM_RE.findall(core_and_pre)]
    if not nums:
        return ()
    return (tuple(nums), 1, ())


def compare_versions(ver_a: str, ver_b: str) -> int:
    """比较两个版本号大小：前者更新返回 1，相等返回 0，前者更旧返回 -1。"""
    pa_full = _parse_version_tuple(ver_a)
    pb_full = _parse_version_tuple(ver_b)
    if not pa_full or not pb_full:
        return 0
    ta, rel_a, pre_a = pa_full
    tb, rel_b, pre_b = pb_full
    max_len = max(len(ta), len(tb))
    pa = ta + (0,) * (max_len - len(ta))
    pb = tb + (0,) * (max_len - len(tb))
    if pa > pb:
        return 1
    if pa < pb:
        return -1
    if rel_a > rel_b:
        return 1
    if rel_a < rel_b:
        return -1
    if pre_a > pre_b:
        return 1
    if pre_a < pre_b:
        return -1
    return 0


def _clean_repo_slug(raw: str, default: str = PANEL_REPO_DEFAULT) -> str:
    text = str(raw or "").strip()
    if REPO_SLUG_RE.match(text):
        return text
    return default


def _clean_ref_name(raw: str, default: str = PANEL_REF_DEFAULT) -> str:
    text = str(raw or "").strip()
    if text and ".." not in text and SAFE_REF_RE.match(text):
        return text
    return default


def _read_git_head_sha(app_root: Path) -> str:
    """纯文件只读解析本地代码仓当前提交哈希（零子进程开销）。"""
    git_dir = app_root / ".git"
    if not git_dir.exists():
        return ""
    try:
        if git_dir.is_file():
            # 兼容工作树指针文件（gitdir: ...）
            line = git_dir.read_text(encoding="utf-8", errors="ignore").strip()
            if line.lower().startswith("gitdir:"):
                ptr = line.split(":", 1)[1].strip()
                git_dir = (app_root / ptr).resolve()
        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return ""
        head_val = head_file.read_text(encoding="utf-8", errors="ignore").strip()
        if COMMIT_SHA_RE.match(head_val):
            return head_val
        if head_val.startswith("ref:"):
            ref_rel = head_val.split(":", 1)[1].strip()
            if ".." in ref_rel:
                return ""
            ref_file = git_dir / ref_rel
            if ref_file.is_file():
                sha = ref_file.read_text(encoding="utf-8", errors="ignore").strip()
                if COMMIT_SHA_RE.match(sha):
                    return sha
            packed = git_dir / "packed-refs"
            if packed.is_file():
                for row in packed.read_text(encoding="utf-8", errors="ignore").splitlines():
                    row = row.strip()
                    if not row or row.startswith("#") or row.startswith("^"):
                        continue
                    parts = row.split()
                    if len(parts) >= 2 and parts[1] == ref_rel and COMMIT_SHA_RE.match(parts[0]):
                        return parts[0]
    except OSError:
        return ""
    return ""


def _read_install_conf_kv(conf_path: Path) -> dict:
    """只读提取安装记录文件里的公开仓库与脚本版本字段。"""
    out = {}
    if not conf_path.is_file():
        return out
    allowed = {"SAVED_APP_REPO", "SAVED_APP_REF", "SAVED_SCRIPT_VERSION"}
    try:
        for line in conf_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            row = line.strip()
            if not row or row.startswith("#") or "=" not in row:
                continue
            key, val = row.split("=", 1)
            key = key.strip()
            if key in allowed:
                out[key] = val.strip().strip('"').strip("'")
    except OSError:
        return {}
    return out


def read_local_panel_info(app_root: Path, install_root: Path = None) -> dict:
    """汇总当前运行面板的版本号、仓库来源与提交指纹。"""
    repo = PANEL_REPO_DEFAULT
    ref = PANEL_REF_DEFAULT
    commit_sha_full = ""
    commit_date = ""
    script_version = ""
    installed_at = ""

    meta_file = app_root / "panel_meta.json"
    if meta_file.is_file():
        try:
            raw = json.loads(meta_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                repo = _clean_repo_slug(raw.get("panel_repo"), repo)
                ref = _clean_ref_name(raw.get("panel_ref"), ref)
                sha_cand = str(raw.get("commit_sha") or "").strip()
                if COMMIT_SHA_RE.match(sha_cand):
                    commit_sha_full = sha_cand
                commit_date = str(raw.get("commit_date") or "").strip()
                script_version = str(raw.get("script_version") or "").strip()
                installed_at = str(raw.get("installed_at") or "").strip()
        except Exception:
            pass

    parent_dir = install_root or app_root.parent
    conf_kv = _read_install_conf_kv(parent_dir / "install.conf")
    if conf_kv:
        if not meta_file.is_file():
            repo = _clean_repo_slug(conf_kv.get("SAVED_APP_REPO"), repo)
            ref = _clean_ref_name(conf_kv.get("SAVED_APP_REF"), ref)
        if not script_version and conf_kv.get("SAVED_SCRIPT_VERSION"):
            script_version = str(conf_kv["SAVED_SCRIPT_VERSION"]).strip()

    if not commit_sha_full:
        commit_sha_full = _read_git_head_sha(app_root)

    return {
        "version": PANEL_VERSION,
        "repo": repo,
        "ref": ref,
        "commit_sha": commit_sha_full[:8] if commit_sha_full else "",
        "commit_sha_full": commit_sha_full,
        "commit_date": commit_date,
        "script_version": script_version,
        "installed_at": installed_at,
    }


def check_panel_upstream(local_info: dict) -> dict:
    """查询面板自身公开仓库最新提交与版本号，与本地当前面板版本精准比对。"""
    repo = _clean_repo_slug(local_info.get("repo"), PANEL_REPO_DEFAULT)
    ref = _clean_ref_name(local_info.get("ref"), PANEL_REF_DEFAULT)
    gh_headers = {"Accept": "application/vnd.github+json", "User-Agent": "checkin-hub"}

    try:
        with requests.Session() as sess:
            r_commit = sess.get(
                f"https://api.github.com/repos/{repo}/commits/{ref}",
                headers=gh_headers,
                timeout=12,
            )
            if r_commit.status_code != 200:
                return {
                    "ok": False,
                    "has_update": False,
                    "update_kind": "error",
                    "message": _describe_github_http_error(r_commit),
                    "local": local_info,
                    "remote": {},
                }
            commit_data = _safe_json_dict(r_commit)
            latest_sha = str(commit_data.get("sha") or "").strip()
            if not COMMIT_SHA_RE.match(latest_sha):
                return {
                    "ok": False,
                    "has_update": False,
                    "update_kind": "error",
                    "message": "面板上游返回了无效的提交摘要，已拒绝解析",
                    "local": local_info,
                    "remote": {},
                }
            commit_obj = commit_data.get("commit") if isinstance(commit_data.get("commit"), dict) else {}
            raw_msg = str(commit_obj.get("message") or "")
            latest_msg = (raw_msg.splitlines() or [""])[0].strip()
            author_obj = commit_obj.get("author") if isinstance(commit_obj.get("author"), dict) else {}
            latest_date = str(author_obj.get("date") or "").strip()

            latest_tag = ""
            try:
                r_rel = sess.get(
                    f"https://api.github.com/repos/{repo}/releases/latest",
                    headers=gh_headers,
                    timeout=10,
                )
                if r_rel.status_code == 200:
                    latest_tag = str(_safe_json_dict(r_rel).get("tag_name") or "").strip()
            except Exception:
                latest_tag = ""

            # 通过 raw 地址读取远端 PANEL_VERSION（不消耗远端接口小时限额）
            remote_panel_ver = ""
            try:
                r_init = sess.get(
                    f"https://raw.githubusercontent.com/{repo}/{latest_sha}/panel/__init__.py",
                    headers={"User-Agent": "checkin-hub"},
                    timeout=8,
                )
                if r_init.status_code == 200 and "text/html" not in str(r_init.headers.get("Content-Type") or "").lower():
                    m = PANEL_VERSION_LINE_RE.search(r_init.text[:1024])
                    if m:
                        remote_panel_ver = m.group(1).strip()
            except Exception:
                remote_panel_ver = ""

        effective_remote_ver = remote_panel_ver or latest_tag.lstrip("vV")
        local_ver = str(local_info.get("version") or PANEL_VERSION).strip()
        local_sha = str(local_info.get("commit_sha") or "").strip()

        ver_cmp = compare_versions(effective_remote_ver, local_ver) if effective_remote_ver else 0
        if ver_cmp > 0:
            has_update = True
            update_kind = "version"
            summary = f"发现面板新版本 v{effective_remote_ver}"
        elif ver_cmp < 0:
            has_update = False
            update_kind = "ahead"
            summary = f"当前面板 v{local_ver} 领先于远端仓库"
        elif local_sha and not latest_sha.startswith(local_sha):
            has_update = True
            update_kind = "commit"
            summary = f"面板仓库已有新提交（{latest_sha[:8]}）"
        else:
            has_update = False
            update_kind = "latest"
            summary = f"当前面板已是最新版本（v{local_ver}）"

        return {
            "ok": True,
            "has_update": has_update,
            "update_kind": update_kind,
            "message": summary,
            "local": local_info,
            "remote": {
                "version": effective_remote_ver,
                "release_tag": latest_tag,
                "commit_sha": latest_sha[:8],
                "commit_message": latest_msg,
                "commit_date": latest_date,
                "repo": repo,
                "ref": ref,
            },
        }
    except Exception as exc:
        return {
            "ok": False,
            "has_update": False,
            "update_kind": "error",
            "message": f"检查面板版本失败：{_describe_github_net_error(exc)}",
            "local": local_info,
            "remote": {},
        }


class VersionCheckManager:
    """统一管理面板自身与上游引擎的双源自动巡检、内存缓存与并发去重。"""

    def __init__(
        self,
        runner: RunManager,
        app_root: Path,
        install_root: Path = None,
        auto_enabled: bool = False,
        success_ttl: int = SUCCESS_TTL_SECONDS,
        error_ttl: int = ERROR_TTL_SECONDS,
        manual_cooldown: int = MANUAL_COOLDOWN_SECONDS,
    ):
        self.runner = runner
        self.app_root = Path(app_root).resolve()
        self.install_root = Path(install_root).resolve() if install_root else self.app_root.parent
        self.auto_enabled = bool(auto_enabled)
        self.success_ttl = max(60, int(success_ttl))
        self.error_ttl = max(30, int(error_ttl))
        self.manual_cooldown = max(0, int(manual_cooldown))

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._bg_thread = None
        self._checking = False
        self._inflight_done = threading.Event()
        self._inflight_done.set()

        self._last_check_mono = 0.0
        self._last_manual_mono = 0.0
        self._next_check_mono = 0.0
        self._checked_at = ""
        self._next_auto_check_at = ""
        self._panel_result = None
        self._engine_result = None

    def get_local_panel_info(self) -> dict:
        return read_local_panel_info(self.app_root, self.install_root)

    def start_background_loop(self) -> None:
        """启动后台周期版本巡检守护线程（仅在服务端主进程启用）。"""
        if not self.auto_enabled:
            return
        with self._lock:
            if self._bg_thread is not None and self._bg_thread.is_alive():
                return
            self._stop_event.clear()
            self._bg_thread = threading.Thread(
                target=self._loop,
                daemon=True,
                name="wb-version-checker",
            )
            self._bg_thread.start()

    def stop(self) -> None:
        """通知后台巡检线程安全退出。"""
        self._stop_event.set()
        with self._lock:
            th = self._bg_thread
        if th is not None:
            th.join(timeout=2.0)

    def _loop(self) -> None:
        if self._stop_event.wait(STARTUP_DELAY_SECONDS):
            return
        while not self._stop_event.is_set():
            try:
                now_m = time.monotonic()
                with self._lock:
                    due = (self._last_check_mono == 0.0) or (now_m >= self._next_check_mono)
                if due:
                    self._execute_check(is_manual=False)
            except Exception:
                pass
            if self._stop_event.wait(60.0):
                break

    def _build_snapshot_locked(self) -> dict:
        local_panel = self.get_local_panel_info()
        local_engine = self.runner.get_engine_info()

        if self._panel_result is None:
            panel_part = {
                "ok": None,
                "has_update": False,
                "update_kind": "idle",
                "message": "等待自动检查面板版本",
                "local": local_panel,
                "remote": {},
            }
        else:
            panel_part = dict(self._panel_result)
            panel_part["local"] = local_panel

        if self._engine_result is None:
            engine_part = {
                "ok": None,
                "has_update": False,
                "message": "等待自动检查上游引擎版本",
                "local": local_engine,
                "remote": {},
            }
        else:
            engine_part = dict(self._engine_result)
            engine_part["local"] = local_engine

        if self._checking:
            status = "checking"
        elif self._panel_result is None and self._engine_result is None:
            status = "idle"
        else:
            status = "ready"

        any_update = bool(panel_part.get("has_update") or engine_part.get("has_update"))
        return {
            "ok": True,
            "status": status,
            "checking": self._checking,
            "auto_enabled": self.auto_enabled,
            "auto_interval_min": max(1, int(round(self.success_ttl / 60.0))),
            "checked_at": self._checked_at,
            "next_auto_check_at": self._next_auto_check_at,
            "any_update": any_update,
            "panel": panel_part,
            "engine": engine_part,
        }

    def get_snapshot(self, trigger_if_stale: bool = False) -> dict:
        """无阻塞读取当前版本检查缓存快照；若开启自动检查且已过期则后台异步续检。"""
        should_trigger = False
        with self._lock:
            now_m = time.monotonic()
            stale = (self._last_check_mono == 0.0) or (now_m >= self._next_check_mono)
            if trigger_if_stale and self.auto_enabled and stale and not self._checking:
                should_trigger = True
            snap = self._build_snapshot_locked()
        if should_trigger:
            self.trigger_async_check()
            with self._lock:
                snap = self._build_snapshot_locked()
        return snap

    def trigger_async_check(self) -> bool:
        """在后台守护线程中发起一次非阻塞双源版本检查（自动并发去重）。"""
        with self._lock:
            if self._checking:
                return False
            self._checking = True
            self._inflight_done.clear()

        def _worker():
            self._run_check_body(is_manual=False)

        threading.Thread(target=_worker, daemon=True, name="wb-version-once").start()
        return True

    def check_now(self, force: bool = True) -> dict:
        """同步执行双源版本检查（带手动节流与并发等待合并）。"""
        with self._lock:
            now_m = time.monotonic()
            if (
                force
                and self.manual_cooldown > 0
                and self._last_manual_mono > 0.0
                and (now_m - self._last_manual_mono) < self.manual_cooldown
                and (self._panel_result is not None or self._engine_result is not None)
                and not self._checking
            ):
                snap = self._build_snapshot_locked()
                snap["throttled"] = True
                snap["message"] = f"刚刚检查过版本，请 {self.manual_cooldown} 秒后再试"
                return snap

            if self._checking:
                wait_ev = self._inflight_done
                already_running = True
            else:
                self._checking = True
                self._inflight_done.clear()
                wait_ev = None
                already_running = False

        if already_running and wait_ev is not None:
            wait_ev.wait(timeout=20.0)
            with self._lock:
                return self._build_snapshot_locked()

        self._run_check_body(is_manual=bool(force))
        with self._lock:
            return self._build_snapshot_locked()

    def _execute_check(self, is_manual: bool = False) -> None:
        with self._lock:
            if self._checking:
                return
            self._checking = True
            self._inflight_done.clear()
        self._run_check_body(is_manual=is_manual)

    def _run_check_body(self, is_manual: bool = False) -> None:
        try:
            local_panel = self.get_local_panel_info()
            panel_res = check_panel_upstream(local_panel)
            engine_raw = self.runner.check_upstream_update()
            engine_res = {
                "ok": bool(engine_raw.get("ok")),
                "has_update": bool(engine_raw.get("has_update")) if engine_raw.get("ok") else False,
                "message": (
                    str(engine_raw.get("message") or "")
                    if not engine_raw.get("ok")
                    else (
                        "发现上游引擎新版本"
                        if engine_raw.get("has_update")
                        else "本地签到引擎已是上游最新提交"
                    )
                ),
                "local": engine_raw.get("local") or self.runner.get_engine_info(),
                "remote": engine_raw.get("remote") or {},
            }

            now_m = time.monotonic()
            checked_str = now_str()
            both_ok = bool(panel_res.get("ok")) and bool(engine_res.get("ok"))
            ttl = self.success_ttl if both_ok else self.error_ttl
            next_dt = datetime.datetime.now(TZ_SHANGHAI) + datetime.timedelta(seconds=ttl)

            with self._lock:
                self._panel_result = panel_res
                self._engine_result = engine_res
                self._last_check_mono = now_m
                if is_manual:
                    self._last_manual_mono = now_m
                self._next_check_mono = now_m + ttl
                self._checked_at = checked_str
                self._next_auto_check_at = next_dt.strftime("%Y-%m-%d %H:%M:%S")
        finally:
            with self._lock:
                self._checking = False
                self._inflight_done.set()

    def sync_engine_check_result(self, engine_raw: dict) -> None:
        """同步系统页单独发起的上游引擎检查结果到统一版本缓存。"""
        if not isinstance(engine_raw, dict):
            return
        with self._lock:
            self._engine_result = {
                "ok": bool(engine_raw.get("ok")),
                "has_update": bool(engine_raw.get("has_update")) if engine_raw.get("ok") else False,
                "message": (
                    str(engine_raw.get("message") or "")
                    if not engine_raw.get("ok")
                    else (
                        "发现上游引擎新版本"
                        if engine_raw.get("has_update")
                        else "本地签到引擎已是上游最新提交"
                    )
                ),
                "local": engine_raw.get("local") or self.runner.get_engine_info(),
                "remote": engine_raw.get("remote") or {},
            }
            if not self._checked_at:
                self._checked_at = now_str()

    def notify_engine_updated(self, updated_engine_info: dict = None) -> None:
        """在线更新上游引擎成功后立刻刷新本地缓存，消除陈旧的“可更新”红点。"""
        local_engine = updated_engine_info or self.runner.get_engine_info()
        local_sha = str(local_engine.get("commit_sha") or "").strip()
        with self._lock:
            if self._engine_result is None:
                return
            rem = self._engine_result.get("remote") or {}
            rem_sha = str(rem.get("commit_sha") or "").strip()
            still_outdated = bool(rem_sha and local_sha and not rem_sha.startswith(local_sha))
            self._engine_result = dict(self._engine_result)
            self._engine_result["local"] = local_engine
            self._engine_result["has_update"] = still_outdated
            if not still_outdated:
                self._engine_result["ok"] = True
                self._engine_result["message"] = "本地签到引擎已是上游最新提交"
