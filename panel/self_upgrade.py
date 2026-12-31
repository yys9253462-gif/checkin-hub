# -*- coding: utf-8 -*-
"""面板网页端脱钩自升级管理器（独立瞬态系统单元 + 状态落盘 + 失败自动回滚）。"""

import datetime
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import sys
import threading
from pathlib import Path

from . import PANEL_VERSION
from .storage import TZ_SHANGHAI, now_str

DEFAULT_INSTALL_DIR = "/opt/workbuddy-checkin-panel"
UPGRADE_STATUS_FILENAME = "panel_upgrade_status.json"
UPGRADE_LOG_FILENAME = "panel_upgrade.log"
ACTIVE_UPGRADE_STATES = frozenset({"starting", "downloading", "deps", "restarting", "verifying"})
STALE_UPGRADE_SECONDS = 420
ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SAFE_UNIT_RE = re.compile(r"^[A-Za-z0-9_.-]{4,80}$")

# 独立瞬态升级单元包裹脚本：显式传递安装目录，实时落盘脱敏日志，并在核对升级会话编号后才兜底标记失败
_WRAPPER_SHELL = r'''set -o pipefail
if [ -n "${WB_UPGRADE_INSTALL_DIR:-}" ]; then
  ("$WB_UPGRADE_INSTALLER" --upgrade --yes --dir "$WB_UPGRADE_INSTALL_DIR" 2>&1 | tee -a "$WB_UPGRADE_LOG_FILE")
else
  ("$WB_UPGRADE_INSTALLER" --upgrade --yes 2>&1 | tee -a "$WB_UPGRADE_LOG_FILE")
fi
rc=$?
if [ "$rc" -ne 0 ]; then
  python3 -B - "$WB_UPGRADE_STATUS_FILE" "$rc" "${WB_UPGRADE_ID:-}" <<'PYEOF' || true
import datetime, json, os, sys
from pathlib import Path
sf = Path(sys.argv[1])
rc = int(sys.argv[2])
expected_id = sys.argv[3].strip() if len(sys.argv) > 3 else ""
tz = datetime.timezone(datetime.timedelta(hours=8))
now_s = datetime.datetime.now(tz).strftime("%Y-%m-%d %H:%M:%S")
data = {}
if sf.is_file():
    try:
        raw = json.loads(sf.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            data = raw
    except Exception:
        data = {}
cur_id = str(data.get("upgrade_id") or "").strip()
cur_state = str(data.get("state") or "").strip()
if expected_id and cur_id and cur_id != expected_id and cur_state in ("starting", "downloading", "deps", "restarting", "verifying"):
    sys.exit(0)
if cur_state not in ("succeeded", "rolled_back", "failed"):
    data["state"] = "failed"
    data["stage"] = "升级异常中止"
    data["message"] = f"升级程序非正常退出（退出码 {rc}），请查看下方升级日志排查原因"
    data["updated_at"] = now_s
    data["finished_at"] = now_s
    tmp = sf.with_suffix(".tmp")
    tmp.write_bytes((json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    os.chmod(tmp, 0o600)
    os.replace(tmp, sf)
PYEOF
fi
exit "$rc"
'''


def _parse_local_ts(text: str):
    raw = str(text or "").strip()
    if not raw:
        return None
    try:
        dt = datetime.datetime.strptime(raw[:19], "%Y-%m-%d %H:%M:%S")
        return dt.replace(tzinfo=TZ_SHANGHAI)
    except ValueError:
        return None


def _strip_ansi(text: str) -> str:
    return ANSI_ESCAPE_RE.sub("", str(text or ""))


def _write_json_atomic(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes((json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    try:
        os.chmod(tmp, 0o600)
    except OSError:
        pass
    os.replace(tmp, path)


def _is_systemd_unit_active(unit_name: str) -> bool:
    """只读探测瞬态升级单元是否仍在运行中。"""
    uname = str(unit_name or "").strip()
    if not uname or not SAFE_UNIT_RE.match(uname):
        return False
    systemctl = shutil.which("systemctl")
    if not systemctl:
        return False
    try:
        proc = subprocess.run(
            [systemctl, "is-active", uname],
            capture_output=True,
            text=True,
            timeout=3,
        )
        out = (proc.stdout or "").strip().lower()
        return out in ("active", "activating", "reloading")
    except Exception:
        return False


def _read_tail_log_lines(log_path: Path, max_lines: int = 80) -> list:
    if not log_path.is_file():
        return []
    try:
        raw = log_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    cleaned = [_strip_ansi(ln).rstrip() for ln in raw.splitlines()]
    non_empty = [ln for ln in cleaned if ln.strip()]
    return non_empty[-max_lines:]


class PanelSelfUpgradeManager:
    """负责探测环境自升级能力、拉起脱钩升级单元并向前端汇报实时进度。"""

    def __init__(self, app_root: Path, data_dir: Path):
        self.app_root = Path(app_root).resolve()
        self.data_dir = Path(data_dir).resolve()
        self.status_path = self.data_dir / UPGRADE_STATUS_FILENAME
        self.log_path = self.data_dir / UPGRADE_LOG_FILENAME
        self._lock = threading.Lock()

    def probe_capability(self) -> dict:
        """检测当前服务器是否具备安全脱钩网页一键升级能力。"""
        install_root = self.app_root.parent
        install_root_str = str(install_root)
        norm_root = install_root_str.rstrip("/\\")
        if norm_root and norm_root != DEFAULT_INSTALL_DIR:
            base_cmd = f"sudo wbcheckin --upgrade --yes --dir {shlex.quote(install_root_str)}"
        else:
            base_cmd = "sudo wbcheckin --upgrade --yes"
        install_conf = install_root / "install.conf"
        candidates = [Path("/usr/local/bin/wbcheckin"), install_root / "install.sh"]
        installer_path = ""
        for cand in candidates:
            try:
                if cand.is_file() and os.access(str(cand), os.X_OK):
                    installer_path = str(cand)
                    break
            except OSError:
                continue

        if not sys.platform.startswith("linux"):
            return {
                "supported": False,
                "reason": "当前运行在非 Linux 环境，暂不支持网页端一键自升级，请使用命令行更新源码。",
                "installer_path": "",
                "install_root": str(install_root),
                "command": base_cmd,
            }
        if not (hasattr(os, "geteuid") and os.geteuid() == 0):
            return {
                "supported": False,
                "reason": "当前面板进程非系统管理员权限运行，请在服务器终端手动执行升级命令。",
                "installer_path": installer_path,
                "install_root": str(install_root),
                "command": base_cmd,
            }
        if not Path("/run/systemd/system").is_dir() or not shutil.which("systemd-run"):
            return {
                "supported": False,
                "reason": "当前环境未由 systemd 托管（如精简容器），请使用对应部署方式更新。",
                "installer_path": installer_path,
                "install_root": str(install_root),
                "command": base_cmd,
            }
        if not install_conf.is_file():
            return {
                "supported": False,
                "reason": "未检测到一键安装元数据（install.conf），仅通过一键脚本标准部署的实例支持网页一键升级。",
                "installer_path": installer_path,
                "install_root": str(install_root),
                "command": base_cmd,
            }
        if not installer_path:
            return {
                "supported": False,
                "reason": "未找到可执行的升级入口（wbcheckin 或 install.sh），请先重新拉取安装脚本。",
                "installer_path": "",
                "install_root": str(install_root),
                "command": base_cmd,
            }
        return {
            "supported": True,
            "reason": "已就绪：支持通过独立脱钩系统单元原地热升级，自动保留高版本签到引擎，失败自动回滚。",
            "installer_path": installer_path,
            "install_root": str(install_root),
            "command": base_cmd,
        }

    def _load_raw_status(self) -> dict:
        if not self.status_path.is_file():
            return {}
        try:
            raw = json.loads(self.status_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception:
            return {}

    def get_status(self, local_info: dict = None) -> dict:
        """读取最新面板自升级进度与脱敏日志尾行，并对失联卡死状态自动收敛。"""
        with self._lock:
            cap = self.probe_capability()
            data = self._load_raw_status()
            if not data:
                return {
                    "state": "idle",
                    "active": False,
                    "stage": "",
                    "message": "",
                    "upgrade_id": "",
                    "unit_name": "",
                    "from_version": "",
                    "from_commit": "",
                    "to_version": "",
                    "to_commit": "",
                    "started_at": "",
                    "updated_at": "",
                    "finished_at": "",
                    "log_lines": [],
                    "capability": cap,
                }

            st = str(data.get("state") or "idle").strip().lower()
            now_dt = datetime.datetime.now(TZ_SHANGHAI)
            started_dt = _parse_local_ts(data.get("started_at"))
            updated_dt = _parse_local_ts(data.get("updated_at")) or started_dt
            elapsed = (now_dt - started_dt).total_seconds() if started_dt else 0.0
            idle_sec = (now_dt - updated_dt).total_seconds() if updated_dt else elapsed

            if st in ACTIVE_UPGRADE_STATES:
                unit_name = str(data.get("unit_name") or "").strip()
                unit_alive = _is_systemd_unit_active(unit_name) if unit_name else False
                cur_ver = str((local_info or {}).get("version") or PANEL_VERSION).strip()
                cur_sha = str((local_info or {}).get("commit_sha") or "").strip()
                from_ver = str(data.get("from_version") or "").strip()
                from_sha = str(data.get("from_commit") or "").strip()
                version_changed = bool(
                    (from_ver and cur_ver and cur_ver != from_ver)
                    or (from_sha and cur_sha and cur_sha != from_sha)
                )

                if not unit_alive and elapsed >= 8.0:
                    if version_changed:
                        st = "succeeded"
                        data["state"] = st
                        data["stage"] = "升级完成"
                        data["message"] = f"面板已成功切换至 v{cur_ver} 并正常运行"
                        data["to_version"] = cur_ver
                        if cur_sha:
                            data["to_commit"] = cur_sha
                        data["updated_at"] = now_str()
                        data["finished_at"] = data.get("finished_at") or now_str()
                        _write_json_atomic(self.status_path, data)
                    elif elapsed >= 18.0:
                        st = "failed"
                        data["state"] = st
                        data["stage"] = "升级中断"
                        data["message"] = "独立升级单元已结束且版本未发生变化，请展开日志查看详情"
                        data["updated_at"] = now_str()
                        data["finished_at"] = data.get("finished_at") or now_str()
                        _write_json_atomic(self.status_path, data)
                elif idle_sec > STALE_UPGRADE_SECONDS:
                    st = "failed"
                    data["state"] = st
                    data["stage"] = "升级超时"
                    data["message"] = "升级任务长时间无进度更新，已自动解除锁定，请查看日志或手动排查"
                    data["updated_at"] = now_str()
                    data["finished_at"] = data.get("finished_at") or now_str()
                    _write_json_atomic(self.status_path, data)

            return {
                "state": st,
                "active": st in ACTIVE_UPGRADE_STATES,
                "stage": str(data.get("stage") or ""),
                "message": str(data.get("message") or ""),
                "upgrade_id": str(data.get("upgrade_id") or ""),
                "unit_name": str(data.get("unit_name") or ""),
                "from_version": str(data.get("from_version") or ""),
                "from_commit": str(data.get("from_commit") or ""),
                "to_version": str(data.get("to_version") or ""),
                "to_commit": str(data.get("to_commit") or ""),
                "started_at": str(data.get("started_at") or ""),
                "updated_at": str(data.get("updated_at") or ""),
                "finished_at": str(data.get("finished_at") or ""),
                "log_lines": _read_tail_log_lines(self.log_path, max_lines=80),
                "capability": cap,
            }

    def start_upgrade(self, runner, local_info: dict = None, remote_info: dict = None) -> tuple:
        """通过 systemd-run 拉起独立脱钩升级单元，返回 (是否成功, 载荷字典, HTTP 状态码)。"""
        with self._lock:
            cap = self.probe_capability()
            if not cap.get("supported"):
                return False, {
                    "message": cap.get("reason") or "当前环境不支持网页端一键升级",
                    "capability": cap,
                }, 400

            if runner is not None:
                is_busy = False
                if hasattr(runner, "get_active_state"):
                    try:
                        is_busy = bool((runner.get_active_state() or {}).get("running"))
                    except Exception:
                        is_busy = False
                elif hasattr(runner, "is_running"):
                    is_busy = bool(runner.is_running())
                if is_busy:
                    return False, {
                        "message": "当前有签到任务正在执行，请等待任务完成或先中止后再升级面板",
                        "capability": cap,
                    }, 409

            cur_raw = self._load_raw_status()
            cur_st = str(cur_raw.get("state") or "").strip().lower()
            if cur_st in ACTIVE_UPGRADE_STATES:
                cur_unit = str(cur_raw.get("unit_name") or "").strip()
                started_dt = _parse_local_ts(cur_raw.get("started_at"))
                elapsed = (
                    (datetime.datetime.now(TZ_SHANGHAI) - started_dt).total_seconds()
                    if started_dt
                    else 0.0
                )
                if (cur_unit and _is_systemd_unit_active(cur_unit)) or elapsed < 15.0:
                    return False, {
                        "message": "面板升级任务正在进行中，请耐心等待完成",
                        "upgrade": self._build_public_from_raw(cur_raw, cap),
                    }, 409

            now_dt = datetime.datetime.now(TZ_SHANGHAI)
            ts_slug = now_dt.strftime("%Y%m%d-%H%M%S")
            rand_hex = secrets.token_hex(3)
            upgrade_id = f"upg-{ts_slug}-{rand_hex}"
            unit_name = f"wbcheckin-web-upgrade-{ts_slug}-{rand_hex}"
            from_ver = str((local_info or {}).get("version") or PANEL_VERSION).strip()
            from_sha = str((local_info or {}).get("commit_sha") or "").strip()
            target_ver = str((remote_info or {}).get("version") or "").strip()
            target_sha = str((remote_info or {}).get("commit_sha") or "").strip()
            now_s = now_dt.strftime("%Y-%m-%d %H:%M:%S")

            init_status = {
                "upgrade_id": upgrade_id,
                "unit_name": unit_name,
                "state": "starting",
                "stage": "拉起独立升级单元",
                "message": "已创建独立脱钩升级任务，即将拉取最新源码并执行健康门禁...",
                "from_version": from_ver,
                "from_commit": from_sha,
                "to_version": target_ver,
                "to_commit": target_sha,
                "started_at": now_s,
                "updated_at": now_s,
                "finished_at": "",
            }
            self.data_dir.mkdir(parents=True, exist_ok=True)
            _write_json_atomic(self.status_path, init_status)
            header_line = (
                f"[{now_s}] 启动网页端安全自升级（编号 {upgrade_id} | 当前 v{from_ver}"
                + (f" · {from_sha}" if from_sha else "")
                + "）\n"
            )
            self.log_path.write_bytes(header_line.encode("utf-8"))
            try:
                os.chmod(self.log_path, 0o600)
            except OSError:
                pass

            systemd_run = shutil.which("systemd-run")
            if not systemd_run:
                init_status["state"] = "failed"
                init_status["stage"] = "环境缺失"
                init_status["message"] = "找不到 systemd-run，无法拉起脱钩升级单元"
                init_status["finished_at"] = now_str()
                _write_json_atomic(self.status_path, init_status)
                return False, {"message": init_status["message"], "upgrade": self._build_public_from_raw(init_status, cap)}, 500

            install_dir = str(cap.get("install_root") or self.app_root.parent)
            cmd = [
                systemd_run,
                f"--unit={unit_name}",
                "--collect",
                "--no-block",
                "--description=Checkin-Hub Web Self-Upgrade",
                f"--setenv=WB_UPGRADE_INSTALLER={cap['installer_path']}",
                f"--setenv=WB_UPGRADE_INSTALL_DIR={install_dir}",
                f"--setenv=WB_UPGRADE_STATUS_FILE={str(self.status_path)}",
                f"--setenv=WB_UPGRADE_LOG_FILE={str(self.log_path)}",
                f"--setenv=WB_UPGRADE_ID={upgrade_id}",
                f"--setenv=WB_UPGRADE_FROM_VERSION={from_ver}",
                f"--setenv=WB_UPGRADE_FROM_COMMIT={from_sha}",
                "/bin/bash",
                "-c",
                _WRAPPER_SHELL,
            ]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            except Exception as exc:
                init_status["state"] = "failed"
                init_status["stage"] = "拉起失败"
                init_status["message"] = f"拉起独立升级单元失败：{exc}"
                init_status["finished_at"] = now_str()
                _write_json_atomic(self.status_path, init_status)
                return False, {"message": init_status["message"], "upgrade": self._build_public_from_raw(init_status, cap)}, 500

            if proc.returncode != 0:
                detail = _strip_ansi((proc.stderr or proc.stdout or "").strip())[:300]
                init_status["state"] = "failed"
                init_status["stage"] = "拉起被拒"
                init_status["message"] = f"独立升级单元启动失败：{detail or '系统返回非零退出码'}"
                init_status["finished_at"] = now_str()
                _write_json_atomic(self.status_path, init_status)
                return False, {"message": init_status["message"], "upgrade": self._build_public_from_raw(init_status, cap)}, 500

            return True, {
                "message": "已启动面板安全自升级，重启切换期间页面将自动重连并刷新",
                "upgrade": self._build_public_from_raw(init_status, cap),
            }, 202

    def _build_public_from_raw(self, data: dict, cap: dict) -> dict:
        st = str(data.get("state") or "idle").strip().lower()
        return {
            "state": st,
            "active": st in ACTIVE_UPGRADE_STATES,
            "stage": str(data.get("stage") or ""),
            "message": str(data.get("message") or ""),
            "upgrade_id": str(data.get("upgrade_id") or ""),
            "unit_name": str(data.get("unit_name") or ""),
            "from_version": str(data.get("from_version") or ""),
            "from_commit": str(data.get("from_commit") or ""),
            "to_version": str(data.get("to_version") or ""),
            "to_commit": str(data.get("to_commit") or ""),
            "started_at": str(data.get("started_at") or ""),
            "updated_at": str(data.get("updated_at") or ""),
            "finished_at": str(data.get("finished_at") or ""),
            "log_lines": _read_tail_log_lines(self.log_path, max_lines=80),
            "capability": cap,
        }
