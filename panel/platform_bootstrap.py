# -*- coding: utf-8 -*-
"""多平台受控子进程启动包装器：零侵入运行 5 大上游脚本、强制状态目录隔离并回收轮换令牌。"""

import argparse
import base64
import contextlib
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

import requests


@contextlib.contextmanager
def _state_merge_lock(lock_path: Path, timeout: float = 3.0, stale_sec: float = 30.0):
    """跨平台轻量文件互斥锁，保护并发子进程结束时安全合并公共状态文件。"""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    acquired = False
    deadline = time.monotonic() + max(0.2, float(timeout))
    while time.monotonic() < deadline:
        try:
            fd = os.open(str(lock_path), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            try:
                os.write(fd, f"{os.getpid()}\n".encode("utf-8"))
            finally:
                os.close(fd)
            acquired = True
            break
        except FileExistsError:
            try:
                st = lock_path.stat()
                if time.time() - st.st_mtime > stale_sec:
                    lock_path.unlink()
                    continue
            except OSError:
                pass
            time.sleep(0.03)
        except OSError:
            break
    try:
        yield acquired
    finally:
        if acquired:
            try:
                lock_path.unlink()
            except OSError:
                pass


def _install_domain_proxy_hook(proxy_url: str, allowed_suffixes: tuple):
    """仅对指定官方域名（含子域）注入代理，绕过上游脚本硬编码的 trust_env=False。"""
    clean = str(proxy_url or "").strip()
    if not clean:
        return None
    orig_request = requests.Session.request

    def _wrapped_request(self, method, url, *args, **kwargs):
        try:
            host = (urllib.parse.urlsplit(str(url)).hostname or "").lower()
        except Exception:
            host = ""
        if host and any(host == suf or host.endswith("." + suf) for suf in allowed_suffixes):
            if not kwargs.get("proxies"):
                kwargs["proxies"] = {"http": clean, "https": clean}
        return orig_request(self, method, url, *args, **kwargs)

    requests.Session.request = _wrapped_request
    return orig_request


def _load_module_from_path(mod_name: str, file_path: Path):
    spec = importlib.util.spec_from_file_location(mod_name, str(file_path))
    if spec is None or spec.loader is None:
        raise RuntimeError(f"无法加载上游脚本：{file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _atomic_write_json_file(target_path: Path, payload: dict) -> None:
    """以 UTF-8 + LF 与 0600 私有权限原子写入结构化状态文件。"""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target_path.name}-", suffix=".tmp", dir=str(target_path.parent))
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write((json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        os.replace(tmp_name, str(target_path))
        try:
            os.chmod(str(target_path), 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _write_sync_payload(sync_path: Path, payload: dict) -> None:
    if sync_path is None or not str(sync_path).strip() or not payload:
        return
    sync_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sync-", suffix=".json", dir=str(sync_path.parent))
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write((json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
        os.replace(tmp_name, str(sync_path))
        try:
            os.chmod(str(sync_path), 0o600)
        except OSError:
            pass
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _emit_struct_marker(tag: str, payload: dict) -> None:
    """输出脱敏标准化结构界标行，供面板解析器精准对齐账号与终态（严禁包含任何凭据原文）。"""
    print(f"[{tag}] {json.dumps(payload, ensure_ascii=False, separators=(',', ':'))}", flush=True)


def _sha256_prefix(text: str, length: int = 16) -> str:
    clean = str(text or "").strip()
    return hashlib.sha256(clean.encode("utf-8")).hexdigest()[:length] if clean else ""


def _jwt_payload_dict(token: str) -> dict:
    raw = str(token or "").strip()
    if raw.lower().startswith("bearer "):
        raw = raw[7:].strip()
    if raw.count(".") < 2:
        return {}
    try:
        seg = raw.split(".")[1]
        pad = seg + "=" * (-len(seg) % 4)
        obj = json.loads(base64.urlsafe_b64decode(pad))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _jwt_exp_ts(token: str) -> int:
    payload = _jwt_payload_dict(token)
    for claim in ("exp", "TokenExpireAt", "tokenExpireAt"):
        raw = payload.get(claim)
        if raw is None or raw == "":
            continue
        try:
            val = float(str(raw).strip())
        except Exception:
            continue
        if val <= 0:
            continue
        if val > 100_000_000_000:
            val /= 1000.0
        return int(val)
    return 0


def _jwt_uid(token: str) -> str:
    payload = _jwt_payload_dict(token)
    data = payload.get("data")
    if isinstance(data, dict) and data.get("id"):
        return str(data.get("id")).strip()
    return ""


def _safe_note(display_name, idx: int) -> str:
    """与上游脚本一致清理备注中的竖线与空白，结果为空时精确回退为 账号{idx}。"""
    cleaned = str(display_name or "").replace("|", " ").strip()
    return cleaned or f"账号{idx}"


def _clear_upstream_notify_envs() -> None:
    """禁用上游脚本各自的简易推送，统一由面板 7 大通知渠道播报脱敏战报。"""
    for key in (
        "PUSHPLUS_TOKEN",
        "PLUSPLUS_TOKEN",
        "PLUSHPLUS_TOKEN",
        "BARK_URL",
        "WECOM_WEBHOOK",
        "QYWX_TOKEN",
        "WECHAT_WEBHOOK",
        "DINGTALK_WEBHOOK",
        "DINGTALK_SECRET",
        "TG_BOT_TOKEN",
        "TG_CHAT_ID",
        "QL_URL",
        "QL_TOKEN",
    ):
        os.environ.pop(key, None)


def _run_raccoon(engine_dir: Path, state_dir: Path, job: dict, mode: str, sync_file: Path = None) -> tuple:
    script = engine_dir / "platforms" / "raccoon" / "raccoon_daily.py"
    onboarding_file = state_dir / "raccoon_onboarding.json"
    accounts = job.get("accounts") or []
    opts = job.get("options") or {}

    # 使用本次运行专属临时令牌缓存文件 + 逐账号独立状态文件 state_dir/raccoon_<aid>.json，
    # 彻底消除跨次运行或单选账号时按位置序号 {note}#{idx} 碰撞串号的风险。
    run_token_file = state_dir / f".run_raccoon_tokens_{os.getpid()}_{int(time.time() * 1000)}.json"
    synced = {}
    lines = []
    store_key_to_meta = {}
    account_map = []

    for idx, acc in enumerate(accounts, 1):
        aid = acc["account_id"]
        c = acc.get("credentials") or {}
        note = _safe_note(acc.get("display_name"), idx)
        panel_at = str(c.get("access_token") or "").strip()
        panel_rt = str(c.get("refresh_token") or "").strip()
        office_identity = str(c.get("office_identity") or "").strip()

        use_at, use_rt = panel_at, panel_rt
        acc_state_file = state_dir / f"raccoon_{aid}.json"
        if acc_state_file.exists():
            try:
                disk_rec = json.loads(acc_state_file.read_text(encoding="utf-8"))
                if isinstance(disk_rec, dict):
                    disk_at = str(disk_rec.get("access") or "").strip()
                    disk_rt = str(disk_rec.get("refresh") or "").strip()
                    disk_seed = str(disk_rec.get("seed_refresh") or "").strip()
                    same_chain = bool(
                        panel_rt and disk_rt and (disk_rt == panel_rt or (disk_seed and disk_seed == panel_rt))
                    )
                    if same_chain and (
                        (disk_rt != panel_rt)
                        or (_jwt_exp_ts(disk_at) > _jwt_exp_ts(panel_at))
                    ):
                        use_at = disk_at or panel_at
                        use_rt = disk_rt
                        patch = {}
                        if use_at:
                            patch["access_token"] = use_at
                        if use_rt:
                            patch["refresh_token"] = use_rt
                        if patch:
                            synced[aid] = patch
            except Exception:
                pass

        parts = [note, use_at, use_rt]
        if office_identity:
            parts.append(office_identity)
        lines.append("|".join(parts))

        s_key = _sha256_prefix(f"{note}#{idx}", 16)
        store_key_to_meta[s_key] = {
            "account_id": aid,
            "state_file": acc_state_file,
            "seed_refresh": use_rt or panel_rt,
        }
        account_map.append({"index": idx, "account_id": aid, "display_name": note})

    if synced:
        _write_sync_payload(sync_file, synced)

    os.environ["RACCOON_TOKENS"] = "\n".join(lines)
    os.environ["RACCOON_TOKEN_FILE"] = str(run_token_file)
    os.environ["RACCOON_STATE_FILE"] = str(onboarding_file)
    os.environ["RACCOON_ACTIVE_CHAT"] = "1" if opts.get("active_chat") else "0"

    argv = [str(script), "--no-notify"]
    if mode == "query":
        argv.append("--query")
    else:
        if opts.get("skip_onboarding"):
            argv.append("--skip-onboarding")
        if opts.get("skip_tasks"):
            argv.append("--skip-tasks")
        if opts.get("skip_winter"):
            argv.append("--skip-winter")
        if opts.get("active_chat"):
            argv.append("--active-chat")

    _emit_struct_marker("WB_ACCOUNT_MAP", {"platform": "raccoon", "mode": mode, "accounts": account_map})

    old_argv = sys.argv
    sys.argv = argv
    orig_request = _install_domain_proxy_hook(opts.get("proxy", ""), ("xiaohuanxiong.com",))
    try:
        mod = _load_module_from_path("_wb_raccoon_daily", script)
        mod.main()
    finally:
        if orig_request is not None:
            requests.Session.request = orig_request
        sys.argv = old_argv

        if run_token_file.exists():
            try:
                data = json.loads(run_token_file.read_text(encoding="utf-8"))
                for s_key, rec in (data.get("accounts") or {}).items():
                    meta = store_key_to_meta.get(s_key)
                    if not meta or not isinstance(rec, dict):
                        continue
                    aid = meta["account_id"]
                    new_at = str(rec.get("access") or "").strip()
                    new_rt = str(rec.get("refresh") or "").strip()
                    if not (new_at or new_rt):
                        continue
                    try:
                        _atomic_write_json_file(
                            meta["state_file"],
                            {
                                "access": new_at,
                                "refresh": new_rt,
                                "seed_refresh": str(rec.get("seed_refresh") or meta["seed_refresh"] or ""),
                                "updated": int(rec.get("updated") or int(time.time() * 1000)),
                            },
                        )
                    except Exception:
                        pass
                    patch = {}
                    if new_at:
                        patch["access_token"] = new_at
                    if new_rt:
                        patch["refresh_token"] = new_rt
                    if patch:
                        synced[aid] = patch
            except Exception:
                pass
            try:
                run_token_file.unlink()
            except OSError:
                pass

    if synced:
        _write_sync_payload(sync_file, synced)
    _emit_struct_marker(
        "WB_RUN_END",
        {"platform": "raccoon", "mode": mode, "rc": 0, "synced_accounts": sorted(synced.keys())},
    )
    return 0, synced


def _run_qoder(
    platform_id: str,
    engine_dir: Path,
    state_dir: Path,
    job: dict,
    mode: str,
    sync_file: Path = None,
    isolated: bool = None,
) -> tuple:
    script = engine_dir / "platforms" / "qoder" / "qoder_daily.py"
    shared_store_file = state_dir / "qoder_tokens.json"
    use_isolated = bool(job.get("isolated_run")) or (sync_file is not None) if isolated is None else bool(isolated)
    run_tag = f"{os.getpid()}_{int(time.time() * 1000)}"
    store_file = (state_dir / f".run_qoder_tokens_{run_tag}.json") if use_isolated else shared_store_file
    accounts = job.get("accounts") or []
    opts = job.get("options") or {}
    is_global = platform_id == "qoder_global"

    lines = []
    fp_to_aid = {}
    account_map = []
    for idx, acc in enumerate(accounts, 1):
        aid = acc["account_id"]
        c = acc.get("credentials") or {}
        note = _safe_note(acc.get("display_name"), idx)
        at = str(c.get("access_token") or "")
        rt = str(c.get("refresh_token") or "")
        uid = str(c.get("uid") or "")
        parts = [note, at, rt]
        if is_global and uid:
            parts.append(uid)
        lines.append("|".join(parts))
        for tok in (at, rt):
            if tok:
                fp_to_aid[_sha256_prefix(tok, 16)] = aid
        if uid:
            fp_to_aid[uid] = aid
        row_meta = {"index": idx, "account_id": aid, "display_name": note}
        if uid:
            row_meta["uid"] = uid
        account_map.append(row_meta)

    # 并发隔离模式：启动前仅将与本轮账号匹配的历史记录拷贝进单次独占临时存储文件，避免并行读写相互覆盖
    preloaded_snapshot = {}
    if use_isolated and shared_store_file.is_file():
        try:
            shared_raw = json.loads(shared_store_file.read_text(encoding="utf-8"))
            if isinstance(shared_raw, dict):
                for s_key, rec in shared_raw.items():
                    if not isinstance(rec, dict):
                        continue
                    if s_key in fp_to_aid or (rec.get("uid") and str(rec["uid"]) in fp_to_aid):
                        preloaded_snapshot[s_key] = rec
                if preloaded_snapshot:
                    _atomic_write_json_file(store_file, preloaded_snapshot)
        except Exception:
            preloaded_snapshot = {}

    os.environ.pop("QODER_TOKENS", None)
    os.environ.pop("QODER_GLOBAL_TOKENS", None)
    if is_global:
        os.environ["QODER_GLOBAL_TOKENS"] = "\n".join(lines)
    else:
        os.environ["QODER_TOKENS"] = "\n".join(lines)

    for env_k, opt_k in (
        ("QODER_PROXY", "proxy"),
        ("QODER_MACHINE_TOKEN", "machine_token"),
        ("QODER_MACHINE_CODE", "machine_code"),
        ("QODER_MACHINE_TYPE", "machine_type"),
        ("QODER_UMID_PATH", "umid_path"),
    ):
        val = str(opts.get(opt_k) or "").strip()
        if val:
            os.environ[env_k] = val
        else:
            os.environ.pop(env_k, None)
    os.environ["QODER_UMID_NO_INSTALL"] = "1" if opts.get("umid_no_install") else "0"
    os.environ["QODER_WINDOW_RETRY"] = "1" if opts.get("window_retry") else "0"

    argv = [str(script), "--no-notify"]
    if mode == "refresh":
        argv.append("--refresh-only")

    _emit_struct_marker("WB_ACCOUNT_MAP", {"platform": platform_id, "mode": mode, "accounts": account_map})

    old_argv = sys.argv
    sys.argv = argv
    orig_request = _install_domain_proxy_hook(opts.get("proxy", ""), ("qoder.com.cn", "qoder.sh", "qoder.com"))
    synced = {}
    try:
        mod = _load_module_from_path("_wb_qoder_daily", script)
        # 强制重定向脚本内全部硬编码路径至受控 state 目录，严禁污染 engine/platforms/qoder/
        mod.SCRIPT_DIR = str(state_dir)
        mod.STORE_FILE = str(store_file)
        mod.UMID_DIR = os.path.join(str(state_dir), "qoder_umid")
        mod.MACHINE_ID_FILE = os.path.join(str(state_dir), "qoder_machine_id")
        mod.main()
    finally:
        if orig_request is not None:
            requests.Session.request = orig_request
        sys.argv = old_argv

        if store_file.exists():
            try:
                data = json.loads(store_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    updated_entries = {}
                    for s_key, rec in data.items():
                        if not isinstance(rec, dict):
                            continue
                        if use_isolated and preloaded_snapshot.get(s_key) != rec:
                            updated_entries[s_key] = rec
                        aid = fp_to_aid.get(s_key)
                        if not aid and rec.get("uid"):
                            aid = fp_to_aid.get(str(rec["uid"]))
                        if aid:
                            patch = {}
                            if rec.get("access"):
                                patch["access_token"] = str(rec["access"])
                            if rec.get("refresh"):
                                patch["refresh_token"] = str(rec["refresh"])
                            if rec.get("uid"):
                                patch["uid"] = str(rec["uid"])
                            if patch:
                                synced[aid] = patch
                    # 并发隔离模式：结束后加锁仅将本轮变更记录安全合并回公共 qoder_tokens.json
                    if use_isolated and updated_entries:
                        with _state_merge_lock(state_dir / ".qoder_store_merge.lock"):
                            merged = {}
                            if shared_store_file.is_file():
                                try:
                                    old_shared = json.loads(shared_store_file.read_text(encoding="utf-8"))
                                    if isinstance(old_shared, dict):
                                        merged = old_shared
                                except Exception:
                                    merged = {}
                            merged.update(updated_entries)
                            _atomic_write_json_file(shared_store_file, merged)
            except Exception:
                pass
            if use_isolated:
                try:
                    store_file.unlink()
                except OSError:
                    pass
    if synced:
        _write_sync_payload(sync_file, synced)
    _emit_struct_marker(
        "WB_RUN_END",
        {"platform": platform_id, "mode": mode, "rc": 0, "synced_accounts": sorted(synced.keys())},
    )
    return 0, synced


def _run_minimax(engine_dir: Path, state_dir: Path, job: dict, mode: str, sync_file: Path = None) -> tuple:
    script = engine_dir / "platforms" / "minimax" / "minimax_daily.py"
    accounts = job.get("accounts") or []
    opts = job.get("options") or {}
    default_site = str(opts.get("default_site") or "cn")
    proxy = str(opts.get("proxy") or "").strip()
    if proxy:
        os.environ["HTTP_PROXY"] = proxy
        os.environ["HTTPS_PROXY"] = proxy
    if opts.get("desktop_version"):
        os.environ["MINIMAX_DESKTOP_VERSION"] = str(opts["desktop_version"])

    account_map = [
        {
            "index": idx,
            "account_id": acc["account_id"],
            "display_name": str(acc.get("display_name") or acc["account_id"]),
        }
        for idx, acc in enumerate(accounts, 1)
    ]
    _emit_struct_marker("WB_ACCOUNT_MAP", {"platform": "minimax", "mode": mode, "accounts": account_map})

    synced = {}
    any_failed = False
    for idx, acc in enumerate(accounts, 1):
        aid = acc["account_id"]
        display = str(acc.get("display_name") or aid)
        c = acc.get("credentials") or {}
        site = str(c.get("site") or acc.get("site") or default_site or "cn").strip().lower()
        site = "global" if site in ("global", "intl", "en", "io") else "cn"
        auth_region = "en" if site == "global" else "cn"

        acc_dir = state_dir / aid
        acc_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(str(acc_dir), 0o700)
        except OSError:
            pass
        auth_file = acc_dir / "auth.json"
        state_file = acc_dir / "auth-state.json"

        rec_key = str(c.get("record_key") or f"com.minimax.mcode.oauth.prod.{auth_region}\0{aid}")
        gen = max(1, int(c.get("generation") or 1))
        exp_ms = float(c.get("expires_at_ms") or 0)
        use_at = str(c.get("access_token") or "")
        use_rt = str(c.get("refresh_token") or "")
        use_gen = gen
        use_exp_ms = exp_ms

        # 防中途崩溃后下次被面板旧 RT 覆盖：先检查磁盘是否已存在更高 generation 的有效凭据
        if auth_file.exists():
            try:
                disk_data = json.loads(auth_file.read_text(encoding="utf-8"))
                disk_recs = disk_data.get("records") if isinstance(disk_data, dict) else None
                if isinstance(disk_recs, dict) and disk_recs:
                    disk_key, disk_rec = next(iter(disk_recs.items()))
                    if isinstance(disk_rec, dict):
                        disk_gen = int(disk_rec.get("generation") or 0)
                        disk_rt = str(disk_rec.get("refreshToken") or "").strip()
                        disk_at = str(disk_rec.get("accessToken") or "").strip()
                        disk_exp = float(disk_rec.get("expiresAtMs") or 0)
                        if disk_gen > gen and disk_rt:
                            rec_key = str(disk_key or rec_key)
                            use_at = disk_at or use_at
                            use_rt = disk_rt
                            use_gen = disk_gen
                            use_exp_ms = disk_exp or exp_ms
                            synced[aid] = {
                                "access_token": use_at,
                                "refresh_token": use_rt,
                                "expires_at_ms": int(use_exp_ms),
                                "generation": int(use_gen),
                                "site": site,
                            }
                            _write_sync_payload(sync_file, synced)
            except Exception:
                pass

        auth_payload = {
            "schemaVersion": 1,
            "records": {
                rec_key: {
                    "accessToken": use_at,
                    "refreshToken": use_rt,
                    "tokenType": "Bearer",
                    "clientId": "mcode-public",
                    "scopes": ["agent.default"],
                    "audience": "agent-backend",
                    "expiresAtMs": use_exp_ms,
                    "generation": use_gen,
                    "schemaVersion": 1,
                }
            },
        }
        state_payload = {
            "schemaVersion": 2,
            "status": "authenticated",
            "storeKind": "file",
            "clientId": "mcode-public",
            "scopes": ["agent.default"],
            "audience": "agent-backend",
            "buildEnv": "prod",
            "region": auth_region,
            "generation": use_gen,
        }
        _atomic_write_json_file(auth_file, auth_payload)
        _atomic_write_json_file(state_file, state_payload)

        os.environ["MINIMAX_OAUTH_AUTH_FILE"] = str(auth_file)
        os.environ["MINIMAX_SITE"] = site
        if c.get("real_user_id"):
            os.environ["MINIMAX_REAL_USER_ID"] = str(c["real_user_id"])
        else:
            os.environ.pop("MINIMAX_REAL_USER_ID", None)

        print(f"👤 [{idx}/{len(accounts)}] {display}（{'国际站' if site == 'global' else '国内站'}）", flush=True)
        try:
            mod = _load_module_from_path(f"_wb_minimax_daily_{idx}", script)
            rc, out = mod.checkin(claim=(mode == "full"))
        except Exception as exc:
            rc, out = 2, {"result": "ERROR", "report": f"执行异常：{exc}"}

        if not isinstance(out, dict):
            out = {"result": "ERROR", "report": str(out)}
        if rc != 0 or str(out.get("result") or "").upper() in ("NO_SESSION", "NO_AUTH", "ERROR", "NETWORK"):
            any_failed = True
        print(f"   ▶ {out.get('result', 'ERROR')}: {out.get('report', '')}", flush=True)
        print(f"[MM_ACCOUNT:{aid}] {json.dumps(out, ensure_ascii=False, default=str)}", flush=True)

        # 回读可能被目录锁刷新轮换的新令牌，每完成 1 个账号立刻增量原子落盘
        try:
            after = json.loads(auth_file.read_text(encoding="utf-8"))
            recs = after.get("records") or {}
            first_rec = next(iter(recs.values()), None)
            if isinstance(first_rec, dict) and (first_rec.get("accessToken") or first_rec.get("refreshToken")):
                synced[aid] = {
                    "access_token": str(first_rec.get("accessToken") or use_at),
                    "refresh_token": str(first_rec.get("refreshToken") or use_rt),
                    "expires_at_ms": int(float(first_rec.get("expiresAtMs") or use_exp_ms)),
                    "generation": int(first_rec.get("generation") or use_gen),
                    "site": site,
                }
                _write_sync_payload(sync_file, synced)
        except Exception:
            pass

    final_rc = 1 if any_failed else 0
    _emit_struct_marker(
        "WB_RUN_END",
        {"platform": "minimax", "mode": mode, "rc": final_rc, "synced_accounts": sorted(synced.keys())},
    )
    return final_rc, synced


def _run_trae(engine_dir: Path, state_dir: Path, job: dict, mode: str, sync_file: Path = None) -> tuple:
    is_query = mode == "query"
    script = engine_dir / "platforms" / "trae" / ("trae_credit_monitor.py" if is_query else "trae_checkin.py")
    checkin_state_file = state_dir / "checkin_state.json"
    device_id_file = state_dir / "device_ids.json"
    accounts = job.get("accounts") or []
    opts = job.get("options") or {}

    # 使用本次运行专属隔离缓存文件 + 逐账号独立状态文件 state_dir/trae_cache_<aid>.json，
    # 移除按位置序号 str(idx) 的危险兜底，彻底杜绝单账号运行串号。
    run_token_cache_file = state_dir / f".run_trae_cache_{os.getpid()}_{int(time.time() * 1000)}.json"
    preloaded_cache = {}

    trae_list = []
    uid_to_aid = {}
    rt_fp_to_aid = {}
    name_counts = {}
    acc_name_pairs = []
    aid_to_meta = {}
    account_map = []

    for idx, acc in enumerate(accounts, 1):
        name = str(acc.get("display_name") or f"账号{idx}")
        name_counts[name] = name_counts.get(name, 0) + 1

    unique_name_to_aid = {}
    for idx, acc in enumerate(accounts, 1):
        aid = acc["account_id"]
        c = acc.get("credentials") or {}
        name = str(acc.get("display_name") or f"账号{idx}")
        item = {"name": name}
        for field in (
            "refreshToken",
            "accessToken",
            "icubeAuth",
            "uid",
            "deviceId",
            "realDeviceId",
            "machineId",
            "deviceKeyPem",
            "devicePubPem",
        ):
            if c.get(field):
                item[field] = c[field]
        trae_list.append(item)

        uid_val = str(c.get("uid") or "").strip()
        at_val = str(c.get("accessToken") or "").strip()
        rt_val = str(c.get("refreshToken") or "").strip()
        jwt_u = _jwt_uid(at_val) if at_val else ""
        rt_fp = _sha256_prefix(rt_val, 16) if rt_val else ""

        if uid_val:
            uid_to_aid[uid_val] = aid
        if jwt_u:
            uid_to_aid[jwt_u] = aid
        if rt_fp:
            rt_fp_to_aid[rt_fp] = aid
            rt_fp_to_aid["rt_" + rt_fp] = aid
        if name_counts.get(name) == 1:
            unique_name_to_aid[name] = aid
        acc_name_pairs.append((aid, name))

        acc_cache_file = state_dir / f"trae_cache_{aid}.json"
        aid_to_meta[aid] = {"cache_file": acc_cache_file, "seed_rt_fp": rt_fp}

        # 仅在磁盘独立缓存与当前面板凭据同源且不落后于面板时，预装进本次隔离缓存文件
        if acc_cache_file.exists():
            try:
                disk_rec = json.loads(acc_cache_file.read_text(encoding="utf-8"))
                if isinstance(disk_rec, dict):
                    disk_at = str(disk_rec.get("accessToken") or "").strip()
                    disk_rt = str(disk_rec.get("refreshToken") or "").strip()
                    disk_seed_fp = str(disk_rec.get("seedRefreshFp") or "").strip()
                    disk_exp = int(disk_rec.get("expiresAt") or 0)
                    new_rt_only = bool(
                        (not at_val) and rt_val and disk_rt and rt_val != disk_rt
                        and not (disk_seed_fp and disk_seed_fp == rt_fp)
                    )
                    if disk_at and disk_rt and (not new_rt_only) and disk_exp >= _jwt_exp_ts(at_val):
                        preload_key = uid_val or jwt_u or (name if name_counts.get(name) == 1 else "") or (
                            "rt_" + rt_fp if rt_fp else aid
                        )
                        preloaded_cache[preload_key] = disk_rec
            except Exception:
                pass

        row_meta = {"index": idx, "account_id": aid, "display_name": name}
        if uid_val or jwt_u:
            row_meta["uid"] = uid_val or jwt_u
        account_map.append(row_meta)

    if preloaded_cache:
        _atomic_write_json_file(run_token_cache_file, preloaded_cache)

    os.environ["TRAE_ACCOUNTS"] = json.dumps(trae_list, ensure_ascii=False)
    os.environ["TRAE_TOKEN_CACHE"] = str(run_token_cache_file)
    os.environ["TRAE_JITTER"] = "1" if opts.get("jitter") else "0"
    os.environ["TRAE_VERIFY_CLAIM"] = "1" if opts.get("verify_claim", True) else "0"
    os.environ["TRAE_CIRCUIT"] = "1" if opts.get("circuit") else "0"
    for env_k, opt_k in (
        ("TRAE_DEVICE_KEY_PEM", "device_key_pem"),
        ("TRAE_DEVICE_PUB_PEM", "device_pub_pem"),
        ("TRAE_MACHINE_ID", "machine_id"),
        ("TRAE_DEVICE_ID", "device_id"),
    ):
        val = str(opts.get(opt_k) or "").strip()
        if val:
            os.environ[env_k] = val
        else:
            os.environ.pop(env_k, None)

    _emit_struct_marker("WB_ACCOUNT_MAP", {"platform": "trae", "mode": mode, "accounts": account_map})

    rc = 0
    synced = {}
    try:
        mod = _load_module_from_path("_wb_trae_runner", script)
        if hasattr(mod, "DEVICE_ID_FILE"):
            mod.DEVICE_ID_FILE = str(device_id_file)
        if hasattr(mod, "STATE_FILE"):
            mod.STATE_FILE = str(checkin_state_file)
        if hasattr(mod, "TOKEN_CACHE_FILE"):
            mod.TOKEN_CACHE_FILE = str(run_token_cache_file)
        mod.main()
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 0
    finally:
        if run_token_cache_file.exists():
            try:
                cache = json.loads(run_token_cache_file.read_text(encoding="utf-8"))
                if isinstance(cache, dict):
                    for ck, cv in cache.items():
                        if not isinstance(cv, dict):
                            continue
                        ck_str = str(ck).strip()
                        cv_at = str(cv.get("accessToken") or cv.get("token") or "").strip()
                        cv_rt = str(cv.get("refreshToken") or "").strip()
                        cv_seed_fp = str(cv.get("seedRefreshFp") or "").strip()
                        cv_uid = _jwt_uid(cv_at) if cv_at else ""

                        aid = (
                            uid_to_aid.get(ck_str)
                            or (uid_to_aid.get(cv_uid) if cv_uid else None)
                            or rt_fp_to_aid.get(ck_str)
                            or (rt_fp_to_aid.get(cv_seed_fp) if cv_seed_fp else None)
                            or (rt_fp_to_aid.get(_sha256_prefix(cv_rt, 16)) if cv_rt else None)
                            or unique_name_to_aid.get(ck_str)
                        )
                        if not aid:
                            continue
                        patch = {}
                        if cv_at:
                            patch["accessToken"] = cv_at
                        if cv_rt:
                            patch["refreshToken"] = cv_rt
                        if cv.get("deviceId"):
                            patch["deviceId"] = str(cv["deviceId"])
                        if patch:
                            synced[aid] = patch
                            meta = aid_to_meta.get(aid)
                            if meta is not None:
                                try:
                                    _atomic_write_json_file(
                                        meta["cache_file"],
                                        {
                                            "accessToken": cv_at,
                                            "refreshToken": cv_rt,
                                            "expiresAt": int(cv.get("expiresAt") or _jwt_exp_ts(cv_at) or 0),
                                            "updatedAt": int(cv.get("updatedAt") or int(time.time())),
                                            "seedRefreshFp": cv_seed_fp or meta.get("seed_rt_fp") or _sha256_prefix(cv_rt, 16),
                                        },
                                    )
                                except Exception:
                                    pass
            except Exception:
                pass
            try:
                run_token_cache_file.unlink()
            except OSError:
                pass

    if synced:
        _write_sync_payload(sync_file, synced)
    _emit_struct_marker(
        "WB_RUN_END",
        {"platform": "trae", "mode": mode, "rc": rc, "synced_accounts": sorted(synced.keys())},
    )
    return rc, synced


def _run_doubaowork(engine_dir: Path, state_dir: Path, job: dict, mode: str, sync_file: Path = None) -> tuple:
    script = engine_dir / "platforms" / "doubaowork" / "doubaowork_daily.py"
    shared_state_file = state_dir / "doubaowork_state.json"
    run_tag = f"{os.getpid()}_{int(time.time() * 1000)}"
    run_state_file = state_dir / f".run_doubao_state_{run_tag}.json"
    run_lock_file = state_dir / f".run_doubao_{run_tag}.lock"
    accounts = job.get("accounts") or []
    opts = job.get("options") or {}

    # 并发隔离：为每次运行分配独占状态与锁文件，启动前从公共台账拷贝基线，结束后仅合并本轮变动账号
    initial_accounts = {}
    if shared_state_file.is_file():
        try:
            shared_doc = json.loads(shared_state_file.read_text(encoding="utf-8"))
            if isinstance(shared_doc, dict) and isinstance(shared_doc.get("accounts"), dict):
                initial_accounts = dict(shared_doc["accounts"])
                _atomic_write_json_file(run_state_file, shared_doc)
        except Exception:
            initial_accounts = {}

    cookie_lines = []
    account_map = []
    for idx, acc in enumerate(accounts, 1):
        c = acc.get("credentials") or {}
        name = _safe_note(acc.get("display_name"), idx)
        cookie_lines.append(f"{name}|{c.get('cookie', '')}")
        account_map.append({"index": idx, "account_id": acc["account_id"], "display_name": name})

    os.environ["DOUBAOWORK_COOKIES"] = "\n".join(cookie_lines)
    os.environ["DOUBAOWORK_STATE_FILE"] = str(run_state_file)
    os.environ["DOUBAOWORK_LOCK_FILE"] = str(run_lock_file)
    os.environ["DOUBAOWORK_NO_NOTIFY"] = "1"
    os.environ["DOUBAOWORK_SEND_AGW_PARAM"] = "1" if opts.get("send_agw_param") else "0"
    for env_k, opt_k in (
        ("DOUBAOWORK_PROXY", "proxy"),
        ("DOUBAOWORK_DEVICE_ID", "device_id"),
        ("DOUBAOWORK_WEB_ID", "web_id"),
        ("DOUBAOWORK_FINGERPRINT", "fingerprint"),
    ):
        val = str(opts.get(opt_k) or "").strip()
        if val:
            os.environ[env_k] = val
        else:
            os.environ.pop(env_k, None)

    # 严格纯接口运行：严禁传入 --browser，保持零无头浏览器轻量架构
    argv = [str(script), "--no-notify"]
    if mode == "query":
        argv.append("--query")
    if opts.get("skip_tasks"):
        argv.append("--no-tasks")

    _emit_struct_marker("WB_ACCOUNT_MAP", {"platform": "doubaowork", "mode": mode, "accounts": account_map})

    old_argv = sys.argv
    sys.argv = argv
    rc = 0
    try:
        mod = _load_module_from_path("_wb_doubaowork_daily", script)
        res = mod.main()
        rc = int(res) if isinstance(res, int) else 0
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 0
    finally:
        sys.argv = old_argv
        if run_state_file.exists():
            try:
                after_doc = json.loads(run_state_file.read_text(encoding="utf-8"))
                if isinstance(after_doc, dict) and isinstance(after_doc.get("accounts"), dict):
                    changed_entries = {
                        k: v
                        for k, v in after_doc["accounts"].items()
                        if initial_accounts.get(k) != v
                    }
                    if changed_entries:
                        with _state_merge_lock(state_dir / ".doubaowork_state_merge.lock"):
                            merged_doc = {"version": after_doc.get("version", 1), "accounts": {}}
                            if shared_state_file.is_file():
                                try:
                                    cur_shared = json.loads(shared_state_file.read_text(encoding="utf-8"))
                                    if isinstance(cur_shared, dict) and isinstance(cur_shared.get("accounts"), dict):
                                        merged_doc = cur_shared
                                except Exception:
                                    pass
                            merged_doc.setdefault("accounts", {}).update(changed_entries)
                            _atomic_write_json_file(shared_state_file, merged_doc)
            except Exception:
                pass
            try:
                run_state_file.unlink()
            except OSError:
                pass
        try:
            if run_lock_file.exists():
                run_lock_file.unlink()
        except OSError:
            pass

    _emit_struct_marker(
        "WB_RUN_END",
        {"platform": "doubaowork", "mode": mode, "rc": rc, "synced_accounts": []},
    )
    return rc, {}


def main() -> int:
    parser = argparse.ArgumentParser(description="多平台签到受控启动器")
    parser.add_argument("--platform", required=True)
    parser.add_argument("--mode", default="full")
    args = parser.parse_args()

    raw_job = os.environ.get("WBPANEL_PLATFORM_JOB_FILE", "").strip()
    raw_sync = os.environ.get("WBPANEL_PLATFORM_SYNC_FILE", "").strip()
    job_file = Path(raw_job) if raw_job else Path("")
    sync_file = Path(raw_sync) if raw_sync else None
    engine_dir = Path(os.environ.get("WBPANEL_ENGINE_DIR", ""))
    state_dir = Path(os.environ.get("WBPANEL_PLATFORM_STATE_DIR", ""))

    if not raw_job or not job_file.exists():
        print("❌ 未找到受控任务描述文件", flush=True)
        return 2

    try:
        job = json.loads(job_file.read_text(encoding="utf-8"))
    finally:
        # 读入内存后立刻销毁含凭据的临时任务文件
        try:
            job_file.unlink()
        except OSError:
            pass

    _clear_upstream_notify_envs()
    state_dir.mkdir(parents=True, exist_ok=True)
    pid = args.platform.strip().lower()
    mode = args.mode.strip().lower()

    if pid == "raccoon":
        rc, synced = _run_raccoon(engine_dir, state_dir, job, mode, sync_file=sync_file)
    elif pid in ("qoder_cn", "qoder_global"):
        rc, synced = _run_qoder(pid, engine_dir, state_dir, job, mode, sync_file=sync_file, isolated=True)
    elif pid == "minimax":
        rc, synced = _run_minimax(engine_dir, state_dir, job, mode, sync_file=sync_file)
    elif pid == "trae":
        rc, synced = _run_trae(engine_dir, state_dir, job, mode, sync_file=sync_file)
    elif pid == "doubaowork":
        rc, synced = _run_doubaowork(engine_dir, state_dir, job, mode, sync_file=sync_file)
    else:
        print(f"❌ 不支持的平台：{pid}", flush=True)
        return 2

    if sync_file is not None and synced:
        _write_sync_payload(sync_file, synced)
    return int(rc)


if __name__ == "__main__":
    raise SystemExit(main())
