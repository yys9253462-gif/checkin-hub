# -*- coding: utf-8 -*-
"""多平台受控子进程启动包装器：零侵入运行 5 大上游脚本、强制状态目录隔离并回收轮换令牌。"""

import argparse
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import urllib.parse
from pathlib import Path

import requests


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


def _write_sync_payload(sync_path: Path, payload: dict) -> None:
    if not payload:
        return
    sync_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".sync-", suffix=".json", dir=str(sync_path.parent))
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8"))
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


def _run_raccoon(engine_dir: Path, state_dir: Path, job: dict, mode: str) -> tuple:
    script = engine_dir / "platforms" / "raccoon" / "raccoon_daily.py"
    token_file = state_dir / "raccoon_tokens.json"
    onboarding_file = state_dir / "raccoon_onboarding.json"
    accounts = job.get("accounts") or []
    opts = job.get("options") or {}

    lines = []
    store_key_to_aid = {}
    for idx, acc in enumerate(accounts, 1):
        c = acc.get("credentials") or {}
        note = str(acc.get("display_name") or f"账号{idx}").replace("|", " ").strip()
        parts = [note, str(c.get("access_token") or ""), str(c.get("refresh_token") or "")]
        if c.get("office_identity"):
            parts.append(str(c.get("office_identity")))
        lines.append("|".join(parts))
        s_key = hashlib.sha256(f"{note}#{idx}".encode("utf-8")).hexdigest()[:16]
        store_key_to_aid[s_key] = acc["account_id"]

    os.environ["RACCOON_TOKENS"] = "\n".join(lines)
    os.environ["RACCOON_TOKEN_FILE"] = str(token_file)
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

    synced = {}
    if token_file.exists():
        try:
            data = json.loads(token_file.read_text(encoding="utf-8"))
            for s_key, rec in (data.get("accounts") or {}).items():
                aid = store_key_to_aid.get(s_key)
                if aid and isinstance(rec, dict):
                    patch = {}
                    if rec.get("access"):
                        patch["access_token"] = str(rec["access"])
                    if rec.get("refresh"):
                        patch["refresh_token"] = str(rec["refresh"])
                    if patch:
                        synced[aid] = patch
        except Exception:
            pass
    return 0, synced


def _run_qoder(platform_id: str, engine_dir: Path, state_dir: Path, job: dict, mode: str) -> tuple:
    script = engine_dir / "platforms" / "qoder" / "qoder_daily.py"
    store_file = state_dir / "qoder_tokens.json"
    accounts = job.get("accounts") or []
    opts = job.get("options") or {}
    is_global = platform_id == "qoder_global"

    lines = []
    fp_to_aid = {}
    for idx, acc in enumerate(accounts, 1):
        c = acc.get("credentials") or {}
        note = str(acc.get("display_name") or f"账号{idx}").replace("|", " ").strip()
        at = str(c.get("access_token") or "")
        rt = str(c.get("refresh_token") or "")
        uid = str(c.get("uid") or "")
        parts = [note, at, rt]
        if is_global and uid:
            parts.append(uid)
        lines.append("|".join(parts))
        for tok in (at, rt):
            if tok:
                fp_to_aid[hashlib.sha256(tok.encode("utf-8")).hexdigest()[:16]] = acc["account_id"]
        if uid:
            fp_to_aid[uid] = acc["account_id"]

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

    old_argv = sys.argv
    sys.argv = argv
    try:
        mod = _load_module_from_path("_wb_qoder_daily", script)
        # 强制重定向脚本内硬编码路径至受控 state 目录，严禁污染 engine/platforms/qoder/
        mod.SCRIPT_DIR = str(state_dir)
        mod.STORE_FILE = str(store_file)
        mod.main()
    finally:
        sys.argv = old_argv

    synced = {}
    if store_file.exists():
        try:
            data = json.loads(store_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                for s_key, rec in data.items():
                    if not isinstance(rec, dict):
                        continue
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
        except Exception:
            pass
    return 0, synced


def _run_minimax(engine_dir: Path, state_dir: Path, job: dict, mode: str) -> tuple:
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
        auth_payload = {
            "schemaVersion": 1,
            "records": {
                rec_key: {
                    "accessToken": str(c.get("access_token") or ""),
                    "refreshToken": str(c.get("refresh_token") or ""),
                    "tokenType": "Bearer",
                    "clientId": "mcode-public",
                    "scopes": ["agent.default"],
                    "audience": "agent-backend",
                    "expiresAtMs": exp_ms,
                    "generation": gen,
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
            "generation": gen,
        }
        auth_file.write_text(json.dumps(auth_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        state_file.write_text(json.dumps(state_payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        try:
            os.chmod(str(auth_file), 0o600)
            os.chmod(str(state_file), 0o600)
        except OSError:
            pass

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

        # 回读可能被目录锁刷新轮换的新令牌
        try:
            after = json.loads(auth_file.read_text(encoding="utf-8"))
            recs = after.get("records") or {}
            first_rec = next(iter(recs.values()), None)
            if isinstance(first_rec, dict) and first_rec.get("accessToken"):
                synced[aid] = {
                    "access_token": str(first_rec.get("accessToken") or ""),
                    "refresh_token": str(first_rec.get("refreshToken") or c.get("refresh_token") or ""),
                    "expires_at_ms": int(float(first_rec.get("expiresAtMs") or 0)),
                    "generation": int(first_rec.get("generation") or gen),
                    "site": site,
                }
        except Exception:
            pass

    return (1 if any_failed else 0), synced


def _run_trae(engine_dir: Path, state_dir: Path, job: dict, mode: str) -> tuple:
    is_query = mode == "query"
    script = engine_dir / "platforms" / "trae" / ("trae_credit_monitor.py" if is_query else "trae_checkin.py")
    token_cache_file = state_dir / "token_cache.json"
    checkin_state_file = state_dir / "checkin_state.json"
    device_id_file = state_dir / "device_ids.json"
    accounts = job.get("accounts") or []
    opts = job.get("options") or {}

    trae_list = []
    key_to_aid = {}
    for idx, acc in enumerate(accounts, 1):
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
        if c.get("uid"):
            key_to_aid[str(c["uid"])] = acc["account_id"]
        if c.get("refreshToken"):
            key_to_aid[hashlib.sha256(str(c["refreshToken"]).encode("utf-8")).hexdigest()[:16]] = acc["account_id"]
        key_to_aid[name] = acc["account_id"]
        key_to_aid[str(idx)] = acc["account_id"]

    os.environ["TRAE_ACCOUNTS"] = json.dumps(trae_list, ensure_ascii=False)
    os.environ["TRAE_TOKEN_CACHE"] = str(token_cache_file)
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

    rc = 0
    try:
        mod = _load_module_from_path("_wb_trae_runner", script)
        if hasattr(mod, "DEVICE_ID_FILE"):
            mod.DEVICE_ID_FILE = str(device_id_file)
        if hasattr(mod, "STATE_FILE"):
            mod.STATE_FILE = str(checkin_state_file)
        if hasattr(mod, "TOKEN_CACHE_FILE"):
            mod.TOKEN_CACHE_FILE = str(token_cache_file)
        mod.main()
    except SystemExit as exc:
        rc = int(exc.code) if isinstance(exc.code, int) else 0

    synced = {}
    if token_cache_file.exists():
        try:
            cache = json.loads(token_cache_file.read_text(encoding="utf-8"))
            if isinstance(cache, dict):
                for ck, cv in cache.items():
                    if not isinstance(cv, dict):
                        continue
                    aid = key_to_aid.get(str(ck))
                    if not aid and len(accounts) == 1:
                        aid = accounts[0]["account_id"]
                    if aid:
                        patch = {}
                        if cv.get("accessToken") or cv.get("token"):
                            patch["accessToken"] = str(cv.get("accessToken") or cv.get("token"))
                        if cv.get("refreshToken"):
                            patch["refreshToken"] = str(cv["refreshToken"])
                        if cv.get("deviceId"):
                            patch["deviceId"] = str(cv["deviceId"])
                        if patch:
                            synced[aid] = patch
        except Exception:
            pass
    return rc, synced


def _run_doubaowork(engine_dir: Path, state_dir: Path, job: dict, mode: str) -> tuple:
    script = engine_dir / "platforms" / "doubaowork" / "doubaowork_daily.py"
    state_file = state_dir / "doubaowork_state.json"
    lock_file = state_dir / "doubaowork.lock"
    accounts = job.get("accounts") or []
    opts = job.get("options") or {}

    cookie_lines = []
    for idx, acc in enumerate(accounts, 1):
        c = acc.get("credentials") or {}
        name = str(acc.get("display_name") or f"账号{idx}").replace("|", " ").strip()
        cookie_lines.append(f"{name}|{c.get('cookie', '')}")

    os.environ["DOUBAOWORK_COOKIES"] = "\n".join(cookie_lines)
    os.environ["DOUBAOWORK_STATE_FILE"] = str(state_file)
    os.environ["DOUBAOWORK_LOCK_FILE"] = str(lock_file)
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
    return rc, {}


def main() -> int:
    parser = argparse.ArgumentParser(description="多平台签到受控启动器")
    parser.add_argument("--platform", required=True)
    parser.add_argument("--mode", default="full")
    args = parser.parse_args()

    job_file = Path(os.environ.get("WBPANEL_PLATFORM_JOB_FILE", ""))
    sync_file = Path(os.environ.get("WBPANEL_PLATFORM_SYNC_FILE", ""))
    engine_dir = Path(os.environ.get("WBPANEL_ENGINE_DIR", ""))
    state_dir = Path(os.environ.get("WBPANEL_PLATFORM_STATE_DIR", ""))

    if not job_file.exists():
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
        rc, synced = _run_raccoon(engine_dir, state_dir, job, mode)
    elif pid in ("qoder_cn", "qoder_global"):
        rc, synced = _run_qoder(pid, engine_dir, state_dir, job, mode)
    elif pid == "minimax":
        rc, synced = _run_minimax(engine_dir, state_dir, job, mode)
    elif pid == "trae":
        rc, synced = _run_trae(engine_dir, state_dir, job, mode)
    elif pid == "doubaowork":
        rc, synced = _run_doubaowork(engine_dir, state_dir, job, mode)
    else:
        print(f"❌ 不支持的平台：{pid}", flush=True)
        return 2

    if sync_file and str(sync_file) and synced:
        _write_sync_payload(sync_file, synced)
    return int(rc)


if __name__ == "__main__":
    raise SystemExit(main())
