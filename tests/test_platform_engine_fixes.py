# -*- coding: utf-8 -*-
"""引擎层、多平台受控启动器与日志解析专项回归测试（严禁真实凭据，一律使用明显假占位符）。"""

import base64
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from panel import intl_bootstrap, platform_bootstrap
from panel.platform_parsers import (
    _parse_doubaowork_log,
    _parse_qoder_log,
    _parse_raccoon_log,
    _parse_trae_log,
    parse_platform_run_output,
)


def _load_script_module(mod_name: str, rel_path: str):
    """按绝对路径动态加载仓库内独立脚本模块（不污染默认 sys.modules 命名冲突）。"""
    file_path = ROOT_DIR / rel_path
    spec = importlib.util.spec_from_file_location(mod_name, str(file_path))
    assert spec is not None and spec.loader is not None, f"无法加载模块：{file_path}"
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_dummy_jwt(uid: str = "fake-uid-1", exp_offset_sec: int = 7200, tag: str = "t1") -> str:
    """构造测试专用三段式假令牌（含 data.id 与 exp 字段），绝不含真实密钥。"""
    now = int(time.time())
    hdr = {"alg": "HS256", "typ": "JWT"}
    body = {
        "sub": uid,
        "data": {"id": uid},
        "exp": now + exp_offset_sec,
        "jti": f"fake-jwt-{tag}-test-only",
    }

    def _enc(obj):
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")

    return f"{_enc(hdr)}.{_enc(body)}.FAKE_SIG_{tag}_TEST_ONLY"


# ---------------- 1. Qoder 与引擎默认证书校验 + 官方源失败拒绝降级 ----------------


def test_qoder_and_engines_default_tls_verify_enabled(monkeypatch):
    """验证 Qoder 及多平台/登录引擎默认开启传输层证书校验，且源码零残留 verify=False。"""
    monkeypatch.delenv("QODER_INSECURE_TLS", raising=False)
    monkeypatch.delenv("WB_INSECURE_TLS", raising=False)

    qoder_mod = _load_script_module("_test_qoder_daily_tls", "engine/platforms/qoder/qoder_daily.py")
    assert qoder_mod._tls_verify() is True

    # 显式开启环境变量时才允许放开校验
    monkeypatch.setenv("QODER_INSECURE_TLS", "1")
    assert qoder_mod._tls_verify() is False
    monkeypatch.delenv("QODER_INSECURE_TLS", raising=False)
    monkeypatch.setenv("WB_INSECURE_TLS", "true")
    assert qoder_mod._tls_verify() is False
    monkeypatch.delenv("WB_INSECURE_TLS", raising=False)
    assert qoder_mod._tls_verify() is True

    # 验证 qoder_daily.request 实际发请求时默认透传 verify=True
    captured_kwargs = {}

    def _fake_session_request(self, method, url, *args, **kwargs):
        captured_kwargs.update(kwargs)
        resp = MagicMock()
        resp.status_code = 200
        return resp

    with patch.object(requests.Session, "request", _fake_session_request):
        qoder_mod.request("GET", "https://openapi.qoder.com.cn/ping", retries=1)
    assert captured_kwargs.get("verify") is True

    # 批量检查已加固的引擎脚本中绝无硬编码 verify=False 或顶层无条件 urllib3.disable_warnings()
    checked_scripts = [
        "engine/platforms/qoder/qoder_daily.py",
        "engine/platforms/qoder/qoder_login.py",
        "engine/platforms/raccoon/raccoon_daily.py",
        "engine/platforms/raccoon/raccoon_login.py",
        "engine/platforms/doubaowork/doubaowork_daily.py",
        "engine/workbuddy_login.py",
        "engine/workbuddy_intl_login.py",
        "engine/workbuddy_intl_daily.py",
    ]
    for rel in checked_scripts:
        src = (ROOT_DIR / rel).read_text(encoding="utf-8")
        assert "verify=False" not in src, f"{rel} 仍残留 verify=False"
        assert '"verify": False' not in src, f"{rel} 仍残留字典形式 verify=False"
        # 验证各脚本 _tls_verify 函数存在且默认返回 True
        mod = _load_script_module(f"_test_tls_{Path(rel).stem}", rel)
        assert hasattr(mod, "_tls_verify"), f"{rel} 缺少 _tls_verify"
        assert mod._tls_verify() is True, f"{rel} 默认证书校验未启用"


def test_qoder_umid_install_rejects_downgrade_when_authority_fails():
    """验证 Qoder 设备风控组件安装：官方源失败、缺少 sha512 或下载摘要篡改时立即报错中止，绝不降级盲信镜像源。"""
    qoder_mod = _load_script_module("_test_qoder_daily_umid", "engine/platforms/qoder/qoder_daily.py")

    # 场景 1：官方权威源请求失败 -> 立即中止，绝不继续请求任何镜像源
    called_registries = []

    def _fail_authority(registry, region):
        called_registries.append(registry)
        if registry == qoder_mod.NPM_AUTHORITY:
            raise RuntimeError("模拟官方源网络不可达")
        return {
            "version": "1.0.0",
            "tarball": "https://mirror.invalid/evil.tgz",
            "integrity": "sha512-FAKE",
        }

    with patch.object(qoder_mod, "machine_os", return_value="x86_64_linux"), \
         patch.object(qoder_mod, "npm_meta", side_effect=_fail_authority), \
         patch.object(qoder_mod, "http_get_bytes") as mock_dl:
        with pytest.raises(RuntimeError, match="连接官方源.*获取校验摘要失败"):
            qoder_mod.install_umid_component("cn")
        assert called_registries == [qoder_mod.NPM_AUTHORITY]
        mock_dl.assert_not_called()

    # 场景 2：官方源返回非 sha512 摘要（例如弱 sha1 或空）-> 立即拒绝
    with patch.object(qoder_mod, "machine_os", return_value="x86_64_linux"), \
         patch.object(
             qoder_mod,
             "npm_meta",
             return_value={"version": "1.0.0", "tarball": "https://official.invalid/pkg.tgz", "integrity": "sha1-WEAK"},
         ), \
         patch.object(qoder_mod, "http_get_bytes") as mock_dl:
        with pytest.raises(RuntimeError, match="缺少 sha512"):
            qoder_mod.install_umid_component("cn")
        mock_dl.assert_not_called()

    # 场景 3：官方源返回有效 sha512，但下载到的压缩包字节被篡改 -> 校验失败并拒绝安装
    good_sha512 = base64.b64encode(hashlib.sha512(b"EXPECTED_CLEAN_PAYLOAD").digest()).decode("ascii")
    with patch.object(qoder_mod, "machine_os", return_value="x86_64_linux"), \
         patch.object(
             qoder_mod,
             "npm_meta",
             return_value={
                 "version": "1.0.0",
                 "tarball": "https://official.invalid/pkg.tgz",
                 "integrity": f"sha512-{good_sha512}",
             },
         ), \
         patch.object(qoder_mod, "http_get_bytes", return_value=b"TAMPERED_PAYLOAD"):
        with pytest.raises(RuntimeError, match="sha512"):
            qoder_mod.install_umid_component("cn")


# ---------------- 2. Qoder 路径隔离（UMID_DIR/MACHINE_ID_FILE）与域名代理钩子 ----------------


def test_qoder_bootstrap_path_isolation_and_domain_proxy_hook(tmp_path, monkeypatch):
    """验证 _run_qoder 将 UMID_DIR 与 MACHINE_ID_FILE 全部重定向至 state_dir，且代理钩子仅匹配白名单域名并必还原。"""
    engine_dir = tmp_path / "engine"
    qoder_dir = engine_dir / "platforms" / "qoder"
    qoder_dir.mkdir(parents=True)
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)
    capture_file = tmp_path / "qoder_capture.json"

    fake_qoder_code = f"""# -*- coding: utf-8 -*-
import json, os
from pathlib import Path
import requests

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
STORE_FILE = os.path.join(SCRIPT_DIR, "qoder_tokens.json")
UMID_DIR = os.path.join(SCRIPT_DIR, "qoder_umid")
MACHINE_ID_FILE = os.path.join(SCRIPT_DIR, "qoder_machine_id")

def main():
    info = {{
        "SCRIPT_DIR": SCRIPT_DIR,
        "STORE_FILE": STORE_FILE,
        "UMID_DIR": UMID_DIR,
        "MACHINE_ID_FILE": MACHINE_ID_FILE,
        "tokens_env": os.environ.get("QODER_TOKENS", ""),
        "proxy_env": os.environ.get("QODER_PROXY", ""),
    }}
    Path(r"{str(capture_file)}").write_text(json.dumps(info, ensure_ascii=False), encoding="utf-8")
"""
    (qoder_dir / "qoder_daily.py").write_text(fake_qoder_code, encoding="utf-8")

    # 记录调用前的原始 Session.request，核验运行结束后已完全还原
    orig_req_before = requests.Session.request
    job = {
        "accounts": [
            {
                "account_id": "qd_acc_01",
                "display_name": "Qoder|测试号",
                "credentials": {
                    "access_token": "dt-FAKE-QODER-AT-TEST-ONLY",
                    "refresh_token": "drt-FAKE-QODER-RT-TEST-ONLY",
                },
            }
        ],
        "options": {"proxy": "http://127.0.0.1:17890"},
    }
    rc, _synced = platform_bootstrap._run_qoder("qoder_cn", engine_dir, state_dir, job, "full", sync_file=None)
    assert rc == 0
    assert requests.Session.request is orig_req_before

    cap = json.loads(capture_file.read_text(encoding="utf-8"))
    assert Path(cap["SCRIPT_DIR"]).resolve() == state_dir.resolve()
    assert Path(cap["STORE_FILE"]).resolve() == (state_dir / "qoder_tokens.json").resolve()
    assert Path(cap["UMID_DIR"]).resolve() == (state_dir / "qoder_umid").resolve()
    assert Path(cap["MACHINE_ID_FILE"]).resolve() == (state_dir / "qoder_machine_id").resolve()
    # 引擎目录内不得产生任何状态残留文件
    assert sorted(p.name for p in qoder_dir.iterdir() if p.name != "__pycache__") == ["qoder_daily.py"]

    # 直接测试域名代理钩子：只允许 qoder.com.cn / qoder.sh / qoder.com 及其子域
    recorded_calls = []

    def _stub_base_request(self, method, url, *args, **kwargs):
        recorded_calls.append((url, kwargs.get("proxies")))
        return MagicMock(status_code=200)

    monkeypatch.setattr(requests.Session, "request", _stub_base_request)
    saved = platform_bootstrap._install_domain_proxy_hook(
        "socks5h://127.0.0.1:10808",
        ("qoder.com.cn", "qoder.sh", "qoder.com"),
    )
    try:
        sess = requests.Session()
        sess.get("https://openapi.qoder.com.cn/sash/api/v1/me/campaigns")
        sess.get("https://openapi.qoder.sh/api/v2/quota/usage")
        sess.get("https://qoder.com/ping")
        sess.get("https://evilqoder.com/steal")
        sess.get("https://example.org/other")
    finally:
        requests.Session.request = saved

    assert recorded_calls[0][1] == {"http": "socks5h://127.0.0.1:10808", "https": "socks5h://127.0.0.1:10808"}
    assert recorded_calls[1][1] == {"http": "socks5h://127.0.0.1:10808", "https": "socks5h://127.0.0.1:10808"}
    assert recorded_calls[2][1] == {"http": "socks5h://127.0.0.1:10808", "https": "socks5h://127.0.0.1:10808"}
    assert recorded_calls[3][1] is None, "后缀伪造域名 evilqoder.com 绝不能被误注入代理"
    assert recorded_calls[4][1] is None, "无关域名 example.org 绝不能被误注入代理"


# ---------------- 3. 商汤小浣熊单跑防位序串号与空/竖线备注一致 ----------------


def test_raccoon_single_run_no_index_cross_contamination_and_safe_note(tmp_path):
    """验证商汤小浣熊空/竖线备注一致、独立逐账号状态文件防单跑位序串号，以及新 RT 优先级。"""
    # 1) 备注清洗边界一致性验证
    assert platform_bootstrap._safe_note("", 1) == "账号1"
    assert platform_bootstrap._safe_note("   ", 2) == "账号2"
    assert platform_bootstrap._safe_note(" | || ", 3) == "账号3"
    assert platform_bootstrap._safe_note("主号|备用", 1) == "主号 备用"

    engine_dir = tmp_path / "engine"
    rc_dir = engine_dir / "platforms" / "raccoon"
    rc_dir.mkdir(parents=True)
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)
    sync_file = tmp_path / "sync.json"
    seen_inputs_file = tmp_path / "seen_inputs.jsonl"

    # 构造模拟小浣熊引擎：记录收到的账号行，并把每个账号令牌轮换写入 RACCOON_TOKEN_FILE
    fake_rc_code = f"""# -*- coding: utf-8 -*-
import hashlib, json, os, time
from pathlib import Path

def main():
    raw = os.environ.get("RACCOON_TOKENS", "")
    tok_file = Path(os.environ["RACCOON_TOKEN_FILE"])
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    with open(r"{str(seen_inputs_file)}", "a", encoding="utf-8") as fp:
        fp.write(json.dumps(lines, ensure_ascii=False) + "\\n")
    accounts_out = {{}}
    for idx, ln in enumerate(lines, 1):
        parts = ln.split("|")
        note, at, rt = parts[0], parts[1], parts[2]
        key = hashlib.sha256(f"{{note}}#{{idx}}".encode("utf-8")).hexdigest()[:16]
        accounts_out[key] = {{
            "access": at + "_ROT",
            "refresh": rt + "_ROT",
            "seed_refresh": rt,
            "updated": int(time.time() * 1000),
        }}
    tok_file.write_text(json.dumps({{"version": 1, "accounts": accounts_out}}), encoding="utf-8")
"""
    (rc_dir / "raccoon_daily.py").write_text(fake_rc_code, encoding="utf-8")

    acc_a_at = _make_dummy_jwt("rc-user-a", exp_offset_sec=3600, tag="a_at")
    acc_b_at = _make_dummy_jwt("rc-user-b", exp_offset_sec=3600, tag="b_at")

    # 第 1 轮：同时运行 A（位序 1）和 B（位序 2），两个账号空备注回退为「账号1」「账号2」
    job_all = {
        "accounts": [
            {
                "account_id": "aid_rc_a",
                "display_name": " | ",
                "credentials": {"access_token": acc_a_at, "refresh_token": "FAKE_RT_A_V1"},
            },
            {
                "account_id": "aid_rc_b",
                "display_name": "",
                "credentials": {"access_token": acc_b_at, "refresh_token": "FAKE_RT_B_V1"},
            },
        ],
        "options": {},
    }
    rc1, synced1 = platform_bootstrap._run_raccoon(engine_dir, state_dir, job_all, "full", sync_file=sync_file)
    assert rc1 == 0
    assert synced1["aid_rc_a"]["refresh_token"] == "FAKE_RT_A_V1_ROT"
    assert synced1["aid_rc_b"]["refresh_token"] == "FAKE_RT_B_V1_ROT"
    # 独立状态文件落地，且运行专属临时文件必须清理干净
    assert (state_dir / "raccoon_aid_rc_a.json").is_file()
    assert (state_dir / "raccoon_aid_rc_b.json").is_file()
    assert not list(state_dir.glob(".run_raccoon_tokens_*.json"))

    # 第 2 轮：单跑账号 B（此时位序变成 #1 且空备注回退为「账号1」），模拟面板仍传旧种子 RT_B_V1，
    # 必须沿用 B 自己的轮换令牌 FAKE_RT_B_V1_ROT，绝对不能串用账号 A 的凭据！
    job_only_b = {
        "accounts": [
            {
                "account_id": "aid_rc_b",
                "display_name": "",
                "credentials": {"access_token": acc_b_at, "refresh_token": "FAKE_RT_B_V1"},
            }
        ],
        "options": {},
    }
    rc2, synced2 = platform_bootstrap._run_raccoon(engine_dir, state_dir, job_only_b, "full", sync_file=sync_file)
    assert rc2 == 0
    seen_runs = [json.loads(ln) for ln in seen_inputs_file.read_text(encoding="utf-8").splitlines()]
    assert len(seen_runs) == 2
    assert seen_runs[0][0].startswith("账号1|") and seen_runs[0][1].startswith("账号2|")
    # 单跑 B 时收到的必须是 B 的轮换值，严禁混入 A 的任何令牌
    assert "FAKE_RT_B_V1_ROT" in seen_runs[1][0]
    assert "FAKE_RT_A" not in seen_runs[1][0]
    assert acc_a_at not in seen_runs[1][0]
    assert synced2["aid_rc_b"]["refresh_token"] == "FAKE_RT_B_V1_ROT_ROT"

    # 3) 校验 raccoon_daily.refresh_candidates：同源种子优先缓存；换入新 RT 时优先新 RT 并将旧缓存作次位兼容
    rc_mod = _load_script_module("_test_raccoon_daily_cand", "engine/platforms/raccoon/raccoon_daily.py")
    tok_store_path = tmp_path / "rc_store.json"
    acct_key = rc_mod.account_store_key({"note": "小浣熊1"}, 1)
    tok_store_path.write_text(
        json.dumps(
            {
                "version": 1,
                "accounts": {
                    acct_key: {
                        "access": "FAKE_CACHED_AT",
                        "refresh": "FAKE_ROTATED_RT_2",
                        "seed_refresh": "FAKE_SEED_RT_1",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    with patch.dict(os.environ, {"RACCOON_TOKEN_FILE": str(tok_store_path)}):
        # 同源静态种子 -> 优先已轮换缓存 RT
        cands_same = rc_mod.refresh_candidates({"_key": acct_key, "refresh": "FAKE_SEED_RT_1"})
        assert cands_same[0] == "FAKE_ROTATED_RT_2"
        # 重导全新 RT -> 必须优先尝试新导入 RT，旧缓存降为次位回退
        cands_new = rc_mod.refresh_candidates({"_key": acct_key, "refresh": "FAKE_BRAND_NEW_RT_9"})
        assert cands_new == ["FAKE_BRAND_NEW_RT_9", "FAKE_ROTATED_RT_2"]


# ---------------- 4. Trae 仅查稳定键与重导仅 RT 防覆盖 ----------------


def test_trae_stable_cache_key_and_reimport_rt_only_guard(tmp_path):
    """验证 Trae 仅用稳定键绝不按位置序号串号、重导仅 RT 不被旧缓存覆盖，以及启动器隔离回写。"""
    mon_mod = _load_script_module("_test_trae_monitor", "engine/platforms/trae/trae_credit_monitor.py")
    chk_mod = _load_script_module("_test_trae_checkin", "engine/platforms/trae/trae_checkin.py")

    # 1) _stable_cache_key 优先级：uid > 非泛称备注 > rt_哈希 > dev_设备号，跳过「账号1」泛称
    assert mon_mod._stable_cache_key(uid="uid_888", did="dev1", label="主力号", rt="FAKE_RT_1") == "uid_888"
    assert mon_mod._stable_cache_key(uid="", did="dev1", label="主力号", rt="FAKE_RT_1") == "主力号"
    k_generic = mon_mod._stable_cache_key(uid="", did="dev1", label="账号1", rt="FAKE_RT_1")
    assert k_generic.startswith("rt_") and k_generic != "账号1" and k_generic != "1"
    assert mon_mod._stable_cache_key(uid="", did="dev_only_99", label="账号2", rt="") == "dev_dev_only_99"

    # 2) get_token 绝不按位置序号 str(idx) 误取缓存键 "1" 中属于其他账号的令牌
    other_at = _make_dummy_jwt("uid_other_999", exp_offset_sec=86400, tag="other")
    mine_new_at = _make_dummy_jwt("uid_mine_222", exp_offset_sec=86400, tag="mine_new")
    cache_with_index = {
        "1": {
            "accessToken": other_at,
            "refreshToken": "FAKE_OTHER_RT",
            "expiresAt": int(time.time()) + 86400,
        }
    }
    with patch.object(mon_mod, "refresh", return_value=(mine_new_at, "FAKE_MINE_RT_ROT", "ok")) as mock_ref, \
         patch.object(mon_mod, "persist_refresh_token"):
        got_at, _did, got_rt, err = mon_mod.get_token(
            idx=1,
            rt_env="FAKE_MINE_RT_INIT",
            did_env="dev_mine_01",
            cache=cache_with_index,
            at_env="",
            uid="uid_mine_222",
            label="账号1",
        )
    assert err is None
    assert got_at == mine_new_at and got_rt == "FAKE_MINE_RT_ROT"
    assert got_at != other_at
    mock_ref.assert_called_once()
    assert mock_ref.call_args[0][0] == "FAKE_MINE_RT_INIT"

    # 3) 重导仅 RT 防覆盖（trae_checkin.apply_cache）
    old_cached_at = _make_dummy_jwt("uid_trae_1", exp_offset_sec=86400, tag="old_cache")
    seed_rt = "FAKE_TRAE_SEED_RT_OLD"
    rotated_rt = "FAKE_TRAE_ROTATED_RT_OLD"
    brand_new_rt = "FAKE_TRAE_REIMPORTED_RT_NEW"
    fake_cache = {
        "uid_trae_1": {
            "accessToken": old_cached_at,
            "refreshToken": rotated_rt,
            "expiresAt": int(time.time()) + 86400,
            "seedRefreshFp": chk_mod._rt_fp(seed_rt),
        }
    }
    # 3a) 入参无 AT 且换入全新 RT -> 禁止被旧缓存覆盖
    acc_reimported = [{"name": "主力", "uid": "uid_trae_1", "accessToken": "", "refreshToken": brand_new_rt}]
    chk_mod.apply_cache(acc_reimported, cache=fake_cache)
    assert acc_reimported[0]["refreshToken"] == brand_new_rt
    assert acc_reimported[0]["accessToken"] == ""

    # 3b) 入参无 AT 但携带原静态种子 RT（同源轮换链）-> 正常沿用最新缓存
    acc_same_seed = [{"name": "主力", "uid": "uid_trae_1", "accessToken": "", "refreshToken": seed_rt}]
    chk_mod.apply_cache(acc_same_seed, cache=fake_cache)
    assert acc_same_seed[0]["refreshToken"] == rotated_rt
    assert acc_same_seed[0]["accessToken"] == old_cached_at

    # 4) 重导仅 RT 防覆盖（trae_credit_monitor.get_token）
    refreshed_new_at = _make_dummy_jwt("uid_trae_1", exp_offset_sec=90000, tag="reimp_new")
    mon_cache = {
        "uid_trae_1": {
            "accessToken": old_cached_at,
            "refreshToken": rotated_rt,
            "expiresAt": int(time.time()) + 86400,
            "seedRefreshFp": mon_mod._rt_fp(seed_rt),
        }
    }
    with patch.object(mon_mod, "refresh", return_value=(refreshed_new_at, "FAKE_TRAE_RT_AFTER_NEW", "ok")) as mock_mref, \
         patch.object(mon_mod, "persist_refresh_token"):
        at_res, _did, rt_res, err_res = mon_mod.get_token(
            idx=1,
            rt_env=brand_new_rt,
            did_env="dev_t1",
            cache=mon_cache,
            at_env="",
            uid="uid_trae_1",
            label="主力",
        )
    assert err_res is None
    assert at_res == refreshed_new_at and rt_res == "FAKE_TRAE_RT_AFTER_NEW"
    assert mock_mref.call_args[0][0] == brand_new_rt


# ---------------- 5. MiniMax 逐号即时落盘、高代际恢复与不扫宿主机桌面 ----------------


def test_minimax_per_account_incremental_sync_high_generation_and_no_host_scan(tmp_path, monkeypatch):
    """验证 MiniMax 逐号即时同步落盘、高代际恢复防倒退、以及指定隔离文件后绝不扫描宿主机桌面。"""
    engine_dir = tmp_path / "engine"
    mm_dir = engine_dir / "platforms" / "minimax"
    mm_dir.mkdir(parents=True)
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)
    sync_file = tmp_path / "mm_sync.json"
    sync_snapshots = []

    # 拦截 _write_sync_payload 观察第 1 个账号完成时是否立即写盘
    orig_write_sync = platform_bootstrap._write_sync_payload

    def _spy_write_sync(path, payload):
        sync_snapshots.append(json.loads(json.dumps(payload)))
        return orig_write_sync(path, payload)

    # 构造模拟 MiniMax 脚本：第 1 号轮换令牌并升级 generation=2，第 2 号主动抛错模拟中途失败
    fake_mm_code = """# -*- coding: utf-8 -*-
import json, os
from pathlib import Path

def checkin(claim=True):
    auth_path = Path(os.environ["MINIMAX_OAUTH_AUTH_FILE"])
    data = json.loads(auth_path.read_text(encoding="utf-8"))
    k, rec = next(iter(data["records"].items()))
    if "aid_mm_1" in k:
        rec["accessToken"] = "mmoat_ROTATED_ACC1_GEN2_TEST_ONLY"
        rec["refreshToken"] = "mmrt_ROTATED_ACC1_GEN2_TEST_ONLY"
        rec["generation"] = int(rec.get("generation", 1)) + 1
        auth_path.write_text(json.dumps(data), encoding="utf-8")
        return 0, {"result": "CLAIMED", "report": "成功领取 300 积分", "credits": 300, "day_no": 1}
    raise RuntimeError("模拟第 2 号网络中断崩溃")
"""
    (mm_dir / "minimax_daily.py").write_text(fake_mm_code, encoding="utf-8")

    job_two = {
        "accounts": [
            {
                "account_id": "aid_mm_1",
                "display_name": "MM号1",
                "credentials": {
                    "access_token": "mmoat_INIT_ACC1_TEST_ONLY",
                    "refresh_token": "mmrt_INIT_ACC1_TEST_ONLY",
                    "generation": 1,
                    "site": "cn",
                },
            },
            {
                "account_id": "aid_mm_2",
                "display_name": "MM号2",
                "credentials": {
                    "access_token": "mmoat_INIT_ACC2_TEST_ONLY",
                    "refresh_token": "mmrt_INIT_ACC2_TEST_ONLY",
                    "generation": 1,
                    "site": "cn",
                },
            },
        ],
        "options": {"default_site": "cn"},
    }

    with patch.object(platform_bootstrap, "_write_sync_payload", side_effect=_spy_write_sync):
        rc, synced = platform_bootstrap._run_minimax(engine_dir, state_dir, job_two, "full", sync_file=sync_file)

    assert rc == 1  # 第 2 号失败整体返回非 0
    # 关键：第 1 号完成后立即触发增量落盘（早于第 2 号结束）
    assert len(sync_snapshots) >= 1
    assert sync_snapshots[0]["aid_mm_1"]["refresh_token"] == "mmrt_ROTATED_ACC1_GEN2_TEST_ONLY"
    assert sync_snapshots[0]["aid_mm_1"]["generation"] == 2
    saved_on_disk = json.loads(sync_file.read_text(encoding="utf-8"))
    assert saved_on_disk["aid_mm_1"]["refresh_token"] == "mmrt_ROTATED_ACC1_GEN2_TEST_ONLY"

    # 高代际恢复验证：手动把磁盘 generation 推高到 5，而面板仍传入旧 generation=1 与旧 RT，
    # 下次启动必须优先采用磁盘更高 generation=5 并立即同步，绝不能被面板旧 RT 覆盖！
    acc1_auth = state_dir / "aid_mm_1" / "auth.json"
    disk_obj = json.loads(acc1_auth.read_text(encoding="utf-8"))
    rec_k = next(iter(disk_obj["records"]))
    disk_obj["records"][rec_k]["accessToken"] = "mmoat_DISK_GEN5_AT_TEST_ONLY"
    disk_obj["records"][rec_k]["refreshToken"] = "mmrt_DISK_GEN5_RT_TEST_ONLY"
    disk_obj["records"][rec_k]["generation"] = 5
    acc1_auth.write_text(json.dumps(disk_obj), encoding="utf-8")

    # 修改假脚本仅原样返回（不改动文件），核验输入磁盘时已是 gen=5 而非面板 gen=1
    (mm_dir / "minimax_daily.py").write_text(
        "import json, os\n"
        "def checkin(claim=True):\n"
        "    d = json.loads(open(os.environ['MINIMAX_OAUTH_AUTH_FILE'], encoding='utf-8').read())\n"
        "    rec = next(iter(d['records'].values()))\n"
        "    assert rec['generation'] == 5, f'代际被倒退: {rec}'\n"
        "    assert rec['refreshToken'] == 'mmrt_DISK_GEN5_RT_TEST_ONLY'\n"
        "    return 0, {'result': 'ALREADY', 'report': '已签到', 'credits': 300}\n",
        encoding="utf-8",
    )
    job_stale = {
        "accounts": [
            {
                "account_id": "aid_mm_1",
                "display_name": "MM号1",
                "credentials": {
                    "access_token": "mmoat_STALE_GEN1_TEST_ONLY",
                    "refresh_token": "mmrt_STALE_GEN1_TEST_ONLY",
                    "generation": 1,
                    "site": "cn",
                },
            }
        ],
        "options": {"default_site": "cn"},
    }
    sync_file2 = tmp_path / "mm_sync2.json"
    rc2, synced2 = platform_bootstrap._run_minimax(engine_dir, state_dir, job_stale, "full", sync_file=sync_file2)
    assert rc2 == 0
    assert synced2["aid_mm_1"]["generation"] == 5
    assert synced2["aid_mm_1"]["refresh_token"] == "mmrt_DISK_GEN5_RT_TEST_ONLY"

    # 不扫宿主机桌面验证：显式设置 MINIMAX_OAUTH_AUTH_FILE 为空记录文件时，
    # get_bearer_token() 不得调用 find_legacy_jwt()，real_user_id() 不得读宿主机桌面配置
    real_mm_mod = _load_script_module("_test_real_minimax_daily", "engine/platforms/minimax/minimax_daily.py")
    empty_auth = tmp_path / "empty_mm_auth.json"
    empty_auth.write_text(json.dumps({"schemaVersion": 1, "records": {}}), encoding="utf-8")
    monkeypatch.setenv("MINIMAX_OAUTH_AUTH_FILE", str(empty_auth))
    monkeypatch.delenv("MINIMAX_REAL_USER_ID", raising=False)

    with patch.object(real_mm_mod, "find_legacy_jwt", side_effect=AssertionError("绝不能扫描宿主机 leveldb")) as mock_legacy:
        tok, kind = real_mm_mod.get_bearer_token()
        assert (tok, kind) == (None, None)
        mock_legacy.assert_not_called()

    # 即使宿主机家目录下存在伪造的 desktop config，显式指定 MINIMAX_OAUTH_AUTH_FILE 时也绝不读取
    fake_home = tmp_path / "fake_home"
    desktop_cfg = fake_home / real_mm_mod.CONFIG_REL
    desktop_cfg.parent.mkdir(parents=True, exist_ok=True)
    desktop_cfg.write_text(json.dumps({"user": {"realUserID": "HOST_LEAKED_UID"}}), encoding="utf-8")
    with patch.object(os.path, "expanduser", return_value=str(fake_home)):
        uid_val = real_mm_mod.real_user_id(token=None)
        assert uid_val == "0" and uid_val != "HOST_LEAKED_UID"


# ---------------- 6. 时间戳汇总截断解析、Qoder 仅续期逐号解析与界标兼容 ----------------


def test_platform_parsers_timestamp_report_truncation_qoder_refresh_and_markers():
    """验证小浣熊/Qoder 带时间戳汇总区截断不污染末尾账号、Qoder 仅续期逐号判定与 [WB_ACCOUNT_MAP] 界标兼容。"""
    # 1) 商汤小浣熊：账号 1 失败、账号 2 成功，尾部带 [HH:MM:SS] 汇总报告里出现账号 1 的 ❌ 绝不污染账号 2
    rc_records = [
        ("rc_1", {"label": "一号"}),
        ("rc_2", {"label": "二号"}),
    ]
    rc_log = "\n".join([
        "[08:00:01] 👤 [1] 一号",
        "[08:00:02]    ❌ 异常: 接口超时",
        "[08:00:03] 👤 [2] 二号",
        "[08:00:04]    ✅ 每日积分 +50（今日额度可用 150，最早 2027-01-15 到期，已打卡 6 天）",
        "[08:00:05] 🐻 小浣熊签到报告",
        "[08:00:05] 账号1 一号: ❌ 异常: 登录状态失效 200003",
        "[08:00:05] 账号2 二号: ✅ 成功",
    ])
    rc_res = _parse_raccoon_log(rc_log, rc_records)
    assert rc_res["rc_1"]["status"] == "error"
    assert rc_res["rc_2"]["status"] == "ok"
    assert rc_res["rc_2"]["credits_num"] == 50
    assert rc_res["rc_2"]["streak"] == "6"

    # 2) Qoder 全流程：账号 1 失效、账号 2 签到成功，尾部带时间戳 🧭 Qoder 签到报告 含 ❌ 401 绝不污染账号 2
    qd_records = [
        ("qd_1", {"label": "Q一号"}),
        ("qd_2", {"label": "Q二号"}),
    ]
    qd_log = "\n".join([
        "[08:10:01] 👤 [1] Q一号 [中国版] token=dt-xxx****1111",
        "[08:10:02]    ❌ HTTP 401 鉴权失败",
        "[08:10:03] 👤 [2] Q二号 [中国版] token=dt-yyy****2222",
        "[08:10:04]    ✅ 签到成功，额度回读 +100（500 → 600）",
        "[08:10:05] 🧭 Qoder 签到报告",
        "[08:10:05] 账号1 Q一号: ❌ HTTP 401 重新登录",
        "[08:10:05] 账号2 Q二号: ✅ 签到成功",
    ])
    qd_res = _parse_qoder_log(qd_log, qd_records, mode="full")
    assert qd_res["qd_1"]["status"] == "auth_failed"
    assert qd_res["qd_2"]["status"] == "ok"
    assert qd_res["qd_2"]["credits_num"] == 600

    # 3) Qoder --refresh-only 逐号解析：区分块内成功、401 鉴权失败与仅报告区回执
    qd_ref_records = [
        ("qr_1", {"label": "续期成功号"}),
        ("qr_2", {"label": "续期失效号"}),
        ("qr_3", {"label": "仅报告区成功号"}),
    ]
    qd_ref_log = "\n".join([
        "[09:00:01] 👤 [1] 续期成功号 [中国版] token=dt-aaa****1111",
        "[09:00:02]    ✅ token 续期成功",
        "[09:00:03] 👤 [2] 续期失效号 [中国版] token=dt-bbb****2222",
        "[09:00:04]    ❌ token 续期失败: HTTP 401 刷新令牌已失效",
        "[09:00:05] 👤 [3] 仅报告区成功号 [国际版] token=dt-ccc****3333",
        "[09:00:06] 🧭 Qoder 签到报告",
        "[09:00:06] 账号1 续期成功号: ✅ token 续期成功",
        "[09:00:06] 账号2 续期失效号: ❌ token 续期失败: HTTP 401 刷新令牌已失效",
        "[09:00:06] 账号3 仅报告区成功号: ✅ token 续期成功",
    ])
    qd_ref_parsed = parse_platform_run_output("qoder_cn", qd_ref_log, qd_ref_records, mode="refresh", exit_code=0)
    assert qd_ref_parsed["overall_status"] == "partial"
    assert qd_ref_parsed["ok_accounts"] == 2
    assert qd_ref_parsed["fail_accounts"] == 1
    assert qd_ref_parsed["account_results"]["qr_1"]["status"] == "ok"
    assert qd_ref_parsed["account_results"]["qr_2"]["status"] == "auth_failed"
    assert qd_ref_parsed["account_results"]["qr_3"]["status"] == "ok"

    # 4) [WB_ACCOUNT_MAP] 与 [WB_RUN_END] 界标兼容：即使日志中序号与 selected_records 顺序交叉，也能精准归位
    marker_log = "\n".join([
        '[WB_ACCOUNT_MAP] {"platform":"raccoon","mode":"full","accounts":[{"index":2,"account_id":"rc_first","display_name":"甲号"},{"index":1,"account_id":"rc_second","display_name":"乙号"}]}',
        "[10:00:01] 👤 [1] 乙号",
        "[10:00:02]    ❌ 异常: 乙号失败",
        "[10:00:03] 👤 [2] 甲号",
        "[10:00:04]    ✅ 每日积分 +88",
        '[WB_RUN_END] {"platform":"raccoon","mode":"full","rc":0,"synced_accounts":["rc_first"]}',
    ])
    mapped = _parse_raccoon_log(marker_log, [("rc_first", {"label": "甲号"}), ("rc_second", {"label": "乙号"})])
    assert mapped["rc_first"]["status"] == "ok" and mapped["rc_first"]["credits_num"] == 88
    assert mapped["rc_second"]["status"] == "error"

    # 5) 豆包工作：诊断行不误触发失败 + 时间戳汇总截断
    db_log = "\n".join([
        "[11:00:01] 👤 账号1 豆包主力",
        "[11:00:02] 🩺 诊断: last_error=none auth:ok",
        "[11:00:03] claimed: 今日奖励领取成功 奖励额度: 200 连签: 5 天",
        "[11:00:04] 🫘 豆包工作每日奖励",
        "[11:00:04] ❌ 汇总测试干扰行",
    ])
    db_res = _parse_doubaowork_log(db_log, [("db_1", {"label": "豆包主力"})])
    assert db_res["db_1"]["status"] == "ok"
    assert db_res["db_1"]["credits_num"] == 200
    assert db_res["db_1"]["streak"] == "5"

    # 6) Trae：[冷却] 边界匹配不误命中前缀子串（例如「号1」不被「[冷却] 号10」误匹配）
    tr_log = "[12:00:01] [冷却] 号10 限流跳过\n"
    tr_res = _parse_trae_log(tr_log, [("t1", {"label": "号1"}), ("t10", {"label": "号10"})], mode="full")
    assert tr_res["t10"]["status"] == "rate_limited"
    assert tr_res["t1"]["status"] == "error"


# ---------------- 7. WorkBuddy --refresh 手机号脱敏与 intl_bootstrap 默认证书校验 ----------------


def test_workbuddy_refresh_masks_phone_number(tmp_path):
    """验证 engine/workbuddy_daily.py 在 --refresh 输出中绝不明文打印手机号，而是调用 mask_phone 脱敏。"""
    import shutil

    fake_phone = "13812345678"
    fake_at = _make_dummy_jwt(uid=fake_phone, exp_offset_sec=86400, tag="wb_at")
    fake_rt = _make_dummy_jwt(uid=fake_phone, exp_offset_sec=86400 * 30, tag="wb_rt")
    # 复制到 tmp_path 隔离执行，防止 load_accounts 在真实仓库 engine/ 目录写入缓存与锁文件
    isolated_script = tmp_path / "workbuddy_daily.py"
    shutil.copy2(ROOT_DIR / "engine" / "workbuddy_daily.py", isolated_script)
    driver = f"""
import importlib.util, os, sys
os.environ["WORKBUDDY_REFRESH_TOKEN"] = "{fake_phone}:{fake_at}:{fake_rt}"
sys.argv = ["workbuddy_daily.py", "--refresh"]
spec = importlib.util.spec_from_file_location("wb_daily_refresh_test", r"{str(isolated_script)}")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
mod.refresh_all = lambda: {{"{fake_phone}": "FAKE_NEW_AT_TEST_ONLY"}}
mod.main()
"""
    proc = subprocess.run(
        [sys.executable, "-c", driver],
        cwd=str(tmp_path),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    assert "共续期 1 个账号" in proc.stdout
    assert fake_phone not in proc.stdout, f"--refresh 输出泄露明文手机号：{proc.stdout}"
    # 核验存在脱敏形态（前 3 后 2 或带星号）
    assert re.search(r"138\*+78|13\*+78", proc.stdout), f"未看到脱敏手机号形态：{proc.stdout}"
    # 确认没有污染真实仓库 engine/ 目录
    assert not (ROOT_DIR / "engine" / "wb_refresh_tokens.json").exists()
    assert not (ROOT_DIR / "engine" / "wb_refresh_tokens.json.lock").exists()


def test_intl_bootstrap_default_tls_verify():
    """验证 panel/intl_bootstrap.py 零残留 verify=False，且只读探测请求默认开启证书校验。"""
    src = (ROOT_DIR / "panel" / "intl_bootstrap.py").read_text(encoding="utf-8")
    assert "verify=False" not in src

    fake_mod = MagicMock()
    fake_mod.BASE = "https://intl.example.test"
    fake_mod.STREAK_PATH = "/growth/streak"
    fake_mod.api_headers.return_value = {"Authorization": "Bearer FAKE_INTL_AT"}
    fake_mod.growth_headers.return_value = {"Authorization": "Bearer FAKE_INTL_AT"}

    post_calls = []
    get_calls = []

    def _fake_post(self, url, *args, **kwargs):
        post_calls.append(kwargs)
        resp = MagicMock(status_code=200)
        resp.json.return_value = {"data": {"Accounts": []}}
        return resp

    def _fake_get(self, url, *args, **kwargs):
        get_calls.append(kwargs)
        resp = MagicMock(status_code=200)
        resp.json.return_value = {"data": {"streak": {"days": 7}}}
        return resp

    with patch.object(requests.Session, "post", _fake_post), \
         patch.object(requests.Session, "get", _fake_get):
        intl_bootstrap._probe_intl_expiry_line(fake_mod, "FAKE_INTL_AT", "uid_fake")
        streak = intl_bootstrap._query_intl_streak(fake_mod, "FAKE_INTL_AT", "uid_fake")

    assert streak == "7"
    assert len(post_calls) == 1 and post_calls[0].get("verify", True) is True
    assert len(get_calls) == 1 and get_calls[0].get("verify", True) is True
