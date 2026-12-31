# -*- coding: utf-8 -*-
"""后端安全加固、异步解耦、自升级、模块化零循环导入与前端静态资源完整性测试。"""

import base64
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from panel.auth import AuthManager
from panel.network_probe import _redact_proxy_error
from panel.platform_auth import (
    _format_raccoon_net_error,
    poll_qoder_device_login,
    refresh_qoder_credential,
)
from panel.platforms import parse_platform_import_payload
from panel.runner import MAX_LIVE_LINES, RunManager
from panel.self_upgrade import DEFAULT_INSTALL_DIR, PanelSelfUpgradeManager, _WRAPPER_SHELL
from panel.server import PanelApp, create_server
from panel.storage import PanelStore
from panel.version_checker import compare_versions


def _make_fake_jwt(
    sub: str = "fake-sub-001",
    user: str = "13800000099",
    exp_offset_days: int = 20,
    tag: str = "s1",
    typ: str = "Bearer",
) -> str:
    """构造测试专用三段式假令牌（明显测试占位，绝不含真实凭据）。"""
    now = int(time.time())
    hdr = {"alg": "RS256", "typ": "JWT"}
    body = {
        "typ": typ,
        "iss": "https://www.codebuddy.cn/auth/realms/copilot",
        "sub": sub,
        "preferred_username": user,
        "iat": now,
        "exp": now + exp_offset_days * 86400,
        "jti": f"fake-sec-test-{tag}",
    }

    def _b64(obj):
        return base64.urlsafe_b64encode(json.dumps(obj, separators=(",", ":")).encode("utf-8")).decode("ascii").rstrip("=")

    return f"{_b64(hdr)}.{_b64(body)}.FAKE_SIG_{tag}_TEST_ONLY"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_panel_http(tmp_path: Path, password: str = "StrongPass_2026!", trusted_proxies=None):
    """启动真实本地面板 HTTP 服务并返回 (server, base_url, app, store)。"""
    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True, exist_ok=True)
    port = _free_port()
    app = PanelApp(
        data_dir=str(data_dir),
        engine_dir=str(engine_dir),
        static_dir=str(ROOT_DIR / "panel" / "static"),
        auto_version_check=False,
    )
    if trusted_proxies is not None:
        app.trusted_proxies = set(trusted_proxies)
    app.auth.set_password(password, clear_sessions=False)
    server = create_server(app, "127.0.0.1", port)
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    return server, f"http://127.0.0.1:{port}", app, app.store


def _login_client(base_url: str, password: str = "StrongPass_2026!") -> tuple:
    """登录面板并返回 (requests.Session, csrf_headers)。"""
    sess = requests.Session()
    sess.trust_env = False
    hdr = {"X-Requested-With": "fetch"}
    resp = sess.post(f"{base_url}/api/auth/login", headers=hdr, json={"password": password}, timeout=10)
    assert resp.status_code == 200, resp.text
    return sess, hdr


def _start_delayed_tg_stub(delay_sec: float = 0.0):
    """启动支持人为延迟响应的本地 Telegram 模拟接口。"""
    state = {"requests": []}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length) if length > 0 else b"{}"
            if delay_sec > 0:
                time.sleep(delay_sec)
            try:
                body = json.loads(raw.decode("utf-8"))
            except Exception:
                body = {}
            state["requests"].append({"path": self.path, "body": body, "ts": time.monotonic()})
            out = json.dumps({"ok": True, "result": {"message_id": 1001}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, format, *args):
            return

    port = _free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), _Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{port}", state


# ---------------- 1. 六平台导入预演元信息与部分成功标记 ----------------


def test_six_platforms_import_preview_cred_labels_and_partial_flag(tmp_path):
    """验证 6 大扩展平台导入预演准确返回 cred_type_label/has_at/has_rt 及 partial/error_count 标记。"""
    server, base, _app, _store = _start_panel_http(tmp_path)
    try:
        sess, hdr = _login_client(base)
        jwt_at = _make_fake_jwt(sub="rc-sub-11", tag="rc_at")
        jwt_rt = _make_fake_jwt(sub="rc-sub-11", tag="rc_rt")
        trae_at = _make_fake_jwt(sub="trae-u1", tag="tr_at")

        cases = [
            # (平台标识, 含 1 条合法项 + 1 条缺凭据坏项的 JSON 列表, 期望 cred_type_label, 期望 has_at, 期望 has_rt)
            (
                "raccoon",
                json.dumps([
                    {"remark": "小浣熊双令牌", "access_token": jwt_at, "refresh_token": jwt_rt},
                    {"remark": "缺凭据坏项"},
                ]),
                "AT + RT",
                True,
                True,
            ),
            (
                "qoder_cn",
                json.dumps([
                    {"remark": "Q国内双令牌", "access_token": "dt-FAKE-QCN-AT-0001", "refresh_token": "drt-FAKE-QCN-RT-0001"},
                    {"remark": "缺AT坏项", "refresh_token": "drt-FAKE-ONLY"},
                ]),
                "AT + RT",
                True,
                True,
            ),
            (
                "qoder_global",
                json.dumps([
                    {"remark": "Q国际仅AT", "access_token": "dt-FAKE-QGL-AT-0001"},
                    {"remark": "缺AT坏项"},
                ]),
                "仅 AT",
                True,
                False,
            ),
            (
                "minimax",
                json.dumps([
                    {"remark": "MM双令牌", "access_token": "mmoat_FAKE_MM_AT_0001", "refresh_token": "mmrt_FAKE_MM_RT_0001", "site": "cn"},
                    {"remark": "缺凭据坏项"},
                ]),
                "OAuth 令牌",
                True,
                True,
            ),
            (
                "trae",
                json.dumps([{"name": "Trae仅RT", "refreshToken": "FAKE_TRAE_RT_ONLY_0001"}, {"name": "空凭据坏项"}]),
                "仅 RT",
                False,
                True,
            ),
            (
                "doubaowork",
                json.dumps([
                    {"remark": "豆包号1", "cookie": "sessionid=FAKE_DB_COOKIE_SESSION_TEST_ONLY; uid_tt=FAKE_UID_1"},
                    {"remark": "空Cookie坏项", "cookie": ""},
                ]),
                "Cookie 会话",
                True,
                False,
            ),
        ]

        for pid, payload_text, expected_label, exp_has_at, exp_has_rt in cases:
            r_dry = sess.post(
                f"{base}/api/platforms/{pid}/accounts/import",
                headers=hdr,
                json={"raw_text": payload_text, "dry_run": True, "conflict_mode": "merge"},
                timeout=10,
            )
            assert r_dry.status_code == 200, f"{pid} 预演失败：{r_dry.text}"
            body = r_dry.json()
            assert body["ok"] is True and body["dry_run"] is True
            assert body["partial"] is True, f"{pid} 含拦截行时 partial 必须为 True"
            assert body["error_count"] >= 1 and len(body["errors"]) == body["error_count"]
            assert len(body["preview"]) == 1
            item = body["preview"][0]
            assert item["cred_type_label"] == expected_label, f"{pid} 标签不符：{item}"
            assert item["has_at"] is exp_has_at
            assert item["has_rt"] is exp_has_rt

        # 纯干净输入（无拦截行）时 partial 必须为 False、error_count == 0
        r_clean = sess.post(
            f"{base}/api/platforms/trae/accounts/import",
            headers=hdr,
            json={
                "raw_text": json.dumps([{"name": "Trae双令牌", "accessToken": trae_at, "refreshToken": "FAKE_TR_RT_2"}]),
                "dry_run": True,
            },
            timeout=10,
        )
        assert r_clean.status_code == 200
        d_clean = r_clean.json()
        assert d_clean["partial"] is False and d_clean["error_count"] == 0
        assert d_clean["preview"][0]["cred_type_label"] == "AT + RT"
    finally:
        server.shutdown()
        server.server_close()


# ---------------- 2. 清空备注精确复原 default_label ----------------


def test_clear_platform_remark_restores_default_label(tmp_path):
    """验证扩展平台账号修改备注后，再次清空备注可精确还原初始 default_label（含老数据兼容）。"""
    store = PanelStore(str(tmp_path / "data"))
    pm = store.platforms

    parsed = parse_platform_import_payload("qoder_cn", "dt-FAKE-RESTORE-AT-0001|drt-FAKE-RESTORE-RT-0001")
    assert not parsed["errors"] and len(parsed["items"]) == 1
    created = pm.upsert_account("qoder_cn", parsed["items"][0], source="import")
    aid = created["account_id"]
    orig_default = created["label"]
    assert orig_default and orig_default != "自定义备注名"

    # 设置自定义备注
    updated = pm.set_account_meta("qoder_cn", aid, remark="自定义备注名")
    assert updated["remark"] == "自定义备注名"
    assert updated["label"] == "自定义备注名"
    vault_mid = pm.load_vault("qoder_cn")
    assert vault_mid[aid]["default_label"] == orig_default

    # 清空备注 -> label 必须精确还原为原始 default_label
    restored = pm.set_account_meta("qoder_cn", aid, remark="")
    assert restored["remark"] == ""
    assert restored["label"] == orig_default

    # 兼容老数据（保险库中缺少 default_label 字段）清空备注时仍可安全推导出默认展示名
    vault_legacy = pm.load_vault("qoder_cn")
    vault_legacy[aid].pop("default_label", None)
    vault_legacy[aid]["remark"] = "旧版历史备注"
    vault_legacy[aid]["label"] = "旧版历史备注"
    pm.save_vault("qoder_cn", vault_legacy)
    restored_legacy = pm.set_account_meta("qoder_cn", aid, remark="")
    assert restored_legacy["remark"] == ""
    assert restored_legacy["label"] and restored_legacy["label"] != "旧版历史备注"


# ---------------- 3. 8000+ 行刷屏日志不截断丢账号 ----------------


def test_runner_over_8000_lines_log_no_truncation_loss(tmp_path):
    """验证子进程刷屏超过 8000 行时，实时缓冲保持上限不爆内存，但终局解析与入库绝不丢失首尾账号。"""
    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)

    # 伪造引擎：先打印账号 1 成功回执，再连续刷屏 8600 行普通日志，最后打印账号 2 成功回执
    spam_lines = MAX_LIVE_LINES + 600
    fake_engine = f"""# -*- coding: utf-8 -*-
\"\"\"WorkBuddy Daily - 全能签到脚本 v3.61\"\"\"
print('[08:00:01][账号1] ╭─ 👤 账号1  13*******11', flush=True)
print('[08:00:02][账号1] 💰 积分: 剩余积分合计1111', flush=True)
print('[08:00:03][账号1] 🏁 13*******11: 桌面成长任务完成10/10 等级2 剩余: 无', flush=True)
for i in range({spam_lines}):
    print(f'[08:01:00][心跳] 过程调试输出行 #{{i}}', flush=True)
print('[08:02:01][账号2] ╭─ 👤 账号2  13*******22', flush=True)
print('[08:02:02][账号2] 💰 积分: 剩余积分合计2222', flush=True)
print('[08:02:03][账号2] 🏁 13*******22: 桌面成长任务完成10/10 等级3 剩余: 无', flush=True)
"""
    (engine_dir / "workbuddy_daily.py").write_text(fake_engine, encoding="utf-8")

    store = PanelStore(str(data_dir))
    store.upsert_account(
        "13800000011",
        _make_fake_jwt(user="13800000011", tag="a1", typ="Bearer"),
        _make_fake_jwt(user="13800000011", tag="r1", typ="Offline"),
    )
    store.upsert_account(
        "13800000022",
        _make_fake_jwt(user="13800000022", tag="a2", typ="Bearer"),
        _make_fake_jwt(user="13800000022", tag="r2", typ="Offline"),
    )

    runner = RunManager(store, str(engine_dir))
    try:
        ok, payload, code = runner.start_run(trigger_type="manual", mode="full")
        assert ok is True and code == 202
        rid = payload["run_id"]
        deadline = time.monotonic() + 20.0
        while runner.is_run_active(rid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not runner.is_run_active(rid)

        # 确认内存中实时日志环形缓冲曾发生截断（不超过 MAX_LIVE_LINES），防止前端与内存膨胀
        assert len(runner._live_lines) <= MAX_LIVE_LINES
        assert runner._live_base_offset > 0

        # 关键断言：终局解析读取完整临时日志文件，2 个账号均必须成功且积分精准写回！
        detail = store.get_run_detail(rid)
        assert detail["status"] == "success"
        assert detail["ok_accounts"] == 2 and detail["fail_accounts"] == 0
        assert "剩余积分合计1111" in detail["log_text"]
        assert "剩余积分合计2222" in detail["log_text"]
        vault = store.load_vault()
        assert vault["13800000011"]["last_summary"]["credits_num"] == 1111
        assert vault["13800000022"]["last_summary"]["credits_num"] == 2222
        # 确认临时完整日志文件在 finally 中清理干净
        assert not list(Path(data_dir).rglob(".run_full_log_*"))
    finally:
        runner.shutdown(timeout=5.0)


# ---------------- 4. 慢速通知不卡 409 单实例锁并异步 append_run_log ----------------


def test_slow_notification_does_not_block_409_lock_and_appends_log(tmp_path):
    """验证通知推送彻底解耦出运行锁：0.8 秒慢通知期间不阻塞下一次启动（非 409），且完成后回执异步追加落库。"""
    tg_srv, tg_base, tg_state = _start_delayed_tg_stub(delay_sec=0.8)
    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    (engine_dir / "workbuddy_daily.py").write_text(
        '"""全能签到脚本 v3.61"""\n'
        "print('[08:00:01][账号1] ╭─ 👤 账号1  13*******66', flush=True)\n"
        "print('[08:00:02][账号1] 💰 积分: 剩余积分合计666', flush=True)\n"
        "print('[08:00:03][账号1] 🏁 13*******66: 桌面成长任务完成10/10 等级2 剩余: 无', flush=True)\n",
        encoding="utf-8",
    )

    store = PanelStore(str(data_dir))
    store.upsert_account(
        "13800000066",
        _make_fake_jwt(user="13800000066", tag="slow1", typ="Bearer"),
        _make_fake_jwt(user="13800000066", tag="slow2", typ="Offline"),
    )
    store.update_notify_config(
        {
            "policy": "always",
            "telegram_bot_token": "123456789:AAH_FAKE_SLOW_NOTIFY_TEST_TOKEN_99",
            "telegram_chat_id": "100200300",
            "telegram_api_base": tg_base,
        }
    )
    runner = RunManager(store, str(engine_dir))
    try:
        t_start = time.monotonic()
        ok1, p1, c1 = runner.start_run(trigger_type="manual", mode="full")
        assert ok1 is True and c1 == 202
        rid1 = p1["run_id"]
        deadline = time.monotonic() + 10.0
        while runner.is_run_active(rid1) and time.monotonic() < deadline:
            time.sleep(0.02)
        assert not runner.is_run_active(rid1)

        # 关键：此时慢通知（0.8 秒）仍在后台线程飞行中，立刻发起第二次任务绝不能返回 409！
        assert len(tg_state["requests"]) == 0, "通知应仍在后台异步执行中"
        ok2, p2, c2 = runner.start_run(trigger_type="manual", mode="query")
        elapsed_to_second_run = time.monotonic() - t_start
        assert ok2 is True and c2 == 202, f"慢速通知阻塞了单实例锁：{p2}"
        assert elapsed_to_second_run < 1.5

        rid2 = p2["run_id"]
        deadline2 = time.monotonic() + 10.0
        while runner.is_run_active(rid2) and time.monotonic() < deadline2:
            time.sleep(0.02)
        # 等待全部异步通知线程落库完成
        runner.wait_pending_notifications(timeout=5.0)
        assert len(tg_state["requests"]) == 1
        d1_after = store.get_run_detail(rid1)
        assert "[面板通知] Telegram 机器人推送已送达" in d1_after["log_text"]
    finally:
        runner.shutdown(timeout=5.0)
        tg_srv.shutdown()
        tg_srv.server_close()


# ---------------- 5. /api/auth/password 五次防爆破限流 ----------------


def test_api_auth_password_rate_limit_five_failures(tmp_path):
    """验证 /api/auth/password 接入 5 次/5 分钟独立命名空间防爆破限流，第 6 次连正确旧密码也拦截 429。"""
    server, base, _app, _store = _start_panel_http(tmp_path, password="InitPass_2026!")
    try:
        sess, hdr = _login_client(base, password="InitPass_2026!")

        # 连续 5 次输错原密码
        for attempt in range(1, 6):
            r = sess.post(
                f"{base}/api/auth/password",
                headers=hdr,
                json={"old_password": f"WrongOld_{attempt}!", "new_password": "NextPass_2026!"},
                timeout=10,
            )
            assert r.status_code == 400, f"第 {attempt} 次应返 400，实际 {r.status_code}: {r.text}"
            if attempt == 5:
                assert "锁定" in r.json().get("message", "")

        # 第 6 次即便提供正确的原密码，也必须触发 429 拦截
        r6 = sess.post(
            f"{base}/api/auth/password",
            headers=hdr,
            json={"old_password": "InitPass_2026!", "new_password": "NextPass_2026!"},
            timeout=10,
        )
        assert r6.status_code == 429, f"第 6 次应返 429 限流，实际 {r6.status_code}: {r6.text}"

        # 独立命名空间验证：同一来源地址的登录窗口未受改密限流污染，仍可正常登录
        r_login = requests.post(
            f"{base}/api/auth/login",
            headers=hdr,
            json={"password": "InitPass_2026!"},
            timeout=10,
        )
        assert r_login.status_code == 200
    finally:
        server.shutdown()
        server.server_close()


# ---------------- 6. _client_ip 右侧防伪造 X-Forwarded-For ----------------


def test_client_ip_right_to_left_xff_spoof_protection(tmp_path):
    """验证可信反代下 _client_ip 从右向左跳过可信代理防客户端左插伪造，并忽略非可信对端转发头。"""
    server, base, app, _store = _start_panel_http(
        tmp_path,
        password="ProxyPass_2026!",
        trusted_proxies=["127.0.0.1", "10.0.0.1"],
    )
    try:
        hdr = {"X-Requested-With": "fetch"}
        # 1) 客户端在左侧伪造 1.2.3.4，真实客户端为 203.0.113.9，经可信反代 10.0.0.1 转发
        #    必须识别出 203.0.113.9（而非左侧伪造的 1.2.3.4），连续输错 5 次后仅锁 203.0.113.9
        for i in range(5):
            r = requests.post(
                f"{base}/api/auth/login",
                headers={**hdr, "X-Forwarded-For": f"1.2.3.{i + 1}, 203.0.113.9, 10.0.0.1"},
                json={"password": "BadPassword_999"},
                timeout=10,
            )
            assert r.status_code == 401
        # 第 6 次即便客户端再次更换左侧伪造 IP，由于真实最右侧非可信客户端仍是 203.0.113.9，必须返回 429！
        r_blocked = requests.post(
            f"{base}/api/auth/login",
            headers={**hdr, "X-Forwarded-For": "9.9.9.9, 203.0.113.9, 10.0.0.1"},
            json={"password": "ProxyPass_2026!"},
            timeout=10,
        )
        assert r_blocked.status_code == 429, f"左侧伪造 XFF 竟绕过了限流：{r_blocked.status_code} {r_blocked.text}"

        # 2) 优先采信合法 X-Real-IP（198.51.100.7 未被锁，可成功登录）
        r_real = requests.post(
            f"{base}/api/auth/login",
            headers={**hdr, "X-Real-IP": "198.51.100.7", "X-Forwarded-For": "203.0.113.9"},
            json={"password": "ProxyPass_2026!"},
            timeout=10,
        )
        assert r_real.status_code == 200

        # 3) 当对端不在可信反代集合中时，必须忽略客户端伪造的 X-Real-IP / X-Forwarded-For
        app.trusted_proxies = set()
        for i in range(5):
            r = requests.post(
                f"{base}/api/auth/login",
                headers={**hdr, "X-Real-IP": f"198.51.100.{20 + i}", "X-Forwarded-For": f"198.51.100.{50 + i}"},
                json={"password": "BadPassword_888"},
                timeout=10,
            )
            assert r.status_code == 401
        r_peer_locked = requests.post(
            f"{base}/api/auth/login",
            headers={**hdr, "X-Real-IP": "198.51.100.250"},
            json={"password": "ProxyPass_2026!"},
            timeout=10,
        )
        assert r_peer_locked.status_code == 429
    finally:
        server.shutdown()
        server.server_close()


# ---------------- 7. 语义化预发布版本号比较 ----------------


def test_version_checker_semver_prerelease_comparison():
    """验证 compare_versions 精确支持正式版高于同主版本预发布版及多级预发布顺序。"""
    assert compare_versions("2.2.0", "2.2.0-rc1") == 1
    assert compare_versions("2.2.0-rc1", "2.2.0") == -1
    assert compare_versions("2.2.0-rc1", "2.2.0-beta1") == 1
    assert compare_versions("2.2.0-beta1", "2.2.0-alpha1") == 1
    assert compare_versions("2.2.0-rc10", "2.2.0-rc2") == 1
    assert compare_versions("v2.2.0+20261231", "2.2.0") == 0
    assert compare_versions("2.3.0-alpha1", "2.2.9") == 1


# ---------------- 8. self_upgrade 显式透传 --dir 与 WB_UPGRADE_INSTALL_DIR ----------------


def test_self_upgrade_passes_dir_and_install_dir_env(tmp_path):
    """验证 PanelSelfUpgradeManager 透传自定义安装目录 --dir 与 WB_UPGRADE_INSTALL_DIR 及防跨会话覆写。"""
    assert '--dir "$WB_UPGRADE_INSTALL_DIR"' in _WRAPPER_SHELL
    assert "WB_UPGRADE_ID" in _WRAPPER_SHELL

    custom_root = tmp_path / "custom-panel-dir"
    app_root = custom_root / "app"
    data_dir = custom_root / "data"
    app_root.mkdir(parents=True)
    data_dir.mkdir(parents=True)
    (custom_root / "install.conf").write_text("INSTALL_DIR=custom\n", encoding="utf-8")
    fake_installer = custom_root / "install.sh"
    fake_installer.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")

    mgr = PanelSelfUpgradeManager(app_root=app_root, data_dir=data_dir)
    cap_non_linux = mgr.probe_capability()
    assert "--dir " in cap_non_linux["command"]
    assert str(custom_root) in cap_non_linux["command"]

    # 模拟满足全部条件的 Linux systemd 管理员环境，核验 start_upgrade 透传给 systemd-run 的参数
    captured_cmd = []

    def _fake_subproc_run(cmd, **kwargs):
        captured_cmd.extend(cmd)
        return MagicMock(returncode=0, stdout="", stderr="")

    with patch.object(sys, "platform", "linux"), \
         patch.object(os, "geteuid", create=True, return_value=0), \
         patch.object(os, "access", return_value=True), \
         patch.object(Path, "is_dir", return_value=True), \
         patch.object(shutil, "which", return_value="/usr/bin/systemd-run"), \
         patch("panel.self_upgrade.subprocess.run", side_effect=_fake_subproc_run):
        ok, payload, status = mgr.start_upgrade(runner=None, local_info={"version": "2.2.0"}, remote_info={"version": "2.3.0"})

    assert ok is True and status == 202, payload
    assert f"--setenv=WB_UPGRADE_INSTALL_DIR={str(custom_root.resolve())}" in captured_cmd
    assert any(arg.startswith("--setenv=WB_UPGRADE_ID=upg-") for arg in captured_cmd)

    # 默认安装目录 /opt/workbuddy-checkin-panel 下的建议命令不拼接多余 --dir
    default_mgr = PanelSelfUpgradeManager(
        app_root=Path(DEFAULT_INSTALL_DIR) / "app",
        data_dir=tmp_path / "def_data",
    )
    with patch.object(PanelSelfUpgradeManager, "probe_capability", wraps=default_mgr.probe_capability):
        def_cap = default_mgr.probe_capability()
    if str(Path(DEFAULT_INSTALL_DIR).resolve()).rstrip("/\\") == DEFAULT_INSTALL_DIR:
        assert def_cap["command"] == "sudo wbcheckin --upgrade --yes"


# ---------------- 9. 静态资源白名单（404 拒非白名单，200 放行拆分 app-*.js） ----------------


def test_static_resource_whitelist_and_split_js_serving(tmp_path):
    """验证静态资源白名单托管：拆分后的 app-*.js 返回 200，非白名单或缺失带后缀文件返回 404 不错返首页。"""
    server, base, _app, _store = _start_panel_http(tmp_path)
    try:
        sess = requests.Session()
        sess.trust_env = False

        # 放行全部前端拆分模块与主样式表
        for js_path in ("/app-config.js", "/app-utils.js", "/app-renderers.js", "/app.js"):
            r = sess.get(f"{base}{js_path}", timeout=10)
            assert r.status_code == 200, f"{js_path} 应返回 200，实际 {r.status_code}"
            assert "javascript" in r.headers.get("Content-Type", "").lower()
            assert "utf-8" in r.headers.get("Content-Type", "").lower()

        r_css = sess.get(f"{base}/style.css", timeout=10)
        assert r_css.status_code == 200
        assert "text/css" in r_css.headers.get("Content-Type", "").lower()

        # 带后缀的不存在文件与非白名单后缀必须直接 404，绝不可兜底返回 index.html
        for bad_path in ("/nonexistent.js", "/missing.css", "/server.py", "/secret.json", "/note.txt"):
            r_bad = sess.get(f"{base}{bad_path}", timeout=10)
            assert r_bad.status_code == 404, f"{bad_path} 应返回 404，实际 {r_bad.status_code}"
            assert "<html" not in r_bad.text.lower()

        # 无扩展名的单页应用路由兜底返回首页 HTML
        r_spa = sess.get(f"{base}/accounts", timeout=10)
        assert r_spa.status_code == 200
        assert "text/html" in r_spa.headers.get("Content-Type", "").lower()
        assert "/app-config.js" in r_spa.text

        # 反斜杠编码穿越拦截 400
        r_trav = sess.get(f"{base}/%5cserver.py", timeout=10)
        assert r_trav.status_code == 400
    finally:
        server.shutdown()
        server.server_close()


# ---------------- 10. platform_auth / network_probe 默认证书校验与中文 SSLError 提示 ----------------


def test_platform_auth_and_network_probe_tls_verify_and_cn_ssl_error():
    """验证 platform_auth 与 network_probe 零 verify=False、SSLError 输出清晰简体中文且代理凭据脱敏完备。"""
    for rel in ("panel/platform_auth.py", "panel/network_probe.py"):
        src = (ROOT_DIR / rel).read_text(encoding="utf-8")
        assert "verify=False" not in src, f"{rel} 仍存在 verify=False"
        assert "urllib3.disable_warnings" not in src, f"{rel} 仍存在无条件屏蔽证书告警"

    # 小浣熊中文证书错误提示
    ssl_exc = requests.exceptions.SSLError("certificate verify failed")
    msg_rc = _format_raccoon_net_error(ssl_exc, has_proxy=True)
    assert "证书校验失败" in msg_rc

    # Qoder 轮询与续期接口触发 SSLError 时返回中文证书提示，且不传 verify=False
    with patch("panel.platform_auth.requests.Session") as mock_cls:
        sess = MagicMock()
        mock_cls.return_value = sess
        sess.__enter__.return_value = sess
        sess.get.side_effect = ssl_exc
        sess.post.side_effect = ssl_exc

        r_poll = poll_qoder_device_login("https://openapi.qoder.com.cn/poll/fake")
        assert r_poll["ok"] is False and "证书校验失败" in r_poll["message"]
        assert sess.get.call_args.kwargs.get("verify", True) is True

        r_ref = refresh_qoder_credential("qoder_cn", "dt-FAKE", "drt-FAKE")
        assert r_ref["ok"] is False and "证书校验失败" in r_ref["message"]
        assert sess.post.call_args.kwargs.get("verify", True) is True

    # network_probe 中文 SSLError 提示与 socks4/socks5h/含 @ 密码脱敏
    msg_np_ssl = _redact_proxy_error(ssl_exc)
    assert "证书校验失败" in msg_np_ssl

    raw_socks_err = RuntimeError("connect failed via socks5h://user_a:p@ssword_99@127.0.0.1:10808")
    redacted_socks = _redact_proxy_error(raw_socks_err)
    assert "p@ssword_99" not in redacted_socks
    assert "socks5h://***@" in redacted_socks

    raw_socks4_err = RuntimeError("connect failed via socks4://usr:sec_pw@127.0.0.1:1080")
    redacted_s4 = _redact_proxy_error(raw_socks4_err)
    assert "sec_pw" not in redacted_s4
    assert "socks4://***@" in redacted_s4


# ---------------- 11. storage / platforms 模块化再导出零循环导入 ----------------


def test_storage_and_platforms_modular_reexports_zero_circular_import():
    """在独立干净子进程中按多种顺序交叉导入拆分模块，确认零循环导入且再导出符号完整。"""
    orders = [
        "import panel.credential_formats as cf; import panel.storage as st; assert st.parse_credential_payload is cf.parse_credential_payload",
        "import panel.storage as st; import panel.credential_formats as cf; assert st.validate_intl_credential_pair is cf.validate_intl_credential_pair",
        "import panel.platform_parsers as pp; import panel.platforms as pl; assert pl.parse_platform_run_output is pp.parse_platform_run_output and pl.RACCOON_OFFICIAL_HOME_URL == pp.RACCOON_OFFICIAL_HOME_URL",
        "import panel.platforms as pl; import panel.platform_parsers as pp; assert pl._parse_qoder_log is pp._parse_qoder_log and pl._parse_raccoon_log is pp._parse_raccoon_log",
    ]
    for code in orders:
        proc = subprocess.run(
            [sys.executable, "-c", code],
            cwd=str(ROOT_DIR),
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"模块导入失败（{code}）：{proc.stderr}"


# ---------------- 12. 前端静态资源关键样式、脚本顺序与 DOM 完整性断言 ----------------


def test_frontend_static_assets_styles_dom_and_module_integrity():
    """核验前端拆分后的 4 个模块、index.html 与 style.css 的编码、行尾、DOM 引用、排序项与移动端可见性。"""
    static_dir = ROOT_DIR / "panel" / "static"
    html_path = static_dir / "index.html"
    css_path = static_dir / "style.css"
    js_names = ["app-config.js", "app-utils.js", "app-renderers.js", "app.js"]

    # 1) 全部前端静态文件存在且均为纯 UTF-8（无 BOM）+ 纯 LF（CR=0）
    for fname in ["index.html", "style.css", *js_names]:
        fpath = static_dir / fname
        assert fpath.is_file(), f"缺少前端静态文件：{fname}"
        raw = fpath.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"{fname} 含 UTF-8 BOM"
        assert b"\r" not in raw, f"{fname} 含非法 CRLF 行尾"
        raw.decode("utf-8")

    html = html_path.read_text(encoding="utf-8")
    css = css_path.read_text(encoding="utf-8")
    js_texts = {name: (static_dir / name).read_text(encoding="utf-8") for name in js_names}

    # 2) 脚本在 index.html 中严格按依赖顺序加载
    positions = [html.find(f'<script src="/{name}"></script>') for name in js_names]
    assert all(p >= 0 for p in positions), f"index.html 缺少拆分脚本引用：{positions}"
    assert positions == sorted(positions), f"index.html 脚本加载顺序错误：{positions}"

    # 3) 排序下拉框包含全部 6 个排序选项
    sort_block_m = re.search(r'<select[^>]+id="account-sort-select"[\s\S]*?</select>', html)
    assert sort_block_m is not None, "缺少 #account-sort-select"
    sort_block = sort_block_m.group(0)
    for opt_val in ("priority", "credit_expiry_asc", "credits_desc", "credits_asc", "expiry_asc", "name"):
        assert f'value="{opt_val}"' in sort_block, f"排序下拉框缺少选项：{opt_val}"

    # 4) 所有前端 JS 中静态 $("id") 引用在 index.html 均存在对应 id（零悬空引用）
    html_ids = set(re.findall(r'\bid="([A-Za-z0-9_-]+)"', html))
    dangling = []
    for name, content in js_texts.items():
        for m in re.finditer(r'(?<![\w$])\$\(\s*["\']([A-Za-z0-9_-]+)["\']\s*\)', content):
            ref_id = m.group(1)
            if ref_id not in html_ids:
                dangling.append((name, ref_id))
    assert not dangling, f"存在悬空 DOM 引用：{dangling[:10]}"

    # 5) 样式表补齐网络指标卡、导入格式/预警标签、警告吐司与过渡令牌，且移动端不隐藏版本入口
    for required_css_token in (
        "--dur-fast",
        "--ease-out",
        ".kpi-card",
        ".kpi-head",
        ".kpi-label",
        ".kpi-icon",
        ".kpi-value",
        ".kpi-sub",
        ".tag-accent",
        ".tag-warn",
        ".toast.warn",
    ):
        assert required_css_token in css, f"style.css 缺少关键样式定义：{required_css_token}"
    assert not re.search(r"\.ver-card-foot\s*\{\s*display\s*:\s*none", css), "移动端不应隐藏 .ver-card-foot"
    assert not re.search(r"\.version-status-card\s*\{\s*display\s*:\s*none", css), "移动端不应隐藏 .version-status-card"

    # 6) 核心前端逻辑防回归标记核验（配置抽屉置脏防覆盖、凭据类型标签与部分预警、多平台排序）
    all_js = "\n".join(js_texts.values())
    for sym in (
        "platformOptionsDirty",
        "shouldPauseBackgroundOverviewPoll",
        "cred_type_label",
        "is-partial-warn",
        "sortAccounts",
    ):
        assert sym in all_js, f"前端脚本缺少关键逻辑标识：{sym}"

    # 7) 若本机安装了 Node.js，顺带对 4 个前端模块逐一执行 node --check 语法校验
    node_bin = shutil.which("node")
    if node_bin:
        for name in js_names:
            proc = subprocess.run([node_bin, "--check", str(static_dir / name)], capture_output=True, text=True, timeout=15)
            assert proc.returncode == 0, f"{name} 语法校验失败：{proc.stderr}"
