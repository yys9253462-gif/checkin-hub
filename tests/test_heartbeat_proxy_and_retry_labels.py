# -*- coding: utf-8 -*-
"""国内代理沙箱域名、实时存活心跳、活动提速开关与补签范围标签回归测试。"""

import base64
import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from panel import cn_bootstrap
from panel.runner import RunManager
from panel.server import PanelApp, create_server
from panel.storage import PanelStore


def _make_fake_cn_jwt(typ: str = "Bearer", user: str = "13900000001", tag: str = "init") -> str:
    """构造测试用国内版假令牌（明显假值占位，不含任何真实凭据）。"""
    now_ts = int(time.time())
    hdr = {"alg": "RS256", "typ": "JWT"}
    body = {
        "typ": typ,
        "iss": "https://www.codebuddy.cn/auth/realms/copilot",
        "sub": f"fake-sub-{user}",
        "preferred_username": user,
        "iat": now_ts,
        "exp": now_ts + 25 * 86400,
        "jti": f"FAKE-JTI-{tag}-TEST-ONLY",
    }

    def _b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64(hdr)}.{_b64(body)}.FAKE_SIG_{tag}_TEST_ONLY"


def _seed_cn_account(store: PanelStore, phone: str, remark: str, checkin_status: str = "error") -> None:
    """写入测试用国内账号并指定今日签到状态。"""
    at = _make_fake_cn_jwt("Bearer", phone, f"at_{phone}")
    rt = _make_fake_cn_jwt("Offline", phone, f"rt_{phone}")
    store.upsert_account(phone=phone, access_token=at, refresh_token=rt, remark=remark)
    if checkin_status:
        today = time.strftime("%Y-%m-%d")
        with store._lock:
            vault = store.load_vault()
            vault[phone]["last_checkin_status"] = checkin_status
            vault[phone]["last_checkin_date"] = today
            vault[phone]["last_checkin_reason"] = "" if checkin_status == "ok" else "模拟未完成"
            store.save_vault(vault)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_cn_bootstrap_proxy_allowlist_covers_agentos_worker_and_blocks_third_party(monkeypatch):
    """验证国内版代理注入器放行活动沙箱域名 workbuddy.agentos-worker.net，且不劫持本机与第三方通知。"""
    assert "workbuddy.agentos-worker.net" in cn_bootstrap.CN_PROXY_ALLOWED_SUFFIXES

    captured = []

    def _fake_request(self, method, url, *args, **kwargs):
        captured.append((url, kwargs.get("proxies")))
        return None

    monkeypatch.setattr(requests.Session, "request", _fake_request)
    proxy_url = "http://fake-user:FAKE-PASS-TEST-ONLY@127.0.0.1:18443"
    cn_bootstrap._install_cn_proxy_hook(proxy_url)

    sess = requests.Session()
    sess.trust_env = False

    should_proxy = [
        "https://box-abc123.workbuddy.agentos-worker.net/acp/bootstrap?includeUserEcho=true",
        "https://workbuddy.agentos-worker.net/health",
        "https://www.workbuddy.cn/api/v1/test",
        "https://www.codebuddy.cn/portal/activity/tasks",
        "https://copilot.tencent.com/v2/as/conversations/",
    ]
    should_bypass = [
        "http://127.0.0.1:8765/api/health",
        "https://qyapi.weixin.qq.com/cgi-bin/webhook/send",
        "https://api.telegram.org/botFAKE/sendMessage",
        "https://evil-workbuddy.agentos-worker.net/steal",
    ]

    for url in should_proxy:
        sess.request("GET", url)
    for url in should_bypass:
        sess.request("GET", url)

    by_url = dict(captured)
    for url in should_proxy:
        assert by_url[url] == {"http": proxy_url, "https": proxy_url}, f"官方域名未走国内代理：{url}"
    for url in should_bypass:
        assert by_url[url] is None, f"非官方域名被错误劫持走代理：{url}"


def test_task_options_campaign_speed_switches_persist_and_inject_env(tmp_path):
    """验证跳过活动云端对话与跳过小程序活动两项开关的持久化、环境变量注入及黑名单去重。"""
    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    (engine_dir / "workbuddy_daily.py").write_text("print('ok')\n", encoding="utf-8")

    store = PanelStore(data_dir)
    runner = RunManager(store, engine_dir)

    pub_default = store.get_public_config()["task_options"]
    assert pub_default["skip_campaign_app"] is False
    assert pub_default["skip_campaign"] is False

    _, env_off, _, _ = runner._build_subprocess_cmd_and_env("full")
    assert "WORKBUDDY_SKIP_CAMPAIGN_APP" not in env_off
    assert "WORKBUDDY_SKIP_TASKS" not in env_off

    saved = store.update_task_options(
        {
            "skip_tasks": "lottery, redeem",
            "skip_campaign_app": True,
            "skip_campaign": True,
            "mp_gap": 45,
            "action_gap": 1.5,
            "makeup_max_per_run": 0,
            "run_timeout_minutes": 45,
            "keep_runs": 120,
        }
    )
    assert saved["skip_campaign_app"] is True
    assert saved["skip_campaign"] is True

    _, env_on, _, _ = runner._build_subprocess_cmd_and_env("full")
    assert env_on.get("WORKBUDDY_SKIP_CAMPAIGN_APP") == "1"
    assert env_on.get("WORKBUDDY_SKIP_TASKS") == "lottery,redeem,campaign"

    # 若用户手动已填大小写混合的 Campaign，开启开关后绝不重复追加
    store.update_task_options(
        {
            "skip_tasks": "lottery, Campaign, redeem",
            "skip_campaign_app": False,
            "skip_campaign": True,
            "mp_gap": 45,
            "action_gap": 1.5,
            "makeup_max_per_run": 0,
            "run_timeout_minutes": 45,
            "keep_runs": 120,
        }
    )
    _, env_dedup, _, _ = runner._build_subprocess_cmd_and_env("full")
    assert "WORKBUDDY_SKIP_CAMPAIGN_APP" not in env_dedup
    assert env_dedup.get("WORKBUDDY_SKIP_TASKS") == "lottery,Campaign,redeem"


def test_live_heartbeat_snapshot_and_immediate_runlog_disk_flush(tmp_path):
    """验证运行中子进程的真实存活心跳、静默计时刷新，以及临时完整日志文件逐行即时刷盘。"""
    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)

    # 模拟上游引擎：输出不到 200 字节（远低于 8KB 默认缓冲）后静默等待标记文件放行
    gate_file = tmp_path / "release_gate.txt"
    dummy_engine = (
        "import pathlib, time\n"
        "print('[16:11:15][账号1] 🎪 星巴克协作（campaign_starbucks_2026）', flush=True)\n"
        f"gate = pathlib.Path({str(gate_file)!r})\n"
        "deadline = time.time() + 15\n"
        "while not gate.exists() and time.time() < deadline:\n"
        "    time.sleep(0.05)\n"
        "print('[16:11:20][账号1] ✅签到: 今天已签到', flush=True)\n"
    )
    (engine_dir / "workbuddy_daily.py").write_text(dummy_engine, encoding="utf-8")

    store = PanelStore(data_dir)
    _seed_cn_account(store, "13900000011", "测试号一", checkin_status="error")
    runner = RunManager(store, engine_dir)

    ok, info, status_code = runner.start_run(trigger_type="manual", mode="full", edition="cn")
    assert ok and status_code == 202
    rid = int(info["run_id"])

    try:
        # 等待子进程吐出首行并处于静默等待态
        deadline = time.time() + 8.0
        seen_campaign_line = False
        while time.time() < deadline:
            sl = runner.get_live_slice(rid, 0)
            if any("campaign_starbucks_2026" in ln for ln in sl.get("lines") or []):
                seen_campaign_line = True
                break
            time.sleep(0.05)
        assert seen_campaign_line, "未捕获到测试子进程的实时输出行"

        # 1) 验证进程存活心跳与静默秒数统计
        sl_live = runner.get_live_slice(rid, 0)
        assert sl_live["running"] is True
        hb = sl_live.get("heartbeat") or {}
        assert hb.get("process_alive") is True
        assert isinstance(hb.get("elapsed_sec"), int) and hb["elapsed_sec"] >= 0
        assert isinstance(hb.get("idle_sec"), int) and hb["idle_sec"] >= 0
        assert hb.get("last_output_at")

        # 模拟已经静默 25 秒，确认 get_active_state 与 get_live_slice 如实报告 idle_sec >= 25
        with runner._state_lock:
            runner._active_runs[rid]["last_output_mono"] = time.monotonic() - 25.0
        active_st = runner.get_active_state()
        assert active_st["idle_sec"] >= 24
        assert active_st["process_alive"] is True
        sl_idle = runner.get_live_slice(rid, 0)
        assert sl_idle["heartbeat"]["idle_sec"] >= 24

        # 模拟新日志到达，idle_sec 应立即清零
        with runner._state_lock:
            runner._append_live_line_locked("心跳复归测试行", run_id=rid)
        sl_reset = runner.get_live_slice(rid, 0)
        assert sl_reset["heartbeat"]["idle_sec"] <= 2

        # 2) 验证不到 8KB 输出时，磁盘临时完整日志文件已经即时刷盘非空
        runlog_files = list(data_dir.glob(f".runlog-{rid}-*.log"))
        assert len(runlog_files) == 1
        disk_content = runlog_files[0].read_text(encoding="utf-8")
        assert "campaign_starbucks_2026" in disk_content
        assert runlog_files[0].stat().st_size > 0
    finally:
        gate_file.write_text("go", encoding="utf-8")
        deadline = time.time() + 10.0
        while runner.is_run_active(rid) and time.time() < deadline:
            time.sleep(0.05)
        runner.shutdown(timeout=3.0)


def test_only_unsuccessful_run_preserves_retry_label_and_legacy_auto_retry(tmp_path):
    """验证仅补签未成功任务在运行中与结束后都准确显示「补签国内号（2 个）」，且兼容历史 auto_retry 记录。"""
    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)

    gate_file = tmp_path / "retry_gate.txt"
    dummy_engine = (
        "import pathlib, time\n"
        "print('👥 账号数: 2', flush=True)\n"
        f"gate = pathlib.Path({str(gate_file)!r})\n"
        "deadline = time.time() + 15\n"
        "while not gate.exists() and time.time() < deadline:\n"
        "    time.sleep(0.05)\n"
        "print('[16:20:01][账号1] ✅签到: 今天已签到', flush=True)\n"
        "print('[16:20:02][账号2] ✅签到: 今天已签到', flush=True)\n"
    )
    (engine_dir / "workbuddy_daily.py").write_text(dummy_engine, encoding="utf-8")

    store = PanelStore(data_dir)
    _seed_cn_account(store, "13900000021", "已签号", checkin_status="ok")
    _seed_cn_account(store, "13900000022", "失败号A", checkin_status="error")
    _seed_cn_account(store, "13900000023", "中止号B", checkin_status="cancelled")
    runner = RunManager(store, engine_dir)

    ok, info, code = runner.start_run(
        trigger_type="manual",
        mode="full",
        edition="cn",
        only_unsuccessful=True,
    )
    assert ok and code == 202
    assert info["total_accounts"] == 2
    rid = int(info["run_id"])

    try:
        # 运行中查询数据库列表与详情，绝不能显示「全部启用账号」
        runs_during = store.list_runs(limit=5, edition="cn")
        rec_during = next(r for r in runs_during if r["id"] == rid)
        assert rec_during["target_masked"] == "补签国内号（2 个）"
        assert rec_during["only_unsuccessful"] is True

        detail_during = store.get_run_detail(rid)
        assert detail_during["target_masked"] == "补签国内号（2 个）"
    finally:
        gate_file.write_text("go", encoding="utf-8")
        deadline = time.time() + 10.0
        while runner.is_run_active(rid) and time.time() < deadline:
            time.sleep(0.05)
        runner.shutdown(timeout=3.0)

    # 结束后查询数据库列表与详情，仍必须保留「补签国内号（2 个）」
    runs_after = store.list_runs(limit=5, edition="cn")
    rec_after = next(r for r in runs_after if r["id"] == rid)
    assert rec_after["target_masked"] == "补签国内号（2 个）"
    assert rec_after["only_unsuccessful"] is True

    detail_after = store.get_run_detail(rid)
    assert detail_after["target_masked"] == "补签国内号（2 个）"

    # 兼容旧库里未写入 target_label 的历史 auto_retry 记录
    legacy_rid = store.create_run(
        trigger_type="auto_retry",
        mode="full",
        target_account="",
        total_accounts=2,
        edition="cn",
    )
    store.finish_run(
        run_id=legacy_rid,
        status="cancelled",
        duration_sec=77.41,
        exit_code=-15,
        ok_accounts=0,
        fail_accounts=2,
        summary_dict={"edition": "cn", "mode": "full", "status": "cancelled", "accounts": []},
        log_text="legacy",
    )
    legacy_detail = store.get_run_detail(legacy_rid)
    assert legacy_detail["target_masked"] == "补签国内号（2 个）"
    assert legacy_detail["only_unsuccessful"] is True


def test_frontend_mask_privacy_target_preserves_retry_group_labels_and_hides_personal_remarks():
    """直接用 Node 加载前端真实 app-utils.js，验证隐私模式放行群体补签标签且仍隐藏个人账号/备注。"""
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("环境未安装 node，跳过前端 JS 脱敏函数单测")

    app_utils_path = ROOT_DIR / "panel" / "static" / "app-utils.js"
    js_probe = f"""
const fs = require("fs");
const vm = require("vm");
const code = fs.readFileSync({str(app_utils_path)!r}, "utf-8");
const sandbox = {{
  window: {{
    CheckinHub: {{
      config: {{
        PAGE_META: {{}},
        TAB_ORDER: [],
        MAX_SCHEDULES: 20,
        ALL_PLATFORM_IDS: ["cn", "intl"],
        GENERIC_PLATFORM_IDS: [],
        PLATFORM_UI_META: {{}},
        EDITION_LABEL: {{}},
        MODE_LABEL: {{}},
        EDITION_MODE_OPTIONS: {{}},
        TRIGGER_LABEL: {{}},
        STATUS_META: {{}},
        HEALTH_BADGE: {{}},
        WEEKDAY_CN: [],
        UI_ICONS: {{}},
        NOTIFY_CHANNEL_DEFS: [],
        RECOMMENDED_SCHEDULES: [],
        TASK_ALIAS_DEFS: [],
        EXPORT_FORMAT_DEFS: [],
        INTL_EXPORT_FORMAT_DEFS: [],
        HEALTH_PRIORITY: {{}},
        MAX_IMPORT_FILE_BYTES: 1024,
        NET_REGION_LABELS: {{}},
        isGenericPlatform: () => false,
      }},
      state: {{ privacyMode: true }},
    }},
  }},
  document: {{}},
  localStorage: {{ getItem: () => null, setItem: () => {{}} }},
  Intl, Date, Math, RegExp, Number, String, Boolean, Array, Object, JSON, Map, Set, Error,
}};
sandbox.globalThis = sandbox.window;
vm.runInNewContext(code, sandbox);
const fn = sandbox.window.CheckinHub.utils.maskPrivacyTarget;
const out = {{
  retry_cn: fn("补签国内号（2 个）"),
  retry_intl: fn("补签国际号（3 个）"),
  retry_generic: fn("补签 MiniMax（1 个）"),
  all_cn: fn("全部启用账号"),
  phone_masked: fn("150****20"),
  remark_trick: fn("补签专用主号"),
  uid_masked: fn("uid_****88"),
}};
console.log(JSON.stringify(out));
"""
    proc = subprocess.run([node_bin, "-e", js_probe], capture_output=True, text=True, check=True)
    res = json.loads(proc.stdout.strip())
    assert res["retry_cn"] == "补签国内号（2 个）"
    assert res["retry_intl"] == "补签国际号（3 个）"
    assert res["retry_generic"] == "补签 MiniMax（1 个）"
    assert res["all_cn"] == "全部启用账号"
    assert res["phone_masked"] == "指定账号（已隐藏）"
    assert res["remark_trick"] == "指定账号（已隐藏）"
    assert res["uid_masked"] == "指定账号（已隐藏）"


def test_api_task_options_and_live_heartbeat_end_to_end(tmp_path):
    """端到端验证 /api/config/task-options 读写活动提速开关及 /api/runs/<id>/live 返回心跳字段。"""
    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    gate_file = tmp_path / "api_gate.txt"
    (engine_dir / "workbuddy_daily.py").write_text(
        "import pathlib, time\n"
        "print('[16:25:01][账号1] 🎪 星巴克协作（campaign_starbucks_2026）', flush=True)\n"
        f"gate = pathlib.Path({str(gate_file)!r})\n"
        "deadline = time.time() + 15\n"
        "while not gate.exists() and time.time() < deadline:\n"
        "    time.sleep(0.05)\n"
        "print('[16:25:03][账号1] ✅签到: 今天已签到', flush=True)\n",
        encoding="utf-8",
    )

    app = PanelApp(data_dir=data_dir, engine_dir=engine_dir)
    app.auth.set_password("TestPass-123456!", clear_sessions=False)
    _seed_cn_account(app.store, "13900000031", "接口号", checkin_status="error")

    port = _find_free_port()
    srv = create_server(app, "127.0.0.1", port)
    import threading

    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    sess = requests.Session()

    try:
        hdr = {"X-Requested-With": "fetch"}
        r_login = sess.post(f"{base}/api/auth/login", headers=hdr, json={"password": "TestPass-123456!"}, timeout=5)
        assert r_login.status_code == 200

        r_put = sess.put(
            f"{base}/api/config/task-options",
            headers=hdr,
            json={
                "tasks": "",
                "skip_tasks": "",
                "mp_gap": 45,
                "action_gap": 1.5,
                "makeup_max_per_run": 0,
                "run_timeout_minutes": 45,
                "keep_runs": 120,
                "activity_chat_fallback": True,
                "activity_force_chat": False,
                "no_desktop": False,
                "skip_campaign_app": True,
                "skip_campaign": False,
            },
            timeout=5,
        )
        assert r_put.status_code == 200
        assert r_put.json()["task_options"]["skip_campaign_app"] is True
        assert r_put.json()["task_options"]["skip_campaign"] is False

        r_start = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"mode": "full", "edition": "cn", "only_unsuccessful": True},
            timeout=5,
        )
        assert r_start.status_code == 202
        rid = int(r_start.json()["run_id"])

        r_live = sess.get(f"{base}/api/runs/{rid}/live?offset=0", timeout=5)
        assert r_live.status_code == 200
        live_body = r_live.json()
        assert live_body["running"] is True
        assert isinstance(live_body.get("heartbeat"), dict)
        assert live_body["heartbeat"]["process_alive"] is True
        assert live_body["meta"]["target_masked"] == "补签国内号（1 个）"

        r_list = sess.get(f"{base}/api/runs?limit=5&edition=cn", timeout=5)
        assert r_list.status_code == 200
        first_run = r_list.json()["runs"][0]
        assert first_run["id"] == rid
        assert first_run["target_masked"] == "补签国内号（1 个）"
    finally:
        gate_file.write_text("go", encoding="utf-8")
        deadline = time.time() + 10.0
        while app.runner.get_active_run_ids() and time.time() < deadline:
            time.sleep(0.05)
        srv.shutdown()
        srv.server_close()
        app.runner.shutdown(timeout=3.0)
        app.scheduler.stop()
