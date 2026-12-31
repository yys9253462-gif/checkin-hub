# -*- coding: utf-8 -*-
"""多任务真并发引擎、线上异常根治、全自动无冲突排程与双重补签守护综合回归测试。"""

import base64
import datetime
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from panel.platforms import (
    GENERIC_PLATFORM_IDS,
    PLATFORM_ORDER,
    parse_platform_import_payload,
)
from panel.runner import RunManager, parse_run_output
from panel.scheduler import ScheduleManager
from panel.server import PanelApp, create_server
from panel.storage import (
    PLATFORM_AUTO_SCHEDULE_PRESETS,
    PanelStore,
    TZ_SHANGHAI,
    _circular_minute_distance,
    _hhmm_to_minutes,
    now_shanghai,
)


# ---------------- 公共夹具与测试辅助函数（全部明显假值占位） ----------------


def _make_fake_cn_jwt(
    typ: str = "Bearer",
    user: str = "13800000001",
    exp_offset_days: int = 25,
    tag: str = "init",
    sub: str = "",
) -> str:
    """构造国内版三段式测试假令牌（明显测试占位，绝不含真实凭据）。"""
    now_ts = int(time.time())
    hdr = {"alg": "RS256", "typ": "JWT"}
    body = {
        "typ": typ,
        "iss": "https://www.codebuddy.cn/auth/realms/copilot",
        "sub": sub or f"fake-cn-sub-{user}",
        "preferred_username": user,
        "iat": now_ts,
        "exp": now_ts + exp_offset_days * 86400,
        "jti": f"FAKE-CN-JTI-{tag}-TEST-ONLY",
    }

    def _b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64(hdr)}.{_b64(body)}.FAKE_CN_SIG_{tag}_TEST_ONLY"


def _make_fake_intl_jwt(
    uid: str = "fake-intl-uid-001",
    exp_offset_days: int = 25,
    tag: str = "intl",
) -> str:
    """构造国际版三段式测试假令牌（明显测试占位，绝不含真实凭据）。"""
    now_ts = int(time.time())
    hdr = {"alg": "RS256", "typ": "JWT"}
    body = {
        "iss": "https://www.workbuddy.ai/auth",
        "sub": uid,
        "iat": now_ts,
        "exp": now_ts + exp_offset_days * 86400,
        "jti": f"FAKE-INTL-JTI-{tag}-TEST-ONLY",
    }

    def _b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64(hdr)}.{_b64(body)}.FAKE_INTL_SIG_{tag}_TEST_ONLY"


def _make_fake_platform_payload(pid: str, suffix: str = "01", remark: str = "") -> str:
    """为 6 大扩展平台生成测试专用导入报文（明显假凭据占位）。"""
    if pid == "raccoon":
        at = _make_fake_intl_jwt(uid=f"fake-rc-uid-{suffix}", tag=f"rc_at_{suffix}")
        rt = _make_fake_intl_jwt(uid=f"fake-rc-uid-{suffix}", tag=f"rc_rt_{suffix}")
        return json.dumps([{"remark": remark or f"小浣熊假号{suffix}", "access_token": at, "refresh_token": rt}])
    if pid == "qoder_cn":
        return json.dumps(
            [
                {
                    "remark": remark or f"Q国内假号{suffix}",
                    "access_token": f"dt-FAKE-QODER-CN-AT-{suffix}-TEST-ONLY",
                    "refresh_token": f"drt-FAKE-QODER-CN-RT-{suffix}-TEST-ONLY",
                }
            ]
        )
    if pid == "qoder_global":
        return json.dumps(
            [
                {
                    "remark": remark or f"Q国际假号{suffix}",
                    "access_token": f"dt-FAKE-QODER-GL-AT-{suffix}-TEST-ONLY",
                    "refresh_token": f"drt-FAKE-QODER-GL-RT-{suffix}-TEST-ONLY",
                }
            ]
        )
    if pid == "minimax":
        return json.dumps(
            [
                {
                    "remark": remark or f"MiniMax假号{suffix}",
                    "access_token": f"mmoat_FAKE_MINIMAX_AT_{suffix}_TEST_ONLY",
                    "refresh_token": f"mmrt_FAKE_MINIMAX_RT_{suffix}_TEST_ONLY",
                    "site": "cn",
                }
            ]
        )
    if pid == "trae":
        at = _make_fake_intl_jwt(uid=f"fake-trae-uid-{suffix}", tag=f"tr_at_{suffix}")
        return json.dumps(
            [
                {
                    "name": remark or f"Trae假号{suffix}",
                    "accessToken": at,
                    "refreshToken": f"FAKE_TRAE_RT_{suffix}_TEST_ONLY",
                }
            ]
        )
    if pid == "doubaowork":
        return json.dumps(
            [
                {
                    "remark": remark or f"豆包假号{suffix}",
                    "cookie": f"sessionid=FAKE_DOUBAO_SESSION_{suffix}_TEST_ONLY; uid_tt=FAKE_DOUBAO_UID_{suffix}",
                }
            ]
        )
    raise AssertionError(f"未知扩展平台：{pid}")


def _make_fake_platform_item(pid: str, suffix: str = "01", remark: str = "") -> dict:
    """解析并返回单个扩展平台标准化测试条目。"""
    parsed = parse_platform_import_payload(pid, _make_fake_platform_payload(pid, suffix=suffix, remark=remark))
    assert not parsed["errors"], f"{pid} 构造假凭据失败：{parsed['errors']}"
    assert len(parsed["items"]) == 1
    return parsed["items"][0]


def _free_port() -> int:
    """申请本机空闲监听端口。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_until(predicate, timeout: float = 15.0, interval: float = 0.05) -> bool:
    """在限定时间内轮询断言条件，避免脆弱固定等待。"""
    deadline = time.monotonic() + float(timeout)
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return bool(predicate())


def _write_lf_file(path: Path, text: str) -> None:
    """以二进制纯 UTF-8 + 纯 LF 方式落盘测试脚本，确保 Windows 与 Linux 行尾完全一致。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8"))


def _install_barrier_fake_engines(
    engine_dir: Path,
    barrier_dir: Path,
    rotate_cn_tokens: dict = None,
    spawn_cn_child: bool = False,
) -> None:
    """在临时引擎目录写入带文件闸门同步的模拟三端引擎（国内版、国际版、MiniMax），用于真实并发验证。"""
    barrier_dir.mkdir(parents=True, exist_ok=True)
    rotate_map_json = json.dumps(rotate_cn_tokens or {}, ensure_ascii=False)

    cn_script = f'''# -*- coding: utf-8 -*-
"""WorkBuddy Daily - 全能签到脚本 v3.67"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

BARRIER_DIR = Path({str(barrier_dir)!r})
ROTATE_MAP = json.loads({rotate_map_json!r})
SPAWN_CHILD = {bool(spawn_cn_child)!r}

def main():
    state_dir = Path(os.environ.get("WORKBUDDY_STATE_DIR", ".")).resolve()
    tok_file = state_dir / "wb_refresh_tokens.json"
    store = json.loads(tok_file.read_text(encoding="utf-8")) if tok_file.exists() else {{}}
    keys = list(store.keys())
    tag = "_".join(keys) if keys else "empty"

    child_proc = None
    child_pid = 0
    if SPAWN_CHILD:
        # 派生一个受同进程组托管的休眠子进程，用于检验类 Unix 环境下按进程组中止不残留孤儿进程
        child_proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        child_pid = int(child_proc.pid)

    ready_info = {{
        "pid": os.getpid(),
        "child_pid": child_pid,
        "state_dir": str(state_dir),
        "state_dir_name": state_dir.name,
        "keys": keys,
        "time_budget": os.environ.get("WORKBUDDY_TIME_BUDGET"),
    }}
    ready_file = BARRIER_DIR / f"ready_cn_{{tag}}.json"
    ready_file.write_text(json.dumps(ready_info, ensure_ascii=False), encoding="utf-8")

    # 等待测试主线程放行闸门（含安全超时兜底防卡死）
    release_file = BARRIER_DIR / "release.flag"
    release_cn = BARRIER_DIR / f"release_cn_{{tag}}.flag"
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if release_file.exists() or release_cn.exists():
            break
        time.sleep(0.05)

    if child_proc is not None and child_proc.poll() is None:
        child_proc.terminate()
        try:
            child_proc.wait(timeout=2)
        except Exception:
            child_proc.kill()

    # 若指定了测试轮换映射，则仅在隔离目录中轮换本轮负责账号的令牌并写入辅助状态
    mutated = False
    for k in keys:
        rot = ROTATE_MAP.get(k)
        if isinstance(rot, dict):
            store[k]["access_token"] = rot["access_token"]
            store[k]["refresh_token"] = rot["refresh_token"]
            store[k]["updated"] = "2026-12-31 10:00"
            mutated = True
    if mutated:
        tok_file.write_text(json.dumps(store, ensure_ascii=False), encoding="utf-8")

    benefit_file = state_dir / "workbuddy_benefit_state.json"
    benefit_data = json.loads(benefit_file.read_text(encoding="utf-8")) if benefit_file.exists() else {{}}
    for k in keys:
        benefit_data[f"benefit_{{k}}"] = "claimed_2026_12_31"
    benefit_file.write_text(json.dumps(benefit_data, ensure_ascii=False), encoding="utf-8")

    print("📊 各账号运行报告", flush=True)
    for idx, k in enumerate(keys, 1):
        pts = ROTATE_MAP.get(k, {{}}).get("credits", 1000.0 + idx * 100.5)
        masked = (k[:2] + "*******" + k[-2:]) if len(k) == 11 else k
        print(f"[09:00:01][账号{{idx}}] ✅ 今日签到成功", flush=True)
        print(f"👤 账号{{idx}}  {{masked}}", flush=True)
        print(f"   💰 积分: {{pts - 10:g}} → {{pts:g}}（本轮 +10）", flush=True)
        print(f"   🌱 等级3 | 签到连签12天 | 活跃连签10天 | 能量4", flush=True)
        print("   ✅ 桌面成长任务已全部完成！", flush=True)
    print("📊 ══ 总计 ══", flush=True)

if __name__ == "__main__":
    main()
'''
    _write_lf_file(engine_dir / "workbuddy_daily.py", cn_script)

    intl_script = f'''# -*- coding: utf-8 -*-
"""WorkBuddy AI 国际版模拟并发测试引擎"""
import json
import os
import time
from pathlib import Path

BARRIER_DIR = Path({str(barrier_dir)!r})
CLIENT_VERSION = "2.9.9-test"
TOKEN_STORE = ""
TOKEN_FILE = ""

def main():
    state_dir = Path(os.environ.get("WBPANEL_INTL_STATE_DIR", ".")).resolve()
    raw_lines = [x for x in os.environ.get("WORKBUDDY_INTL_TOKENS", "").splitlines() if x.strip()]
    ready_file = BARRIER_DIR / "ready_intl.json"
    ready_file.write_text(
        json.dumps(
            {{
                "pid": os.getpid(),
                "state_dir": str(state_dir),
                "state_dir_name": state_dir.name,
                "count": len(raw_lines),
            }},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    release_file = BARRIER_DIR / "release.flag"
    release_intl = BARRIER_DIR / "release_intl.flag"
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if release_file.exists() or release_intl.exists():
            break
        time.sleep(0.05)

    for idx, ln in enumerate(raw_lines, 1):
        note = ln.split("|")[0]
        print(f"👤 [{{idx}}] {{note}} token=fake***", flush=True)
        print("   💰 积分 500 → 520（本轮 +20）", flush=True)
        print("   领取: ✅ 今日国际版积分领取成功", flush=True)
        print("   活跃上报: ✅ 连登 6 天", flush=True)
    return 0
'''
    _write_lf_file(engine_dir / "workbuddy_intl_daily.py", intl_script)

    minimax_script = f'''# -*- coding: utf-8 -*-
"""MiniMax 模拟并发测试引擎"""
import json
import os
import time
from pathlib import Path

BARRIER_DIR = Path({str(barrier_dir)!r})

def checkin(claim=True):
    ready_file = BARRIER_DIR / "ready_minimax.json"
    ready_file.write_text(
        json.dumps({{"pid": os.getpid(), "claim": bool(claim)}}, ensure_ascii=False),
        encoding="utf-8",
    )
    release_file = BARRIER_DIR / "release.flag"
    release_mm = BARRIER_DIR / "release_minimax.flag"
    deadline = time.monotonic() + 20.0
    while time.monotonic() < deadline:
        if release_file.exists() or release_mm.exists():
            break
        time.sleep(0.05)
    return 0, {{
        "result": "CLAIMED",
        "report": "模拟 MiniMax 今日签到成功",
        "credits": 880,
        "day_no": 9,
    }}
'''
    _write_lf_file(engine_dir / "platforms" / "minimax" / "minimax_daily.py", minimax_script)


def _start_panel_http(tmp_path: Path, password: str = "FakePass_2026!TestOnly"):
    """启动绑定临时数据目录与临时引擎目录的真实本地 HTTP 面板。"""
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
    app.auth.set_password(password, clear_sessions=False)
    server = create_server(app, "127.0.0.1", port)
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    return server, f"http://127.0.0.1:{port}", app, engine_dir


def _login_client(base_url: str, password: str = "FakePass_2026!TestOnly") -> tuple:
    """使用测试密码登录本地面板并返回会话与防跨站请求头。"""
    sess = requests.Session()
    sess.trust_env = False
    hdr = {"X-Requested-With": "fetch"}
    resp = sess.post(f"{base_url}/api/auth/login", headers=hdr, json={"password": password}, timeout=10)
    assert resp.status_code == 200, f"登录测试面板失败：{resp.text}"
    return sess, hdr


def _assert_all_schedules_spaced_and_qoder_window(schedules: list, min_gap: int = 10) -> None:
    """校验全部已启用定时计划跨午夜两两间距 >= min_gap 分钟，且 Qoder 双区严格位于 10:05~23:45。"""
    enabled_items = [s for s in schedules if isinstance(s, dict) and s.get("enabled", True)]
    minutes_list = []
    for item in enabled_items:
        m = _hhmm_to_minutes(item.get("time"))
        assert 0 <= m <= 1439, f"非法定时时间：{item}"
        ed = str(item.get("edition") or "cn").strip().lower()
        if ed in ("qoder_cn", "qoder_global"):
            assert 605 <= m <= 1425, f"Qoder 平台计划越出 10:05~23:45 开窗期：{item}"
        minutes_list.append((m, item))

    for i in range(len(minutes_list)):
        for j in range(i + 1, len(minutes_list)):
            m1, s1 = minutes_list[i]
            m2, s2 = minutes_list[j]
            dist = _circular_minute_distance(m1, m2)
            assert dist >= min_gap, (
                f"计划跨午夜间距不足 {min_gap} 分钟：{s1['edition']}@{s1['time']} 与 "
                f"{s2['edition']}@{s2['time']}（实际仅 {dist} 分钟）"
            )


# =========================================================================
# 一、多任务真并发与防重入回归测试
# =========================================================================


def test_cross_platform_true_concurrency_and_active_api(tmp_path):
    """验证跨平台（cn + intl + minimax）3 路真并发启动，/api/runs/active 与 get_active_state 同步返回 active_count == 3。"""
    barrier_dir = tmp_path / "barrier"
    server, base, app, engine_dir = _start_panel_http(tmp_path)
    try:
        _install_barrier_fake_engines(engine_dir, barrier_dir)
        store = app.store

        # 准备三平台测试假账号
        p_cn = "13800000101"
        store.upsert_account(p_cn, _make_fake_cn_jwt("Bearer", p_cn, tag="c1"), _make_fake_cn_jwt("Offline", p_cn, tag="c1r"))
        store.upsert_intl_account(
            "fake-intl-conc-01",
            _make_fake_intl_jwt("fake-intl-conc-01", tag="ic1"),
            _make_fake_intl_jwt("fake-intl-conc-01", tag="ic1r"),
            remark="并发国际号1",
        )
        store.platforms.upsert_account("minimax", _make_fake_platform_item("minimax", suffix="c1"), source="import")

        sess, hdr = _login_client(base)

        # 连续无阻塞并发启动 3 个平台任务
        r_cn = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "cn", "mode": "full"}, timeout=10)
        r_intl = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "intl", "mode": "full"}, timeout=10)
        r_mm = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "minimax", "mode": "full"}, timeout=10)
        assert r_cn.status_code == 202, r_cn.text
        assert r_intl.status_code == 202, r_intl.text
        assert r_mm.status_code == 202, r_mm.text

        rid_cn = r_cn.json()["run_id"]
        rid_intl = r_intl.json()["run_id"]
        rid_mm = r_mm.json()["run_id"]
        assert len({rid_cn, rid_intl, rid_mm}) == 3

        # 确认三个真实子进程在同一时刻均已进入运行态（由各自就绪文件作为铁证）
        assert _wait_until(
            lambda: (barrier_dir / f"ready_cn_{p_cn}.json").exists()
            and (barrier_dir / "ready_intl.json").exists()
            and (barrier_dir / "ready_minimax.json").exists(),
            timeout=15.0,
        ), "3 个跨平台子进程未在预期时间内全部进入并发运行态"

        # 核验后端内存态 get_active_state() 与 HTTP 只读接口 GET /api/runs/active 完全一致
        mem_state = app.runner.get_active_state()
        assert mem_state["running"] is True
        assert mem_state["active_count"] == 3
        assert len(mem_state["runs"]) == 3
        assert {x["edition"] for x in mem_state["runs"]} == {"cn", "intl", "minimax"}

        http_act = sess.get(f"{base}/api/runs/active", timeout=10)
        assert http_act.status_code == 200, http_act.text
        act_body = http_act.json()
        assert act_body["ok"] is True
        assert act_body["active_count"] == 3
        assert act_body["active_run"]["active_count"] == 3
        assert {x["run_id"] for x in act_body["runs"]} == {rid_cn, rid_intl, rid_mm}

        # 并发运行期间重复启动同一平台相同目标须精准返回 409 并附 active_run_id
        dup_cn = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "cn", "mode": "full"}, timeout=10)
        assert dup_cn.status_code == 409
        assert dup_cn.json()["active_run_id"] == rid_cn

        dup_mm = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "minimax", "mode": "full"}, timeout=10)
        assert dup_mm.status_code == 409
        assert dup_mm.json()["active_run_id"] == rid_mm

        # 放行全部子进程并核验三路任务各自成功落库
        (barrier_dir / "release.flag").write_text("go", encoding="utf-8")
        assert _wait_until(lambda: app.runner.get_active_state()["active_count"] == 0, timeout=15.0)

        for rid in (rid_cn, rid_intl, rid_mm):
            detail = store.get_run_detail(rid)
            assert detail is not None
            assert detail["status"] == "success", f"任务 #{rid} 未成功：{detail}"
    finally:
        (barrier_dir / "release.flag").write_text("cleanup", encoding="utf-8")
        app.runner.shutdown(timeout=5.0)
        server.shutdown()
        server.server_close()


def test_same_platform_disjoint_accounts_concurrent_isolation_and_cleanup(tmp_path):
    """验证同平台不相交单号（国内 1 号与国内 2 号）通过 .run-<id> 隔离目录真并发运行、各自回写并零残留。"""
    barrier_dir = tmp_path / "barrier"
    server, base, app, engine_dir = _start_panel_http(tmp_path)
    try:
        store = app.store
        p1, p2 = "13800000201", "13800000202"
        store.upsert_account(p1, _make_fake_cn_jwt("Bearer", p1, tag="init1"), _make_fake_cn_jwt("Offline", p1, tag="init1r"))
        store.upsert_account(p2, _make_fake_cn_jwt("Bearer", p2, tag="init2"), _make_fake_cn_jwt("Offline", p2, tag="init2r"))

        rot_at1 = _make_fake_cn_jwt("Bearer", p1, tag="rot1")
        rot_rt1 = _make_fake_cn_jwt("Offline", p1, tag="rot1r")
        rot_at2 = _make_fake_cn_jwt("Bearer", p2, tag="rot2")
        rot_rt2 = _make_fake_cn_jwt("Offline", p2, tag="rot2r")

        _install_barrier_fake_engines(
            engine_dir,
            barrier_dir,
            rotate_cn_tokens={
                p1: {"access_token": rot_at1, "refresh_token": rot_rt1, "credits": 1111.5},
                p2: {"access_token": rot_at2, "refresh_token": rot_rt2, "credits": 2222.5},
            },
        )

        sess, hdr = _login_client(base)

        # 同时启动国内 1 号与国内 2 号（不相交单号必须允许真并发）
        r1 = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "cn", "mode": "full", "target_account": p1},
            timeout=10,
        )
        r2 = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "cn", "mode": "full", "target_account": p2},
            timeout=10,
        )
        assert r1.status_code == 202, r1.text
        assert r2.status_code == 202, r2.text
        rid1, rid2 = r1.json()["run_id"], r2.json()["run_id"]

        # 确认两路单号子进程同时在线
        f1 = barrier_dir / f"ready_cn_{p1}.json"
        f2 = barrier_dir / f"ready_cn_{p2}.json"
        assert _wait_until(lambda: f1.exists() and f2.exists(), timeout=15.0)

        info1 = json.loads(f1.read_text(encoding="utf-8"))
        info2 = json.loads(f2.read_text(encoding="utf-8"))
        assert info1["state_dir_name"] == f".run-{rid1}"
        assert info2["state_dir_name"] == f".run-{rid2}"
        assert info1["state_dir"] != info2["state_dir"]
        assert info1["keys"] == [p1]
        assert info2["keys"] == [p2]
        assert info1["time_budget"] == "0"
        assert info2["time_budget"] == "0"

        # 正在并发运行时：重复启动同单号 1 号或全量国内版均因账号重叠被精准拦下返回 409
        dup_p1 = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "cn", "mode": "full", "target_account": p1},
            timeout=10,
        )
        assert dup_p1.status_code == 409
        assert dup_p1.json()["active_run_id"] == rid1

        overlap_full = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "cn", "mode": "full", "target_account": ""},
            timeout=10,
        )
        assert overlap_full.status_code == 409
        assert overlap_full.json()["active_run_id"] in {rid1, rid2}

        # 放行两路任务并等待收尾
        (barrier_dir / "release.flag").write_text("go", encoding="utf-8")
        assert _wait_until(lambda: app.runner.get_active_state()["active_count"] == 0, timeout=15.0)

        assert store.get_run_detail(rid1)["status"] == "success"
        assert store.get_run_detail(rid2)["status"] == "success"

        # 核验两账号各自轮换的新令牌与积分完整回写保险库且互不覆盖
        vault = store.load_vault()
        assert vault[p1]["access_token"] == rot_at1
        assert vault[p1]["refresh_token"] == rot_rt1
        assert vault[p1]["last_summary"]["credits_num"] == 1111.5
        assert vault[p2]["access_token"] == rot_at2
        assert vault[p2]["refresh_token"] == rot_rt2
        assert vault[p2]["last_summary"]["credits_num"] == 2222.5

        # 核验公共辅助状态文件已安全合并两个并发任务写入的键
        merged_benefit = json.loads((store.state_dir / "workbuddy_benefit_state.json").read_text(encoding="utf-8"))
        assert merged_benefit.get(f"benefit_{p1}") == "claimed_2026_12_31"
        assert merged_benefit.get(f"benefit_{p2}") == "claimed_2026_12_31"

        # 核验临时隔离目录 .run-* 已被彻底清理无残留
        leftovers = list(store.state_dir.glob(".run-*"))
        assert leftovers == [], f"隔离目录存在残留：{leftovers}"
    finally:
        (barrier_dir / "release.flag").write_text("cleanup", encoding="utf-8")
        app.runner.shutdown(timeout=5.0)
        server.shutdown()
        server.server_close()


def test_full_run_blocks_overlapping_single_account_and_duplicate_full(tmp_path):
    """验证全量任务运行期间，同平台任意单号与重复全量请求均精准拦截返回 409。"""
    barrier_dir = tmp_path / "barrier"
    server, base, app, engine_dir = _start_panel_http(tmp_path)
    try:
        _install_barrier_fake_engines(engine_dir, barrier_dir)
        store = app.store
        p1, p2 = "13800000301", "13800000302"
        store.upsert_account(p1, _make_fake_cn_jwt("Bearer", p1, tag="f1"), _make_fake_cn_jwt("Offline", p1, tag="f1r"))
        store.upsert_account(p2, _make_fake_cn_jwt("Bearer", p2, tag="f2"), _make_fake_cn_jwt("Offline", p2, tag="f2r"))

        sess, hdr = _login_client(base)
        r_full = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "cn", "mode": "full"}, timeout=10)
        assert r_full.status_code == 202
        rid_full = r_full.json()["run_id"]
        assert _wait_until(lambda: (barrier_dir / f"ready_cn_{p1}_{p2}.json").exists(), timeout=15.0)

        r_single = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "cn", "mode": "full", "target_account": p1},
            timeout=10,
        )
        assert r_single.status_code == 409
        assert r_single.json()["active_run_id"] == rid_full

        r_dup = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "cn", "mode": "full"}, timeout=10)
        assert r_dup.status_code == 409
        assert r_dup.json()["active_run_id"] == rid_full

        (barrier_dir / "release.flag").write_text("go", encoding="utf-8")
        assert _wait_until(lambda: app.runner.get_active_state()["active_count"] == 0, timeout=15.0)
    finally:
        (barrier_dir / "release.flag").write_text("cleanup", encoding="utf-8")
        app.runner.shutdown(timeout=5.0)
        server.shutdown()
        server.server_close()


def test_stop_single_run_preserves_other_concurrent_runs(tmp_path):
    """验证 stop_current_run(run_id=r1) 与接口单停仅中止 r1（含类 Unix 进程组清剿），r2/r3 照常跑完成功。"""
    barrier_dir = tmp_path / "barrier"
    server, base, app, engine_dir = _start_panel_http(tmp_path)
    try:
        _install_barrier_fake_engines(engine_dir, barrier_dir, spawn_cn_child=True)
        store = app.store
        p_cn = "13800000401"
        store.upsert_account(p_cn, _make_fake_cn_jwt("Bearer", p_cn, tag="s1"), _make_fake_cn_jwt("Offline", p_cn, tag="s1r"))
        store.upsert_intl_account(
            "fake-intl-stop-02",
            _make_fake_intl_jwt("fake-intl-stop-02", tag="s2"),
            _make_fake_intl_jwt("fake-intl-stop-02", tag="s2r"),
            remark="保留国际号2",
        )
        store.platforms.upsert_account("minimax", _make_fake_platform_item("minimax", suffix="s3"), source="import")

        sess, hdr = _login_client(base)
        r1 = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "cn", "mode": "full"}, timeout=10).json()["run_id"]
        r2 = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "intl", "mode": "full"}, timeout=10).json()["run_id"]
        r3 = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "minimax", "mode": "full"}, timeout=10).json()["run_id"]

        ready_cn = barrier_dir / f"ready_cn_{p_cn}.json"
        assert _wait_until(
            lambda: ready_cn.exists()
            and (barrier_dir / "ready_intl.json").exists()
            and (barrier_dir / "ready_minimax.json").exists(),
            timeout=15.0,
        )
        cn_child_pid = int(json.loads(ready_cn.read_text(encoding="utf-8")).get("child_pid") or 0)

        # 仅定向中止 r1，验证 r2/r3 丝毫不受影响
        ok_stop, stop_payload, stop_code = app.runner.stop_current_run(run_id=r1)
        assert ok_stop is True and stop_code == 200
        assert stop_payload["stopped_run_ids"] == [r1]

        # 等待 r1 彻底退出并落库为 cancelled
        assert _wait_until(lambda: not app.runner.is_run_active(r1), timeout=12.0)
        assert store.get_run_detail(r1)["status"] == "cancelled"

        # 类 Unix 环境额外核实 r1 同进程组子进程已被 os.killpg 彻底清理，绝无孤儿残留
        if os.name != "nt" and cn_child_pid > 0:
            def _child_gone():
                try:
                    os.kill(cn_child_pid, 0)
                    return False
                except ProcessLookupError:
                    return True
                except PermissionError:
                    return False

            assert _wait_until(_child_gone, timeout=5.0), f"Linux 进程组子进程 {cn_child_pid} 未随 r1 终止"

        # r2 与 r3 必须仍在并发运行中
        mid_state = app.runner.get_active_state()
        assert mid_state["active_count"] == 2
        assert app.runner.is_run_active(r2) is True
        assert app.runner.is_run_active(r3) is True

        # 已结束任务再次单停应返回 404
        ok_again, _p_again, code_again = app.runner.stop_current_run(run_id=r1)
        assert ok_again is False and code_again == 404

        # 放行 r2 与 r3，验证二者照常跑完成功
        (barrier_dir / "release.flag").write_text("go", encoding="utf-8")
        assert _wait_until(lambda: app.runner.get_active_state()["active_count"] == 0, timeout=15.0)
        assert store.get_run_detail(r2)["status"] == "success"
        assert store.get_run_detail(r3)["status"] == "success"
    finally:
        (barrier_dir / "release.flag").write_text("cleanup", encoding="utf-8")
        app.runner.shutdown(timeout=5.0)
        server.shutdown()
        server.server_close()


def test_clear_finished_runs_protects_all_active_runs(tmp_path):
    """验证 clear_finished_runs(active_run_ids=...) 与 POST /api/runs/clear 保护全部活跃任务不被误删。"""
    barrier_dir = tmp_path / "barrier"
    server, base, app, engine_dir = _start_panel_http(tmp_path)
    try:
        _install_barrier_fake_engines(engine_dir, barrier_dir)
        store = app.store
        p_cn = "13800000501"
        store.upsert_account(p_cn, _make_fake_cn_jwt("Bearer", p_cn, tag="cl1"), _make_fake_cn_jwt("Offline", p_cn, tag="cl1r"))
        store.upsert_intl_account(
            "fake-intl-clear-02",
            _make_fake_intl_jwt("fake-intl-clear-02", tag="cl2"),
            _make_fake_intl_jwt("fake-intl-clear-02", tag="cl2r"),
            remark="清库保护国际号",
        )

        # 预先写入 2 条已完成的历史记录
        fin1 = store.create_run("manual", "full", "", 1, edition="cn")
        store.finish_run(fin1, "success", 1.0, 0, 1, 0, {}, "历史记录1")
        fin2 = store.create_run("manual", "full", "", 1, edition="intl")
        store.finish_run(fin2, "failed", 1.2, 1, 0, 1, {}, "历史记录2")

        # 并发启动 2 条运行中任务
        sess, hdr = _login_client(base)
        act1 = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "cn", "mode": "full"}, timeout=10).json()["run_id"]
        act2 = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "intl", "mode": "full"}, timeout=10).json()["run_id"]
        assert _wait_until(
            lambda: (barrier_dir / f"ready_cn_{p_cn}.json").exists() and (barrier_dir / "ready_intl.json").exists(),
            timeout=15.0,
        )

        # 经由真实接口清空已完成历史：仅删除 2 条已完成记录，2 条活跃任务完好保留
        r_clear = sess.post(f"{base}/api/runs/clear", headers=hdr, json={}, timeout=10)
        assert r_clear.status_code == 200, r_clear.text
        c_body = r_clear.json()
        assert c_body["deleted"] == 2
        assert c_body["kept_running"] == 2
        assert store.get_run_detail(fin1) is None
        assert store.get_run_detail(fin2) is None
        assert store.get_run_detail(act1) is not None
        assert store.get_run_detail(act2) is not None

        # 仅剩运行中任务时再次调用必须返回 409 拒绝删除
        r_clear2 = sess.post(f"{base}/api/runs/clear", headers=hdr, json={}, timeout=10)
        assert r_clear2.status_code == 409
        assert r_clear2.json()["kept_running"] == 2

        # 额外直接单元测试：传入 active_run_ids 即使记录本身非 running 状态也能被保护
        prot_fin = store.create_run("manual", "query", "", 1, edition="cn")
        store.finish_run(prot_fin, "success", 0.5, 0, 1, 0, {}, "受保护记录")
        unprot_fin = store.create_run("manual", "query", "", 1, edition="cn")
        store.finish_run(unprot_fin, "success", 0.5, 0, 1, 0, {}, "可清理记录")
        del_cnt, kept_cnt = store.clear_finished_runs(active_run_ids=[act1, act2, prot_fin])
        assert del_cnt == 1
        assert kept_cnt == 3
        assert store.get_run_detail(prot_fin) is not None
        assert store.get_run_detail(unprot_fin) is None

        (barrier_dir / "release.flag").write_text("go", encoding="utf-8")
        assert _wait_until(lambda: app.runner.get_active_state()["active_count"] == 0, timeout=15.0)
    finally:
        (barrier_dir / "release.flag").write_text("cleanup", encoding="utf-8")
        app.runner.shutdown(timeout=5.0)
        server.shutdown()
        server.server_close()


def test_max_concurrent_runs_env_limit_and_stop_all(tmp_path, monkeypatch):
    """验证环境变量 WBPANEL_MAX_CONCURRENT_RUNS 并发上限保护生效，且 stop_all 可一次性清空全部槽位。"""
    monkeypatch.setenv("WBPANEL_MAX_CONCURRENT_RUNS", "2")
    barrier_dir = tmp_path / "barrier"
    server, base, app, engine_dir = _start_panel_http(tmp_path)
    try:
        _install_barrier_fake_engines(engine_dir, barrier_dir)
        store = app.store
        p_cn = "13800000601"
        store.upsert_account(p_cn, _make_fake_cn_jwt("Bearer", p_cn, tag="m1"), _make_fake_cn_jwt("Offline", p_cn, tag="m1r"))
        store.upsert_intl_account(
            "fake-intl-max-02",
            _make_fake_intl_jwt("fake-intl-max-02", tag="m2"),
            _make_fake_intl_jwt("fake-intl-max-02", tag="m2r"),
            remark="限流国际号2",
        )
        store.platforms.upsert_account("minimax", _make_fake_platform_item("minimax", suffix="m3"), source="import")

        sess, hdr = _login_client(base)
        r1 = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "cn", "mode": "full"}, timeout=10)
        r2 = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "intl", "mode": "full"}, timeout=10)
        assert r1.status_code == 202 and r2.status_code == 202
        assert _wait_until(
            lambda: (barrier_dir / f"ready_cn_{p_cn}.json").exists() and (barrier_dir / "ready_intl.json").exists(),
            timeout=15.0,
        )

        # 第 3 路不同平台任务受 WBPANEL_MAX_CONCURRENT_RUNS=2 上限拦截返回 409
        r3_blocked = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "minimax", "mode": "full"}, timeout=10)
        assert r3_blocked.status_code == 409
        b3 = r3_blocked.json()
        assert "上限" in b3["message"] and "2/2" in b3["message"]
        assert b3.get("active_run_id") in {r1.json()["run_id"], r2.json()["run_id"]}

        # 使用 stop_all=True 全部中止后释放并发槽位
        r_stop_all = sess.post(f"{base}/api/runs/stop", headers=hdr, json={"stop_all": True}, timeout=10)
        assert r_stop_all.status_code == 200
        assert len(r_stop_all.json()["stopped_run_ids"]) == 2
        assert _wait_until(lambda: app.runner.get_active_state()["active_count"] == 0, timeout=15.0)

        # 槽位清空后 MiniMax 即可正常拉起
        (barrier_dir / "release.flag").write_text("go", encoding="utf-8")
        r3_ok = sess.post(f"{base}/api/runs/start", headers=hdr, json={"edition": "minimax", "mode": "full"}, timeout=10)
        assert r3_ok.status_code == 202
        assert _wait_until(lambda: app.runner.get_active_state()["active_count"] == 0, timeout=15.0)
        assert store.get_run_detail(r3_ok.json()["run_id"])["status"] == "success"
    finally:
        (barrier_dir / "release.flag").write_text("cleanup", encoding="utf-8")
        app.runner.shutdown(timeout=5.0)
        server.shutdown()
        server.server_close()


# =========================================================================
# 二、线上签到异常根治回归测试
# =========================================================================


def test_cn_subprocess_env_forces_zero_time_budget(tmp_path, monkeypatch):
    """验证 _build_subprocess_cmd_and_env 无论父进程预设何值，均强制注入 WORKBUDDY_TIME_BUDGET == '0'。"""
    monkeypatch.setenv("WORKBUDDY_TIME_BUDGET", "480")
    store = PanelStore(str(tmp_path / "data"))
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True, exist_ok=True)
    runner = RunManager(store, str(engine_dir))

    for mode in ("full", "query", "refresh", "sign_retry"):
        _cmd, env, _timeout, _secrets = runner._build_subprocess_cmd_and_env(mode)
        assert env.get("WORKBUDDY_TIME_BUDGET") == "0", f"模式 {mode} 未强制写入 WORKBUDDY_TIME_BUDGET='0'"


def test_parse_run_output_v367_budget_queue_and_exhausted_events():
    """验证 parse_run_output 在实时与报告两阶段准确解析上游 v3.67 时间预算不足、补签排队与次数耗尽事件。"""
    # 1) 实时日志阶段：时间预算不足 / 补签排队保留积分 / 先排队后成功 / 两轮机会已用完 / 补签队列已耗尽
    live_log = "\n".join(
        [
            "[08:10:01][账号1] ⏭️ 时间预算不足，跳过后续账号执行",
            "[08:10:02][账号2] 💰 积分: 剩余积分合计3210.5（可用）",
            "[08:10:03][账号2] ⏳签到补签: 已排队，稍后自动尝试",
            "[08:10:04][账号3] 💰 积分: 剩余积分合计1880",
            "[08:10:05][账号3] ⏳签到补签: 已排下一轮",
            "[08:10:06][账号3] ✅ 今日签到成功",
            "[08:10:07][账号4] 🏁 13*******04: 两轮机会已用完，今日签到未成功",
            "[08:10:08][账号5] ❌ 补签队列已耗尽，放弃重试",
        ]
    )
    keys = ["13800001001", "13800001002", "13800001003", "13800001004", "13800001005"]
    res = parse_run_output(live_log, selected_keys=keys, mode="full", exit_code=0)

    assert res["overall_status"] == "partial"
    assert res["ok_accounts"] == 1
    assert res["fail_accounts"] == 4

    r1 = res["account_results"][keys[0]]
    assert r1["status"] == "error"
    assert "WORKBUDDY_TIME_BUDGET" in r1["message"] or "时间预算" in r1["message"]

    r2 = res["account_results"][keys[1]]
    assert r2["status"] == "rate_limited"
    assert r2["checkin_state"] == "rate_limited"
    assert r2["summary"]["credits_num"] == 3210.5

    r3 = res["account_results"][keys[2]]
    assert r3["status"] == "ok"

    r4 = res["account_results"][keys[3]]
    assert r4["status"] == "error"
    assert "耗尽" in r4["message"] or "重试均失败" in r4["message"]

    r5 = res["account_results"][keys[4]]
    assert r5["status"] == "error"
    assert "耗尽" in r5["message"] or "重试均失败" in r5["message"]

    # 2) 汇总报告区阶段验证
    report_log = "\n".join(
        [
            "📊 各账号运行报告",
            "👤 账号1  13*******11",
            "   💰 暂无数据",
            "   ⏳ 未完成: 时间预算不足",
            "👤 账号2  13*******12",
            "   💰 积分: 100 → 100",
            "   ⏳ 未完成: 签到补签已排队",
            "👤 账号3  13*******13",
            "   💰 暂无数据",
            "   ⏳ 未完成: 补签队列已耗尽",
            "📊 ══ 总计 ══",
        ]
    )
    r_keys = ["13800001011", "13800001012", "13800001013"]
    rep = parse_run_output(report_log, selected_keys=r_keys, mode="full", exit_code=0)
    assert rep["overall_status"] == "failed"
    assert rep["account_results"][r_keys[0]]["status"] == "error"
    assert rep["account_results"][r_keys[1]]["status"] == "rate_limited"
    assert rep["account_results"][r_keys[1]]["checkin_state"] == "rate_limited"
    assert rep["account_results"][r_keys[1]]["summary"]["credits_num"] == 100.0
    assert rep["account_results"][r_keys[2]]["status"] == "error"

    # 3) sign_retry 补签模式验证：已排下一轮 -> rate_limited，两轮机会已用完 -> error
    retry_log = "\n".join(
        [
            "[09:30:01][账号1] ⏳签到补签: 已排下一轮",
            "[09:30:02][账号2] ⚠️ 两轮机会已用完",
        ]
    )
    s_keys = ["13800001021", "13800001022"]
    s_res = parse_run_output(retry_log, selected_keys=s_keys, mode="sign_retry", exit_code=0)
    assert s_res["account_results"][s_keys[0]]["checkin_state"] == "rate_limited"
    assert s_res["account_results"][s_keys[1]]["status"] == "error"


def test_only_unsuccessful_retry_skips_ok_auth_failed_and_running_accounts(tmp_path):
    """验证 only_unsuccessful=True 精准跳过今日成功、auth_failed 与正在运行中的同平台账号，全成功返回 400。"""
    barrier_dir = tmp_path / "barrier"
    server, base, app, engine_dir = _start_panel_http(tmp_path)
    try:
        _install_barrier_fake_engines(engine_dir, barrier_dir)
        store = app.store

        p_ok = "13800000701"
        p_auth = "13800000702"
        p_running = "13800000703"
        p_fail = "13800000704"
        p_never = "13800000705"
        for idx, phone in enumerate((p_ok, p_auth, p_running, p_fail, p_never), 1):
            store.upsert_account(
                phone,
                _make_fake_cn_jwt("Bearer", phone, tag=f"ou{idx}"),
                _make_fake_cn_jwt("Offline", phone, tag=f"ou{idx}r"),
                remark=f"补签测试号{idx}",
            )

        # 写入今日不同签到状态：p_ok 成功、p_auth 凭据失效、p_running/p_fail 今日失败、p_never 尚未签到
        store.sync_back_from_engine_state(
            [p_ok, p_auth, p_running, p_fail],
            {
                p_ok: {"status": "ok", "message": "任务全部完成"},
                p_auth: {"status": "auth_failed", "message": "凭据失效（HTTP 401）"},
                p_running: {"status": "error", "message": "网络临时波动"},
                p_fail: {"status": "error", "message": "上游接口超时"},
            },
            mode="full",
            run_id=700,
        )

        sess, hdr = _login_client(base)

        # 先单号启动 p_running 并停在闸门前
        r_single = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "cn", "mode": "full", "target_account": p_running},
            timeout=10,
        )
        assert r_single.status_code == 202
        rid_running = r_single.json()["run_id"]
        assert _wait_until(lambda: (barrier_dir / f"ready_cn_{p_running}.json").exists(), timeout=15.0)

        # 此时触发一键补签：必须跳过 p_ok、p_auth 与正在运行中的 p_running，仅选中 p_fail 与 p_never
        r_retry = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "cn", "mode": "full", "only_unsuccessful": True},
            timeout=10,
        )
        assert r_retry.status_code == 202, r_retry.text
        retry_body = r_retry.json()
        rid_retry = retry_body["run_id"]
        assert retry_body["total_accounts"] == 2
        assert retry_body["only_unsuccessful"] is True

        act = app.runner.get_active_state()
        retry_ctx = next(r for r in act["runs"] if r["run_id"] == rid_retry)
        assert set(retry_ctx["account_keys"]) == {p_fail, p_never}

        # 全部可补签账号均已在运行中时，再次触发一键补签须返回 409
        r_retry_busy = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "cn", "mode": "full", "only_unsuccessful": True},
            timeout=10,
        )
        assert r_retry_busy.status_code == 409
        assert r_retry_busy.json().get("active_run_id") in {rid_running, rid_retry}

        # 放行两路任务跑完：此时启用账号仅剩今日全部成功 + 1 个 auth_failed
        (barrier_dir / "release.flag").write_text("go", encoding="utf-8")
        assert _wait_until(lambda: app.runner.get_active_state()["active_count"] == 0, timeout=15.0)

        r_all_done = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "cn", "mode": "full", "only_unsuccessful": True},
            timeout=10,
        )
        assert r_all_done.status_code == 400
        assert "无需补签" in r_all_done.json()["message"]

        # 同步验证国际版与 MiniMax 全部今日签成功时也返回清晰 400 提示
        uid_i = "fake-intl-allok-01"
        store.upsert_intl_account(
            uid_i,
            _make_fake_intl_jwt(uid_i, tag="iok"),
            _make_fake_intl_jwt(uid_i, tag="iokr"),
            remark="国际已签号",
        )
        store.sync_back_from_intl_engine_state([uid_i], {uid_i: {"status": "ok", "message": "今日领取成功"}}, mode="full", run_id=701)
        r_intl_400 = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "intl", "mode": "full", "only_unsuccessful": True},
            timeout=10,
        )
        assert r_intl_400.status_code == 400
        assert "无需补签" in r_intl_400.json()["message"]

        mm_pub = store.platforms.upsert_account("minimax", _make_fake_platform_item("minimax", suffix="ok1"), source="import")
        store.platforms.sync_back_after_run(
            "minimax",
            {mm_pub["account_id"]: {"status": "ok", "message": "今日已签"}},
            mode="full",
            run_id=702,
        )
        r_mm_400 = sess.post(
            f"{base}/api/runs/start",
            headers=hdr,
            json={"edition": "minimax", "mode": "full", "only_unsuccessful": True},
            timeout=10,
        )
        assert r_mm_400.status_code == 400
        assert "无需补签" in r_mm_400.json()["message"]
    finally:
        (barrier_dir / "release.flag").write_text("cleanup", encoding="utf-8")
        app.runner.shutdown(timeout=5.0)
        server.shutdown()
        server.server_close()


# =========================================================================
# 三、加号即全自动无冲突排程、冷启动自愈与一键错峰重排
# =========================================================================


def test_auto_schedule_all_eight_platforms_non_conflicting_and_no_duplicates(tmp_path):
    """验证全部 8 平台加号/导入即自动创建 19 条无冲突计划（跨午夜间距 >=10 分钟、Qoder 严守开窗后）且不重复堆叠。"""
    server, base, app, _engine_dir = _start_panel_http(tmp_path)
    try:
        store = app.store
        sess, hdr = _login_client(base)

        # 清空全部已有定时计划，从纯空表逐个验证 8 大平台加号/导入触发自动排程
        store.update_scheduler_config(True, [])
        assert store.load_config()["scheduler"]["schedules"] == []

        # 1) 国内版导入第 1 个启用账号 -> 自动创建 3 条国内版计划
        p_cn1 = "13800000801"
        cn_payload1 = f"{p_cn1}:{_make_fake_cn_jwt('Bearer', p_cn1, tag='as1')}:{_make_fake_cn_jwt('Offline', p_cn1, tag='as1r')}"
        r_cn1 = sess.post(f"{base}/api/accounts/import", headers=hdr, json={"raw_text": cn_payload1}, timeout=10)
        assert r_cn1.status_code == 200, r_cn1.text
        assert len(r_cn1.json()["auto_schedules_created"]) == len(PLATFORM_AUTO_SCHEDULE_PRESETS["cn"]["slots"])

        # 2) 国际版导入第 1 个启用账号 -> 自动创建 3 条国际版计划
        intl_payload1 = json.dumps(
            [
                {
                    "uid": "fake-intl-as-01",
                    "access_token": _make_fake_intl_jwt("fake-intl-as-01", tag="ias1"),
                    "refresh_token": _make_fake_intl_jwt("fake-intl-as-01", tag="ias1r"),
                    "remark": "自动排程国际号1",
                }
            ]
        )
        r_intl1 = sess.post(f"{base}/api/intl/accounts/import", headers=hdr, json={"raw_text": intl_payload1}, timeout=10)
        assert r_intl1.status_code == 200, r_intl1.text
        assert len(r_intl1.json()["auto_schedules_created"]) == len(PLATFORM_AUTO_SCHEDULE_PRESETS["intl"]["slots"])

        # 3) 6 大扩展平台逐一导入第 1 个启用账号 -> 各自自动创建对应预设条数计划
        for idx, pid in enumerate(GENERIC_PLATFORM_IDS, 1):
            r_imp = sess.post(
                f"{base}/api/platforms/{pid}/accounts/import",
                headers=hdr,
                json={"raw_text": _make_fake_platform_payload(pid, suffix=f"as{idx:02d}")},
                timeout=10,
            )
            assert r_imp.status_code == 200, f"{pid} 导入失败：{r_imp.text}"
            expected_slots = len(PLATFORM_AUTO_SCHEDULE_PRESETS[pid]["slots"])
            assert len(r_imp.json()["auto_schedules_created"]) == expected_slots

        schedules = store.load_config()["scheduler"]["schedules"]
        assert len(schedules) == 19
        assert {s["edition"] for s in schedules} == set(PLATFORM_ORDER)
        assert all(s.get("auto_created") is True for s in schedules)
        _assert_all_schedules_spaced_and_qoder_window(schedules, min_gap=10)

        # 4) 给全部 8 平台重复添加第 2 个账号：绝不堆叠重复计划，auto_schedules_created 必须为空
        p_cn2 = "13800000802"
        cn_payload2 = f"{p_cn2}:{_make_fake_cn_jwt('Bearer', p_cn2, tag='as2')}:{_make_fake_cn_jwt('Offline', p_cn2, tag='as2r')}"
        r_cn2 = sess.post(f"{base}/api/accounts/import", headers=hdr, json={"raw_text": cn_payload2}, timeout=10)
        assert r_cn2.status_code == 200 and r_cn2.json()["auto_schedules_created"] == []

        intl_payload2 = json.dumps(
            [
                {
                    "uid": "fake-intl-as-02",
                    "access_token": _make_fake_intl_jwt("fake-intl-as-02", tag="ias2"),
                    "refresh_token": _make_fake_intl_jwt("fake-intl-as-02", tag="ias2r"),
                    "remark": "自动排程国际号2",
                }
            ]
        )
        r_intl2 = sess.post(f"{base}/api/intl/accounts/import", headers=hdr, json={"raw_text": intl_payload2}, timeout=10)
        assert r_intl2.status_code == 200 and r_intl2.json()["auto_schedules_created"] == []

        for idx, pid in enumerate(GENERIC_PLATFORM_IDS, 1):
            r_imp2 = sess.post(
                f"{base}/api/platforms/{pid}/accounts/import",
                headers=hdr,
                json={"raw_text": _make_fake_platform_payload(pid, suffix=f"dup{idx:02d}")},
                timeout=10,
            )
            assert r_imp2.status_code == 200
            assert r_imp2.json()["auto_schedules_created"] == []

        assert len(store.load_config()["scheduler"]["schedules"]) == 19

        # 5) 禁用账号不自动建计划；后续手动启用该账号后自动补齐
        store.update_scheduler_config(True, [])
        store.delete_account(p_cn1)
        store.delete_account(p_cn2)
        p_cn_dis = "13800000809"
        store.upsert_account(
            p_cn_dis,
            _make_fake_cn_jwt("Bearer", p_cn_dis, tag="dis"),
            _make_fake_cn_jwt("Offline", p_cn_dis, tag="disr"),
            enabled=False,
        )
        assert store.load_config()["scheduler"]["schedules"] == []
        store.set_account_meta(p_cn_dis, enabled=True)
        cn_after = [s for s in store.load_config()["scheduler"]["schedules"] if s["edition"] == "cn"]
        assert len(cn_after) == 3
    finally:
        app.runner.shutdown(timeout=5.0)
        server.shutdown()
        server.server_close()


def test_panel_app_cold_start_auto_heals_missing_platform_schedules(tmp_path):
    """验证 PanelApp 冷启动时自动为已有启用账号但零定时计划的平台补齐无冲突排程，忽略仅禁用平台。"""
    data_dir = tmp_path / "cold_data"
    engine_dir = tmp_path / "cold_engine"
    engine_dir.mkdir(parents=True, exist_ok=True)

    # 先通过 PanelStore 构造「已有启用账号但定时计划被清空」的历史冷启动状态
    pre_store = PanelStore(str(data_dir))
    pre_store.upsert_account(
        "13800000901",
        _make_fake_cn_jwt("Bearer", "13800000901", tag="cs1"),
        _make_fake_cn_jwt("Offline", "13800000901", tag="cs1r"),
        enabled=True,
    )
    pre_store.upsert_intl_account(
        "fake-intl-cold-01",
        _make_fake_intl_jwt("fake-intl-cold-01", tag="cs2"),
        _make_fake_intl_jwt("fake-intl-cold-01", tag="cs2r"),
        enabled=True,
    )
    pre_store.platforms.upsert_account("qoder_cn", _make_fake_platform_item("qoder_cn", suffix="cs3"), source="import")
    pre_store.platforms.upsert_account("minimax", _make_fake_platform_item("minimax", suffix="cs4"), source="import")
    pre_store.platforms.upsert_account(
        "trae", _make_fake_platform_item("trae", suffix="cs5"), source="import", explicit_enabled=False
    )
    # 强行清空计划模拟老版本升级后的空计划场景
    pre_store.update_scheduler_config(True, [])
    assert pre_store.load_config()["scheduler"]["schedules"] == []

    # 冷启动 PanelApp：须自动补齐 cn/intl/qoder_cn/minimax，不得给禁用平台 trae 建计划
    app = PanelApp(data_dir=str(data_dir), engine_dir=str(engine_dir), auto_version_check=False)
    try:
        healed = app.store.load_config()["scheduler"]["schedules"]
        healed_eds = {s["edition"] for s in healed}
        assert healed_eds == {"cn", "intl", "qoder_cn", "minimax"}
        assert "trae" not in healed_eds
        _assert_all_schedules_spaced_and_qoder_window(healed, min_gap=10)
    finally:
        app.runner.shutdown(timeout=5.0)


def test_api_scheduler_auto_arrange_fills_missing_and_fixes_conflicts_and_early_qoder(tmp_path):
    """验证 POST /api/scheduler/auto-arrange 补齐缺失平台并重排时间冲突与 Qoder 07:00 早于开窗计划。"""
    server, base, app, _engine_dir = _start_panel_http(tmp_path)
    try:
        store = app.store
        store.upsert_account(
            "13800000911",
            _make_fake_cn_jwt("Bearer", "13800000911", tag="ar1"),
            _make_fake_cn_jwt("Offline", "13800000911", tag="ar1r"),
        )
        store.upsert_intl_account(
            "fake-intl-arr-01",
            _make_fake_intl_jwt("fake-intl-arr-01", tag="ar2"),
            _make_fake_intl_jwt("fake-intl-arr-01", tag="ar2r"),
        )
        store.platforms.upsert_account("qoder_cn", _make_fake_platform_item("qoder_cn", suffix="ar3"), source="import")
        store.platforms.upsert_account("qoder_global", _make_fake_platform_item("qoder_global", suffix="ar4"), source="import")
        store.platforms.upsert_account("minimax", _make_fake_platform_item("minimax", suffix="ar5"), source="import")

        # 刻意写入缺陷排程：minimax 缺失；intl(07:03) 与 cn(07:00) 冲突；qoder_cn(07:00) 与 qoder_global(08:30) 误设在 10:00 开窗前
        store.update_scheduler_config(
            True,
            [
                {"id": "bad-cn", "name": "国内早签", "time": "07:00", "mode": "full", "edition": "cn", "enabled": True},
                {"id": "bad-intl", "name": "国际冲突签", "time": "07:03", "mode": "full", "edition": "intl", "enabled": True},
                {"id": "bad-qcn", "name": "Q国内误设早签", "time": "07:00", "mode": "full", "edition": "qoder_cn", "enabled": True},
                {"id": "bad-qgl", "name": "Q国际误设早签", "time": "08:30", "mode": "full", "edition": "qoder_global", "enabled": True},
            ],
        )

        sess, hdr = _login_client(base)
        resp = sess.post(f"{base}/api/scheduler/auto-arrange", headers=hdr, json={}, timeout=10)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["ok"] is True
        assert body["created_count"] == len(PLATFORM_AUTO_SCHEDULE_PRESETS["minimax"]["slots"])
        assert body["adjusted_count"] >= 3
        assert isinstance(body.get("next_info"), dict)

        adjusted_ids = {x["id"] for x in body["adjusted"]}
        assert {"bad-intl", "bad-qcn", "bad-qgl"}.issubset(adjusted_ids)

        final_schedules = body["scheduler"]["schedules"]
        assert {"cn", "intl", "qoder_cn", "qoder_global", "minimax"}.issubset({s["edition"] for s in final_schedules})
        _assert_all_schedules_spaced_and_qoder_window(final_schedules, min_gap=10)

        # 再次调用须保持幂等（无需新增也无需重排）
        resp2 = sess.post(f"{base}/api/scheduler/auto-arrange", headers=hdr, json={}, timeout=10)
        assert resp2.status_code == 200
        body2 = resp2.json()
        assert body2["created_count"] == 0
        assert body2["adjusted_count"] == 0
    finally:
        app.runner.shutdown(timeout=5.0)
        server.shutdown()
        server.server_close()


# =========================================================================
# 四、定时防丢单队列与双重异常自动补签守护
# =========================================================================


class _FakeScheduleRunner:
    """可编程执行器桩，用于精确测试调度器并发拉起、409 忙时排队与双重补签守护。"""

    def __init__(self):
        self.calls = []
        self.active_editions = set()
        self.status_by_edition = {}
        self._next_run_id = 100

    def has_active_edition(self, edition: str) -> bool:
        return str(edition or "cn").strip().lower() in self.active_editions

    def start_run(
        self,
        trigger_type: str = "manual",
        mode: str = "full",
        target_account: str = "",
        edition: str = "cn",
        only_unsuccessful: bool = False,
    ) -> tuple:
        ed = str(edition or "cn").strip().lower()
        self.calls.append(
            {
                "trigger_type": trigger_type,
                "mode": mode,
                "target_account": target_account,
                "edition": ed,
                "only_unsuccessful": bool(only_unsuccessful),
            }
        )
        code = int(self.status_by_edition.get(ed, 202))
        if code == 202:
            self._next_run_id += 1
            return True, {"run_id": self._next_run_id}, 202
        return False, {"message": f"模拟状态码 {code}"}, code


def test_scheduler_same_minute_multi_platform_and_409_pending_queue_recovery(tmp_path):
    """验证同分钟多平台定时计划同时并发拉起（不 break 丢单），409 忙时入队跨分钟空闲自动补跑。"""
    store = PanelStore(str(tmp_path / "data"))
    runner = _FakeScheduleRunner()
    sched = ScheduleManager(store, runner)

    # 场景 A：同分钟 09:00 命中 3 个平台，单次 tick_once 全部并发拉起
    store.update_scheduler_config(
        True,
        [
            {"id": "s-cn", "name": "国内9点", "time": "09:00", "mode": "full", "edition": "cn", "enabled": True},
            {"id": "s-intl", "name": "国际9点", "time": "09:00", "mode": "full", "edition": "intl", "enabled": True},
            {"id": "s-mm", "name": "MM9点", "time": "09:00", "mode": "full", "edition": "minimax", "enabled": True},
        ],
    )
    dt_0900 = datetime.datetime(2026, 12, 31, 9, 0, 5, tzinfo=TZ_SHANGHAI)
    triggered = sched.tick_once(current_dt=dt_0900)
    assert len(triggered) == 3
    assert {c["edition"] for c in runner.calls} == {"cn", "intl", "minimax"}

    # 同一分钟内再次 tick 不得重复触发
    assert sched.tick_once(current_dt=datetime.datetime(2026, 12, 31, 9, 0, 45, tzinfo=TZ_SHANGHAI)) == []

    # 场景 B：10:00 同分钟命中 cn（模拟 409 忙）与 intl（空闲 202），cn 必须进入 _pending_queue 并在跨分钟空闲后自动补跑
    runner.calls.clear()
    runner.status_by_edition = {"cn": 409, "intl": 202, "minimax": 400}
    store.update_scheduler_config(
        True,
        [
            {"id": "q-cn", "name": "国内10点", "time": "10:00", "mode": "full", "edition": "cn", "enabled": True},
            {"id": "q-intl", "name": "国际10点", "time": "10:00", "mode": "full", "edition": "intl", "enabled": True},
            {"id": "q-mm", "name": "MM空号10点", "time": "10:00", "mode": "full", "edition": "minimax", "enabled": True},
        ],
    )
    dt_1000 = datetime.datetime(2026, 12, 31, 10, 0, 10, tzinfo=TZ_SHANGHAI)
    t_first = sched.tick_once(current_dt=dt_1000)
    assert len(t_first) == 1
    assert [c["edition"] for c in runner.calls] == ["cn", "intl", "minimax"]

    # 核验 409 项留在 _pending_queue，而 400 项已立即出队不死循环
    next_info = sched.get_next_run_info(current_dt=dt_1000)
    assert next_info["queued_count"] == 1
    assert next_info["queued_items"][0]["edition"] == "cn"
    assert next_info["queued_items"][0]["id"] == "q-cn"

    # 跨分钟至 10:02 且国内版恢复空闲（202）：自动补跑成功并清空排队
    runner.calls.clear()
    runner.status_by_edition["cn"] = 202
    dt_1002 = datetime.datetime(2026, 12, 31, 10, 2, 15, tzinfo=TZ_SHANGHAI)
    t_recover = sched.tick_once(current_dt=dt_1002)
    assert len(t_recover) == 1
    assert runner.calls == [
        {
            "trigger_type": "schedule",
            "mode": "full",
            "target_account": "",
            "edition": "cn",
            "only_unsuccessful": False,
        }
    ]
    assert sched.get_next_run_info(current_dt=dt_1002)["queued_count"] == 0

    # 补跑完成后再次 tick 不得重复补跑
    assert sched.tick_once(current_dt=datetime.datetime(2026, 12, 31, 10, 2, 40, tzinfo=TZ_SHANGHAI)) == []

    # 场景 C：排队超 60 分钟有效期或跨天自动清理过期队列项
    runner.calls.clear()
    runner.status_by_edition = {"cn": 409}
    store.update_scheduler_config(
        True,
        [{"id": "exp-cn", "name": "过期队列测", "time": "11:00", "mode": "full", "edition": "cn", "enabled": True}],
    )
    dt_1100 = datetime.datetime(2026, 12, 31, 11, 0, 0, tzinfo=TZ_SHANGHAI)
    assert sched.tick_once(current_dt=dt_1100) == []
    assert sched.get_next_run_info(current_dt=dt_1100)["queued_count"] == 1
    dt_1201 = datetime.datetime(2026, 12, 31, 12, 1, 0, tzinfo=TZ_SHANGHAI)
    assert sched.get_next_run_info(current_dt=dt_1201)["queued_count"] == 0


def test_scheduler_cn_sign_retry_watchdog_and_recoverable_auto_retry(tmp_path):
    """验证国内版补签队列到点自动触发 sign_retry，以及全平台可恢复失败态 15 分钟退避自愈（限 2 次，绝不碰 auth_failed/pending）。"""
    store = PanelStore(str(tmp_path / "data"))
    store.update_scheduler_config(True, [])
    runner = _FakeScheduleRunner()
    sched = ScheduleManager(store, runner)

    # ---------- 1) 国内版 workbuddy_sign_retry.json 守护 ----------
    today_str = "2026-12-31"
    due_dt = datetime.datetime(2026, 12, 31, 14, 0, 0, tzinfo=TZ_SHANGHAI)
    retry_file = store.state_dir / "workbuddy_sign_retry.json"

    # 昨日旧记录应被忽略
    retry_file.write_text(
        json.dumps({"old_hash": {"day": "2026-12-30", "next_at": int(due_dt.timestamp()) - 600}}),
        encoding="utf-8",
    )
    assert sched.tick_once(current_dt=due_dt) == []

    # 写入当日 14:00 到点补签项
    retry_file.write_text(
        json.dumps({"today_hash": {"day": today_str, "next_at": int(due_dt.timestamp())}}),
        encoding="utf-8",
    )
    # 未到点（13:59:50）不触发
    assert sched.tick_once(current_dt=due_dt - datetime.timedelta(seconds=10)) == []

    # 已到点但国内版正忙不触发
    runner.active_editions.add("cn")
    assert sched.tick_once(current_dt=due_dt + datetime.timedelta(seconds=5)) == []
    runner.active_editions.discard("cn")

    # 已到点且国内版空闲 -> 自动拉起 mode="sign_retry"
    t_sr = sched.tick_once(current_dt=due_dt + datetime.timedelta(seconds=15))
    assert len(t_sr) == 1
    assert runner.calls[-1]["edition"] == "cn"
    assert runner.calls[-1]["mode"] == "sign_retry"
    assert runner.calls[-1]["trigger_type"] == "schedule"

    # 120 秒防抖窗口内（+60s）不重复拉起，超过 120 秒后（+140s）恢复可触发
    assert sched.tick_once(current_dt=due_dt + datetime.timedelta(seconds=75)) == []
    t_sr2 = sched.tick_once(current_dt=due_dt + datetime.timedelta(seconds=155))
    assert len(t_sr2) == 1

    # 清理补签文件，进入全平台可恢复失败态退避自愈验证
    retry_file.unlink()
    runner.calls.clear()

    # ---------- 2) 全平台可恢复失败态 15 分钟退避自愈 ----------
    fail_time_str = f"{today_str} 15:00:00"
    fail_dt = datetime.datetime(2026, 12, 31, 15, 0, 0, tzinfo=TZ_SHANGHAI)

    # 构造 3 个可恢复失败平台（cn=failed, intl=cancelled, minimax=rate_limited）
    p_cn = "13800000951"
    store.upsert_account(p_cn, _make_fake_cn_jwt("Bearer", p_cn, tag="ar_cn"), _make_fake_cn_jwt("Offline", p_cn, tag="ar_cnr"))
    cn_v = store.load_vault()
    cn_v[p_cn].update(
        {
            "last_run_at": fail_time_str,
            "last_status": "error",
            "last_checkin_at": fail_time_str,
            "last_checkin_date": today_str,
            "last_checkin_status": "error",
            "last_checkin_reason": "上游网关超时",
        }
    )
    store.save_vault(cn_v)

    uid_i = "fake-intl-ar-01"
    store.upsert_intl_account(
        uid_i,
        _make_fake_intl_jwt(uid_i, tag="ar_i"),
        _make_fake_intl_jwt(uid_i, tag="ar_ir"),
    )
    intl_v = store.load_intl_vault()
    intl_v[uid_i].update(
        {
            "last_run_at": fail_time_str,
            "last_status": "cancelled",
            "last_checkin_at": fail_time_str,
            "last_checkin_date": today_str,
            "last_checkin_status": "cancelled",
            "last_checkin_reason": "执行超时被自动终止",
        }
    )
    store.save_intl_vault(intl_v)

    mm_pub = store.platforms.upsert_account("minimax", _make_fake_platform_item("minimax", suffix="ar1"), source="import")
    mm_v = store.platforms.load_vault("minimax")
    mm_v[mm_pub["account_id"]].update(
        {
            "last_run_at": fail_time_str,
            "last_run_status": "rate_limited",
            "last_checkin_at": fail_time_str,
            "last_checkin_date": today_str,
            "last_checkin_status": "rate_limited",
            "last_checkin_reason": "上游限流冷却中",
        }
    )
    store.platforms.save_vault("minimax", mm_v)

    # 构造 4 个绝不应自动重试的对照平台：
    # qoder_cn = auth_failed；raccoon = pending（人工滑块）；trae = 今日成功；doubaowork = 禁用失败
    q_pub = store.platforms.upsert_account("qoder_cn", _make_fake_platform_item("qoder_cn", suffix="ar2"), source="import")
    q_v = store.platforms.load_vault("qoder_cn")
    q_v[q_pub["account_id"]].update(
        {
            "last_run_at": fail_time_str,
            "last_run_status": "auth_failed",
            "last_checkin_at": fail_time_str,
            "last_checkin_date": today_str,
            "last_checkin_status": "auth_failed",
            "last_checkin_reason": "登录态已失效（HTTP 401）",
        }
    )
    store.platforms.save_vault("qoder_cn", q_v)

    rc_pub = store.platforms.upsert_account("raccoon", _make_fake_platform_item("raccoon", suffix="ar3"), source="import")
    rc_v = store.platforms.load_vault("raccoon")
    rc_v[rc_pub["account_id"]].update(
        {
            "last_run_at": fail_time_str,
            "last_run_status": "pending",
            "needs_manual_action": True,
            "last_checkin_at": fail_time_str,
            "last_checkin_date": today_str,
            "last_checkin_status": "pending",
            "last_checkin_reason": "需人工前往官网完成滑块领取",
        }
    )
    store.platforms.save_vault("raccoon", rc_v)

    tr_pub = store.platforms.upsert_account("trae", _make_fake_platform_item("trae", suffix="ar4"), source="import")
    tr_v = store.platforms.load_vault("trae")
    tr_v[tr_pub["account_id"]].update(
        {
            "last_run_at": fail_time_str,
            "last_run_status": "ok",
            "last_checkin_at": fail_time_str,
            "last_checkin_date": today_str,
            "last_checkin_status": "ok",
        }
    )
    store.platforms.save_vault("trae", tr_v)

    db_pub = store.platforms.upsert_account(
        "doubaowork", _make_fake_platform_item("doubaowork", suffix="ar5"), source="import", explicit_enabled=False
    )
    db_v = store.platforms.load_vault("doubaowork")
    db_v[db_pub["account_id"]].update(
        {
            "last_run_at": fail_time_str,
            "last_run_status": "error",
            "last_checkin_at": fail_time_str,
            "last_checkin_date": today_str,
            "last_checkin_status": "error",
            "last_checkin_reason": "连接失败",
        }
    )
    store.platforms.save_vault("doubaowork", db_v)

    # 清空因加号自动建出的定时计划，避免整点计划干扰自愈断言
    store.update_scheduler_config(True, [])

    # 1) 未满 15 分钟退避（15:14:59）：绝不触发
    assert sched.tick_once(current_dt=fail_dt + datetime.timedelta(minutes=14, seconds=59)) == []
    assert runner.calls == []

    # 2) 满 15 分钟（15:15:00）：精准触发 cn/intl/minimax 第 1 次自愈补签，绝不触碰对照平台
    t_ar1 = sched.tick_once(current_dt=fail_dt + datetime.timedelta(minutes=15))
    assert len(t_ar1) == 3
    assert [c["edition"] for c in runner.calls] == ["cn", "intl", "minimax"]
    for c in runner.calls:
        assert c["trigger_type"] == "auto_retry"
        assert c["mode"] == "full"
        assert c["only_unsuccessful"] is True

    # 3) 冷却期内（15:25:00）不重复触发
    runner.calls.clear()
    assert sched.tick_once(current_dt=fail_dt + datetime.timedelta(minutes=25)) == []

    # 4) 距第 1 次自愈满 15 分钟（15:30:05）：触发当日第 2 次自愈
    t_ar2 = sched.tick_once(current_dt=fail_dt + datetime.timedelta(minutes=30, seconds=5))
    assert len(t_ar2) == 3
    assert {c["edition"] for c in runner.calls} == {"cn", "intl", "minimax"}

    # 5) 达每日 2 次上限后（16:00:00）：不再触发任何自愈，且全程从未重试 auth_failed 或 pending
    runner.calls.clear()
    assert sched.tick_once(current_dt=fail_dt + datetime.timedelta(minutes=60)) == []
    assert runner.calls == []


# =========================================================================
# 五、前端并发与排程静态契约及 Node 语法与沙盒校验
# =========================================================================


def test_frontend_concurrent_and_auto_schedule_static_contract_and_node_check():
    """核验全部并发与排程前端编号、样式类、纯 UTF-8/LF 编码，以及全部 app-*.js 通过 node --check 与沙盒校验。"""
    static_dir = ROOT_DIR / "panel" / "static"
    html_path = static_dir / "index.html"
    css_path = static_dir / "style.css"
    app_module_files = sorted(static_dir.glob("app-*.js"))
    assert len(app_module_files) >= 3, f"缺少拆分前端脚本模块：{app_module_files}"
    all_js_files = [*app_module_files, static_dir / "app.js"]

    # 1) 编码与行尾强校验：纯 UTF-8 无 BOM + 纯 LF（CR == 0）
    for fpath in [html_path, css_path, *all_js_files]:
        assert fpath.is_file(), f"缺少静态资源：{fpath.name}"
        raw = fpath.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"{fpath.name} 含有非法 UTF-8 BOM"
        assert b"\r" not in raw, f"{fpath.name} 含有非法回车符 CR"
        raw.decode("utf-8")

    html = html_path.read_text(encoding="utf-8")
    css = css_path.read_text(encoding="utf-8")
    js_all = "\n".join(p.read_text(encoding="utf-8") for p in all_js_files)

    # 2) 页面编号契约校验
    for dom_id in (
        "active-runs-chips",
        "logs-active-runs-strip",
        "btn-auto-arrange-schedules",
        "schedule-queued-badge",
    ):
        assert f'id="{dom_id}"' in html, f"index.html 缺少元素编号 #{dom_id}"
        assert dom_id in js_all, f"前端脚本未引用 #{dom_id}"

    # 3) 样式与交互渲染类契约校验
    for cls_name in ("csum-retry-btn", "card-running-pill"):
        assert f".{cls_name}" in css, f"style.css 缺少样式类 .{cls_name}"
        assert cls_name in js_all, f"前端脚本未渲染 .{cls_name}"

    # 4) 关键接口与并发工具函数符号校验
    for sym in (
        "/api/scheduler/auto-arrange",
        "only_unsuccessful",
        "normalizeActiveRunState",
        "findRunningRunForAccount",
        "countRetryableAccounts",
        "auto_schedules_created",
    ):
        assert sym in js_all, f"前端脚本缺少关键契约符号：{sym}"

    # 5) 全部 app-*.js 与 app.js 通过 node --check 语法校验
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("当前环境未安装 node，跳过语法与沙盒校验")
    for js_file in all_js_files:
        proc = subprocess.run(
            [node_bin, "--check", str(js_file)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"{js_file.name} 未通过 node --check：{proc.stderr}"

    # 6) Node 沙盒核验多任务状态归一化、卡片运行中匹配与可补签计数
    sandbox_js = r"""
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const staticDir = process.argv[1];
const ctx = {
  console, Date, Intl, Math, JSON, RegExp, Array, Object, String, Number, Boolean, Set, Map,
  window: {},
  document: { getElementById: () => null, querySelectorAll: () => [] },
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
};
ctx.window = ctx;
ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(staticDir, 'app-config.js'), 'utf8'), ctx);
vm.runInContext(fs.readFileSync(path.join(staticDir, 'app-utils.js'), 'utf8'), ctx);

const u = ctx.CheckinHub && ctx.CheckinHub.utils;
const norm = u.normalizeActiveRunState({
  running: true,
  active_count: 2,
  runs: [
    { run_id: 21, edition: 'cn', account_keys: ['13800000001'] },
    { run_id: 22, edition: 'intl', account_keys: ['uid-intl-1'] },
  ],
});
if (!norm.running || norm.active_count !== 2 || norm.runs.length !== 2) {
  throw new Error('normalizeActiveRunState 异常: ' + JSON.stringify(norm));
}
const hit1 = u.findRunningRunForAccount({ id: '13800000001', enabled: true }, 'cn', norm.runs);
const miss2 = u.findRunningRunForAccount({ id: '13800000002', enabled: true }, 'cn', norm.runs);
if (!hit1 || hit1.run_id !== 21 || miss2 !== null) {
  throw new Error('findRunningRunForAccount 匹配异常');
}
const retryCnt = u.countRetryableAccounts([
  { id: 'a1', enabled: true, health: 'healthy', checkin_status: { state: 'success' } },
  { id: 'a2', enabled: true, health: 'expired', checkin_status: { state: 'auth_failed' } },
  { id: 'a3', enabled: false, health: 'paused', checkin_status: { state: 'failed' } },
  { id: 'a4', enabled: true, health: 'healthy', checkin_status: { state: 'failed' } },
  { id: 'a5', enabled: true, health: 'healthy', checkin_status: { state: 'never' } },
]);
if (retryCnt !== 2) {
  throw new Error('countRetryableAccounts 计数异常: ' + retryCnt);
}
console.log('CONCURRENT_FRONTEND_CONTRACT_OK');
"""
    proc_sb = subprocess.run(
        [node_bin, "-e", sandbox_js, str(static_dir)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_sb.returncode == 0, f"前端并发沙盒测试失败：{proc_sb.stderr}\n{proc_sb.stdout}"
    assert "CONCURRENT_FRONTEND_CONTRACT_OK" in proc_sb.stdout
