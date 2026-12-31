# -*- coding: utf-8 -*-
"""总览签到状态可视化、模式隔离、老数据兼容、精准失败原因提取与前端契约回归测试。"""

import base64
import datetime
import json
import re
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

from panel.platform_parsers import (
    RACCOON_OFFICIAL_HOME_URL,
    extract_global_error_hint,
    parse_platform_run_output,
)
from panel.platforms import (
    GENERIC_PLATFORM_IDS,
    PLATFORM_ORDER,
    parse_platform_import_payload,
)
from panel.runner import parse_intl_run_output, parse_run_output
from panel.server import PanelApp, create_server
from panel.storage import (
    PanelStore,
    apply_run_result_to_vault_entry,
    build_account_checkin_status,
    now_shanghai,
    summarize_accounts_checkin_stats,
)

# 统一 checkin_status 结构必需字段清单
REQUIRED_CHECKIN_STATUS_KEYS = frozenset(
    {
        "state",
        "label",
        "is_today",
        "time",
        "short_time",
        "summary",
        "reason",
        "run_id",
        "mode",
        "last_op_note",
    }
)


def _make_fake_cn_jwt(
    typ: str = "Bearer",
    user: str = "13800000001",
    exp_offset_days: int = 25,
    tag: str = "cn",
    sub: str = "",
) -> str:
    """构造测试专用国内版三段式假令牌（明显测试占位，绝不含真实密钥）。"""
    now = int(time.time())
    hdr = {"alg": "RS256", "typ": "JWT"}
    body = {
        "typ": typ,
        "iss": "https://www.codebuddy.cn/auth/realms/copilot",
        "sub": sub or f"fake-cn-sub-{user}",
        "preferred_username": user,
        "iat": now,
        "exp": now + exp_offset_days * 86400,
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
    """构造测试专用国际版三段式假令牌（明显测试占位，绝不含真实密钥）。"""
    now = int(time.time())
    hdr = {"alg": "RS256", "typ": "JWT"}
    body = {
        "iss": "https://www.workbuddy.ai/auth",
        "sub": uid,
        "iat": now,
        "exp": now + exp_offset_days * 86400,
        "jti": f"FAKE-INTL-JTI-{tag}-TEST-ONLY",
    }

    def _b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64(hdr)}.{_b64(body)}.FAKE_INTL_SIG_{tag}_TEST_ONLY"


def _make_fake_platform_item(pid: str, suffix: str = "01", remark: str = "") -> tuple:
    """构造 6 大扩展平台各自合规的明显假凭据，并返回 (解析后的条目, 需脱敏断言的密钥片段列表)。"""
    if pid == "raccoon":
        at = _make_fake_intl_jwt(uid=f"fake-rc-uid-{suffix}", tag=f"rc_at_{suffix}")
        rt = _make_fake_intl_jwt(uid=f"fake-rc-uid-{suffix}", tag=f"rc_rt_{suffix}")
        payload = json.dumps(
            [{"remark": remark or f"小浣熊测试号{suffix}", "access_token": at, "refresh_token": rt}]
        )
        secrets = [at, rt, f"FAKE_INTL_SIG_rc_at_{suffix}_TEST_ONLY"]
    elif pid == "qoder_cn":
        at = f"dt-FAKE-QODER-CN-AT-{suffix}-TEST-ONLY"
        rt = f"drt-FAKE-QODER-CN-RT-{suffix}-TEST-ONLY"
        payload = json.dumps(
            [{"remark": remark or f"Q国内测试号{suffix}", "access_token": at, "refresh_token": rt}]
        )
        secrets = [at, rt]
    elif pid == "qoder_global":
        at = f"dt-FAKE-QODER-GL-AT-{suffix}-TEST-ONLY"
        rt = f"drt-FAKE-QODER-GL-RT-{suffix}-TEST-ONLY"
        payload = json.dumps(
            [{"remark": remark or f"Q国际测试号{suffix}", "access_token": at, "refresh_token": rt}]
        )
        secrets = [at, rt]
    elif pid == "minimax":
        at = f"mmoat_FAKE_MINIMAX_AT_{suffix}_TEST_ONLY"
        rt = f"mmrt_FAKE_MINIMAX_RT_{suffix}_TEST_ONLY"
        payload = json.dumps(
            [{"remark": remark or f"MM测试号{suffix}", "access_token": at, "refresh_token": rt, "site": "cn"}]
        )
        secrets = [at, rt]
    elif pid == "trae":
        at = _make_fake_intl_jwt(uid=f"fake-trae-uid-{suffix}", tag=f"tr_at_{suffix}")
        rt = f"FAKE_TRAE_RT_{suffix}_TEST_ONLY"
        payload = json.dumps(
            [{"name": remark or f"Trae测试号{suffix}", "accessToken": at, "refreshToken": rt}]
        )
        secrets = [at, rt]
    elif pid == "doubaowork":
        cookie = f"sessionid=FAKE_DOUBAO_SESSION_{suffix}_TEST_ONLY; uid_tt=FAKE_DOUBAO_UID_{suffix}"
        payload = json.dumps([{"remark": remark or f"豆包测试号{suffix}", "cookie": cookie}])
        secrets = [f"FAKE_DOUBAO_SESSION_{suffix}_TEST_ONLY"]
    else:
        raise AssertionError(f"未知测试平台：{pid}")

    parsed = parse_platform_import_payload(pid, payload)
    assert not parsed["errors"], f"{pid} 构造测试假凭据失败：{parsed['errors']}"
    assert len(parsed["items"]) == 1
    return parsed["items"][0], secrets


def _assert_checkin_status_shape(cs: dict) -> None:
    """校验 checkin_status 对象的结构完整性和字段类型约束。"""
    assert isinstance(cs, dict)
    assert REQUIRED_CHECKIN_STATUS_KEYS.issubset(cs.keys()), f"缺少字段：{REQUIRED_CHECKIN_STATUS_KEYS - set(cs.keys())}"
    assert isinstance(cs["state"], str) and cs["state"] in {
        "success",
        "failed",
        "auth_failed",
        "rate_limited",
        "pending",
        "cancelled",
        "not_today",
        "never",
    }
    assert isinstance(cs["label"], str) and cs["label"]
    assert isinstance(cs["is_today"], bool)
    assert isinstance(cs["time"], str)
    assert isinstance(cs["short_time"], str)
    assert isinstance(cs["summary"], str)
    assert isinstance(cs["reason"], str)
    assert isinstance(cs["run_id"], int) and cs["run_id"] >= 0
    assert isinstance(cs["mode"], str)
    assert isinstance(cs["last_op_note"], str)


def _free_port() -> int:
    """分配本机空闲端口用于启动真实测试 HTTP 服务。"""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _start_panel_http(tmp_path: Path, password: str = "FakePass_2026!TestOnly"):
    """启动绑定临时隔离目录的本地真实 HTTP 面板。"""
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
    return server, f"http://127.0.0.1:{port}", app, app.store


def _login_session(base_url: str, password: str = "FakePass_2026!TestOnly") -> tuple:
    """登录本地面板并返回 (requests.Session, 防跨站请求头)。"""
    sess = requests.Session()
    sess.trust_env = False
    hdr = {"X-Requested-With": "fetch"}
    resp = sess.post(f"{base_url}/api/auth/login", headers=hdr, json={"password": password}, timeout=10)
    assert resp.status_code == 200, f"面板测试登录失败：{resp.text}"
    return sess, hdr


# ---------------- 1. 全部 8 大平台统一 checkin_status 结构与脱敏验证 ----------------


def test_all_eight_platforms_expose_unified_checkin_status_schema_and_redact_secrets(tmp_path):
    """验证国内版、国际版与 6 大扩展平台均输出统一 checkin_status 结构，且零明文凭据泄漏。"""
    store = PanelStore(str(tmp_path / "data"))
    all_secrets = []

    # 1) WorkBuddy 国内版
    cn_at = _make_fake_cn_jwt(typ="Bearer", user="13800000011", tag="schema_at")
    cn_rt = _make_fake_cn_jwt(typ="Offline", user="13800000011", tag="schema_rt")
    all_secrets.extend([cn_at, cn_rt, "FAKE_CN_SIG_schema_at_TEST_ONLY"])
    store.upsert_account("13800000011", cn_at, cn_rt, remark="国内主力测试号", enabled=True)
    cn_list = store.list_accounts_public()
    assert len(cn_list) == 1
    _assert_checkin_status_shape(cn_list[0]["checkin_status"])
    assert cn_list[0]["checkin_status"]["state"] == "never"
    assert cn_list[0]["checkin_status"]["is_today"] is False

    # 2) WorkBuddy 国际版
    intl_at = _make_fake_intl_jwt(uid="fake-intl-schema-01", tag="schema_intl_at")
    intl_rt = _make_fake_intl_jwt(uid="fake-intl-schema-01", tag="schema_intl_rt")
    all_secrets.extend([intl_at, intl_rt, "FAKE_INTL_SIG_schema_intl_at_TEST_ONLY"])
    store.upsert_intl_account(
        "fake-intl-schema-01", intl_at, intl_rt, remark="国际主力测试号", nickname="IntlUser", enabled=True
    )
    intl_list = store.list_intl_accounts_public()
    assert len(intl_list) == 1
    _assert_checkin_status_shape(intl_list[0]["checkin_status"])
    assert intl_list[0]["checkin_status"]["state"] == "never"
    assert intl_list[0]["checkin_status"]["is_today"] is False

    # 3) 6 大扩展平台逐一验证
    collected_public = [cn_list, intl_list]
    for idx, pid in enumerate(GENERIC_PLATFORM_IDS, 1):
        item, secrets = _make_fake_platform_item(pid, suffix=f"{idx:02d}")
        all_secrets.extend(secrets)
        pub = store.platforms.upsert_account(pid, item, source="import")
        _assert_checkin_status_shape(pub["checkin_status"])
        assert pub["checkin_status"]["state"] == "never", f"{pid} 初始状态应为 never"
        assert pub["checkin_status"]["is_today"] is False
        listed = store.platforms.list_accounts_public(pid)
        assert len(listed) == 1
        _assert_checkin_status_shape(listed[0]["checkin_status"])
        collected_public.append(listed)

    # 4) 脱敏防泄漏硬校验：全平台脱敏视图中不得出现任何假令牌/Cookie 原文
    dumped = json.dumps(collected_public, ensure_ascii=False)
    for secret in all_secrets:
        assert secret not in dumped, f"脱敏视图意外暴露凭据片段：{secret[:24]}"


def test_build_account_checkin_status_maps_all_eight_states():
    """验证 build_account_checkin_status 对全部 8 种状态及细分标签的精确映射。"""
    today = "2026-12-31"
    yesterday = "2026-12-30"

    # 1) success：今日已签到成功
    cs_ok = build_account_checkin_status(
        {
            "last_checkin_at": f"{today} 08:12:00",
            "last_checkin_date": today,
            "last_checkin_status": "ok",
            "last_checkin_message": "任务全部完成",
            "last_checkin_reason": "",
            "last_checkin_mode": "full",
            "last_checkin_run_id": 11,
        },
        today_str=today,
    )
    _assert_checkin_status_shape(cs_ok)
    assert cs_ok["state"] == "success"
    assert cs_ok["label"] == "今日已签到"
    assert cs_ok["is_today"] is True
    assert cs_ok["short_time"] == "今日 08:12"
    assert cs_ok["reason"] == ""
    assert cs_ok["run_id"] == 11

    # 2) failed：今日签到失败（带具体中文原因）
    cs_fail = build_account_checkin_status(
        {
            "last_checkin_at": f"{today} 08:15:00",
            "last_checkin_date": today,
            "last_checkin_status": "error",
            "last_checkin_message": "代理连接失败（ProxyError）：无法连接本地代理",
            "last_checkin_reason": "代理连接失败（ProxyError）：无法连接本地代理",
            "last_checkin_mode": "full",
            "last_checkin_run_id": 12,
        },
        today_str=today,
    )
    assert cs_fail["state"] == "failed"
    assert cs_fail["label"] == "今日签到失败"
    assert cs_fail["is_today"] is True
    assert "ProxyError" in cs_fail["reason"]
    assert cs_fail["run_id"] == 12

    # 3) failed（非今日上次签到失败）
    cs_old_fail = build_account_checkin_status(
        {
            "last_checkin_at": f"{yesterday} 09:00:00",
            "last_checkin_date": yesterday,
            "last_checkin_status": "error",
            "last_checkin_reason": "上游接口超时",
            "last_checkin_mode": "full",
            "last_checkin_run_id": 10,
        },
        today_str=today,
    )
    assert cs_old_fail["state"] == "failed"
    assert cs_old_fail["label"] == "上次签到失败"
    assert cs_old_fail["is_today"] is False

    # 4) auth_failed：凭据已失效（含外部直接把老字段 last_status 置为 auth_failed 时优先暴露）
    cs_auth = build_account_checkin_status(
        {
            "last_checkin_at": f"{today} 08:00:00",
            "last_checkin_status": "ok",
            "last_status": "auth_failed",
            "last_message": "续期失败：HTTP 401 未授权",
            "last_run_at": f"{today} 09:30:00",
            "last_run_mode": "refresh",
            "last_run_id": 13,
        },
        today_str=today,
    )
    assert cs_auth["state"] == "auth_failed"
    assert cs_auth["label"] == "凭据已失效"
    assert "HTTP 401" in cs_auth["reason"]
    assert cs_auth["run_id"] == 13

    # 5) rate_limited：限流待补签
    cs_rl = build_account_checkin_status(
        {
            "last_checkin_at": f"{today} 08:20:00",
            "last_checkin_status": "rate_limited",
            "last_checkin_reason": "9074 限流冷却中，本轮跳过等待下次补签",
            "last_checkin_mode": "full",
            "last_checkin_run_id": 14,
        },
        today_str=today,
    )
    assert cs_rl["state"] == "rate_limited"
    assert cs_rl["label"] == "限流待补签"
    assert "9074" in cs_rl["reason"]

    # 6) pending：细分「需人工领取（滑块）」与「待开窗（10:00）」
    cs_manual = build_account_checkin_status(
        {
            "last_checkin_at": f"{today} 08:25:00",
            "last_checkin_status": "pending",
            "last_checkin_reason": "上游今日每日积分尚未发放（需人工前往官网完成滑块领取）",
            "needs_manual_action": True,
            "last_checkin_run_id": 15,
        },
        today_str=today,
    )
    assert cs_manual["state"] == "pending"
    assert cs_manual["label"] == "需人工领取"
    assert "滑块" in cs_manual["reason"]

    cs_window = build_account_checkin_status(
        {
            "last_checkin_at": f"{today} 08:30:00",
            "last_checkin_status": "pending",
            "last_checkin_reason": "每日积分活动 10:00（UTC+8）才刷新，稍后重试",
            "needs_manual_action": False,
            "last_checkin_run_id": 16,
        },
        today_str=today,
    )
    assert cs_window["state"] == "pending"
    assert cs_window["label"] == "待开窗"
    assert "10:00" in cs_window["reason"]

    # 7) cancelled：今日任务中止
    cs_cancel = build_account_checkin_status(
        {
            "last_checkin_at": f"{today} 08:35:00",
            "last_checkin_status": "cancelled",
            "last_checkin_reason": "执行超时被自动终止（超出单次运行时间上限）",
            "last_checkin_run_id": 17,
        },
        today_str=today,
    )
    assert cs_cancel["state"] == "cancelled"
    assert cs_cancel["label"] == "今日任务中止"
    assert "超时" in cs_cancel["reason"]

    # 8) not_today：昨日已签到成功 -> 今日待签到
    cs_not_today = build_account_checkin_status(
        {
            "last_checkin_at": f"{yesterday} 08:05:00",
            "last_checkin_date": yesterday,
            "last_checkin_status": "ok",
            "last_checkin_message": "任务全部完成",
            "last_checkin_run_id": 9,
        },
        today_str=today,
    )
    assert cs_not_today["state"] == "not_today"
    assert cs_not_today["label"] == "今日待签到"
    assert cs_not_today["is_today"] is False
    assert "上次成功" in cs_not_today["summary"]
    assert cs_not_today["reason"] == ""

    # 9) never：新导入尚未执行
    cs_never = build_account_checkin_status(
        {"last_status": "pending", "last_message": "刚导入，尚未运行", "last_run_at": ""},
        today_str=today,
    )
    assert cs_never["state"] == "never"
    assert cs_never["label"] == "尚未签到"
    assert cs_never["is_today"] is False


# ---------------- 2. query / refresh 模式隔离与老数据查资产防假冒 ----------------


def test_query_and_refresh_preserve_checkin_status_and_record_last_op_note(tmp_path):
    """验证 query（查资产）与 refresh（续期）绝不覆盖已有今日成功/失败签到，并在 last_op_note 准确体现。"""
    store = PanelStore(str(tmp_path / "data"))

    # 场景 A：国内版账号 1 今日已签成功，账号 2 今日签到失败
    p1, p2 = "13800000101", "13800000102"
    store.upsert_account(p1, _make_fake_cn_jwt("Bearer", p1, tag="q1a"), _make_fake_cn_jwt("Offline", p1, tag="q1r"))
    store.upsert_account(p2, _make_fake_cn_jwt("Bearer", p2, tag="q2a"), _make_fake_cn_jwt("Offline", p2, tag="q2r"))

    store.sync_back_from_engine_state(
        [p1, p2],
        {
            p1: {"status": "ok", "message": "任务全部完成", "reason": "", "summary": {"credits_num": 1200}},
            p2: {
                "status": "error",
                "message": "每日签到失败：上游接口返回 HTTP 503 服务暂时不可用",
                "reason": "每日签到失败：上游接口返回 HTTP 503 服务暂时不可用",
                "summary": {"credits_num": 300},
            },
        },
        mode="full",
        run_id=101,
    )

    # 紧接着对两个账号执行 query（查资产成功，run_id=102）
    store.sync_back_from_engine_state(
        [p1, p2],
        {
            p1: {"status": "ok", "message": "资产与成长状态查询完成", "reason": "", "summary": {"credits_num": 1250}},
            p2: {"status": "ok", "message": "资产与成长状态查询完成", "reason": "", "summary": {"credits_num": 310}},
        },
        mode="query",
        run_id=102,
    )

    pub_after_query = {a["id"]: a for a in store.list_accounts_public()}
    # 账号 1：今日已签到原样保留，资产更新到 1250，last_op_note 标明已查资产
    cs1_q = pub_after_query[p1]["checkin_status"]
    assert cs1_q["state"] == "success"
    assert cs1_q["is_today"] is True
    assert cs1_q["run_id"] == 101
    assert cs1_q["summary"] == "任务全部完成"
    assert "已查资产" in cs1_q["last_op_note"]
    assert pub_after_query[p1]["last_summary"]["credits_num"] == 1250

    # 账号 2：今日签到失败绝对不能被 query 的 ok 洗白成今日已签到！
    cs2_q = pub_after_query[p2]["checkin_status"]
    assert cs2_q["state"] == "failed"
    assert cs2_q["run_id"] == 101
    assert "503" in cs2_q["reason"]
    assert "已查资产" in cs2_q["last_op_note"]
    assert pub_after_query[p2]["last_summary"]["credits_num"] == 310

    # 再执行 refresh（续期成功，run_id=103）
    store.sync_back_from_engine_state(
        [p1, p2],
        {
            p1: {"status": "ok", "message": "刷新令牌续期成功", "reason": "", "summary": {}},
            p2: {"status": "ok", "message": "刷新令牌续期成功", "reason": "", "summary": {}},
        },
        mode="refresh",
        run_id=103,
    )
    pub_after_refresh = {a["id"]: a for a in store.list_accounts_public()}
    assert pub_after_refresh[p1]["checkin_status"]["state"] == "success"
    assert pub_after_refresh[p1]["checkin_status"]["run_id"] == 101
    assert "已续期" in pub_after_refresh[p1]["checkin_status"]["last_op_note"]
    assert pub_after_refresh[p2]["checkin_status"]["state"] == "failed"
    assert pub_after_refresh[p2]["checkin_status"]["run_id"] == 101
    assert "503" in pub_after_refresh[p2]["checkin_status"]["reason"]
    assert "已续期" in pub_after_refresh[p2]["checkin_status"]["last_op_note"]

    # 场景 B：若 refresh 自己遇到凭据失效（auth_failed），必须立即覆盖上报凭据失效，绝不掩盖
    store.sync_back_from_engine_state(
        [p1],
        {p1: {"status": "auth_failed", "message": "续期失败：刷新令牌已失效", "reason": "续期失败：刷新令牌已失效", "summary": {}}},
        mode="refresh",
        run_id=104,
    )
    pub_after_auth_fail = {a["id"]: a for a in store.list_accounts_public()}
    assert pub_after_auth_fail[p1]["checkin_status"]["state"] == "auth_failed"
    assert pub_after_auth_fail[p1]["checkin_status"]["run_id"] == 104

    # 场景 C：国际版同样验证 full 失败后执行 query/refresh 不覆盖签到失败
    uid_i = "fake-intl-iso-01"
    store.upsert_intl_account(
        uid_i,
        _make_fake_intl_jwt(uid_i, tag="iso_at"),
        _make_fake_intl_jwt(uid_i, tag="iso_rt"),
        remark="国际隔离号",
    )
    store.sync_back_from_intl_engine_state(
        [uid_i],
        {uid_i: {"status": "error", "message": "领取失败：网络超时", "reason": "领取失败：网络超时", "summary": {"credits_num": 50}}},
        mode="full",
        run_id=201,
    )
    store.sync_back_from_intl_engine_state(
        [uid_i],
        {uid_i: {"status": "ok", "message": "国际版资产查询完成", "reason": "", "summary": {"credits_num": 55}}},
        mode="query",
        run_id=202,
    )
    intl_pub = store.list_intl_accounts_public()[0]
    assert intl_pub["checkin_status"]["state"] == "failed"
    assert intl_pub["checkin_status"]["run_id"] == 201
    assert "网络超时" in intl_pub["checkin_status"]["reason"]
    assert "已查资产" in intl_pub["checkin_status"]["last_op_note"]

    # 场景 D：扩展平台（Trae + 小浣熊）验证查资产不覆盖签到结果且保护当日人工滑块标记
    tr_item, _ = _make_fake_platform_item("trae", suffix="91", remark="Trae隔离号")
    tr_aid = store.platforms.upsert_account("trae", tr_item)["account_id"]
    store.platforms.sync_back_after_run(
        "trae",
        {tr_aid: {"status": "ok", "message": "今日签到成功，余额 200", "reason": "", "credits_num": 200}},
        mode="full",
        run_id=301,
    )
    store.platforms.sync_back_after_run(
        "trae",
        {tr_aid: {"status": "ok", "message": "已用 10 · 剩余 210", "reason": "", "credits_num": 210}},
        mode="query",
        run_id=302,
    )
    tr_pub = store.platforms.list_accounts_public("trae")[0]
    assert tr_pub["checkin_status"]["state"] == "success"
    assert tr_pub["checkin_status"]["run_id"] == 301
    assert "已查资产" in tr_pub["checkin_status"]["last_op_note"]
    assert tr_pub["last_credits"] == 210

    rc_item, _ = _make_fake_platform_item("raccoon", suffix="92", remark="小浣熊滑块号")
    rc_aid = store.platforms.upsert_account("raccoon", rc_item)["account_id"]
    store.platforms.sync_back_after_run(
        "raccoon",
        {
            rc_aid: {
                "status": "pending",
                "message": "上游今日每日积分尚未发放（需人工前往官网完成滑块领取）",
                "reason": "上游今日每日积分尚未发放（需人工前往官网完成滑块领取）",
                "needs_manual_action": True,
                "manual_action_url": RACCOON_OFFICIAL_HOME_URL,
            }
        },
        mode="full",
        run_id=303,
    )
    store.platforms.sync_back_after_run(
        "raccoon",
        {rc_aid: {"status": "ok", "message": "积分查询完成", "reason": "", "credits_num": 88}},
        mode="query",
        run_id=304,
    )
    rc_pub = store.platforms.list_accounts_public("raccoon")[0]
    assert rc_pub["needs_manual_action"] is True
    assert rc_pub["checkin_status"]["state"] == "pending"
    assert rc_pub["checkin_status"]["label"] == "需人工领取"
    assert rc_pub["checkin_status"]["run_id"] == 303
    assert "已查资产" in rc_pub["checkin_status"]["last_op_note"]


def test_legacy_query_or_refresh_only_never_fakes_today_checked_in():
    """验证老数据仅做过查资产/续期绝不假冒今日已签到，且历史真实签到在首次查资产时自动平滑迁移保护。"""
    today = "2026-12-31"
    legacy_non_checkin_cases = [
        ("资产与成长状态查询完成", "已查资产"),
        ("国际版资产查询完成 · 正常", "已查资产"),
        ("已用 12.5 · 剩余 187.5", "已查资产"),
        ("积分查询完成", "已查资产"),
        ("刷新令牌续期成功", "已续期"),
        ("Qoder 令牌续期成功并已同步回保险库", "已续期"),
        ("国际版令牌续期成功", "已续期"),
    ]
    for msg, expected_note_kw in legacy_non_checkin_cases:
        cs = build_account_checkin_status(
            {
                "last_status": "ok",
                "last_message": msg,
                "last_run_at": f"{today} 09:40:00",
            },
            today_str=today,
        )
        assert cs["state"] == "never", f"老数据非签到文案「{msg}」误判为了 {cs['state']}"
        assert cs["is_today"] is False
        assert expected_note_kw in cs["last_op_note"]

    # 老数据曾于今日真正签到成功（无 last_checkin_* 字段），之后首次执行 query 时须先迁移旧签到再写入 query
    legacy_entry = {
        "last_status": "ok",
        "last_message": "任务全部完成",
        "last_run_at": f"{today} 07:30:00",
    }
    apply_run_result_to_vault_entry(
        legacy_entry,
        {"status": "ok", "message": "资产与成长状态查询完成", "reason": ""},
        run_time=f"{today} 10:00:00",
        mode="query",
        run_id=401,
    )
    legacy_entry["last_run_at"] = f"{today} 10:00:00"
    legacy_entry["last_status"] = "ok"
    legacy_entry["last_message"] = "资产与成长状态查询完成"

    migrated = build_account_checkin_status(legacy_entry, today_str=today)
    assert migrated["state"] == "success"
    assert migrated["is_today"] is True
    assert migrated["time"] == f"{today} 07:30:00"
    assert "已查资产" in migrated["last_op_note"]


# ---------------- 3. 老数据平滑兼容推导与重登/重导清除旧 auth_failed ----------------


def test_legacy_data_smooth_derivation_for_yesterday_cancelled_and_auth_failed():
    """验证无 last_checkin_* 字段的旧版数据能平滑推导出昨日待签、中止与凭据失效等准确状态。"""
    today = "2026-12-31"
    yesterday = "2026-12-30"

    # 昨日成功 -> not_today
    cs_yest = build_account_checkin_status(
        {"last_status": "ok", "last_message": "任务全部完成", "last_run_at": f"{yesterday} 08:00:00"},
        today_str=today,
    )
    assert cs_yest["state"] == "not_today"
    assert cs_yest["label"] == "今日待签到"
    assert cs_yest["is_today"] is False
    assert "12-30 08:00" in cs_yest["summary"]

    # 中止（状态为 cancelled 或 error 文案含中止/超时）-> cancelled
    cs_cancel_1 = build_account_checkin_status(
        {"last_status": "cancelled", "last_message": "任务被手动中止", "last_run_at": f"{today} 08:10:00"},
        today_str=today,
    )
    assert cs_cancel_1["state"] == "cancelled"
    assert cs_cancel_1["label"] == "今日任务中止"

    cs_cancel_2 = build_account_checkin_status(
        {"last_status": "error", "last_message": "执行超时被自动终止", "last_run_at": f"{yesterday} 23:55:00"},
        today_str=today,
    )
    assert cs_cancel_2["state"] == "cancelled"
    assert cs_cancel_2["label"] == "任务已中止"

    # 凭据失效（显式 auth_failed 或 error 文案命中 401/登录态失效/invalid_grant）-> auth_failed
    for raw_entry in (
        {"last_status": "auth_failed", "last_message": "请重新短信登录", "last_run_at": f"{today} 08:11:00"},
        {"last_run_status": "error", "last_run_message": "请求返回 HTTP 401 未授权", "last_run_at": f"{today} 08:12:00"},
        {"last_status": "error", "last_message": "refresh failed: invalid_grant", "last_run_at": f"{yesterday} 19:00:00"},
    ):
        cs_af = build_account_checkin_status(raw_entry, today_str=today)
        assert cs_af["state"] == "auth_failed", f"未推导为 auth_failed：{raw_entry}"
        assert cs_af["label"] == "凭据已失效"
        assert cs_af["reason"]


def test_relogin_reimport_and_refresh_ok_clear_stale_auth_failed(tmp_path):
    """验证重登/重导换发新凭据后自动清除旧 auth_failed，同时对正常已签账号换发凭据不丢失今日签到。"""
    store = PanelStore(str(tmp_path / "data"))

    # 1) 国内版：先 auth_failed -> 重登换新令牌后清除旧 auth_failed
    phone = "13800000201"
    store.upsert_account(phone, _make_fake_cn_jwt("Bearer", phone, tag="af_old_a"), _make_fake_cn_jwt("Offline", phone, tag="af_old_r"))
    store.sync_back_from_engine_state(
        [phone],
        {phone: {"status": "auth_failed", "message": "凭据失效（HTTP 401）", "reason": "凭据失效（HTTP 401）", "summary": {}}},
        mode="full",
        run_id=501,
    )
    assert store.list_accounts_public()[0]["checkin_status"]["state"] == "auth_failed"

    pub_relogin = store.upsert_account(
        phone,
        _make_fake_cn_jwt("Bearer", phone, tag="af_new_a"),
        _make_fake_cn_jwt("Offline", phone, tag="af_new_r"),
        source="sms",
    )
    assert pub_relogin["health"] == "healthy"
    assert pub_relogin["checkin_status"]["state"] == "never"
    assert pub_relogin["checkin_status"]["reason"] == ""

    # 国内版对照：今日正常已签到后换发新令牌，应保留今日已签到记录不被误清空
    store.sync_back_from_engine_state(
        [phone],
        {phone: {"status": "ok", "message": "任务全部完成", "reason": "", "summary": {"credits_num": 500}}},
        mode="full",
        run_id=502,
    )
    pub_keep = store.upsert_account(
        phone,
        _make_fake_cn_jwt("Bearer", phone, tag="keep_new_a"),
        _make_fake_cn_jwt("Offline", phone, tag="keep_new_r"),
        source="import",
    )
    assert pub_keep["checkin_status"]["state"] == "success"
    assert pub_keep["checkin_status"]["run_id"] == 502

    # 2) 国际版：auth_failed 后重新 OAuth 换令牌清除旧 auth_failed
    uid = "fake-intl-recover-01"
    store.upsert_intl_account(uid, _make_fake_intl_jwt(uid, tag="old_ia"), _make_fake_intl_jwt(uid, tag="old_ir"))
    store.sync_back_from_intl_engine_state(
        [uid],
        {uid: {"status": "auth_failed", "message": "国际版凭据已失效（HTTP 401）", "reason": "国际版凭据已失效（HTTP 401）", "summary": {}}},
        mode="full",
        run_id=503,
    )
    assert store.list_intl_accounts_public()[0]["checkin_status"]["state"] == "auth_failed"

    pub_intl_new = store.upsert_intl_account(
        uid, _make_fake_intl_jwt(uid, tag="new_ia"), _make_fake_intl_jwt(uid, tag="new_ir"), source="oauth"
    )
    assert pub_intl_new["health"] == "healthy"
    assert pub_intl_new["checkin_status"]["state"] == "never"

    # 3) 扩展平台（Qoder 国内版）：auth_failed 后重导新凭据清除旧 auth_failed
    q_old_item, _ = _make_fake_platform_item("qoder_cn", suffix="55", remark="Q恢复号")
    q_aid = store.platforms.upsert_account("qoder_cn", q_old_item)["account_id"]
    store.platforms.sync_back_after_run(
        "qoder_cn",
        {q_aid: {"status": "auth_failed", "message": "刷新令牌已失效", "reason": "刷新令牌已失效"}},
        mode="full",
        run_id=504,
    )
    assert store.platforms.list_accounts_public("qoder_cn")[0]["checkin_status"]["state"] == "auth_failed"

    q_new_item = dict(q_old_item)
    q_new_item["credentials"] = {
        "access_token": "dt-FAKE-QODER-CN-AT-55-REFRESHED-TEST-ONLY",
        "refresh_token": "drt-FAKE-QODER-CN-RT-55-REFRESHED-TEST-ONLY",
    }
    q_pub_new = store.platforms.upsert_account("qoder_cn", q_new_item, source="import")
    assert q_pub_new["health"] == "healthy"
    assert q_pub_new["checkin_status"]["state"] == "never"

    # 4) refresh 模式执行成功也可清除此前挂着的 last_checkin_status="auth_failed"
    ref_entry = {
        "last_checkin_at": "2026-12-31 08:00:00",
        "last_checkin_date": "2026-12-31",
        "last_checkin_status": "auth_failed",
        "last_checkin_reason": "旧刷新令牌报错",
        "last_status": "auth_failed",
    }
    apply_run_result_to_vault_entry(
        ref_entry,
        {"status": "ok", "message": "刷新令牌续期成功", "reason": ""},
        run_time="2026-12-31 09:00:00",
        mode="refresh",
        run_id=505,
    )
    ref_entry["last_status"] = "ok"
    ref_entry["last_run_at"] = "2026-12-31 09:00:00"
    ref_entry["last_message"] = "刷新令牌续期成功"
    cs_after_ref = build_account_checkin_status(ref_entry, today_str="2026-12-31")
    assert cs_after_ref["state"] == "never"
    assert "已续期" in cs_after_ref["last_op_note"]


# ---------------- 4. 三大日志解析器超时/分段中止/代理/SSL/堆栈精准 reason 提取 ----------------


def test_parse_cn_run_output_timeout_cancel_and_error_reason_extraction():
    """验证国内版 parse_run_output 在超时、执行期间中止、未轮到中止、代理/SSL/堆栈与签到失败下的精准原因提取。"""
    keys = ["13800000301", "13800000302"]

    # 1) timed_out=True：统一归为 cancelled 且 reason 明确说明超时终止
    res_to = parse_run_output(
        "[08:00:01][账号1] ╭─ 👤 账号1 13*******01\n",
        keys,
        mode="full",
        exit_code=124,
        cancelled=False,
        timed_out=True,
    )
    assert res_to["overall_status"] == "cancelled"
    for k in keys:
        r = res_to["account_results"][k]
        assert r["status"] == "cancelled"
        assert r["checkin_state"] == "cancelled"
        assert "执行超时被自动终止" in r["reason"]

    # 2) cancelled=True：精准区分「执行期间被手动中止」vs「前面阶段中止尚未轮到」
    res_cancel = parse_run_output(
        "[08:00:01][账号1] ╭─ 👤 账号1 13*******01\n"
        "[08:00:02][账号1] 💰 积分: 剩余积分合计999\n",
        keys,
        mode="full",
        exit_code=-15,
        cancelled=True,
        timed_out=False,
    )
    assert res_cancel["overall_status"] == "cancelled"
    assert "执行该账号期间被手动中止" in res_cancel["account_results"][keys[0]]["reason"]
    assert "尚未轮到该账号执行" in res_cancel["account_results"][keys[1]]["reason"]

    # 3) 代理错误（ProxyError）、SSL 错误（SSLError）、全局 Traceback 堆栈提取
    proxy_log = (
        "Traceback (most recent call last):\n"
        '  File "workbuddy_daily.py", line 18, in <module>\n'
        "    resp = requests.get(url)\n"
        "requests.exceptions.ProxyError: Cannot connect to proxy 127.0.0.1:7890\n"
    )
    res_proxy = parse_run_output(proxy_log, [keys[0]], mode="full", exit_code=1)
    r_proxy = res_proxy["account_results"][keys[0]]
    assert r_proxy["status"] == "error"
    assert "代理连接失败" in r_proxy["reason"] and "ProxyError" in r_proxy["reason"]
    assert "日志未返回该账号结果" not in r_proxy["reason"]

    ssl_log = (
        "[08:01:00][账号1] ╭─ 👤 账号1 13*******01\n"
        "[08:01:02][账号1] ❌ 请求失败: SSLError: certificate verify failed\n"
    )
    res_ssl = parse_run_output(ssl_log, [keys[0]], mode="full", exit_code=1)
    r_ssl = res_ssl["account_results"][keys[0]]
    assert r_ssl["status"] == "error"
    assert "HTTPS/TLS 握手失败" in r_ssl["reason"] and "SSLError" in r_ssl["reason"]

    tb_log = (
        "[面板异常] 启动引擎子进程失败\n"
        "Traceback (most recent call last):\n"
        '  File "workbuddy_daily.py", line 1, in <module>\n'
        "    import curl_cffi\n"
        "ModuleNotFoundError: No module named 'curl_cffi'\n"
    )
    res_tb = parse_run_output(tb_log, [keys[0]], mode="full", exit_code=1)
    assert "启动引擎子进程失败" in res_tb["account_results"][keys[0]]["reason"]

    pure_tb_log = (
        "Traceback (most recent call last):\n"
        '  File "workbuddy_daily.py", line 1, in <module>\n'
        "    import fake_missing_pkg\n"
        "ModuleNotFoundError: No module named 'fake_missing_pkg'\n"
    )
    res_pure_tb = parse_run_output(pure_tb_log, [keys[0]], mode="full", exit_code=1)
    assert "缺少 Python 依赖模块" in res_pure_tb["account_results"][keys[0]]["reason"]
    assert "fake_missing_pkg" in res_pure_tb["account_results"][keys[0]]["reason"]

    # 4) 全流程拿到积分但出现明确签到失败且无签到成功行 -> 诚实标为 error 且保留积分快照
    partial_fail_log = (
        "[08:02:01][账号1] ╭─ 👤 账号1 13*******01\n"
        "[08:02:02][账号1] 💰 积分: 剩余积分合计 2500.5\n"
        "[08:02:03][账号1] ❌ 每日签到失败: HTTP 503 服务暂时不可用\n"
    )
    res_pf = parse_run_output(partial_fail_log, [keys[0]], mode="full", exit_code=0)
    r_pf = res_pf["account_results"][keys[0]]
    assert r_pf["status"] == "error"
    assert "每日签到失败" in r_pf["reason"] and "503" in r_pf["reason"]
    assert r_pf["summary"]["credits_num"] == 2500.5


def test_parse_intl_run_output_timeout_cancel_and_error_reason_extraction():
    """验证国际版 parse_intl_run_output 在超时、分段中止、代理/SSL/全局堆栈与领取失败下的精准 reason 提取。"""
    keys = ["fake-intl-p1", "fake-intl-p2"]

    # 1) timed_out=True
    res_to = parse_intl_run_output(
        "[08:10:01] 👤 [1] Intl1 token=FAKE\n",
        keys,
        mode="full",
        exit_code=124,
        cancelled=False,
        timed_out=True,
    )
    assert res_to["overall_status"] == "cancelled"
    for k in keys:
        assert res_to["account_results"][k]["status"] == "cancelled"
        assert "执行超时被自动终止" in res_to["account_results"][k]["reason"]

    # 2) cancelled=True：区分账号 1（已进入执行）与账号 2（尚未轮到）
    res_cancel = parse_intl_run_output(
        "[08:10:01] 👤 [1] Intl1 token=FAKE\n",
        keys,
        mode="full",
        exit_code=-15,
        cancelled=True,
        timed_out=False,
    )
    assert "执行该国际版账号期间被手动中止" in res_cancel["account_results"][keys[0]]["reason"]
    assert "尚未轮到该国际版账号执行" in res_cancel["account_results"][keys[1]]["reason"]

    # 3) 代理 / SSL / 全局异常堆栈
    intl_proxy_log = (
        "Traceback (most recent call last):\n"
        '  File "workbuddy_intl_daily.py", line 42, in main\n'
        "    session.get(url)\n"
        "requests.exceptions.ProxyError: Cannot connect to proxy 127.0.0.1:10808\n"
    )
    res_proxy = parse_intl_run_output(intl_proxy_log, [keys[0]], mode="full", exit_code=1)
    assert "代理连接失败" in res_proxy["account_results"][keys[0]]["reason"]

    intl_ssl_log = (
        "[08:11:01] 👤 [1] Intl1 token=FAKE\n"
        "[08:11:03] ❌ 异常: SSLError: TLSV1_ALERT_INTERNAL_ERROR\n"
    )
    res_ssl = parse_intl_run_output(intl_ssl_log, [keys[0]], mode="full", exit_code=1)
    assert res_ssl["account_results"][keys[0]]["status"] == "error"
    assert "HTTPS/TLS 握手失败" in res_ssl["account_results"][keys[0]]["reason"]

    # 4) 查到积分但领取明确失败 -> 诚实标为 error 且保留积分
    intl_claim_fail = (
        "[08:12:01] 👤 [1] Intl1 token=FAKE\n"
        "[08:12:02] 💰 当前剩余积分: 888.5\n"
        "[08:12:03] ❌ 领取: 失败（HTTP 502 Bad Gateway）\n"
    )
    res_cf = parse_intl_run_output(intl_claim_fail, [keys[0]], mode="full", exit_code=0)
    r_cf = res_cf["account_results"][keys[0]]
    assert r_cf["status"] == "error"
    assert "502" in r_cf["reason"]
    assert r_cf["summary"]["credits_num"] == 888.5


def test_parse_platform_run_output_timeout_cancel_and_global_errors():
    """验证 6 大扩展平台统一解析入口在超时、分段中止、代理/SSL/全局异常及业务态下的精准 reason 提取。"""
    two_records = [
        ("acc_fake_1", {"remark": "测试号1", "label": "测试号1", "credentials": {}}),
        ("acc_fake_2", {"remark": "测试号2", "label": "测试号2", "credentials": {}}),
    ]

    # 1) 小浣熊：超时终止 + 分段中止（1 执行中 / 2 未轮到）
    rc_to = parse_platform_run_output(
        "raccoon",
        "[08:00:01] 👤 [1] 测试号1\n",
        two_records,
        mode="full",
        exit_code=124,
        cancelled=False,
        timed_out=True,
    )
    assert rc_to["overall_status"] == "cancelled"
    assert "执行超时被自动终止" in rc_to["account_results"]["acc_fake_1"]["reason"]
    assert "执行超时被自动终止" in rc_to["account_results"]["acc_fake_2"]["reason"]

    rc_cancel = parse_platform_run_output(
        "raccoon",
        "[08:00:01] 👤 [1] 测试号1\n",
        two_records,
        mode="full",
        exit_code=-15,
        cancelled=True,
        timed_out=False,
    )
    assert rc_cancel["overall_status"] == "cancelled"
    assert "执行该账号期间被手动中止" in rc_cancel["account_results"]["acc_fake_1"]["reason"]
    assert "尚未轮到该账号执行" in rc_cancel["account_results"]["acc_fake_2"]["reason"]

    # 2) Qoder 国内版：全局 ProxyError 堆栈提取，绝不出现空泛错误
    qoder_proxy_log = (
        "Traceback (most recent call last):\n"
        '  File "qoder_checkin.py", line 99, in run\n'
        "    resp = requests.post(endpoint)\n"
        "requests.exceptions.ProxyError: Cannot connect to proxy 127.0.0.1:7897\n"
    )
    qd_proxy = parse_platform_run_output("qoder_cn", qoder_proxy_log, [two_records[0]], mode="full", exit_code=1)
    assert qd_proxy["account_results"]["acc_fake_1"]["status"] == "error"
    assert "代理连接失败" in qd_proxy["account_results"]["acc_fake_1"]["reason"]

    # 3) MiniMax：全局 SSLError 堆栈提取 + 未轮到中止区分
    mm_ssl_log = (
        "Traceback (most recent call last):\n"
        '  File "minimax_checkin.py", line 55, in run\n'
        "    session.get(url)\n"
        "requests.exceptions.SSLError: certificate verify failed: self-signed certificate\n"
    )
    mm_ssl = parse_platform_run_output("minimax", mm_ssl_log, [two_records[0]], mode="full", exit_code=1)
    assert "HTTPS/TLS 握手失败" in mm_ssl["account_results"]["acc_fake_1"]["reason"]

    mm_cancel = parse_platform_run_output(
        "minimax",
        "[08:00:01] 👤 测试号1 正在登录\n",
        two_records,
        mode="full",
        exit_code=-15,
        cancelled=True,
    )
    assert "执行该账号期间被手动中止" in mm_cancel["account_results"]["acc_fake_1"]["reason"]
    assert "尚未轮到该账号执行" in mm_cancel["account_results"]["acc_fake_2"]["reason"]

    # 4) Trae：9074 冷却限流（rate_limited）与面板级致命异常提取
    trae_rl = parse_platform_run_output(
        "trae",
        "[08:05:00] [冷却] 测试号1 今日触发限流跳过\n",
        [two_records[0]],
        mode="full",
        exit_code=0,
    )
    assert trae_rl["account_results"]["acc_fake_1"]["status"] == "rate_limited"
    assert "9074" in trae_rl["account_results"]["acc_fake_1"]["reason"]

    trae_fatal = parse_platform_run_output(
        "trae",
        "[面板异常] Trae 脚本文件缺失，请先同步上游引擎\n",
        [two_records[0]],
        mode="full",
        exit_code=1,
    )
    assert "Trae 脚本文件缺失" in trae_fatal["account_results"]["acc_fake_1"]["reason"]

    # 5) 豆包工作：块级 SSL 错误提取与登录态失效
    db_ssl = parse_platform_run_output(
        "doubaowork",
        "[08:06:00] 👤 账号1\n"
        "[08:06:02] ❌ SSLError: certificate verify failed\n",
        [two_records[0]],
        mode="full",
        exit_code=1,
    )
    assert db_ssl["account_results"]["acc_fake_1"]["status"] == "error"
    assert "HTTPS/TLS 握手失败" in db_ssl["account_results"]["acc_fake_1"]["reason"]

    db_auth = parse_platform_run_output(
        "doubaowork",
        "[08:06:10] 👤 账号1\n"
        "[08:06:11] ⛔ 登录态失效：Cookie 已过期，请重新抓取\n",
        [two_records[0]],
        mode="full",
        exit_code=0,
    )
    assert db_auth["account_results"]["acc_fake_1"]["status"] == "auth_failed"
    assert "Cookie 已过期" in db_auth["account_results"]["acc_fake_1"]["reason"]

    # 6) 直接核验 extract_global_error_hint 忽略正常诊断行，精准定位真实异常
    assert extract_global_error_hint("[08:00:00] 全部执行完成，失败 0 个，无异常\n") == ""


# ---------------- 5. /api/overview 今日签到态势汇总端到端测试 ----------------


def test_api_overview_checkin_today_stats_aggregation(tmp_path):
    """启动真实 HTTP 面板，验证 /api/overview 准确汇总各平台 checkin_today_ok / fail / pending。"""
    server, base, _app, store = _start_panel_http(tmp_path)
    try:
        today_dt = now_shanghai()
        today = today_dt.strftime("%Y-%m-%d")
        yesterday = (today_dt - datetime.timedelta(days=1)).strftime("%Y-%m-%d")

        # 构造国内版 6 个账号覆盖全部统计边界：
        # - 号1：启用 + 今日成功 -> ok (1)
        # - 号2：启用 + 今日失败 -> fail (1)
        # - 号3：启用 + 凭据失效 -> fail (2)
        # - 号4：启用 + 昨日成功(not_today) -> pending (1)
        # - 号5：暂停 + 今日失败 -> 不计入 fail/pending（避免误报）
        # - 号6：暂停 + 今日已成功 -> 仍计入 ok (2)
        cn_phones = [f"1380000040{i}" for i in range(1, 7)]
        for idx, ph in enumerate(cn_phones, 1):
            enabled = idx not in (5, 6)
            store.upsert_account(
                ph,
                _make_fake_cn_jwt("Bearer", ph, tag=f"ov_a{idx}"),
                _make_fake_cn_jwt("Offline", ph, tag=f"ov_r{idx}"),
                remark=f"总览测试国内号{idx}",
                enabled=enabled,
            )
        cn_vault = store.load_vault()
        cn_vault[cn_phones[0]].update(
            {
                "last_checkin_at": f"{today} 08:01:00",
                "last_checkin_date": today,
                "last_checkin_status": "ok",
                "last_checkin_message": "任务全部完成",
                "last_checkin_run_id": 601,
                "last_status": "ok",
                "last_run_at": f"{today} 08:01:00",
            }
        )
        cn_vault[cn_phones[1]].update(
            {
                "last_checkin_at": f"{today} 08:02:00",
                "last_checkin_date": today,
                "last_checkin_status": "error",
                "last_checkin_reason": "上游接口返回 HTTP 500",
                "last_checkin_run_id": 601,
                "last_status": "error",
                "last_run_at": f"{today} 08:02:00",
            }
        )
        cn_vault[cn_phones[2]].update(
            {
                "last_checkin_at": f"{today} 08:03:00",
                "last_checkin_date": today,
                "last_checkin_status": "auth_failed",
                "last_checkin_reason": "刷新令牌已失效",
                "last_checkin_run_id": 601,
                "last_status": "auth_failed",
                "last_run_at": f"{today} 08:03:00",
            }
        )
        cn_vault[cn_phones[3]].update(
            {
                "last_checkin_at": f"{yesterday} 08:04:00",
                "last_checkin_date": yesterday,
                "last_checkin_status": "ok",
                "last_checkin_message": "昨日任务完成",
                "last_checkin_run_id": 599,
                "last_status": "ok",
                "last_run_at": f"{yesterday} 08:04:00",
            }
        )
        cn_vault[cn_phones[4]].update(
            {
                "last_checkin_at": f"{today} 08:05:00",
                "last_checkin_date": today,
                "last_checkin_status": "error",
                "last_checkin_reason": "暂停号不应计入失败",
                "last_checkin_run_id": 601,
                "last_status": "error",
                "last_run_at": f"{today} 08:05:00",
            }
        )
        cn_vault[cn_phones[5]].update(
            {
                "last_checkin_at": f"{today} 08:06:00",
                "last_checkin_date": today,
                "last_checkin_status": "ok",
                "last_checkin_message": "签完后手动暂停",
                "last_checkin_run_id": 601,
                "last_status": "ok",
                "last_run_at": f"{today} 08:06:00",
            }
        )
        store.save_vault(cn_vault)

        # 构造国际版 3 个账号：1 成功 + 1 中止(fail) + 1 从未签到(pending)
        intl_uids = ["fake-ov-intl-1", "fake-ov-intl-2", "fake-ov-intl-3"]
        for idx, uid in enumerate(intl_uids, 1):
            store.upsert_intl_account(
                uid,
                _make_fake_intl_jwt(uid, tag=f"ovi_a{idx}"),
                _make_fake_intl_jwt(uid, tag=f"ovi_r{idx}"),
                remark=f"总览国际号{idx}",
            )
        store.sync_back_from_intl_engine_state(
            [intl_uids[0], intl_uids[1]],
            {
                intl_uids[0]: {"status": "ok", "message": "今日领取成功", "reason": "", "summary": {"credits_num": 100}},
                intl_uids[1]: {
                    "status": "cancelled",
                    "checkin_state": "cancelled",
                    "message": "执行超时被自动终止",
                    "reason": "执行超时被自动终止",
                    "summary": {},
                },
            },
            mode="full",
            run_id=602,
        )

        # 构造扩展平台 Trae（1 成功 + 1 限流待补签 fail）与小浣熊（1 需人工领取 pending）
        tr1, _ = _make_fake_platform_item("trae", suffix="61", remark="Trae成功号")
        tr2, _ = _make_fake_platform_item("trae", suffix="62", remark="Trae限流号")
        tr1_id = store.platforms.upsert_account("trae", tr1)["account_id"]
        tr2_id = store.platforms.upsert_account("trae", tr2)["account_id"]
        store.platforms.sync_back_after_run(
            "trae",
            {
                tr1_id: {"status": "ok", "message": "签到成功", "reason": "", "credits_num": 300},
                tr2_id: {"status": "rate_limited", "message": "9074 限流", "reason": "9074 限流冷却中"},
            },
            mode="full",
            run_id=603,
        )

        rc1, _ = _make_fake_platform_item("raccoon", suffix="63", remark="小浣熊人工号")
        rc1_id = store.platforms.upsert_account("raccoon", rc1)["account_id"]
        store.platforms.sync_back_after_run(
            "raccoon",
            {
                rc1_id: {
                    "status": "pending",
                    "message": "需人工滑块领取",
                    "reason": "需人工滑块领取",
                    "needs_manual_action": True,
                    "manual_action_url": RACCOON_OFFICIAL_HOME_URL,
                }
            },
            mode="full",
            run_id=604,
        )

        # 发起真实 HTTP 请求核验 /api/overview
        sess, _hdr = _login_session(base)
        r_ov = sess.get(f"{base}/api/overview", timeout=10)
        assert r_ov.status_code == 200, r_ov.text
        body = r_ov.json()
        assert body["ok"] is True

        # 国内版统计：ok=2 (号1+号6), fail=2 (号2+号3), pending=1 (号4); 号5 暂停失败不计入
        cn_st = body["stats"]
        assert cn_st["checkin_today_ok"] == 2
        assert cn_st["checkin_today_fail"] == 2
        assert cn_st["checkin_today_pending"] == 1
        assert len(body["accounts"]) == 6
        for acc in body["accounts"]:
            _assert_checkin_status_shape(acc["checkin_status"])

        # 国际版统计：ok=1, fail=1, pending=1
        intl_st = body["intl_stats"]
        assert intl_st["checkin_today_ok"] == 1
        assert intl_st["checkin_today_fail"] == 1
        assert intl_st["checkin_today_pending"] == 1
        assert len(body["intl_accounts"]) == 3
        for acc in body["intl_accounts"]:
            _assert_checkin_status_shape(acc["checkin_status"])

        # 8 大平台矩阵汇总一致性核验
        plat_map = {p["id"]: p for p in body["platforms"]}
        assert set(plat_map.keys()) == set(PLATFORM_ORDER)
        assert plat_map["cn"]["stats"]["checkin_today_ok"] == 2
        assert plat_map["cn"]["stats"]["checkin_today_fail"] == 2
        assert plat_map["cn"]["stats"]["checkin_today_pending"] == 1
        assert plat_map["intl"]["stats"]["checkin_today_ok"] == 1
        assert plat_map["intl"]["stats"]["checkin_today_fail"] == 1
        assert plat_map["intl"]["stats"]["checkin_today_pending"] == 1
        assert plat_map["trae"]["stats"]["checkin_today_ok"] == 1
        assert plat_map["trae"]["stats"]["checkin_today_fail"] == 1
        assert plat_map["trae"]["stats"]["checkin_today_pending"] == 0
        assert plat_map["raccoon"]["stats"]["checkin_today_ok"] == 0
        assert plat_map["raccoon"]["stats"]["checkin_today_fail"] == 0
        assert plat_map["raccoon"]["stats"]["checkin_today_pending"] == 1
        for empty_pid in ("qoder_cn", "qoder_global", "minimax", "doubaowork"):
            assert plat_map[empty_pid]["stats"]["checkin_today_ok"] == 0
            assert plat_map[empty_pid]["stats"]["checkin_today_fail"] == 0
            assert plat_map[empty_pid]["stats"]["checkin_today_pending"] == 0

        # 同步校验扩展平台账号列表接口均带 checkin_status
        r_tr = sess.get(f"{base}/api/platforms/trae/accounts", timeout=10)
        assert r_tr.status_code == 200
        tr_body = r_tr.json()
        assert tr_body["ok"] is True and len(tr_body["accounts"]) == 2
        for acc in tr_body["accounts"]:
            _assert_checkin_status_shape(acc["checkin_status"])
    finally:
        server.shutdown()
        server.server_close()


def test_summarize_accounts_checkin_stats_direct_unit():
    """直接单元测试 summarize_accounts_checkin_stats 对全部状态与暂停开关的边界口径。"""
    sample = [
        {"enabled": True, "checkin_status": {"state": "success"}},
        {"enabled": False, "checkin_status": {"state": "success"}},
        {"enabled": True, "checkin_status": {"state": "failed"}},
        {"enabled": True, "checkin_status": {"state": "auth_failed"}},
        {"enabled": True, "checkin_status": {"state": "cancelled"}},
        {"enabled": True, "checkin_status": {"state": "rate_limited"}},
        {"enabled": True, "checkin_status": {"state": "pending"}},
        {"enabled": True, "checkin_status": {"state": "not_today"}},
        {"enabled": True, "checkin_status": {"state": "never"}},
        {"enabled": False, "checkin_status": {"state": "failed"}},
        {"enabled": False, "checkin_status": {"state": "never"}},
    ]
    stats = summarize_accounts_checkin_stats(sample)
    assert stats == {
        "checkin_today_ok": 2,
        "checkin_today_fail": 4,
        "checkin_today_pending": 3,
    }


# ---------------- 6. 前端静态契约、Node 语法与前后端状态推导口径核验 ----------------


def test_frontend_static_checkin_status_contract_and_node_syntax():
    """核验总览签到状态相关的 HTML/CSS/JS 静态契约、纯 UTF-8/LF 编码，并用 node --check 校验全部 app-*.js。"""
    static_dir = ROOT_DIR / "panel" / "static"
    html_path = static_dir / "index.html"
    css_path = static_dir / "style.css"
    app_module_files = sorted(static_dir.glob("app-*.js"))
    assert len(app_module_files) >= 3, f"缺少拆分前端模块：{app_module_files}"
    all_js_files = [*app_module_files, static_dir / "app.js"]

    # 1) 编码与行尾检查：纯 UTF-8（无 BOM）+ 纯 LF（CR=0）
    for fpath in [html_path, css_path, *all_js_files]:
        assert fpath.is_file(), f"缺少静态文件：{fpath.name}"
        raw = fpath.read_bytes()
        assert not raw.startswith(b"\xef\xbb\xbf"), f"{fpath.name} 含非法 UTF-8 BOM"
        assert b"\r" not in raw, f"{fpath.name} 含非法 CR 回车符"
        raw.decode("utf-8")

    html = html_path.read_text(encoding="utf-8")
    css = css_path.read_text(encoding="utf-8")
    js_all = "\n".join(p.read_text(encoding="utf-8") for p in all_js_files)

    # 2) index.html 契约：含今日签到汇总条与「签到失败」一键筛选按钮
    assert 'id="overview-checkin-summary"' in html, "index.html 缺少 overview-checkin-summary"
    assert 'data-ov-filter="checkin_failed"' in html, 'index.html 缺少 data-ov-filter="checkin_failed"'

    # 3) style.css 契约：含完整签到状态盒、五态配色与失败卡片高亮类及浅色主题覆盖
    for css_selector in (
        ".checkin-status-box",
        ".csb-ok",
        ".csb-fail",
        ".csb-warn",
        ".csb-idle",
        ".is-checkin-failed",
        ".checkin-sum-bar",
    ):
        assert css_selector in css, f"style.css 缺少样式类：{css_selector}"
    for light_selector in (
        '[data-theme="light"] .checkin-status-box.csb-ok',
        '[data-theme="light"] .checkin-status-box.csb-fail',
        '[data-theme="light"] .checkin-status-box.csb-warn',
        '[data-theme="light"] .account-card.is-checkin-failed',
    ):
        assert light_selector in css, f"style.css 缺少浅色主题样式：{light_selector}"

    # 4) 前端 JS 关键函数与交互委托契约
    for symbol in (
        "resolveAccountCheckinStatus",
        "summarizeCheckinStatuses",
        "renderCheckinStatusBox",
        "renderOverviewCheckinSummary",
        "openCheckinRunLog",
        "data-open-run-log",
        "data-ov-quick-filter",
    ):
        assert symbol in js_all, f"前端脚本缺少关键符号：{symbol}"

    # 5) 全部 app-*.js 与 app.js 通过 node --check 语法校验
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("当前环境未安装 node，跳过脚本语法与沙盒校验")
    for js_file in all_js_files:
        proc = subprocess.run(
            [node_bin, "--check", str(js_file)],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert proc.returncode == 0, f"{js_file.name} 未通过 node --check：{proc.stderr}"

    # 6) Node 沙盒轻测 app-utils.js 的旧数据兜底推导与汇总口径与后端保持一致
    sandbox_script = r"""
const fs = require('fs');
const vm = require('vm');
const path = require('path');
const staticDir = process.argv[1];
const ctx = {
  console,
  Date,
  Intl,
  Math,
  JSON,
  RegExp,
  Array,
  Object,
  String,
  Number,
  Boolean,
  Set,
  Map,
  window: {},
  document: { getElementById: () => null, querySelectorAll: () => [] },
  localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
};
ctx.window = ctx;
ctx.globalThis = ctx;
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(path.join(staticDir, 'app-config.js'), 'utf8'), ctx);
vm.runInContext(fs.readFileSync(path.join(staticDir, 'app-utils.js'), 'utf8'), ctx);

const todayStr = new Intl.DateTimeFormat('en-CA', {
  timeZone: 'Asia/Shanghai',
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
}).format(new Date());

const utils = ctx.CheckinHub && ctx.CheckinHub.utils;
if (!utils || typeof utils.resolveAccountCheckinStatus !== 'function') {
  throw new Error('CheckinHub.utils 未正确挂载');
}

// 老数据仅做过查资产绝不能假冒今日已签到，且 last_op_note 标明已查资产
const queryOnly = utils.resolveAccountCheckinStatus({
  last_status: 'ok',
  last_message: '资产与成长状态查询完成',
  last_run_at: todayStr + ' 09:00:00',
});
if (
  queryOnly.state === 'success' ||
  queryOnly.is_today !== false ||
  (queryOnly.state !== 'never' && queryOnly.state !== 'not_today') ||
  !String(queryOnly.last_op_note || '').includes('已查资产')
) {
  throw new Error('前端旧数据查资产误判: ' + JSON.stringify(queryOnly));
}

// 后端已下发 checkin_status 时直接透传准确状态与原因
const failedAcc = utils.resolveAccountCheckinStatus({
  checkin_status: {
    state: 'failed',
    label: '今日签到失败',
    is_today: true,
    time: todayStr + ' 08:30:00',
    short_time: '今日 08:30',
    summary: '',
    reason: '代理连接失败（ProxyError）',
    run_id: 99,
    mode: 'full',
    last_op_note: '今日 09:10 已查资产',
  },
});
if (failedAcc.state !== 'failed' || !failedAcc.reason.includes('ProxyError') || failedAcc.run_id !== 99) {
  throw new Error('前端透传 checkin_status 异常: ' + JSON.stringify(failedAcc));
}

const sum = utils.summarizeCheckinStatuses([
  { enabled: true, checkin_status: { state: 'success' } },
  { enabled: true, checkin_status: { state: 'failed' } },
  { enabled: true, checkin_status: { state: 'pending' } },
  { enabled: true, checkin_status: { state: 'never' } },
]);
if (sum.ok !== 1 || sum.hardFail !== 1 || sum.warn !== 1 || sum.fail !== 2 || sum.idle !== 1) {
  throw new Error('前端汇总计数异常: ' + JSON.stringify(sum));
}
console.log('FRONTEND_SANDBOX_CONTRACT_OK');
"""
    proc_sb = subprocess.run(
        [node_bin, "-e", sandbox_script, str(static_dir)],
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert proc_sb.returncode == 0, f"前端沙盒契约测试失败：{proc_sb.stderr}\n{proc_sb.stdout}"
    assert "FRONTEND_SANDBOX_CONTRACT_OK" in proc_sb.stdout
