# -*- coding: utf-8 -*-
"""WorkBuddy 自动签到管理面板核心单元测试、回归测试与真实 HTTP 端到端测试。"""

import base64
import datetime
import gc
import json
import os
import socket
import sys
import threading
import time
import warnings
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from panel.auth import AuthManager
from panel.login_client import (
    LOGIN_URL,
    REFRESH_URL,
    SEND_SMS_URL,
    login_with_sms,
    normalize_phone,
    send_sms_code,
    verify_and_refresh_token,
)
from panel.runner import (
    MAX_LIVE_LINES,
    NOTIFY_CHANNEL_LABELS,
    RunManager,
    _parse_telegram_targets,
    build_run_telegram_report,
    parse_run_output,
    sanitize_log_line,
    send_direct_test_notification,
    send_telegram_message,
)
from panel.scheduler import ScheduleManager
from panel.server import PanelApp, create_server
from panel.storage import (
    CREDENTIAL_EXPORT_FORMATS,
    PanelStore,
    TZ_SHANGHAI,
    _atomic_write_json,
    inspect_token_meta,
    mask_secret_preview,
    now_shanghai,
    parse_credential_lines,
    parse_credential_payload,
    validate_credential_pair,
)


def make_fake_jwt(
    typ: str = "Bearer",
    iss: str = "https://www.codebuddy.cn/auth/realms/copilot",
    user: str = "13800000001",
    exp_offset_days: int = 25,
    tag: str = "init",
    sub: str = "",
    raw_exp=None,
) -> str:
    """构造测试专用的明显假签名三段式令牌，不含任何真实密钥。"""
    now = int(time.time())
    header = {"alg": "RS256", "typ": "JWT"}
    payload = {
        "typ": typ,
        "iss": iss,
        "sub": sub or f"fake-uid-{user}",
        "preferred_username": user,
        "iat": now,
        "exp": (now + exp_offset_days * 86400) if raw_exp is None else raw_exp,
        "jti": f"fake-test-only-{tag}",
    }

    def _b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    return f"{_b64(header)}.{_b64(payload)}.fake_sig_test_only_{tag}"


# ---------------- 1. 凭据解析与校验测试 ----------------


def test_credential_validation_blocks_bad_inputs():
    at = make_fake_jwt(typ="Bearer", user="13800000001")
    rt = make_fake_jwt(typ="Offline", user="13800000001")
    assert validate_credential_pair(at, rt) == []

    # 顺序写反必须被拦截
    swapped_errs = validate_credential_pair(rt, at)
    assert len(swapped_errs) >= 2

    # 加密信封必须被拦截
    enc_errs = validate_credential_pair('{"$wbEncrypted":true,"envelope":"abc"}', rt)
    assert any("加密信封" in e for e in enc_errs)

    # 非国内签发域必须被拦截
    bad_iss = make_fake_jwt(typ="Bearer", iss="https://intl.example.com/auth")
    iss_errs = validate_credential_pair(bad_iss, rt)
    assert any("签发域" in e for e in iss_errs)


def test_credential_validation_blocks_mismatched_subject_and_whitespace():
    at1 = make_fake_jwt(typ="Bearer", user="13800000001", sub="fake-sub-aaa")
    rt2 = make_fake_jwt(typ="Offline", user="13800000002", sub="fake-sub-bbb")
    errs = validate_credential_pair(at1, rt2)
    assert any("主体不一致" in e for e in errs)

    # 签名段夹杂空格或换行必须被拦截
    bad_space = at1 + " trailing"
    space_errs = validate_credential_pair(bad_space, "")
    assert any("格式不正确" in e for e in space_errs)

    # 异常溢出时间戳不应导致 inspect_token_meta 崩溃
    huge_exp_tok = make_fake_jwt(typ="Bearer", user="13800000001", raw_exp=999999999999999999)
    meta = inspect_token_meta(huge_exp_tok)
    assert meta["present"] is True
    assert meta["exp_ts"] == 0
    assert meta["exp_str"] == ""


def test_parse_credential_lines_mixed():
    at1 = make_fake_jwt(typ="Bearer", user="13800000001")
    rt1 = make_fake_jwt(typ="Offline", user="13800000001")
    at2 = make_fake_jwt(typ="Bearer", user="13800000002")
    rt2 = make_fake_jwt(typ="Offline", user="13800000002")
    raw = "\n".join(
        [
            f"13800000001:{at1}:{rt1}",
            f"{at2}:{rt2}",
            '{"$wbEncrypted":true}',
            "invalid-line-without-jwt",
        ]
    )
    items, errs = parse_credential_lines(raw)
    assert len(items) == 2
    assert items[0]["phone"] == "13800000001"
    assert items[1]["phone"] == "13800000002"
    assert len(errs) == 2


def test_parse_credential_lines_two_parts_at_and_email_with_at():
    at1 = make_fake_jwt(typ="Bearer", user="13800000001")
    rt1 = make_fake_jwt(typ="Offline", user="13800000001")
    at2 = make_fake_jwt(typ="Bearer", user="demo@example.test")
    rt2 = make_fake_jwt(typ="Offline", user="demo@example.test")
    # 两段式 手机号:AT 应正确识别为访问令牌；含 @ 的邮箱标识不应被拆行；@eyJ 仍能拆行
    raw = f"13800000001:{at1}\ndemo@example.test:{at2}:{rt2}@{rt1}"
    items, errs = parse_credential_lines(raw)
    assert errs == []
    assert len(items) == 3
    assert items[0]["access_token"] == at1 and items[0]["refresh_token"] == ""
    assert items[1]["phone"] == "demo@example.test" and items[1]["refresh_token"] == rt2
    assert items[2]["phone"] == "13800000001" and items[2]["refresh_token"] == rt1


# ---------------- 2. 令牌保险库隔离、状态恢复、配置校验与连接关闭测试 ----------------


def test_vault_isolation_and_no_secret_leak(tmp_path):
    store = PanelStore(str(tmp_path / "data"))
    at1 = make_fake_jwt(typ="Bearer", user="13800000001", tag="a1")
    rt1 = make_fake_jwt(typ="Offline", user="13800000001", tag="r1")
    at2 = make_fake_jwt(typ="Bearer", user="13800000002", tag="a2")
    rt2 = make_fake_jwt(typ="Offline", user="13800000002", tag="r2")

    store.upsert_account("13800000001", at1, rt1, remark="主力号", enabled=True)
    store.upsert_account("13800000002", at2, rt2, remark="暂停号", enabled=False)

    public_list = store.list_accounts_public()
    dumped = json.dumps(public_list, ensure_ascii=False)
    assert at1 not in dumped
    assert rt1 not in dumped
    assert "fake_sig_test_only" not in dumped

    # 同步到引擎状态目录时，仅应包含已启用的账号 1
    selected = store.prepare_engine_state()
    assert selected == ["13800000001"]
    state_json = json.loads((store.state_dir / "wb_refresh_tokens.json").read_text(encoding="utf-8"))
    assert list(state_json.keys()) == ["13800000001"]

    # 模拟引擎轮换了账号 1 的新令牌并回写
    new_at1 = make_fake_jwt(typ="Bearer", user="13800000001", tag="rotated_a1")
    new_rt1 = make_fake_jwt(typ="Offline", user="13800000001", tag="rotated_r1")
    state_json["13800000001"] = {
        "access_token": new_at1,
        "refresh_token": new_rt1,
        "updated": "2026-12-03 10:00",
    }
    (store.state_dir / "wb_refresh_tokens.json").write_text(json.dumps(state_json), encoding="utf-8")
    store.sync_back_from_engine_state(
        selected,
        {"13800000001": {"status": "ok", "message": "任务全部完成", "summary": {"credits_num": 5120.5}}},
    )

    vault = store.load_vault()
    assert vault["13800000001"]["refresh_token"] == new_rt1
    assert vault["13800000001"]["access_token"] == new_at1
    # 暂停账号凭据必须原样保留
    assert vault["13800000002"]["refresh_token"] == rt2
    assert vault["13800000002"]["enabled"] is False


def test_upsert_clears_auth_failed_preserves_rt_and_rejects_corrupt_sync(tmp_path):
    store = PanelStore(str(tmp_path / "data"))
    at_old = make_fake_jwt(typ="Bearer", user="13800000001", tag="old_at")
    rt_old = make_fake_jwt(typ="Offline", user="13800000001", tag="old_rt")
    store.upsert_account("13800000001", at_old, rt_old, remark="旧号", enabled=True)

    # 先模拟一次鉴权失败
    store.prepare_engine_state()
    store.sync_back_from_engine_state(
        ["13800000001"],
        {"13800000001": {"status": "auth_failed", "message": "凭据失效", "summary": {}}},
    )
    pub_bad = store.list_accounts_public()[0]
    assert pub_bad["health"] == "expired"

    # 重新登录后换发新凭据，必须立即解除旧的 auth_failed 告警
    at_new = make_fake_jwt(typ="Bearer", user="13800000001", tag="new_at")
    rt_new = make_fake_jwt(typ="Offline", user="13800000001", tag="new_rt")
    pub_ok = store.upsert_account("13800000001", at_new, rt_new, source="sms")
    assert pub_ok["health"] == "healthy"
    assert pub_ok["last_status"] == "pending"

    # 若后续仅导入新的 AT 而未附带 RT，应自动保留旧的同账号 RT
    at_new2 = make_fake_jwt(typ="Bearer", user="13800000001", tag="new_at2")
    store.upsert_account("13800000001", at_new2, "", source="import")
    vault = store.load_vault()
    assert vault["13800000001"]["access_token"] == at_new2
    assert vault["13800000001"]["refresh_token"] == rt_new

    # 若引擎状态文件被写入损坏的假令牌，sync_back 绝不能覆盖掉保险库内的合法令牌
    (store.state_dir / "wb_refresh_tokens.json").write_text(
        json.dumps({"13800000001": {"access_token": "corrupted-token", "refresh_token": "bad"}}),
        encoding="utf-8",
    )
    store.sync_back_from_engine_state(
        ["13800000001"],
        {"13800000001": {"status": "ok", "message": "正常", "summary": {}}},
    )
    vault_after = store.load_vault()
    assert vault_after["13800000001"]["access_token"] == at_new2
    assert vault_after["13800000001"]["refresh_token"] == rt_new


def test_config_validation_boundaries(tmp_path):
    store = PanelStore(str(tmp_path / "data"))

    # 任务参数拒绝 NaN、Inf、布尔值与非法字符串
    with pytest.raises(ValueError, match="有效数值"):
        store.update_task_options({"action_gap": float("nan")})
    with pytest.raises(ValueError, match="有效数值"):
        store.update_task_options({"action_gap": float("inf")})
    with pytest.raises(ValueError, match="整数"):
        store.update_task_options({"mp_gap": True})
    with pytest.raises(ValueError, match="整数"):
        store.update_task_options({"keep_runs": "abc"})

    # 定时计划拒绝重复的启用时间点，但允许一条启用、一条禁用
    with pytest.raises(ValueError, match="重复的启用时间点"):
        store.update_scheduler_config(
            True,
            [
                {"name": "早签1", "time": "07:00", "mode": "full", "enabled": True},
                {"name": "早签2", "time": "07:00", "mode": "query", "enabled": True},
            ],
        )
    res_sch = store.update_scheduler_config(
        True,
        [
            {"name": "早签1", "time": "07:00", "mode": "full", "enabled": True},
            {"name": "备用", "time": "07:00", "mode": "query", "enabled": False},
        ],
    )
    assert len(res_sch["schedules"]) == 2

    # 通知配置校验 URL 协议与 clear_fields 类型，同时允许企业微信仅填纯密钥
    with pytest.raises(ValueError, match="清空字段清单"):
        store.update_notify_config({"policy": "fail", "clear_fields": "bark_url"})
    with pytest.raises(ValueError, match="http:// 或 https://"):
        store.update_notify_config({"policy": "fail", "bark_url": "file:///etc/passwd"})
    notify_pub = store.update_notify_config({"policy": "fail", "wecom_webhook": "FAKE-WECOM-KEY-0000"})
    assert "wecom" in notify_pub["configured_channels"]


def test_sqlite_connections_closed_without_resource_warning(tmp_path):
    store = PanelStore(str(tmp_path / "data"))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always", ResourceWarning)
        for i in range(15):
            rid = store.create_run("manual", "full", "", 1)
            store.finish_run(rid, "success", 0.5, 0, 1, 0, {}, f"日志 {i}")
            store.list_runs(limit=10)
            store.get_run_detail(rid)
            store.create_session(f"fake-hash-{i}", 3600, "127.0.0.1", "pytest")
            assert store.verify_session(f"fake-hash-{i}") is True
            store.record_login_attempt("127.0.0.1", False)
            store.count_recent_failures("127.0.0.1")
        gc.collect()
    res_warns = [w for w in caught if issubclass(w.category, ResourceWarning)]
    assert res_warns == []


# ---------------- 3. 日志脱敏与多模式结果解析测试 ----------------


def test_log_sanitization_strips_jwt_and_bearer():
    fake_tok = make_fake_jwt(typ="Bearer", user="13800000001", tag="leakcheck")
    line = f"\x1b[32mAuthorization: Bearer {fake_tok} raw={fake_tok}\x1b[0m"
    safe = sanitize_log_line(line)
    assert "eyJ" not in safe
    assert "leakcheck" not in safe
    assert "<令牌已脱敏>" in safe


def test_log_sanitization_strips_headers_json_and_notify_secrets():
    raw = (
        'X-Refresh-Token: FAKE_RT_SECRET_9999 '
        '{"accessToken":"FAKE_AT_VAL_8888","refreshToken":"FAKE_RT_VAL_7777"} '
        'https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=FAKE-WECOM-KEY-1234 '
        'sctp1234tFAKEKEY99999 custom=FAKE-PUSHPLUS-SECRET-6666'
    )
    safe = sanitize_log_line(raw, extra_secrets=["FAKE-PUSHPLUS-SECRET-6666"])
    for leaked in (
        "FAKE_RT_SECRET_9999",
        "FAKE_AT_VAL_8888",
        "FAKE_RT_VAL_7777",
        "FAKE-WECOM-KEY-1234",
        "sctp1234tFAKEKEY99999",
        "FAKE-PUSHPLUS-SECRET-6666",
    ):
        assert leaked not in safe
    assert "<令牌已脱敏>" in safe
    assert "<密钥已脱敏>" in safe


def test_parse_output_never_false_green_on_all_401():
    """核心回归用例：即便引擎返回退出码 0，若全部账号凭据失效，必须判定为 failed 而非 success。"""
    sample_log = """
[07:56:46][账号1]   ❌ 凭据失效（HTTP 401）：AT/RT 已过期或被轮换
[07:56:49][账号2]   ❌ 凭据失效（HTTP 401）：AT/RT 已过期或被轮换
📊 各账号运行报告

👤 账号1  13*******01
   💰 暂无数据
   📊 暂无数据
   🌱 等级? | 签到连签?天 | 活跃连签?天 | 能量?
   ⏳ 未完成: 凭据失效

👤 账号2  13*******02
   💰 暂无数据
   📊 暂无数据
   🌱 等级? | 签到连签?天 | 活跃连签?天 | 能量?
   ⏳ 未完成: 凭据失效

📊 ══ 总计 ══
"""
    res = parse_run_output(
        sample_log,
        selected_keys=["13800000001", "13800000002"],
        mode="full",
        exit_code=0,
        cancelled=False,
    )
    assert res["overall_status"] == "failed"
    assert res["ok_accounts"] == 0
    assert res["fail_accounts"] == 2
    assert res["account_results"]["13800000001"]["status"] == "auth_failed"


def test_parse_output_partial_and_success():
    sample_log = """
📊 各账号运行报告

👤 账号1  13*******01
   💰 积分: 4489.44 → 4494.63（本轮 +5.19）
   📊 共74类资源，本月已使用4494次
   🌱 等级4 | 签到连签58天 | 活跃连签26天 | 能量5
   ✅ 桌面成长任务已全部完成！

👤 账号2  13*******02
   💰 暂无数据
   📊 暂无数据
   🌱 等级? | 签到连签?天 | 活跃连签?天 | 能量?
   ⏳ 桌面任务未完成: 凭据失效

📊 ══ 总计 ══
"""
    res = parse_run_output(
        sample_log,
        selected_keys=["13800000001", "13800000002"],
        mode="full",
        exit_code=0,
    )
    assert res["overall_status"] == "partial"
    assert res["ok_accounts"] == 1
    assert res["fail_accounts"] == 1
    sm1 = res["account_results"]["13800000001"]["summary"]
    assert sm1["credits_num"] == 4494.63
    assert sm1["level"] == "4"
    assert sm1["checkin_streak"] == "58"
    assert sm1["active_streak"] == "26"
    assert sm1["energy"] == "5"


def test_parse_output_real_engine_live_logs_without_report_block():
    """核心回归：真实引擎在 WORKBUDDY_NOTIFY=fail/off 时不会打印「各账号运行报告」区块，必须准确解析实时 stdout。"""
    full_live_log = """
[07:00:01][账号1] ╭─ 👤 账号1  13*******01
[07:00:02][账号1] 💰 积分: 剩余积分合计4494.63（主套餐剩余4494.63(共5000,已用505.37)）
   ⏳ 积分有效期：最早到期 2027-01-01
[07:00:03][账号1] 📊 用量: 共74类资源，本月已使用4494次
[07:00:04][账号1] 🌱 成长: 等级4 签到连签58天 活跃连签26天 能量5 累签100天
[07:01:20][账号1] 🏁 13*******01: 桌面成长任务完成23/23（任务行 桌面23 / 小程序6 / 等级3） 等级4 剩余: 无
ℹ️ 本轮无异常，按 WORKBUDDY_NOTIFY=fail 跳过推送
"""
    res_full = parse_run_output(full_live_log, selected_keys=["13800000001"], mode="full", exit_code=0)
    assert res_full["overall_status"] == "success"
    assert res_full["ok_accounts"] == 1
    sm = res_full["account_results"]["13800000001"]["summary"]
    assert sm["credits_num"] == 4494.63
    assert "最早到期 2027-01-01" in sm["credits_expiry"]
    assert sm["usage_text"] == "共74类资源，本月已使用4494次"
    assert sm["level"] == "4"
    assert sm["checkin_streak"] == "58"
    assert sm["active_streak"] == "26"
    assert sm["energy"] == "5"
    assert sm["all_done"] is True

    # 并发查询模式（无 🏁 行且两账号交错输出）
    query_live_log = """
[07:05:01][账号1] ╭─ 👤 账号1  13*******01
[07:05:01][账号2] ╭─ 👤 账号2  13*******02
[07:05:02][账号2] 💰 积分: 剩余积分合计1200（主套餐剩余1200(共2000,已用800)）
[07:05:02][账号1] 💰 积分: 剩余积分合计3300.5（主套餐剩余3300.5(共5000,已用1699.5)）
[07:05:03][账号2] 📊 用量: 共10类资源，本月已使用20次
[07:05:03][账号2] 🌱 成长: 等级2 签到连签5天 活跃连签3天 能量2 累签10天
[07:05:04][账号1] 📊 用量: 共74类资源，本月已使用4494次
[07:05:04][账号1] 🌱 成长: 等级4 签到连签58天 活跃连签26天 能量5 累签100天
"""
    res_q = parse_run_output(
        query_live_log,
        selected_keys=["13800000001", "13800000002"],
        mode="query",
        exit_code=0,
    )
    assert res_q["overall_status"] == "success"
    assert res_q["ok_accounts"] == 2
    assert res_q["account_results"]["13800000001"]["summary"]["credits_num"] == 3300.5
    assert res_q["account_results"]["13800000002"]["summary"]["credits_num"] == 1200.0


def test_parse_output_refresh_mode_matches_engine_masked_phone_and_no_false_green():
    """核心回归：refresh 模式引擎输出脱敏号 13*******01，必须精准匹配成功/失败，杜绝失败假绿。"""
    refresh_log = """
╔═══════════════════════════════════╗
║ 🔐 WorkBuddy Token 续期工具       ║
╚═══════════════════════════════════╝
   🔄 13*******01 token已续期
   ⚠️ 13*******02 续期失败: invalid_grant
✅ 共续期 1 个账号: 13800000001
📄 WORKBUDDY_ACCESS_TOKEN.txt 已同步更新
"""
    res = parse_run_output(
        refresh_log,
        selected_keys=["13800000001", "13800000002"],
        mode="refresh",
        exit_code=0,
    )
    assert res["overall_status"] == "partial"
    assert res["ok_accounts"] == 1
    assert res["fail_accounts"] == 1
    assert res["account_results"]["13800000001"]["status"] == "ok"
    assert res["account_results"]["13800000002"]["status"] == "auth_failed"
    assert "invalid_grant" in res["account_results"]["13800000002"]["message"]

    # 全部续期失败时必须判 failed，绝不因 exit_code==0 判绿
    all_fail_log = """
   ⚠️ 13*******01 续期失败: token revoked
⚠️ 无账号续期（检查 wb_refresh_tokens.json 是否存在）
"""
    res_fail = parse_run_output(all_fail_log, selected_keys=["13800000001"], mode="refresh", exit_code=0)
    assert res_fail["overall_status"] == "failed"
    assert res_fail["account_results"]["13800000001"]["status"] == "auth_failed"


def test_parse_output_special_statuses_and_401_recovery():
    # 账号 1：401 后自动续期恢复成功；账号 2：企业版跳过；账号 3：账号受限 11140
    log = """
[07:00:01][账号1]   🔄 401 后已续期一次，重试当前账号
[07:00:02][账号1] 💰 积分: 剩余积分合计500（主套餐剩余500(共500,已用0)）
[07:00:03][账号1] 🌱 成长: 等级2 签到连签3天 活跃连签2天 能量1 累签5天
[07:00:10][账号1] 🏁 13*******01: 桌面成长任务完成5/5 等级2 剩余: 无
[07:00:11][账号2]   🏢 企业版账号：无个人成长体系（上游对签到/成长端点一律拒绝，实测口径）
[07:00:12][账号3]   🚫 WorkBuddy 账号受限（HTTP 403 / 11140）：本轮停止，不刷新、不重试
"""
    res = parse_run_output(
        log,
        selected_keys=["13800000001", "13800000002", "13800000003"],
        mode="full",
        exit_code=0,
    )
    assert res["overall_status"] == "partial"
    assert res["account_results"]["13800000001"]["status"] == "ok"
    assert res["account_results"]["13800000002"]["status"] == "error"
    assert "企业版" in res["account_results"]["13800000002"]["message"]
    assert res["account_results"]["13800000003"]["status"] == "error"
    assert "11140" in res["account_results"]["13800000003"]["message"]

    # 补签重试模式：账号 1 成功、账号 2 AT 为空鉴权失败
    sr_log = """
[07:10:01][账号1] ✅补签完成
[07:10:02][账号2] ❌ AT 为空，跳过
🏁 本次补签检查完成，触发账号数: 1
"""
    res_sr = parse_run_output(
        sr_log,
        selected_keys=["13800000001", "13800000002"],
        mode="sign_retry",
        exit_code=0,
    )
    assert res_sr["overall_status"] == "partial"
    assert res_sr["account_results"]["13800000001"]["status"] == "ok"
    assert res_sr["account_results"]["13800000002"]["status"] == "auth_failed"


# ---------------- 4. 认证限流、并发防爆破与会话吊销测试 ----------------


def test_auth_bruteforce_and_session_revocation(tmp_path):
    store = PanelStore(str(tmp_path / "data"))
    auth = AuthManager(store)
    auth.set_password("StrongPass_2026")

    # 连续 5 次错密后第 6 次触发 429 锁定
    for _ in range(5):
        ok, _, code = auth.login("wrong-pass", "10.0.0.9", "pytest")
        assert not ok and code == 401
    ok, msg, code = auth.login("StrongPass_2026", "10.0.0.9", "pytest")
    assert not ok and code == 429 and "5 分钟" in msg

    # 另一来源 IP 先错 4 次再成功登录，成功后历史失败计数应清零，再错 1 次不应立即被锁
    for _ in range(4):
        ok, _, code = auth.login("wrong-again", "10.0.0.10", "pytest")
        assert not ok and code == 401
    ok, raw_tok, code = auth.login("StrongPass_2026", "10.0.0.10", "pytest")
    assert ok and code == 200
    ok_after, _, code_after = auth.login("wrong-once-more", "10.0.0.10", "pytest")
    assert not ok_after and code_after == 401

    cookie = f"wb_panel_session={raw_tok}"
    assert auth.is_authenticated(cookie) is True

    # 修改密码后旧会话必须立即失效
    auth.set_password("NewStrongPass_2026", clear_sessions=True)
    assert auth.is_authenticated(cookie) is False


def test_auth_concurrent_bruteforce_serialized(tmp_path):
    store = PanelStore(str(tmp_path / "data"))
    auth = AuthManager(store)
    auth.set_password("StrongPass_2026")

    codes = []
    lock = threading.Lock()
    barrier = threading.Barrier(8)

    def _attack():
        barrier.wait()
        _, _, c = auth.login("bad-password", "10.0.0.88", "pytest-concurrent")
        with lock:
            codes.append(c)

    threads = [threading.Thread(target=_attack) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # 严格只允许 5 次进入密码校验返回 401，剩余 3 次必被拦截返回 429
    assert codes.count(401) == 5
    assert codes.count(429) == 3


# ---------------- 5. 短信登录与刷新客户端边界测试 ----------------


def test_login_client_non_json_and_upstream_headers():
    bad_resp = MagicMock()
    bad_resp.status_code = 502
    bad_resp.json.side_effect = ValueError("not json")
    with patch("panel.login_client.requests.Session.post", return_value=bad_resp):
        r1 = send_sms_code("13800000001")
        assert r1["ok"] is False and "502" in r1["message"]

    list_resp = MagicMock()
    list_resp.status_code = 200
    list_resp.json.return_value = ["unexpected-list"]
    with patch("panel.login_client.requests.Session.post", return_value=list_resp):
        r2 = login_with_sms("13800000001", "123456")
        assert r2["ok"] is False and "格式异常" in r2["message"]

    # 验证单账号刷新携带上游所需 X-Domain、X-Request-ID 及从 RT 反推的 X-User-Id
    rt = make_fake_jwt(typ="Offline", user="13800000001", sub="fake-sub-rt-only")
    new_at = make_fake_jwt(typ="Bearer", user="13800000001", sub="fake-sub-rt-only", tag="refreshed")
    new_rt = make_fake_jwt(typ="Offline", user="13800000001", sub="fake-sub-rt-only", tag="refreshed")
    ok_resp = MagicMock()
    ok_resp.status_code = 200
    ok_resp.json.return_value = {"code": 0, "data": {"accessToken": new_at, "refreshToken": new_rt}}
    captured_headers = {}

    def _fake_post(_self, _url, headers=None, **_kwargs):
        captured_headers.update(headers or {})
        return ok_resp

    with patch("panel.login_client.requests.Session.post", new=_fake_post):
        r3 = verify_and_refresh_token(rt, "")
        assert r3["ok"] is True
        assert captured_headers.get("X-Domain") == "www.workbuddy.cn"
        assert len(captured_headers.get("X-Request-ID", "")) == 32
        assert captured_headers.get("X-User-Id") == "fake-sub-rt-only"


# ---------------- 6. 测试通知与执行器健壮性测试 ----------------


def test_send_direct_test_notification_sctp_wecom_and_wxpusher():
    calls = []

    def _fake_post(_self, url, **_kwargs):
        calls.append(url)
        resp = MagicMock()
        resp.status_code = 200
        if "push.ft07.com" in url:
            resp.json.return_value = {"code": 0, "message": "ok"}
        elif "qyapi.weixin.qq.com" in url:
            resp.json.return_value = {"errcode": 0, "errmsg": "ok"}
        elif "wxpusher.zjiecode.com" in url:
            # 模拟外层受理 1000 但实际接收人未送达，必须判为失败而非假绿
            resp.json.return_value = {"code": 1000, "data": [{"code": 1006, "status": "用户未关注"}]}
        else:
            resp.json.return_value = {}
        return resp

    cfg = {
        "serverchan_sendkey": "sctp9876tFAKEKEYTESTONLY",
        "wecom_webhook": "FAKE-WECOM-KEY-TEST-ONLY",
        "wxpusher_app_token": "AT_FAKE_TEST_ONLY",
        "wxpusher_uid": "UID_FAKE_1，UID_FAKE_2",
    }
    with patch("panel.runner.requests.Session.post", new=_fake_post):
        res = send_direct_test_notification(cfg)

    assert any(u == "https://9876.push.ft07.com/send/sctp9876tFAKEKEYTESTONLY.send" for u in calls)
    assert any(u == "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=FAKE-WECOM-KEY-TEST-ONLY" for u in calls)
    by_ch = {x["channel"]: x for x in res["results"]}
    assert by_ch["Server 酱"]["ok"] is True
    assert by_ch["企业微信机器人"]["ok"] is True
    assert by_ch["微信推送（WxPusher）"]["ok"] is False
    assert "未关注" in by_ch["微信推送（WxPusher）"]["message"]


def test_runner_live_slice_truncation_offset_and_engine_update_rollback(tmp_path):
    store = PanelStore(str(tmp_path / "data"))
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    orig_code = '# -*- coding: utf-8 -*-\n"""全能签到脚本 v3.55"""\nprint("orig")\n'
    (engine_dir / "workbuddy_daily.py").write_text(orig_code, encoding="utf-8")
    runner = RunManager(store, str(engine_dir))

    # 1. 验证日志超过 MAX_LIVE_LINES 截断后，offset 连续增长且不丢新行
    with runner._state_lock:
        runner._current_run_id = 99
        runner._live_base_offset = 0
        runner._live_lines = []
        for i in range(MAX_LIVE_LINES + 50):
            runner._append_live_line_locked(f"line-{i}")

    sl1 = runner.get_live_slice(99, offset=MAX_LIVE_LINES + 40)
    assert sl1["running"] is True
    assert len(sl1["lines"]) == 10
    assert sl1["lines"][-1] == f"line-{MAX_LIVE_LINES + 49}"
    assert sl1["next_offset"] == MAX_LIVE_LINES + 50
    with runner._state_lock:
        runner._current_run_id = None

    # 2. 验证空 commit.message 不会触发 IndexError
    def _fake_gh_get(_self, url, **_kwargs):
        resp = MagicMock()
        resp.status_code = 200
        resp.raise_for_status.return_value = None
        if url.endswith("/commits/main"):
            resp.json.return_value = {"sha": "abcdef1234567890", "commit": {"message": "", "author": {"date": ""}}}
        elif url.endswith("/releases/latest"):
            resp.json.return_value = {"tag_name": "v3.56"}
        else:
            resp.text = ("# padding\n" * 2500) + "def auto_refresh():\n    pass\ndef main():\n    pass\n"
        return resp

    with patch("panel.runner.requests.Session.get", new=_fake_gh_get):
        chk = runner.check_upstream_update()
        assert chk["ok"] is True
        assert chk["remote"]["commit_message"] == ""

        # 3. 模拟写 upstream_meta.json 失败时自动回滚原 workbuddy_daily.py
        with patch("panel.runner._atomic_write_json", side_effect=OSError("模拟磁盘写失败")):
            upd = runner.update_upstream_engine()
        assert upd["ok"] is False
        assert (engine_dir / "workbuddy_daily.py").read_text(encoding="utf-8") == orig_code
        assert runner._updating_engine is False


def test_runner_stop_and_shutdown_cleans_slow_subprocess(tmp_path):
    store = PanelStore(str(tmp_path / "data"))
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text(
        "import time\nprint('started', flush=True)\ntime.sleep(30)\n",
        encoding="utf-8",
    )
    at = make_fake_jwt(typ="Bearer", user="13800000001")
    rt = make_fake_jwt(typ="Offline", user="13800000001")
    store.upsert_account("13800000001", at, rt)

    runner = RunManager(store, str(engine_dir))
    ok, payload, code = runner.start_run(mode="full")
    assert ok and code == 202
    run_id = payload["run_id"]

    # 等待子进程确实启动
    for _ in range(30):
        if runner._current_proc is not None:
            break
        time.sleep(0.05)
    assert runner._current_proc is not None

    ok_stop, _, stop_code = runner.stop_current_run()
    assert ok_stop and stop_code == 200
    runner.shutdown(timeout=5.0)

    # 确认状态完全复位，不再永久锁死 409
    assert runner.get_active_state()["running"] is False
    detail = store.get_run_detail(run_id)
    assert detail is not None and detail["status"] == "cancelled"


# ---------------- 7. 定时调度器边界测试 ----------------


def test_scheduler_fires_once_per_minute_and_computes_next(tmp_path):
    store = PanelStore(str(tmp_path / "data"))
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text("print('ok')\n", encoding="utf-8")

    runner = RunManager(store, str(engine_dir))
    calls = []

    def fake_start(trigger_type="manual", mode="full", target_account=""):
        calls.append((trigger_type, mode, target_account))
        return True, {"run_id": len(calls)}, 202

    runner.start_run = fake_start
    sched = ScheduleManager(store, runner)

    dt = datetime.datetime(2026, 12, 3, 7, 0, 15, tzinfo=TZ_SHANGHAI)
    assert sched.tick_once(dt) == [1]
    # 同一分钟内再次轮询绝不重复触发
    assert sched.tick_once(dt + datetime.timedelta(seconds=20)) == []
    assert calls == [("schedule", "full", "")]

    nxt = sched.get_next_run_info(dt)
    assert nxt["enabled"] is True
    assert nxt["next_run"]["time"] == "12:00"
    assert nxt["next_run"]["in_seconds"] == 5 * 3600 - 15


def test_scheduler_handles_409_retry_timezone_and_corrupt_time(tmp_path):
    store = PanelStore(str(tmp_path / "data"))
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text("print('ok')\n", encoding="utf-8")
    runner = RunManager(store, str(engine_dir))

    # 第一次忙碌返回 409，第二次空闲返回 202
    state = {"busy": True}

    def fake_start(trigger_type="manual", mode="full", target_account=""):
        if state["busy"]:
            return False, {"message": "忙碌"}, 409
        return True, {"run_id": 7}, 202

    runner.start_run = fake_start
    sched = ScheduleManager(store, runner)

    # 传入 UTC 23:00:05 == 北京次日 07:00:05
    utc_dt = datetime.datetime(2026, 12, 2, 23, 0, 5, tzinfo=datetime.timezone.utc)
    assert sched.tick_once(utc_dt) == []
    state["busy"] = False
    assert sched.tick_once(utc_dt + datetime.timedelta(seconds=15)) == [7]

    # 若配置文件中意外被手改写入非法时间 25:99，get_next_run_info 不应崩溃
    cfg = store.load_config()
    cfg["scheduler"]["schedules"].append({"id": "bad", "name": "坏数据", "time": "25:99", "mode": "full", "enabled": True})
    store.save_config(cfg)
    nxt = sched.get_next_run_info(datetime.datetime(2026, 12, 3, 7, 1, 0))
    assert nxt["enabled"] is True
    assert nxt["next_run"]["time"] == "12:00"


# ---------------- 8. 真实 HTTP 服务 + 假引擎全链路与安全边界测试 ----------------


def test_http_end_to_end_with_fake_engine(tmp_path, monkeypatch):
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    new_at = make_fake_jwt(typ="Bearer", user="13800000009", tag="e2e_new_at")
    new_rt = make_fake_jwt(typ="Offline", user="13800000009", tag="e2e_new_rt")

    # 假国内版引擎：验证外部旧 WORKBUDDY_REFRESH_TOKEN 已被清除，轮换令牌并打印标准中文报告
    fake_engine = f"""# -*- coding: utf-8 -*-
\"\"\"WorkBuddy Daily - 全能签到脚本 v3.55\"\"\"
import json, os, sys
from pathlib import Path

assert "WORKBUDDY_REFRESH_TOKEN" not in os.environ, "旧环境变量未清除，存在覆写风险"
state_dir = Path(os.environ["WORKBUDDY_STATE_DIR"])
store_file = state_dir / "wb_refresh_tokens.json"
data = json.loads(store_file.read_text(encoding="utf-8"))
phone = next(iter(data.keys()))
data[phone]["access_token"] = {new_at!r}
data[phone]["refresh_token"] = {new_rt!r}
data[phone]["updated"] = "2026-12-03 10:15"
store_file.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")

print("故意打印测试令牌检查脱敏：" + {new_at!r})
print("📊 各账号运行报告")
print("")
print("👤 账号1  138****09")
print("   💰 积分: 1000 → 1050（本轮 +50）")
print("   📊 共20类资源，本月已使用12次")
print("   🌱 等级3 | 签到连签15天 | 活跃连签9天 | 能量8")
print("   ✅ 桌面成长任务已全部完成！")
print("")
print("📊 ══ 总计 ══")
"""
    (engine_dir / "workbuddy_daily.py").write_text(fake_engine, encoding="utf-8")
    monkeypatch.setenv("WORKBUDDY_REFRESH_TOKEN", "STALE_ENV_MUST_BE_STRIPPED")

    app = PanelApp(data_dir=str(tmp_path / "data"), engine_dir=str(engine_dir))
    app.auth.set_password("E2E_Pass_2026!")
    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()

    try:
        with requests.Session() as sess:
            sess.trust_env = False

            # 健康探针公开可用
            r_health = sess.get(f"{base}/api/health", timeout=5)
            assert r_health.status_code == 200 and r_health.json()["ok"] is True

            # 首页附带 CSP 安全头
            r_home = sess.get(f"{base}/", timeout=5)
            assert r_home.status_code == 200
            assert "default-src 'self'" in r_home.headers.get("Content-Security-Policy", "")

            # 未登录访问总览被拦 401
            assert sess.get(f"{base}/api/overview", timeout=5).status_code == 401

            # 登录成功拿到 HttpOnly Cookie
            r_login = sess.post(f"{base}/api/auth/login", json={"password": "E2E_Pass_2026!"}, timeout=5)
            assert r_login.status_code == 200

            # 缺少 CSRF 头写操作被拦 403
            r_no_csrf = sess.post(f"{base}/api/runs/start", json={"mode": "full"}, timeout=5)
            assert r_no_csrf.status_code == 403

            hdr = {"X-Requested-With": "fetch"}

            # 导入假账号
            init_at = make_fake_jwt(typ="Bearer", user="13800000009", tag="e2e_old_at")
            init_rt = make_fake_jwt(typ="Offline", user="13800000009", tag="e2e_old_rt")
            r_imp = sess.post(
                f"{base}/api/accounts/import",
                headers=hdr,
                json={"raw_text": f"13800000009:{init_at}:{init_rt}", "remark": "端到端账号"},
                timeout=5,
            )
            assert r_imp.status_code == 200 and len(r_imp.json()["imported"]) == 1

            # 启动任务并轮询直到结束
            r_start = sess.post(f"{base}/api/runs/start", headers=hdr, json={"mode": "full"}, timeout=5)
            assert r_start.status_code == 202
            run_id = r_start.json()["run_id"]

            final_detail = None
            for _ in range(50):
                r_live = sess.get(f"{base}/api/runs/{run_id}/live?offset=0", timeout=5)
                body = r_live.json()
                if not body["running"]:
                    final_detail = body["run"]
                    break
                time.sleep(0.1)

            assert final_detail is not None
            assert final_detail["status"] == "success"
            assert final_detail["ok_accounts"] == 1
            assert "e2e_new_at" not in final_detail["log_text"]
            assert "<令牌已脱敏>" in final_detail["log_text"]

            # 核验轮换后的新令牌已原子回写保险库，且前端概览拿到最新积分与新增统计字段
            vault = app.store.load_vault()
            assert vault["13800000009"]["refresh_token"] == new_rt
            r_ov = sess.get(f"{base}/api/overview", timeout=5).json()
            assert "expiring_accounts" in r_ov["stats"]
            assert "paused_accounts" in r_ov["stats"]
            acc = r_ov["accounts"][0]
            assert acc["last_summary"]["credits_num"] == 1050.0
            assert acc["last_summary"]["checkin_streak"] == "15"
    finally:
        server.shutdown()
        app.runner.shutdown(timeout=5.0)
        server.server_close()


def test_http_security_boundaries_and_malformed_requests(tmp_path):
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text("print('ok')\n", encoding="utf-8")

    # 构造兄弟目录验证路径前缀穿越防护（static vs static_secret）
    static_dir = tmp_path / "static"
    static_dir.mkdir()
    (static_dir / "index.html").write_text("<html>ok</html>", encoding="utf-8")
    sibling_dir = tmp_path / "static_secret"
    sibling_dir.mkdir()
    (sibling_dir / "secret.txt").write_text("TOP_SECRET", encoding="utf-8")

    app = PanelApp(data_dir=str(tmp_path / "data"), engine_dir=str(engine_dir), static_dir=str(static_dir))
    app.auth.set_password("SecPass_2026!")
    # 清空可信反代以模拟非可信公网直连，测试伪造 X-Real-IP 无法绕过防爆破
    app.trusted_proxies = set()

    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()

    try:
        with requests.Session() as sess:
            sess.trust_env = False

            # 1. URL 编码路径穿越必须返回 400
            r_trav = sess.get(f"{base}/%2e%2e/static_secret/secret.txt", timeout=5)
            assert r_trav.status_code == 400
            assert "TOP_SECRET" not in r_trav.text

            # 2. 畸形 Content-Length: abc 不得引发服务端 500/断连，必须正常返回 400 JSON
            with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
                sock.sendall(
                    b"POST /api/auth/login HTTP/1.1\r\n"
                    b"Host: 127.0.0.1\r\n"
                    b"Content-Length: abc\r\n\r\n"
                )
                chunks = []
                while True:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                raw_resp = b"".join(chunks).decode("utf-8", errors="ignore")
            assert "400" in raw_resp and "请求长度格式错误" in raw_resp

            # 3. 非可信直连伪造不同 X-Real-IP 尝试爆破，第 6 次必须依然触发 429 锁定
            for i in range(5):
                r_bad = sess.post(
                    f"{base}/api/auth/login",
                    headers={"X-Real-IP": f"203.0.113.{i + 1}"},
                    json={"password": "wrong-password"},
                    timeout=5,
                )
                assert r_bad.status_code == 401
            r_lock = sess.post(
                f"{base}/api/auth/login",
                headers={"X-Real-IP": "203.0.113.99"},
                json={"password": "SecPass_2026!"},
                timeout=5,
            )
            assert r_lock.status_code == 429

            # 恢复可信反代后用另一来源登录检查参数边界
            app.trusted_proxies = {"127.0.0.1"}
            r_ok = sess.post(
                f"{base}/api/auth/login",
                headers={"X-Real-IP": "198.51.100.2"},
                json={"password": "SecPass_2026!"},
                timeout=5,
            )
            assert r_ok.status_code == 200
            hdr = {"X-Requested-With": "fetch", "X-Real-IP": "198.51.100.2"}

            # 4. 非法查询参数 limit/offset 返回 400 而非 500
            r_lim = sess.get(f"{base}/api/runs?limit=abc", headers=hdr, timeout=5)
            assert r_lim.status_code == 400
            r_off = sess.get(f"{base}/api/runs/1/live?offset=xyz", headers=hdr, timeout=5)
            assert r_off.status_code == 400

            # 5. PATCH enabled 传字符串 "false" 必须拦截 400，空 ID 路由返回 400
            r_patch = sess.patch(
                f"{base}/api/accounts/13800000001",
                headers=hdr,
                json={"enabled": "false"},
                timeout=5,
            )
            assert r_patch.status_code == 400 and "布尔值" in r_patch.json()["message"]

            r_empty_del = sess.delete(f"{base}/api/accounts/", headers=hdr, timeout=5)
            assert r_empty_del.status_code == 400
    finally:
        server.shutdown()
        app.runner.shutdown(timeout=5.0)
        server.server_close()


# ---------------- 9. 第二轮深度对齐、并发边界与新增实用接口回归测试 ----------------


def test_login_client_aligns_with_upstream_urls_and_normalizes_plus86():
    """回归核验：登录与刷新地址须与 engine/workbuddy_login.py 完全一致，并自动清洗 +86 前缀。"""
    assert SEND_SMS_URL == "https://www.workbuddy.cn/v2/plugin/login/send-sms"
    assert LOGIN_URL == "https://www.workbuddy.cn/v2/plugin/login/token"
    assert REFRESH_URL == "https://copilot.tencent.com/v2/plugin/auth/token/refresh"

    assert normalize_phone("+86 138-0000-0001") == "13800000001"
    assert normalize_phone("008613800000001") == "13800000001"
    assert normalize_phone("86 13800000001") == "13800000001"
    assert normalize_phone("13800000001") == "13800000001"

    captured = []

    def _fake_post(_self, url, json=None, **_kwargs):
        captured.append((url, json))
        resp = MagicMock()
        resp.status_code = 200
        if url == SEND_SMS_URL:
            resp.json.return_value = {"code": 0, "data": {"expires_in": 300}}
        else:
            at = make_fake_jwt(typ="Bearer", user="13800000001", tag="sms_ok")
            rt = make_fake_jwt(typ="Offline", user="13800000001", tag="sms_ok")
            resp.json.return_value = {"code": 0, "data": {"accessToken": at, "refreshToken": rt}}
        return resp

    with patch("panel.login_client.requests.Session.post", new=_fake_post):
        r_sms = send_sms_code("+86 138-0000-0001")
        r_log = login_with_sms("+8613800000001", "123456")

    assert r_sms["ok"] is True
    assert r_log["ok"] is True and r_log["phone"] == "13800000001"
    assert captured[0] == (SEND_SMS_URL, {"phone": "13800000001"})
    assert captured[1] == (LOGIN_URL, {"login_method": "phone", "phone": "13800000001", "sms_code": "123456"})


def test_runner_subprocess_env_and_cli_strict_alignment(tmp_path, monkeypatch):
    """核验传递给引擎的全部命令行参数与环境变量与 engine/workbuddy_daily.py 100% 一致且清理外部污染。"""
    store = PanelStore(str(tmp_path / "data"))
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text("print('ok')\n", encoding="utf-8")

    # 模拟宿主遗留污染变量
    for dirty in (
        "WORKBUDDY_REFRESH_TOKEN",
        "WORKBUDDY_ACCESS_TOKEN",
        "WORKBUDDY_ONLY_TASKS",
        "WORKBUDDY_ACTIVITY_STATE",
        "WORKBUDDY_BENEFIT_STATE",
        "WORKBUDDY_SIGN_RETRY",
        "WORKBUDDY_MAKEUP_MAX_PER_RUN",
    ):
        monkeypatch.setenv(dirty, "DIRTY_HOST_VAL")

    store.update_task_options(
        {
            "tasks": "checkin,travel",
            "skip_tasks": "lottery",
            "mp_gap": 20,
            "action_gap": 2.0,
            "makeup_max_per_run": 0,
            "no_desktop": True,
            "activity_chat_fallback": False,
            "activity_force_chat": True,
            "run_timeout_minutes": 15,
            "keep_runs": 50,
        }
    )
    runner = RunManager(store, str(engine_dir))
    cmd, env, timeout_sec, _ = runner._build_subprocess_cmd_and_env("full")

    assert "--no-desktop" in cmd
    assert "--activity-force-chat" in cmd
    assert "--gap" in cmd and "2.0" in cmd
    assert timeout_sec == 900
    for stripped in (
        "WORKBUDDY_REFRESH_TOKEN",
        "WORKBUDDY_ACCESS_TOKEN",
        "WORKBUDDY_ONLY_TASKS",
        "WORKBUDDY_ACTIVITY_STATE",
        "WORKBUDDY_BENEFIT_STATE",
        "WORKBUDDY_SIGN_RETRY",
        "WORKBUDDY_MAKEUP_MAX_PER_RUN",
    ):
        assert stripped not in env
    assert env["WORKBUDDY_STATE_DIR"] == str(store.state_dir)
    assert env["WORKBUDDY_TASKS"] == "checkin,travel"
    assert env["WORKBUDDY_SKIP_TASKS"] == "lottery"
    assert env["WORKBUDDY_MP_GAP"] == "20"
    assert env["WORKBUDDY_ACTIVITY_CHAT_FALLBACK"] == "0"
    assert env["WORKBUDDY_ACTIVITY_FORCE_CHAT"] == "1"

    # 若配置了正数补签上限，应透传至引擎
    store.update_task_options({"makeup_max_per_run": 3})
    _, env2, _, _ = runner._build_subprocess_cmd_and_env("full")
    assert env2["WORKBUDDY_MAKEUP_MAX_PER_RUN"] == "3"


def test_runner_upstream_rate_limit_403_corrupt_html_and_lock_release(tmp_path):
    """核验 GitHub 403 限流、损坏 HTML 响应与异常中断下锁必释放、原文件不受损且无 pycache 污染。"""
    store = PanelStore(str(tmp_path / "data"))
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    orig_code = '# -*- coding: utf-8 -*-\n"""全能签到脚本 v3.55"""\nprint("orig")\n'
    (engine_dir / "workbuddy_daily.py").write_text(orig_code, encoding="utf-8")
    runner = RunManager(store, str(engine_dir))

    # 1. 403 限流应返回中文限流提示并释放锁
    rate_resp = MagicMock()
    rate_resp.status_code = 403
    rate_resp.headers = {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": str(int(time.time()) + 180)}
    rate_resp.json.return_value = {"message": "API rate limit exceeded"}
    with patch("panel.runner.requests.Session.get", return_value=rate_resp):
        chk = runner.check_upstream_update()
        upd = runner.update_upstream_engine()
    assert chk["ok"] is False and "403" in chk["message"] and "限流" in chk["message"]
    assert upd["ok"] is False and "限流" in upd["message"]
    assert runner._updating_engine is False

    # 2. 内容接口返回 HTML 错误页时必须拒绝替换并释放锁
    def _fake_html_get(_self, url, **_kwargs):
        resp = MagicMock()
        resp.status_code = 200
        if url.endswith("/commits/main"):
            resp.headers = {"Content-Type": "application/json"}
            resp.json.return_value = {"sha": "1234567890abcdef", "commit": {"message": "ok"}}
        elif url.endswith("/releases/latest"):
            resp.headers = {"Content-Type": "application/json"}
            resp.json.return_value = {"tag_name": "v3.56"}
        else:
            resp.headers = {"Content-Type": "text/html; charset=utf-8"}
            resp.text = "<html>502 Bad Gateway</html>" * 2000
        return resp

    with patch("panel.runner.requests.Session.get", new=_fake_html_get):
        upd_html = runner.update_upstream_engine()
    assert upd_html["ok"] is False and "网页错误内容" in upd_html["message"]
    assert (engine_dir / "workbuddy_daily.py").read_text(encoding="utf-8") == orig_code
    assert runner._updating_engine is False

    # 3. 成功更新后不在 engine/__pycache__ 留下垃圾 .pyc
    def _fake_ok_get(_self, url, **_kwargs):
        resp = MagicMock()
        resp.status_code = 200
        if url.endswith("/commits/main"):
            resp.headers = {"Content-Type": "application/json"}
            resp.json.return_value = {"sha": "abcdef1234567890", "commit": {"message": "release v3.56"}}
        elif url.endswith("/releases/latest"):
            resp.headers = {"Content-Type": "application/json"}
            resp.json.return_value = {"tag_name": "v3.56"}
        else:
            resp.headers = {"Content-Type": "text/plain; charset=utf-8"}
            resp.text = (
                '# -*- coding: utf-8 -*-\n"""全能签到脚本 v3.56"""\n'
                + ("# padding line\n" * 1800)
                + "def auto_refresh():\n    pass\ndef main():\n    pass\n"
            )
        return resp

    with patch("panel.runner.requests.Session.get", new=_fake_ok_get):
        upd_ok = runner.update_upstream_engine()
    assert upd_ok["ok"] is True
    assert upd_ok["engine"]["script_version"] == "v3.56"
    assert not (engine_dir / "__pycache__").exists()
    assert runner._updating_engine is False


def test_atomic_write_json_retries_transient_permission_error(tmp_path):
    """验证 Windows/Linux 瞬时文件占用（PermissionError）时 _atomic_write_json 会重试并最终成功。"""
    target = tmp_path / "config.json"
    real_replace = os.replace
    attempts = {"n": 0}

    def _flaky_replace(src, dst):
        attempts["n"] += 1
        if attempts["n"] <= 2:
            raise PermissionError(13, "模拟文件短暂被占用")
        return real_replace(src, dst)

    with patch("panel.storage.os.replace", side_effect=_flaky_replace):
        _atomic_write_json(target, {"ok": True, "retry_count": 2})

    assert attempts["n"] == 3
    assert json.loads(target.read_text(encoding="utf-8")) == {"ok": True, "retry_count": 2}
    # 确认没有遗留临时文件
    assert [p.name for p in tmp_path.iterdir()] == ["config.json"]


def test_runner_concurrent_start_and_immediate_stop_race(tmp_path):
    """验证并发启动严格互斥（1 个 202 + 其余 409）与刚启动即连续中止的竞态与定时器清理。"""
    store = PanelStore(str(tmp_path / "data"))
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text(
        "import time\nprint('boot', flush=True)\ntime.sleep(20)\n",
        encoding="utf-8",
    )
    at = make_fake_jwt(typ="Bearer", user="13800000001")
    rt = make_fake_jwt(typ="Offline", user="13800000001")
    store.upsert_account("13800000001", at, rt)
    runner = RunManager(store, str(engine_dir))

    barrier = threading.Barrier(5)
    codes = []
    lock = threading.Lock()

    def _try_start():
        barrier.wait()
        _, _, code = runner.start_run(mode="full")
        with lock:
            codes.append(code)

    threads = [threading.Thread(target=_try_start) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert codes.count(202) == 1
    assert codes.count(409) == 4

    # 立刻连续触发两次中止（覆盖子进程刚启动瞬间的窗口与幂等性）
    ok1, _, sc1 = runner.stop_current_run()
    ok2, _, sc2 = runner.stop_current_run()
    assert ok1 and sc1 == 200
    assert ok2 and sc2 == 200

    runner.shutdown(timeout=5.0)
    assert runner.get_active_state()["running"] is False
    assert runner._cancel_kill_timer is None


def test_sqlite_expired_session_and_old_attempt_cleanup(tmp_path):
    """验证过期会话惰性删除与周期性清理旧登录尝试记录，同时保留有效会话。"""
    store = PanelStore(str(tmp_path / "data"))
    now_ts = int(time.time())
    with store._connect() as conn:
        conn.execute(
            "INSERT INTO sessions(token_hash, created_at, expires_at, client_ip, user_agent) VALUES (?, ?, ?, ?, ?)",
            ("expired-hash", now_ts - 7200, now_ts - 60, "127.0.0.1", "pytest"),
        )
        conn.execute(
            "INSERT INTO sessions(token_hash, created_at, expires_at, client_ip, user_agent) VALUES (?, ?, ?, ?, ?)",
            ("valid-hash", now_ts, now_ts + 3600, "127.0.0.1", "pytest"),
        )
        conn.execute(
            "INSERT INTO login_attempts(client_ip, attempted_at, success) VALUES (?, ?, 0)",
            ("127.0.0.1", now_ts - 172800),
        )

    # verify_session 命中过期会话应返回 False 并顺手删掉该行
    assert store.verify_session("expired-hash") is False
    assert store.verify_session("valid-hash") is True

    del_sess, del_att = store.prune_expired_records(force=True)
    assert del_sess == 0  # 已由 verify_session 清理
    assert del_att == 1
    assert store.verify_session("valid-hash") is True


def test_http_second_round_endpoints_export_delete_clear_trend_and_diagnostics(tmp_path):
    """真实 HTTP 端到端验证：导出日志、删除/清空运行记录（409 保护运行中）、7 天趋势与脱敏系统体检。"""
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text(
        '# -*- coding: utf-8 -*-\n"""全能签到脚本 v3.55"""\nimport time\nprint("slow running", flush=True)\ntime.sleep(30)\n',
        encoding="utf-8",
    )

    app = PanelApp(data_dir=str(tmp_path / "data"), engine_dir=str(engine_dir))
    app.auth.set_password("Round2Pass_2026!")

    # 写入测试账号与明显假通知密钥，用于强断言脱敏接口零泄露
    fake_phone = "13800000099"
    fake_at = make_fake_jwt(typ="Bearer", user=fake_phone, tag="r2_diag_at")
    fake_rt = make_fake_jwt(typ="Offline", user=fake_phone, tag="r2_diag_rt")
    fake_pp = "FAKE-PUSHPLUS-SECRET-999999"
    app.store.upsert_account(fake_phone, fake_at, fake_rt, remark="二轮测试号", enabled=True)
    app.store.update_notify_config({"policy": "fail", "pushplus_token": fake_pp})

    # 预置今日与昨日的已完成历史记录
    today_dt = now_shanghai()
    yday_str = (today_dt - datetime.timedelta(days=1)).strftime("%Y-%m-%d 08:00:00")
    r_id1 = app.store.create_run("manual", "full", "", 1)
    app.store.finish_run(r_id1, "success", 3.2, 0, 1, 0, {"status": "success"}, f"正常日志 行1\n泄露测试={fake_pp}")
    r_id2 = app.store.create_run("schedule", "full", "", 1)
    app.store.finish_run(r_id2, "failed", 1.5, 1, 0, 1, {"status": "failed"}, "失败日志 行2")
    with app.store._connect() as conn:
        conn.execute("UPDATE runs SET started_at=? WHERE id=?", (yday_str, r_id2))

    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()

    try:
        with requests.Session() as sess:
            sess.trust_env = False
            assert sess.post(f"{base}/api/auth/login", json={"password": "Round2Pass_2026!"}, timeout=5).status_code == 200
            hdr = {"X-Requested-With": "fetch"}

            # 1. 启动一条运行中慢任务
            r_start = sess.post(f"{base}/api/runs/start", headers=hdr, json={"mode": "full"}, timeout=5)
            assert r_start.status_code == 202
            active_id = r_start.json()["run_id"]

            # 2. /api/overview 新增 daily_trend（固定 7 天）与 disk_usage_kb
            r_ov = sess.get(f"{base}/api/overview", timeout=5)
            assert r_ov.status_code == 200
            ov = r_ov.json()
            assert isinstance(ov["disk_usage_kb"], (int, float)) and ov["disk_usage_kb"] > 0
            assert len(ov["daily_trend"]) == 7
            assert ov["daily_trend"][-1]["success"] == 1
            assert ov["daily_trend"][-2]["failed"] == 1

            # 3. GET /api/runs/<id>/export 返回纯文本附件且彻底脱敏（含二次遮蔽通知密钥）
            r_exp = sess.get(f"{base}/api/runs/{r_id1}/export", timeout=5)
            assert r_exp.status_code == 200
            assert "text/plain" in r_exp.headers.get("Content-Type", "")
            assert f'filename="workbuddy-run-{r_id1}.log"' in r_exp.headers.get("Content-Disposition", "")
            assert b"\r" not in r_exp.content
            assert "正常日志 行1" in r_exp.text
            assert fake_pp not in r_exp.text
            assert "<密钥已脱敏>" in r_exp.text
            assert sess.get(f"{base}/api/runs/999999/export", timeout=5).status_code == 404

            # 4. 严禁删除运行中记录（DELETE 返回 409）
            r_del_running = sess.delete(f"{base}/api/runs/{active_id}", headers=hdr, timeout=5)
            assert r_del_running.status_code == 409

            # 5. 删除单条已完成记录成功返回 200，重复删返回 404
            r_del_ok = sess.delete(f"{base}/api/runs/{r_id1}", headers=hdr, timeout=5)
            assert r_del_ok.status_code == 200 and r_del_ok.json()["deleted"] == 1
            assert sess.delete(f"{base}/api/runs/{r_id1}", headers=hdr, timeout=5).status_code == 404

            # 6. POST /api/runs/clear 清空剩余已完成记录（r_id2）且严格保护运行中记录（active_id）
            r_clr = sess.post(f"{base}/api/runs/clear", headers=hdr, json={}, timeout=5)
            assert r_clr.status_code == 200
            clr_data = r_clr.json()
            assert clr_data["deleted"] == 1 and clr_data["kept_running"] == 1
            # 此时仅剩运行中记录，再次清空必须返回 409 拒绝
            r_clr_again = sess.post(f"{base}/api/runs/clear", headers=hdr, json={}, timeout=5)
            assert r_clr_again.status_code == 409

            # 7. 中止慢任务后校验 GET /api/diagnostics 脱敏完整性
            assert sess.post(f"{base}/api/runs/stop", headers=hdr, json={}, timeout=5).status_code == 200
            app.runner.shutdown(timeout=5.0)

            r_diag = sess.get(f"{base}/api/diagnostics", timeout=5)
            assert r_diag.status_code == 200
            diag = r_diag.json()
            assert diag["ok"] is True
            assert diag["service"]["name"] == "workbuddy-checkin-panel"
            assert diag["storage"]["db_integrity"] == "ok"
            assert diag["storage"]["disk_usage_kb"] > 0
            assert diag["accounts"]["total"] == 1
            assert diag["accounts"]["health_distribution"]["healthy"] == 1
            assert diag["notify"]["configured_channels"] == ["pushplus"]
            assert len(diag["runs_7d"]["daily_trend"]) == 7

            # 强断言：体检响应绝不含任何令牌、明文手机号、通知密钥或密码哈希
            raw_diag_text = json.dumps(diag, ensure_ascii=False)
            for forbidden in (fake_phone, fake_at, fake_rt, fake_pp, "r2_diag_at", "password_hash", "password_salt"):
                assert forbidden not in raw_diag_text
    finally:
        server.shutdown()
        app.runner.shutdown(timeout=5.0)
        server.server_close()


# ---------------- 6. 全格式账号凭据导入与导出往返闭环测试 ----------------


def test_parse_credential_payload_all_formats_and_normalization():
    """验证 12 种常见凭据导入格式自动识别、+86 手机号清洗、批内令牌合并与异常严格拦截。"""
    p1, p2 = "13800000101", "13900000202"
    at1 = make_fake_jwt(typ="Bearer", user=p1, tag="f_at1")
    rt1 = make_fake_jwt(typ="Offline", user=p1, tag="f_rt1")
    at2 = make_fake_jwt(typ="Bearer", user=p2, tag="f_at2")
    rt2 = make_fake_jwt(typ="Offline", user=p2, tag="f_rt2")

    # 1. 标准冒号四段带备注 + +86 清洗 + 仅 AT 带备注
    res_colon = parse_credential_payload(f"+86 138-0000-0101:{at1}:{rt1}:主力满级号\n{p2}:{at2}::仅访问号")
    assert res_colon["errors"] == []
    assert len(res_colon["items"]) == 2
    assert res_colon["items"][0]["phone"] == p1 and res_colon["items"][0]["remark"] == "主力满级号"
    assert res_colon["items"][1]["phone"] == p2 and res_colon["items"][1]["remark"] == "仅访问号"

    # 2. 环境变量单行与多行引号包裹（含 export 前缀与 @ 拼接）
    env_single = f'export WORKBUDDY_REFRESH_TOKEN="{p1}:{at1}:{rt1}@{p2}:{at2}:{rt2}"'
    res_env1 = parse_credential_payload(env_single, filename="prod.env")
    assert res_env1["errors"] == [] and len(res_env1["items"]) == 2
    assert "环境变量" in res_env1["detected_format"]

    env_multi = f'WORKBUDDY_REFRESH_TOKEN="\n{p1}:{at1}:{rt1}\n{p2}:{at2}:{rt2}\n"'
    res_env2 = parse_credential_payload(env_multi)
    assert res_env2["errors"] == [] and len(res_env2["items"]) == 2

    # 3. 四横杠、单竖线、双竖线与带空 AT 的单竖线
    res_dash = parse_credential_payload(f"{p1}----{at1}----{rt1}----测试横杠")
    assert res_dash["errors"] == [] and res_dash["items"][0]["remark"] == "测试横杠"
    assert "四横杠" in res_dash["detected_format"]

    res_pipe = parse_credential_payload(f"{p1}|{at1}|{rt1}|测试竖线\n{p2}||{rt2}|仅刷新带备注")
    assert res_pipe["errors"] == [] and len(res_pipe["items"]) == 2
    assert res_pipe["items"][0]["remark"] == "测试竖线"
    assert res_pipe["items"][1]["access_token"] == "" and res_pipe["items"][1]["refresh_token"] == rt2
    assert res_pipe["items"][1]["remark"] == "仅刷新带备注"

    # 4. CSV（带 UTF-8 BOM、中文表头、含逗号备注、防公式注入单引号与状态列）
    csv_text = (
        "\ufeff手机号,访问令牌,刷新令牌,备注,状态\n"
        f'{p1},{at1},{rt1},"主力,一区",启用\n'
        f'{p2},{at2},{rt2},"\'=SUM(1,2)",暂停\n'
    )
    res_csv = parse_credential_payload(csv_text, filename="accounts.csv")
    assert res_csv["errors"] == [] and len(res_csv["items"]) == 2
    assert res_csv["items"][0]["remark"] == "主力,一区" and res_csv["items"][0]["enabled"] is True
    assert res_csv["items"][1]["remark"] == "=SUM(1,2)" and res_csv["items"][1]["enabled"] is False

    # 5. TSV 制表符粘贴（无表头与带表头）
    res_tsv = parse_credential_payload(f"phone\taccess_token\trefresh_token\tremark\n{p1}\t{at1}\t{rt1}\t表格粘贴")
    assert res_tsv["errors"] == [] and res_tsv["items"][0]["remark"] == "表格粘贴"

    # 6. JSON 全形态：数组（上游 wb_login_result.json）、字典（wb_refresh_tokens.json）、登录原样响应、NDJSON
    arr_json = json.dumps([
        {"phone": p1, "accessToken": at1, "refreshToken": rt1, "note": "驼峰备注"},
        {"env_line": f"{p2}:{at2}:{rt2}"},
    ], ensure_ascii=False)
    res_arr = parse_credential_payload(arr_json, filename="wb_login_result.json")
    assert res_arr["errors"] == [] and len(res_arr["items"]) == 2
    assert res_arr["items"][0]["remark"] == "驼峰备注"

    dict_json = json.dumps({
        p1: {"access_token": at1, "refresh_token": rt1, "enabled": False, "remark": "字典暂停"},
        p2: f"{at2}:{rt2}",
    }, ensure_ascii=False)
    res_dict = parse_credential_payload(dict_json)
    assert res_dict["errors"] == [] and len(res_dict["items"]) == 2
    assert res_dict["items"][0]["enabled"] is False and res_dict["items"][0]["remark"] == "字典暂停"

    login_resp_json = json.dumps({"code": 0, "data": {"accessToken": at1, "refreshToken": rt1}})
    res_resp = parse_credential_payload(login_resp_json)
    assert res_resp["errors"] == [] and res_resp["items"][0]["phone"] == p1

    ndjson_text = json.dumps({"phone": p1, "at": at1, "rt": rt1}) + "\n" + json.dumps({"phone": p2, "at": at2, "rt": rt2})
    res_nd = parse_credential_payload(ndjson_text, filename="dump.jsonl")
    assert res_nd["errors"] == [] and len(res_nd["items"]) == 2 and "NDJSON" in res_nd["detected_format"]

    # 7. YAML、INI 与空格键值对混排
    yaml_text = f'accounts:\n  - phone: "{p1}"\n    access_token: "{at1}"\n    refresh_token: "{rt1}"\n    remark: "配置号"\n    enabled: false\n'
    res_yaml = parse_credential_payload(yaml_text, filename="accounts.yaml")
    assert res_yaml["errors"] == [] and res_yaml["items"][0]["enabled"] is False and res_yaml["items"][0]["remark"] == "配置号"

    ini_text = f"[{p1}]\naccess_token={at1}\nrefresh_token={rt1}\nremark=分段配置\n"
    res_ini = parse_credential_payload(ini_text, filename="accounts.ini")
    assert res_ini["errors"] == [] and res_ini["items"][0]["remark"] == "分段配置"

    kv_text = f'phone={p1} access_token={at1} refresh_token={rt1} remark="键值混排"'
    res_kv = parse_credential_payload(kv_text)
    assert res_kv["errors"] == [] and res_kv["items"][0]["remark"] == "键值混排"

    # 8. 批内重复账号自动合并补全 AT + RT，且仍严格拦截加密信封与反序令牌
    res_merge = parse_credential_payload(f"{p1}:{at1}\n{p1}:{rt1}\n$wbEncrypted_bad\n{p2}:{rt2}:{at2}")
    assert len(res_merge["items"]) == 1
    assert res_merge["duplicate_count"] == 1
    assert res_merge["items"][0]["access_token"] == at1 and res_merge["items"][0]["refresh_token"] == rt1
    assert len(res_merge["errors"]) == 2


def test_export_all_nine_formats_and_lossless_roundtrip(tmp_path):
    """验证 9 种导出格式（含仅 RT 模式与范围筛选）均可正常导出并 100% 往返导回。"""
    store = PanelStore(str(tmp_path / "data"))
    p1, p2, p3 = "13800000111", "18800000222", "13900000333"
    at1, rt1 = make_fake_jwt(typ="Bearer", user=p1, tag="e1a"), make_fake_jwt(typ="Offline", user=p1, tag="e1r")
    at2, rt2 = make_fake_jwt(typ="Bearer", user=p2, tag="e2a"), make_fake_jwt(typ="Offline", user=p2, tag="e2r")
    at3, rt3 = make_fake_jwt(typ="Bearer", user=p3, tag="e3a"), make_fake_jwt(typ="Offline", user=p3, tag="e3r")

    store.upsert_account(p1, at1, rt1, remark="=SUM(1,2),一区", enabled=True)
    store.upsert_account(p2, at2, rt2, remark="主力二号", enabled=True)
    store.upsert_account(p3, at3, rt3, remark="备用暂停号", enabled=False)

    # 1. 遍历全部 11 种格式（含 Agent2API 与 Magpie 专用格式）：完整导出 -> 解析导回往返验证
    assert len(CREDENTIAL_EXPORT_FORMATS) == 11
    for fmt in CREDENTIAL_EXPORT_FORMATS:
        res = store.export_accounts_credentials(fmt=fmt, scope="all", rt_only=False, include_remark=True)
        assert res["count"] == 3
        assert res["filename"].endswith("." + CREDENTIAL_EXPORT_FORMATS[fmt]["ext"])
        if fmt == "csv":
            assert res["download_bytes"].startswith(b"\xef\xbb\xbf")
            # 确认表格公式注入已被转义
            assert "'=SUM(1,2),一区" in res["content"]

        parsed = parse_credential_payload(res["download_bytes"].decode("utf-8"), filename=res["filename"])
        assert parsed["errors"] == [], f"格式 {fmt} 导回出现意外错误：{parsed['errors']}"
        assert len(parsed["items"]) == 3, f"格式 {fmt} 导回数量不一致"
        by_phone = {x["phone"]: x for x in parsed["items"]}
        assert set(by_phone.keys()) == {p1, p2, p3}
        assert by_phone[p1]["access_token"] == at1 and by_phone[p1]["refresh_token"] == rt1
        assert by_phone[p3]["access_token"] == at3 and by_phone[p3]["refresh_token"] == rt3

        # 结构化格式必须 100% 无损还原备注（含公式字符与逗号）和暂停状态
        if fmt in ("json", "agent2api", "vault", "csv", "tsv", "yaml"):
            assert by_phone[p1]["remark"] == "=SUM(1,2),一区", f"格式 {fmt} 备注未无损还原"
            assert by_phone[p3]["enabled"] is False, f"格式 {fmt} 暂停状态未无损还原"
            assert by_phone[p2]["enabled"] is True

    # 2. 遍历全部 10 种格式：仅导出刷新令牌（rt_only=True）同样全往返无损
    for fmt in CREDENTIAL_EXPORT_FORMATS:
        res_rt = store.export_accounts_credentials(fmt=fmt, scope="all", rt_only=True, include_remark=True)
        assert at1 not in res_rt["content"]
        assert rt1 in res_rt["content"]
        parsed_rt = parse_credential_payload(res_rt["download_bytes"].decode("utf-8"), filename=res_rt["filename"])
        assert parsed_rt["errors"] == [], f"仅RT模式 {fmt} 导回报错：{parsed_rt['errors']}"
        assert len(parsed_rt["items"]) == 3
        by_phone = {x["phone"]: x for x in parsed_rt["items"]}
        assert by_phone[p1]["access_token"] == "" and by_phone[p1]["refresh_token"] == rt1

    # 3. 导出范围筛选验证（enabled / healthy / selected / 异常拦截）
    assert store.export_accounts_credentials(fmt="lines", scope="enabled")["count"] == 2
    assert store.export_accounts_credentials(fmt="lines", scope="healthy")["count"] == 2
    sel = store.export_accounts_credentials(fmt="json", scope="selected", account_ids=[p2, p3])
    assert sel["count"] == 2 and p1 not in sel["content"] and p2 in sel["content"] and p3 in sel["content"]

    with pytest.raises(ValueError, match="不支持的导出格式"):
        store.export_accounts_credentials(fmt="xml")
    with pytest.raises(ValueError, match="至少 1 个"):
        store.export_accounts_credentials(fmt="lines", scope="selected", account_ids=[])


def test_http_accounts_import_preview_conflict_and_multi_format_export(tmp_path):
    """真实 HTTP 端到端测试：导入预检不写盘、冲突跳过策略、多格式下载/复制与鉴权/CSRF 防护。"""
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text("# -*- coding: utf-8 -*-\n", encoding="utf-8")

    app = PanelApp(data_dir=str(tmp_path / "data"), engine_dir=str(engine_dir))
    app.auth.set_password("CredFlowPass_2026!")

    p1, p2 = "13800000501", "13900000502"
    at1_old = make_fake_jwt(typ="Bearer", user=p1, tag="old_at1")
    rt1_old = make_fake_jwt(typ="Offline", user=p1, tag="old_rt1")
    at1_new = make_fake_jwt(typ="Bearer", user=p1, tag="new_at1")
    rt1_new = make_fake_jwt(typ="Offline", user=p1, tag="new_rt1")
    at2 = make_fake_jwt(typ="Bearer", user=p2, tag="at2")
    rt2 = make_fake_jwt(typ="Offline", user=p2, tag="rt2")

    app.store.upsert_account(p1, at1_old, rt1_old, remark="旧主力", enabled=True)

    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    hdr = {"X-Requested-With": "fetch"}
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            # 1. 未登录必须被 401 拦截
            assert sess.get(f"{base}/api/accounts/export-formats", timeout=5).status_code == 401
            assert sess.post(f"{base}/api/accounts/export", headers=hdr, json={"format": "json"}, timeout=5).status_code == 401

            # 登录成功
            assert sess.post(f"{base}/api/auth/login", headers=hdr, json={"password": "CredFlowPass_2026!"}, timeout=5).status_code == 200

            # 2. 缺少 CSRF 头导出明文凭据必须被 403 拦截
            assert sess.post(f"{base}/api/accounts/export", json={"format": "json"}, timeout=5).status_code == 403

            # 3. 获取支持格式列表
            r_fmts = sess.get(f"{base}/api/accounts/export-formats", timeout=5)
            assert r_fmts.status_code == 200 and len(r_fmts.json()["formats"]) == 11

            # 4. dry_run 预检 CSV（含已存在 p1 与新号 p2，conflict_mode=skip）：不写盘且绝不回传令牌明文
            csv_payload = (
                "phone,access_token,refresh_token,remark,enabled\n"
                f"{p1},{at1_new},{rt1_new},新备注,true\n"
                f"{p2},{at2},{rt2},暂停备份号,false\n"
            )
            r_prev = sess.post(
                f"{base}/api/accounts/import",
                headers=hdr,
                json={"raw_text": csv_payload, "filename": "migrate.csv", "conflict_mode": "skip", "dry_run": True},
                timeout=5,
            )
            assert r_prev.status_code == 200
            prev_data = r_prev.json()
            assert prev_data["dry_run"] is True
            assert prev_data["create_count"] == 1 and prev_data["skip_count"] == 1
            assert at1_new not in r_prev.text and rt2 not in r_prev.text
            # 确认确实没有写入 p2
            assert p2 not in app.store.load_vault()

            # 5. 正式以 conflict_mode=skip 导入：跳过 p1（保持旧令牌），新增 p2（保持暂停态与备注）
            r_imp_skip = sess.post(
                f"{base}/api/accounts/import",
                headers=hdr,
                json={"raw_text": csv_payload, "filename": "migrate.csv", "conflict_mode": "skip"},
                timeout=5,
            )
            assert r_imp_skip.status_code == 200
            imp_skip = r_imp_skip.json()
            assert imp_skip["created_count"] == 1 and imp_skip["skipped_count"] == 1
            vault_after_skip = app.store.load_vault()
            assert vault_after_skip[p1]["access_token"] == at1_old
            assert vault_after_skip[p2]["access_token"] == at2 and vault_after_skip[p2]["enabled"] is False
            assert vault_after_skip[p2]["remark"] == "暂停备份号"

            # 6. 以 conflict_mode=merge 导入：更新 p1 到新令牌与新备注
            r_imp_merge = sess.post(
                f"{base}/api/accounts/import",
                headers=hdr,
                json={"raw_text": csv_payload, "filename": "migrate.csv", "conflict_mode": "merge"},
                timeout=5,
            )
            assert r_imp_merge.status_code == 200 and r_imp_merge.json()["updated_count"] == 2
            assert app.store.load_vault()[p1]["access_token"] == at1_new
            assert app.store.load_vault()[p1]["remark"] == "新备注"

            # 7. POST /api/accounts/export 复制模式（JSON 响应 + 严格禁止缓存头）
            r_exp_json = sess.post(
                f"{base}/api/accounts/export",
                headers=hdr,
                json={"format": "json", "scope": "selected", "account_ids": [p2], "download": False},
                timeout=5,
            )
            assert r_exp_json.status_code == 200
            assert "no-store" in r_exp_json.headers.get("Cache-Control", "").lower()
            assert "no-cache" in r_exp_json.headers.get("Pragma", "").lower()
            exp_body = r_exp_json.json()
            assert exp_body["count"] == 1 and p2 in exp_body["content"] and p1 not in exp_body["content"]

            # 8. POST /api/accounts/export 下载文件流模式（CSV 带 BOM + attachment 文件名）
            r_exp_dl = sess.post(
                f"{base}/api/accounts/export",
                headers=hdr,
                json={"format": "csv", "scope": "all", "download": True},
                timeout=5,
            )
            assert r_exp_dl.status_code == 200
            assert "attachment;" in r_exp_dl.headers.get("Content-Disposition", "")
            assert ".csv" in r_exp_dl.headers.get("Content-Disposition", "")
            assert r_exp_dl.content.startswith(b"\xef\xbb\xbf")
            assert p1.encode("utf-8") in r_exp_dl.content and p2.encode("utf-8") in r_exp_dl.content
    finally:
        server.shutdown()
        app.runner.shutdown(timeout=5.0)
        server.server_close()


# ---------------- 7. 电报机器人通知、单渠道测试与签到战报闭环测试 ----------------


def test_telegram_storage_config_validation_and_mask_preview(tmp_path):
    """验证电报 4 项配置校验规则、多目标与话题解析、清空策略及短会话/反代地址脱敏预览。"""
    store = PanelStore(str(tmp_path / "data"))
    fake_tg_tok = "123456789:AAH_FAKE_TG_TOKEN_TEST_ONLY_0000"

    # 1. 非法机器人令牌、非法会话编号、非法反代地址、非法代理地址必须抛清晰中文 ValueError
    with pytest.raises(ValueError, match="电报机器人令牌格式不正确"):
        store.update_notify_config({"policy": "fail", "telegram_bot_token": "bad-token-format"})
    with pytest.raises(ValueError, match="电报机器人令牌格式不正确"):
        store.update_notify_config({"policy": "fail", "telegram_bot_token": "123:too_short"})

    for bad_chat in ("not_a_chat_id", "@12", "-100123456:0", "-100123456:abc", "-100123:1:2", "12345678:9"):
        with pytest.raises(ValueError, match="电报"):
            store.update_notify_config({"policy": "fail", "telegram_chat_id": bad_chat})

    with pytest.raises(ValueError, match="电报机器人自定义接口地址"):
        store.update_notify_config({"policy": "fail", "telegram_api_base": "ftp://tg.example.test"})
    with pytest.raises(ValueError, match="电报机器人代理地址"):
        store.update_notify_config({"policy": "fail", "telegram_proxy": "ftp://127.0.0.1:21"})
    with pytest.raises(ValueError, match="电报机器人代理地址"):
        store.update_notify_config({"policy": "fail", "telegram_proxy": "http://127.0.0.1:badport"})

    # 2. 半配置时 configured_channels 不应把 telegram 算作就绪，补齐后才算就绪
    pub_half = store.update_notify_config({"policy": "fail", "telegram_bot_token": fake_tg_tok})
    assert "telegram" not in pub_half["configured_channels"]
    assert pub_half["fields"]["telegram_bot_token"]["configured"] is True
    assert fake_tg_tok not in json.dumps(pub_half, ensure_ascii=False)

    mixed_chats = "123456, -1001234567890，@fake_channel_01；-1009876543210:12 -1009876543210/34 123456"
    targets = _parse_telegram_targets(mixed_chats)
    assert targets == [
        ("123456", None),
        ("-1001234567890", None),
        ("@fake_channel_01", None),
        ("-1009876543210", 12),
        ("-1009876543210", 34),
    ]

    pub_full = store.update_notify_config(
        {
            "policy": "always",
            "telegram_chat_id": mixed_chats,
            "telegram_api_base": "https://tg-worker.example.test",
            "telegram_proxy": "socks5h://127.0.0.1:1080",
        }
    )
    assert "telegram" in pub_full["configured_channels"]
    assert pub_full["fields"]["telegram_api_base"]["configured"] is True
    assert pub_full["fields"]["telegram_proxy"]["configured"] is True

    # 3. clear_fields 清空指定电报字段
    pub_cleared = store.update_notify_config(
        {"policy": "fail", "clear_fields": ["telegram_bot_token", "telegram_proxy"]}
    )
    assert "telegram" not in pub_cleared["configured_channels"]
    assert pub_cleared["fields"]["telegram_bot_token"]["configured"] is False
    assert pub_cleared["fields"]["telegram_proxy"]["configured"] is False
    assert pub_cleared["fields"]["telegram_chat_id"]["configured"] is True

    # 4. mask_secret_preview 对短 chat_id、反代 URL 与带凭据代理 URL 的安全脱敏校验
    assert mask_secret_preview("") == ""
    assert mask_secret_preview("123") == "***"
    assert mask_secret_preview("654321") == "6****1"
    assert mask_secret_preview("123456789") == "12****89"
    assert mask_secret_preview("-1001234567890") == "-100****7890"
    api_prev = mask_secret_preview("https://tg-worker.example.com")
    assert api_prev.startswith("https://tg-w") and api_prev.endswith(".com") and "example" not in api_prev
    proxy_prev = mask_secret_preview("socks5h://proxyuser:FAKE_PROXY_SECRET@198.51.100.8:1080")
    assert "proxyuser" not in proxy_prev and "FAKE_PROXY_SECRET" not in proxy_prev
    assert proxy_prev.startswith("socks5h://198.") and proxy_prev.endswith("1080")


def test_telegram_url_token_sanitization_and_subprocess_extra_secrets(tmp_path):
    """验证任何异常日志中的 /bot<token>/ 路径与代理凭据均被强制脱敏，且子进程不暴露 TG 令牌环境变量。"""
    fake_tg_tok = "987654321:AAH_FAKE_URL_LEAK_TOKEN_TEST_ONLY_999"
    fake_proxy = "socks5h://u1:FAKE_PASS_999@127.0.0.1:1080"
    raw_err = (
        f"HTTPSConnectionPool(host='api.telegram.org', port=443): Max retries exceeded with url: "
        f"/bot{fake_tg_tok}/sendMessage and encoded /bot987654321%3AAAH_FAKE_URL_LEAK_TOKEN_TEST_ONLY_999/getMe "
        f"via {fake_proxy} raw_tok={fake_tg_tok}"
    )
    safe = sanitize_log_line(raw_err, extra_secrets=[fake_tg_tok, fake_proxy])
    assert fake_tg_tok not in safe
    assert "AAH_FAKE_URL_LEAK_TOKEN_TEST_ONLY_999" not in safe
    assert "FAKE_PASS_999" not in safe
    assert "bot***[已脱敏]***" in safe

    store = PanelStore(str(tmp_path / "data"))
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text("# -*- coding: utf-8 -*-\n", encoding="utf-8")
    store.update_notify_config(
        {
            "policy": "fail",
            "telegram_bot_token": fake_tg_tok,
            "telegram_chat_id": "12345678",
            "telegram_proxy": "http://127.0.0.1:7890",
        }
    )
    runner = RunManager(store, str(engine_dir))
    _cmd, env, _timeout, extra_secrets = runner._build_subprocess_cmd_and_env("full")
    assert fake_tg_tok in extra_secrets
    assert "http://127.0.0.1:7890" in extra_secrets
    assert fake_tg_tok not in json.dumps(env, ensure_ascii=False)


def _start_local_tg_stub():
    """启动本地轻量 Telegram Bot API 模拟桩，记录收到的每次请求并返回可控响应。"""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    state = {"requests": [], "next_responses": []}

    class TgStubHandler(BaseHTTPRequestHandler):
        def log_message(self, _fmt, *_args):
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            try:
                body = json.loads(raw)
            except Exception:
                body = {}
            state["requests"].append({"path": self.path, "body": body})
            if state["next_responses"]:
                code, payload = state["next_responses"].pop(0)
            else:
                code, payload = 200, {"ok": True, "result": {"message_id": 100 + len(state["requests"])}}
            out = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), TgStubHandler)
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}", state


def test_send_telegram_message_with_local_http_stub_and_error_redaction():
    """验证电报多会话与超级群话题投递、反代 /bot 后缀剥离、HTML 转义截断、防假绿与网络报错强制脱敏。"""
    fake_tok = "123456789:AAH_FAKE_STUB_TOKEN_TEST_ONLY_1111"

    # 1. 未配置与半配置提示
    r_empty = send_telegram_message({}, "标题", "正文")
    assert r_empty["configured"] is False and r_empty["ok"] is False
    r_half = send_telegram_message({"telegram_bot_token": fake_tok}, "标题", "正文")
    assert r_half["configured"] is True and r_half["ok"] is False and "同时填写" in r_half["message"]

    srv, base_url, state = _start_local_tg_stub()
    try:
        # 2. 多目标（私聊 + 超级群话题）+ 末尾误带 /bot/ 自动剥离 + HTML 特殊符号转义 + 超长截断
        huge_body = "告警摘要：<令牌已脱敏> & <script>alert(1)</script>\n" + ("测试行内容" * 900)
        cfg = {
            "telegram_bot_token": fake_tok,
            "telegram_chat_id": "12345678, -10099887766:42",
            "telegram_api_base": f"{base_url}/bot/",
        }
        res_ok = send_telegram_message(cfg, "签到告警 <测试>", huge_body)
        assert res_ok["ok"] is True
        assert "2/2" in res_ok["message"]
        assert len(state["requests"]) == 2
        req1, req2 = state["requests"][0], state["requests"][1]
        assert req1["path"] == f"/bot{fake_tok}/sendMessage"
        assert req1["body"]["chat_id"] == "12345678"
        assert "message_thread_id" not in req1["body"]
        assert req2["body"]["chat_id"] == "-10099887766"
        assert req2["body"]["message_thread_id"] == 42
        sent_text = req1["body"]["text"]
        assert len(sent_text) <= 3900
        assert sent_text.startswith("<b>签到告警 &lt;测试&gt;</b>")
        assert "&lt;令牌已脱敏&gt; &amp; &lt;script&gt;" in sent_text
        assert "内容超长已截断" in sent_text

        # 3. HTTP 200 但 ok=false 严禁假绿
        state["next_responses"].append((200, {"ok": False, "description": "Bad Request: chat not found"}))
        res_fail = send_telegram_message(
            {"telegram_bot_token": fake_tok, "telegram_chat_id": "12345678", "telegram_api_base": base_url},
            "标题",
            "正文",
        )
        assert res_fail["ok"] is False
        assert "chat not found" in res_fail["message"]
    finally:
        srv.shutdown()
        srv.server_close()

    # 4. 模拟代理参数透传与网络异常中包含完整 /bot<token>/sendMessage 时的彻底脱敏
    captured_proxies = {}

    def _boom_post(_self, url, **kwargs):
        captured_proxies.update(kwargs.get("proxies") or {})
        raise requests.ConnectionError(f"Failed to connect URL {url} (connection refused)")

    with patch("panel.runner.requests.Session.post", new=_boom_post):
        res_exc = send_telegram_message(
            {
                "telegram_bot_token": fake_tok,
                "telegram_chat_id": "12345678",
                "telegram_proxy": "socks5h://127.0.0.1:1080",
            },
            "标题",
            "正文",
        )
    assert captured_proxies == {"http": "socks5h://127.0.0.1:1080", "https": "socks5h://127.0.0.1:1080"}
    assert res_exc["ok"] is False
    assert fake_tok not in res_exc["message"]
    assert "AAH_FAKE_STUB_TOKEN_TEST_ONLY_1111" not in res_exc["message"]
    assert "bot***[已脱敏]***" in res_exc["message"]


def test_send_direct_test_notification_single_channel_and_http_endpoint(tmp_path):
    """验证 7 大推送渠道键名契约、单渠道定向测试、半配置防静默提示与 HTTP /api/notify/test 接口。"""
    assert set(NOTIFY_CHANNEL_LABELS.keys()) == {
        "telegram",
        "wecom",
        "dingtalk",
        "pushplus",
        "wxpusher",
        "bark",
        "serverchan",
    }

    # 1. 未知渠道与未保存配置的单渠道测试
    r_unknown = send_direct_test_notification({}, target_channel="unknown_chan")
    assert r_unknown["ok"] is False and "未知的推送渠道标识" in r_unknown["message"]

    r_unconf = send_direct_test_notification({}, target_channel="telegram")
    assert r_unconf["ok"] is False
    assert "尚未保存配置" in r_unconf["message"]
    assert r_unconf["results"][0]["key"] == "telegram"

    # 2. wxpusher 半配置（仅填其一）在单渠道与全量测试中均须报错提示而非静默
    r_wx_half = send_direct_test_notification({"wxpusher_app_token": "AT_FAKE_ONLY"}, target_channel="wxpusher")
    assert r_wx_half["ok"] is False and "同时填写" in r_wx_half["results"][0]["message"]
    r_all_half = send_direct_test_notification({"wxpusher_uid": "UID_FAKE_ONLY"})
    assert r_all_half["ok"] is False and r_all_half["results"][0]["key"] == "wxpusher"

    # 3. 真实 HTTP 接口验证空请求体、{} 与 {"channel": "telegram"} 单渠道隔离测试
    tg_srv, tg_base, tg_state = _start_local_tg_stub()
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    (engine_dir / "workbuddy_daily.py").write_text("# -*- coding: utf-8 -*-\n", encoding="utf-8")
    app = PanelApp(data_dir=str(tmp_path / "data"), engine_dir=str(engine_dir))
    app.auth.set_password("NotifyHttpPass_2026!")

    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"
    hdr = {"X-Requested-With": "fetch"}
    fake_tok = "123456789:AAH_FAKE_HTTP_TEST_TOKEN_00001"
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            assert sess.post(f"{base}/api/notify/test", headers=hdr, json={"channel": "telegram"}, timeout=5).status_code == 401
            assert sess.post(f"{base}/api/auth/login", headers=hdr, json={"password": "NotifyHttpPass_2026!"}, timeout=5).status_code == 200

            # 未配置时单测 telegram 返回 400
            r_pre = sess.post(f"{base}/api/notify/test", headers=hdr, json={"channel": "telegram"}, timeout=5)
            assert r_pre.status_code == 400 and "尚未保存配置" in r_pre.json()["message"]

            # 保存 telegram 配置 + 一个故意无效端口的 bark_url，验证单独测试 telegram 时不会去请求 bark
            r_save = sess.put(
                f"{base}/api/config/notify",
                headers=hdr,
                json={
                    "policy": "fail",
                    "telegram_bot_token": fake_tok,
                    "telegram_chat_id": "88886666",
                    "telegram_api_base": tg_base,
                    "bark_url": "http://127.0.0.1:9/FAKE_BARK_KEY",
                },
                timeout=5,
            )
            assert r_save.status_code == 200
            assert "telegram" in r_save.json()["notify"]["configured_channels"]

            # 单渠道测试 {"channel": "telegram"} 应 200 全绿且只返回 1 条结果
            r_single = sess.post(f"{base}/api/notify/test", headers=hdr, json={"channel": "telegram"}, timeout=5)
            assert r_single.status_code == 200
            d_single = r_single.json()
            assert d_single["ok"] is True
            assert len(d_single["results"]) == 1 and d_single["results"][0]["key"] == "telegram"
            assert len(tg_state["requests"]) == 1

            # 空请求体（无 JSON 载荷）测试全部已配置渠道（telegram 成功 + bark 失败 -> ok_any=True, 2 条结果）
            r_empty_body = sess.post(f"{base}/api/notify/test", headers=hdr, data=b"", timeout=10)
            assert r_empty_body.status_code == 200
            d_all = r_empty_body.json()
            assert len(d_all["results"]) == 2
            keys_returned = {x["key"] for x in d_all["results"]}
            assert keys_returned == {"telegram", "bark"}
    finally:
        server.shutdown()
        app.runner.shutdown(timeout=5.0)
        server.server_close()
        tg_srv.shutdown()
        tg_srv.server_close()


def test_runner_telegram_auto_report_policies_and_log_receipt(tmp_path):
    """端到端验证签到任务完成后按 fail / always / off / query 策略自动推送脱敏电报战报并记录日志回执。"""
    tg_srv, tg_base, tg_state = _start_local_tg_stub()
    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir()
    flag_file = tmp_path / "should_fail.txt"
    flag_file.write_text("0", encoding="utf-8")

    # 模拟引擎脚本：flag=1 时输出 401 凭据失效，flag=0 时输出积分与成长成功日志
    fake_engine_code = (
        "# -*- coding: utf-8 -*-\n"
        '"""全能签到脚本 v3.56"""\n'
        "from pathlib import Path\n"
        f"flag = Path(r'{str(flag_file)}').read_text(encoding='utf-8').strip()\n"
        "if flag == '1':\n"
        "    print('[08:00:01][账号1]   ❌ 凭据失效（HTTP 401）：AT/RT 已过期或被轮换', flush=True)\n"
        "else:\n"
        "    print('[08:00:01][账号1] ╭─ 👤 账号1  13*******88', flush=True)\n"
        "    print('[08:00:02][账号1] 💰 积分: 剩余积分合计2580.5', flush=True)\n"
        "    print('[08:00:03][账号1] 🌱 成长: 等级3 签到连签12天 活跃连签8天 能量4', flush=True)\n"
        "    print('[08:00:04][账号1] 🏁 13*******88: 桌面成长任务完成10/10 等级3 剩余: 无', flush=True)\n"
    )
    (engine_dir / "workbuddy_daily.py").write_text(fake_engine_code, encoding="utf-8")

    store = PanelStore(str(data_dir))
    raw_phone = "13800000088"
    fake_at = make_fake_jwt(typ="Bearer", user=raw_phone, tag="tg_run_at")
    fake_rt = make_fake_jwt(typ="Offline", user=raw_phone, tag="tg_run_rt")
    fake_tg_tok = "123456789:AAH_FAKE_RUNNER_REPORT_TOKEN_8888"
    store.upsert_account(raw_phone, fake_at, fake_rt, remark="电报闭环号", enabled=True)
    store.update_notify_config(
        {
            "policy": "fail",
            "telegram_bot_token": fake_tg_tok,
            "telegram_chat_id": "-10011223344:7",
            "telegram_api_base": tg_base,
        }
    )
    runner = RunManager(store, str(engine_dir))

    def _run_and_wait(mode: str) -> dict:
        ok, payload, code = runner.start_run(trigger_type="manual", mode=mode)
        assert ok is True and code == 202
        rid = payload["run_id"]
        deadline = time.monotonic() + 10.0
        while runner.is_run_active(rid) and time.monotonic() < deadline:
            time.sleep(0.05)
        assert not runner.is_run_active(rid)
        runner.wait_pending_notifications(timeout=5.0)
        return store.get_run_detail(rid)

    try:
        # 1. policy=fail 且任务成功 -> 不推送
        d1 = _run_and_wait("full")
        assert d1["status"] == "success"
        assert len(tg_state["requests"]) == 0

        # 2. policy=fail 且账号 401 失败 -> 自动触发推送且日志落库回执、零敏感信息泄漏
        flag_file.write_text("1", encoding="utf-8")
        d2 = _run_and_wait("full")
        assert d2["status"] == "failed"
        assert len(tg_state["requests"]) == 1
        sent_fail = tg_state["requests"][0]["body"]
        assert sent_fail["chat_id"] == "-10011223344" and sent_fail["message_thread_id"] == 7
        assert "执行失败" in sent_fail["text"] and "全流程签到" in sent_fail["text"]
        assert "138****88" in sent_fail["text"] and "凭据失效" in sent_fail["text"]
        for secret_val in (raw_phone, fake_at, fake_rt, fake_tg_tok, "eyJ"):
            assert secret_val not in sent_fail["text"]
        assert "[面板通知] Telegram 机器人推送已送达" in d2["log_text"]
        assert fake_tg_tok not in d2["log_text"]

        # 3. policy=always 且任务成功 -> 自动触发推送（包含积分与连签战报）
        flag_file.write_text("0", encoding="utf-8")
        store.update_notify_config({"policy": "always"})
        d3 = _run_and_wait("full")
        assert d3["status"] == "success"
        assert len(tg_state["requests"]) == 2
        sent_ok = tg_state["requests"][1]["body"]["text"]
        assert "全部成功" in sent_ok and "2580.5" in sent_ok and "连签 12 天" in sent_ok
        assert raw_phone not in sent_ok

        # 4. mode=query 即使在 policy=always 下也必须保持静默不推送
        d4 = _run_and_wait("query")
        assert d4["status"] == "success"
        assert len(tg_state["requests"]) == 2

        # 5. policy=off 即使任务失败也不推送
        flag_file.write_text("1", encoding="utf-8")
        store.update_notify_config({"policy": "off"})
        d5 = _run_and_wait("full")
        assert d5["status"] == "failed"
        assert len(tg_state["requests"]) == 2
    finally:
        runner.shutdown(timeout=5.0)
        tg_srv.shutdown()
        tg_srv.server_close()


def test_parse_credits_expiry_detail_batches_cross_day_and_year():
    """验证积分分批到期解析：同日批次合并、7日汇总不重复累加、跨天实时校准与跨年推断。"""
    from panel.storage import TZ_SHANGHAI, parse_credits_expiry_detail

    raw_line = (
        "⏰ 12-09 到期 100 分（1 天后）｜12-09 到期 10 分（1 天后）"
        "｜7 天内共 21 批 844 分｜12-16 到期 100 分（8 天后）｜12-31 月包清零 500 分（23 天后）"
    )
    now_dec08 = datetime.datetime(2026, 12, 8, 23, 50, 0, tzinfo=TZ_SHANGHAI)
    d_same_day = parse_credits_expiry_detail(
        raw_line,
        ref_run_at="2026-12-08 12:24:29",
        now_dt=now_dec08,
    )
    assert d_same_day["has_data"] is True
    assert d_same_day["urgency"] == "soon"
    assert d_same_day["nearest_date"] == "12-09"
    assert d_same_day["nearest_full_date"] == "2026-12-09"
    assert d_same_day["nearest_tag"] == "到期"
    assert d_same_day["nearest_points"] == 110
    assert d_same_day["nearest_batches"] == 2
    assert d_same_day["nearest_days_left"] == 1
    assert d_same_day["nearest_when"] == "明天到期"
    # 7 天内总积分必须直接等于汇总段 844，绝不能把 100+10 重复累加成 954
    assert d_same_day["soon_points"] == 844
    assert d_same_day["soon_batches"] == 21
    assert d_same_day["next_later_full_date"] == "2026-12-16"
    assert d_same_day["next_later_points"] == 100
    assert d_same_day["monthly_full_date"] == "2026-12-31"
    assert d_same_day["monthly_points"] == 500

    # 跨到次日（2026-12-09）尚未跑新任务时，12-09 自动升级为“今天到期”与 today 紧急度
    now_dec09 = datetime.datetime(2026, 12, 9, 6, 30, 0, tzinfo=TZ_SHANGHAI)
    d_next_day = parse_credits_expiry_detail(
        raw_line,
        ref_run_at="2026-12-08 12:24:29",
        now_dt=now_dec09,
    )
    assert d_next_day["urgency"] == "today"
    assert d_next_day["nearest_days_left"] == 0
    assert d_next_day["nearest_when"] == "今天到期"
    assert d_next_day["soon_points"] == 844

    # 跨到 2026-12-10 时，12-09 的 110 分已过期，7 日有效积分自动扣减已过期部分
    now_dec10 = datetime.datetime(2026, 12, 10, 8, 0, 0, tzinfo=TZ_SHANGHAI)
    d_after_exp = parse_credits_expiry_detail(
        raw_line,
        ref_run_at="2026-12-08 12:24:29",
        now_dt=now_dec10,
    )
    assert d_after_exp["soon_points"] == 734
    assert d_after_exp["nearest_full_date"] == "2026-12-16"

    # 跨年场景：2026-12-28 跑出的 01-03 必须识别为 2027-01-03
    now_dec28 = datetime.datetime(2026, 12, 28, 10, 0, 0, tzinfo=TZ_SHANGHAI)
    d_cross_year = parse_credits_expiry_detail(
        "⏰ 01-03 到期 50.5 分（6 天后）｜01-31 月包清零 500 分（34 天后）",
        ref_run_at="2026-12-28 07:00:00",
        now_dt=now_dec28,
    )
    assert d_cross_year["nearest_full_date"] == "2027-01-03"
    assert d_cross_year["nearest_points"] == 50.5
    assert d_cross_year["soon_points"] == 50.5
    assert d_cross_year["monthly_full_date"] == "2027-01-31"


def test_parse_output_and_overview_expose_monthly_only_and_expiring_stats(tmp_path):
    """验证仅含月包清零的日志行不被漏抓，且总览接口与电报战报同步输出到期积分统计。"""
    from panel.runner import build_run_telegram_report, parse_run_output

    phone = "13900001234"
    live_only_monthly = (
        "[12:00:03][账号1] 💰 积分: 剩余积分合计500（加量包1剩余500(共500,已用0)）\n"
        "   ⏰ 12-31 月包清零 500 分（23 天后）\n"
        "[12:00:05][账号1] 🌱 成长: 等级2 签到连签10天 活跃连签5天 能量3 累签10天\n"
        "[12:00:08][账号1] 🏁 13*******34: 桌面成长任务完成10/10 等级2 剩余: 无\n"
    )
    parsed = parse_run_output(live_only_monthly, [phone], mode="full", exit_code=0)
    assert parsed["overall_status"] == "success"
    sm = parsed["account_results"][phone]["summary"]
    assert "月包清零 500 分" in sm["credits_expiry"]
    assert sm["credits_expiry_detail"]["monthly_points"] == 500
    assert sm["credits_expiry_detail"]["nearest_tag"] == "月包清零"

    _title, report_body = build_run_telegram_report("full", parsed, 5.2)
    assert "月包清零 500 分" in report_body


# ---------------- 国际版（workbuddy.ai）双区整合全链路测试 ----------------


def make_fake_intl_jwt(
    sub: str = "intl-uid-10001",
    exp_offset_days: int = 30,
    tag: str = "intl",
) -> str:
    """构造测试专用的国际版三段式假令牌（签发域为 workbuddy.ai）。"""
    return make_fake_jwt(
        typ="Bearer",
        iss="https://www.workbuddy.ai/auth",
        user=sub,
        exp_offset_days=exp_offset_days,
        tag=f"intl-{tag}",
        sub=sub,
    )


def test_intl_credential_validation_blocks_cn_leak_and_bad_tokens():
    from panel.storage import validate_intl_credential_pair

    cn_at = make_fake_jwt(typ="Bearer", iss="https://copilot.tencent.com/auth/realms/copilot", user="13800000001")
    cn_rt = make_fake_jwt(typ="Offline", iss="https://www.workbuddy.cn/auth/realms/copilot", user="13800000001")
    errs_cn = validate_intl_credential_pair(cn_at, cn_rt)
    assert errs_cn and any("国内版" in e for e in errs_cn)

    errs_empty = validate_intl_credential_pair("", "")
    assert errs_empty and any("不能同时为空" in e for e in errs_empty)

    errs_short = validate_intl_credential_pair("short", "tiny")
    assert errs_short

    errs_ctrl = validate_intl_credential_pair("fake-intl-access-token\ninjected-line", "")
    assert errs_ctrl and any("非法空白" in e for e in errs_ctrl)

    # 跨账号混配 AT / RT 必须被拦截
    at_a = make_fake_intl_jwt(sub="intl-user-a", exp_offset_days=20, tag="a")
    rt_b = make_fake_intl_jwt(sub="intl-user-b", exp_offset_days=360, tag="b")
    errs_mismatch = validate_intl_credential_pair(at_a, rt_b)
    assert errs_mismatch and any("不一致" in e for e in errs_mismatch)

    intl_at = make_fake_intl_jwt(sub="intl-user-alpha", exp_offset_days=20, tag="at")
    intl_rt = make_fake_intl_jwt(sub="intl-user-alpha", exp_offset_days=360, tag="rt")
    assert validate_intl_credential_pair(intl_at, intl_rt) == []
    # 国际版也允许非 JWT 形式的长令牌
    assert validate_intl_credential_pair("wb_intl_opaque_access_token_test_only_0001", "wb_intl_opaque_refresh_token_test_only_0002") == []


def test_intl_payload_parse_and_all_six_export_formats_roundtrip(tmp_path):
    from panel.storage import (
        INTL_EXPORT_FORMATS,
        parse_intl_credential_payload,
    )

    store = PanelStore(tmp_path)
    # 先存一个国内版账号，验证与国际版物理隔离
    cn_at = make_fake_jwt(typ="Bearer", user="13900001111", tag="cn1")
    cn_rt = make_fake_jwt(typ="Offline", user="13900001111", tag="cn1r")
    store.upsert_account("13900001111", cn_at, cn_rt, remark="国内老账号")

    at1 = make_fake_intl_jwt(sub="uid_alpha_9001", exp_offset_days=25, tag="a1")
    rt1 = make_fake_intl_jwt(sub="uid_alpha_9001", exp_offset_days=360, tag="r1")
    at2 = make_fake_intl_jwt(sub="uid_beta_9002", exp_offset_days=25, tag="a2")
    rt2 = make_fake_intl_jwt(sub="uid_beta_9002", exp_offset_days=360, tag="r2")

    raw_env = f'WORKBUDDY_INTL_TOKENS="谷歌主力|{at1}|uid_alpha_9001|{rt1}&备用号|{at2}|uid_beta_9002|{rt2}"'
    parsed = parse_intl_credential_payload(raw_env)
    assert len(parsed["items"]) == 2
    assert parsed["errors"] == []

    for it in parsed["items"]:
        store.upsert_intl_account(
            uid=it["uid"],
            access_token=it["access_token"],
            refresh_token=it["refresh_token"],
            remark=it["remark"],
            nickname=it["nickname"],
            enabled=True,
        )

    assert len(store.list_accounts_public()) == 1
    assert len(store.list_intl_accounts_public()) == 2
    assert store.intl_vault_path.exists()
    assert store.vault_path != store.intl_vault_path

    # 逐一验证 6 种国际版导出格式均能无损再次解析回 2 条有效国际版账号
    for fmt in INTL_EXPORT_FORMATS:
        exported = store.export_intl_accounts_credentials(fmt=fmt, scope="all")
        assert exported["count"] == 2
        assert exported["content"].strip()
        reparsed = parse_intl_credential_payload(exported["content"], filename=exported["filename"])
        assert len(reparsed["items"]) == 2, f"格式 {fmt} 往返解析条数异常: {reparsed}"
        assert {x["uid"] for x in reparsed["items"]} == {"uid_alpha_9001", "uid_beta_9002"}


def test_sqlite_legacy_runs_table_auto_migrates_edition_column(tmp_path):
    import sqlite3

    db_path = tmp_path / "panel.db"
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            """
            CREATE TABLE runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                trigger_type TEXT NOT NULL,
                mode TEXT NOT NULL,
                target_account TEXT DEFAULT '',
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT DEFAULT '',
                duration_sec REAL DEFAULT 0,
                exit_code INTEGER DEFAULT 0,
                total_accounts INTEGER DEFAULT 0,
                ok_accounts INTEGER DEFAULT 0,
                fail_accounts INTEGER DEFAULT 0,
                summary_json TEXT DEFAULT '{}',
                log_text TEXT DEFAULT ''
            )
            """
        )
        conn.execute(
            "INSERT INTO runs (trigger_type, mode, target_account, status, started_at) VALUES (?, ?, ?, ?, ?)",
            ("manual", "full", "", "success", "2026-12-01 08:00:00"),
        )
        conn.commit()
    finally:
        conn.close()

    store = PanelStore(tmp_path)
    old_runs = store.list_runs(limit=10)
    assert len(old_runs) == 1
    assert old_runs[0]["edition"] == "cn"

    intl_run_id = store.create_run("manual", "full", "全部国际版账号", 1, edition="intl")
    assert intl_run_id > old_runs[0]["id"]
    assert len(store.list_runs(limit=10, edition="intl")) == 1
    assert len(store.list_runs(limit=10, edition="cn")) == 1
    assert store.get_run_detail(intl_run_id)["edition"] == "intl"


def test_intl_options_and_dual_edition_scheduler_validation(tmp_path):
    store = PanelStore(tmp_path)
    res1 = store.update_intl_options(
        {
            "proxy": "http://fakeuser:fakepass@127.0.0.1:7890",
            "models": "glm-5.0-ioa,minimax-m2.5-ioa",
            "no_keepalive": True,
            "no_tasks": False,
            "run_timeout_minutes": 40,
        }
    )
    assert res1["proxy_configured"] is True
    assert "fakepass" not in res1["proxy_preview"]
    assert res1["no_keepalive"] is True
    assert res1["run_timeout_minutes"] == 40

    # 留空 proxy 时必须保留已存代理
    res2 = store.update_intl_options({"models": "glm-5.0-ioa", "run_timeout_minutes": 35})
    assert res2["proxy_configured"] is True
    assert store.load_config()["intl_options"]["proxy"] == "http://fakeuser:fakepass@127.0.0.1:7890"

    # clear_proxy=True 必须清空代理
    res3 = store.update_intl_options({"clear_proxy": True, "run_timeout_minutes": 30})
    assert res3["proxy_configured"] is False
    assert store.load_config()["intl_options"]["proxy"] == ""

    # 非法模式跨区必须被拦
    with pytest.raises(ValueError):
        store.update_scheduler_config(
            True, [{"id": "s1", "name": "错配", "time": "08:00", "edition": "intl", "mode": "sign_retry", "enabled": True}]
        )
    with pytest.raises(ValueError):
        store.update_scheduler_config(
            True, [{"id": "s2", "name": "错配", "time": "08:00", "edition": "cn", "mode": "report_only", "enabled": True}]
        )

    store.update_scheduler_config(
        True,
        [
            {"id": "s-cn", "name": "国内晨签", "time": "07:00", "edition": "cn", "mode": "full", "enabled": True},
            {"id": "s-intl", "name": "国际活跃", "time": "08:30", "edition": "intl", "mode": "full", "enabled": True},
        ],
    )
    captured = []

    class FakeRunner:
        def start_run(self, trigger_type, mode, target_account="", edition="cn"):
            captured.append((trigger_type, mode, target_account, edition))
            return True, {"ok": True, "run_id": 1}, 200

    mgr = ScheduleManager(store, FakeRunner())
    now_intl = datetime.datetime(2026, 12, 15, 8, 30, 5, tzinfo=TZ_SHANGHAI)
    mgr.tick_once(now_intl)
    assert captured == [("schedule", "full", "", "intl")]


def test_parse_intl_run_output_success_auth_failed_and_restricted():
    from panel.runner import parse_intl_run_output

    ok_log = (
        "👤 [1] 谷歌主力\n"
        "  💰 积分 1200 → 1250 (+50)\n"
        "     ⏰ 12-20 到期 150 分（5 天后）｜12-31 月包清零 500 分（16 天后）\n"
        "  ⚡ 活跃上报: ✅ 成功 (连登 12 天)\n"
        "  🔎 探测: 4 项任务正常\n"
        "  🤖 保活: ✅ glm-5.0-ioa\n"
    )
    parsed_ok = parse_intl_run_output(ok_log, ["uid_alpha_9001"], mode="full", exit_code=0)
    assert parsed_ok["overall_status"] == "success"
    assert parsed_ok["ok_accounts"] == 1
    sm = parsed_ok["account_results"]["uid_alpha_9001"]["summary"]
    assert sm["credits_num"] == 1250
    assert sm["checkin_streak"] == "12"
    assert sm["report_ok"] is True
    assert sm["keepalive_ok"] is True
    assert "12-20 到期 150 分" in sm["credits_expiry"]

    title, body = build_run_telegram_report("full", parsed_ok, 4.3, edition="intl")
    assert "国际版" in title
    assert "1250" in body or "1,250" in body

    # 全员 401 时必须判定为 failed（绝不假绿）
    bad_log = (
        "👤 [1] 失效号\n"
        "  ❌ HTTP 401 登录状态失效，请重新登录\n"
    )
    parsed_bad = parse_intl_run_output(bad_log, ["uid_bad_1"], mode="full", exit_code=0)
    assert parsed_bad["overall_status"] == "failed"
    assert parsed_bad["fail_accounts"] == 1
    assert parsed_bad["account_results"]["uid_bad_1"]["status"] == "auth_failed"

    # 风控受限同样不能假绿
    restricted_log = (
        "👤 [1] 受限号\n"
        "  🚫 账号触发风控受限，暂无法领取\n"
    )
    parsed_rest = parse_intl_run_output(restricted_log, ["uid_rest_1"], mode="full", exit_code=0)
    assert parsed_rest["overall_status"] == "failed"
    assert parsed_rest["fail_accounts"] == 1
    assert "风控受限" in parsed_rest["account_results"]["uid_rest_1"]["message"]


def test_intl_bootstrap_and_runner_end_to_end_with_fake_intl_engine(tmp_path):
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True, exist_ok=True)
    # 写入一个最小化国内版占位脚本 + 模拟国际版脚本
    (engine_dir / "workbuddy_daily.py").write_text('VERSION = "v3.56"\n', encoding="utf-8", newline="\n")
    new_at = make_fake_intl_jwt(sub="uid_e2e_intl", exp_offset_days=28, tag="newat")
    new_rt = make_fake_intl_jwt(sub="uid_e2e_intl", exp_offset_days=365, tag="newrt")
    fake_intl_code = f'''# -*- coding: utf-8 -*-
import os, json, pathlib, requests

VERSION = "v1.2-fake"
TOKEN_STORE = pathlib.Path(__file__).resolve().parent / "wb_intl_tokens.json"
TOKEN_FILE = TOKEN_STORE

def parse_accounts():
    raw = os.environ.get("WORKBUDDY_INTL_TOKENS", "")
    parts = raw.split("|")
    return [{{"name": parts[0], "access_token": parts[1], "uid": parts[2], "refresh_token": parts[3]}}]

def load_saved_tokens():
    p = pathlib.Path(TOKEN_STORE)
    if p.exists():
        return json.loads(p.read_text(encoding="utf-8"))
    return {{}}

def save_tokens(data):
    pathlib.Path(TOKEN_STORE).write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")

def query_credits(acc, session=None):
    print("  💰 当前剩余积分: 888")
    print("     ⏰ 12-22 到期 80 分（7 天后）")
    return {{"total": 888}}

def main():
    accs = parse_accounts()
    acc = accs[0]
    print(f"👤 [1] {{acc['name']}}")
    print("  PROXY_ENV=" + os.environ.get("WBPANEL_INTL_PROXY", ""))
    print("  TOKEN_STORE_DIR=" + str(pathlib.Path(TOKEN_STORE).parent))
    query_credits(acc)
    print("  ⚡ 活跃上报: ✅ 成功 (连登 9 天)")
    print("  🤖 保活: ✅ glm-5.0-ioa")
    # 模拟刷新令牌轮换落盘
    store_data = load_saved_tokens()
    store_data[acc["uid"]] = {{
        "access_token": "{new_at}",
        "refresh_token": "{new_rt}",
        "uid": acc["uid"],
        "name": acc["name"],
    }}
    save_tokens(store_data)
'''
    (engine_dir / "workbuddy_intl_daily.py").write_text(fake_intl_code, encoding="utf-8", newline="\n")

    store = PanelStore(tmp_path / "data")
    old_at = make_fake_intl_jwt(sub="uid_e2e_intl", exp_offset_days=10, tag="oldat")
    old_rt = make_fake_intl_jwt(sub="uid_e2e_intl", exp_offset_days=200, tag="oldrt")
    store.upsert_intl_account("uid_e2e_intl", old_at, old_rt, remark="国际测试号")
    store.update_intl_options({"proxy": "http://user_secret:pass_secret@127.0.0.1:7890", "run_timeout_minutes": 10})

    runner = RunManager(store, engine_dir)
    ok, res, code = runner.start_run("manual", "full", edition="intl")
    assert ok is True and code == 202
    run_id = res["run_id"]
    for _ in range(100):
        detail = store.get_run_detail(run_id)
        if detail and detail["status"] != "running":
            break
        time.sleep(0.1)
    runner.shutdown()

    detail = store.get_run_detail(run_id)
    assert detail["status"] == "success", detail["log_text"]
    assert detail["edition"] == "intl"
    assert detail["ok_accounts"] == 1
    # 代理账密必须在日志中被脱敏
    assert "pass_secret" not in detail["log_text"]
    assert "intl_state" in detail["log_text"]
    # 刷新后的新令牌必须已原子回写国际版保险库
    vault = store.load_intl_vault()
    assert vault["uid_e2e_intl"]["access_token"] == new_at
    assert vault["uid_e2e_intl"]["refresh_token"] == new_rt
    assert vault["uid_e2e_intl"]["last_summary"]["credits_num"] == 888


def test_intl_login_client_proxy_redaction_and_probe():
    from panel.intl_login_client import probe_intl_connectivity, start_intl_device_login

    with patch("panel.intl_login_client.requests.Session") as mock_sess_cls:
        sess = MagicMock()
        mock_sess_cls.return_value = sess
        sess.__enter__.return_value = sess
        sess.post.side_effect = requests.exceptions.ProxyError(
            "Cannot connect to proxy http://alice:super_secret_pw@127.0.0.1:8888"
        )
        res = start_intl_device_login(proxy="http://alice:super_secret_pw@127.0.0.1:8888")
        assert res["ok"] is False
        assert "super_secret_pw" not in res["message"]
        assert sess.trust_env is False

    with patch("panel.intl_login_client.requests.Session") as mock_sess_cls:
        sess = MagicMock()
        mock_sess_cls.return_value = sess
        sess.__enter__.return_value = sess
        resp = MagicMock()
        resp.status_code = 200
        sess.get.return_value = resp
        pr = probe_intl_connectivity(proxy="http://127.0.0.1:7890")
        assert pr["ok"] is True
        assert pr["mode"] == "proxy"
        assert pr["status_code"] == 200


def test_intl_http_oauth_import_export_probe_and_account_lifecycle(tmp_path):
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True, exist_ok=True)
    (engine_dir / "workbuddy_daily.py").write_text('VERSION = "v3.56"\n', encoding="utf-8", newline="\n")
    (engine_dir / "workbuddy_intl_daily.py").write_text('VERSION = "v1.0"\n', encoding="utf-8", newline="\n")

    app = PanelApp(data_dir=str(tmp_path / "data"), engine_dir=str(engine_dir))
    app.auth.set_password("AdminPassword123!")
    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{port}"
    cli = requests.Session()
    try:
        # 未登录访问国际版接口必须返回 401
        assert cli.get(f"{base}/api/intl/accounts", timeout=5).status_code == 401
        assert cli.post(f"{base}/api/intl/auth/start", json={}, headers={"X-Requested-With": "fetch"}, timeout=5).status_code == 401

        # 登录获取会话
        login_r = cli.post(
            f"{base}/api/auth/login",
            json={"password": "AdminPassword123!"},
            headers={"X-Requested-With": "fetch"},
            timeout=5,
        )
        assert login_r.status_code == 200
        hdrs = {"X-Requested-With": "fetch"}

        # 伪造 state 轮询必须被拦截返回 400
        bad_poll = cli.post(f"{base}/api/intl/auth/poll", json={"state": "forged-state-000"}, headers=hdrs, timeout=5)
        assert bad_poll.status_code == 400

        # 完整模拟网页一键设备授权 start -> pending -> done
        oauth_at = make_fake_intl_jwt(sub="uid_oauth_001", exp_offset_days=30, tag="oa")
        oauth_rt = make_fake_intl_jwt(sub="uid_oauth_001", exp_offset_days=365, tag="or")
        with patch(
            "panel.server.start_intl_device_login",
            return_value={"ok": True, "state": "fake-oauth-state-1234", "auth_url": "https://www.workbuddy.ai/login?state=fake-oauth-state-1234"},
        ):
            r_start = cli.post(f"{base}/api/intl/auth/start", json={}, headers=hdrs, timeout=5)
            assert r_start.status_code == 200
            st_tok = r_start.json()["state"]

        with patch(
            "panel.server.poll_intl_device_login",
            return_value={"ok": True, "status": "pending", "message": "等待确认"},
        ):
            r_pend = cli.post(f"{base}/api/intl/auth/poll", json={"state": st_tok, "remark": "电报谷歌号"}, headers=hdrs, timeout=5)
            assert r_pend.status_code == 200
            assert r_pend.json()["status"] == "pending"

        with patch(
            "panel.server.poll_intl_device_login",
            return_value={
                "ok": True,
                "status": "done",
                "uid": "uid_oauth_001",
                "nickname": "GoogleNick",
                "access_token": oauth_at,
                "refresh_token": oauth_rt,
            },
        ):
            r_done = cli.post(f"{base}/api/intl/auth/poll", json={"state": st_tok, "remark": "电报谷歌号"}, headers=hdrs, timeout=5)
            assert r_done.status_code == 200
            assert r_done.json()["status"] == "done"
            assert r_done.json()["account"]["remark"] == "电报谷歌号"

        # 消费后的 state 不可再次重放
        r_replay = cli.post(f"{base}/api/intl/auth/poll", json={"state": st_tok}, headers=hdrs, timeout=5)
        assert r_replay.status_code == 400

        # 导入接口拦截国内版串区令牌
        cn_at = make_fake_jwt(typ="Bearer", user="13800001234")
        cn_rt = make_fake_jwt(typ="Offline", user="13800001234")
        r_cn_reject = cli.post(
            f"{base}/api/intl/accounts/import",
            json={"raw_text": f"误粘贴|{cn_at}|uid_cn|{cn_rt}", "dry_run": True},
            headers=hdrs,
            timeout=5,
        )
        assert r_cn_reject.status_code == 400

        # 国际版导出与总览接口核对
        r_exp = cli.post(
            f"{base}/api/intl/accounts/export",
            json={"format": "intl_lines", "scope": "all", "download": False},
            headers=hdrs,
            timeout=5,
        )
        assert r_exp.status_code == 200
        assert r_exp.json()["count"] == 1
        assert "uid_oauth_001" in r_exp.json()["content"]

        r_ov = cli.get(f"{base}/api/overview", timeout=5)
        assert r_ov.status_code == 200
        ov = r_ov.json()
        assert ov["intl_stats"]["total_accounts"] == 1
        assert len(ov["intl_accounts"]) == 1
        assert ov["engine"]["intl_exists"] is True

        # 改备注、暂停、连通性探测与删除
        r_patch = cli.patch(f"{base}/api/intl/accounts/uid_oauth_001", json={"remark": "改后备注", "enabled": False}, headers=hdrs, timeout=5)
        assert r_patch.status_code == 200
        assert r_patch.json()["account"]["enabled"] is False
        assert r_patch.json()["account"]["remark"] == "改后备注"

        r_cfg = cli.put(
            f"{base}/api/config/intl-options",
            json={"proxy": "http://127.0.0.1:7890", "no_keepalive": True, "run_timeout_minutes": 25},
            headers=hdrs,
            timeout=5,
        )
        assert r_cfg.status_code == 200
        assert r_cfg.json()["intl_options"]["proxy_configured"] is True

        with patch("panel.server.probe_intl_connectivity", return_value={"ok": True, "mode": "direct", "status_code": 200, "latency_ms": 88, "message": "直连连通正常（88ms）"}) as mock_probe:
            r_pr = cli.post(f"{base}/api/intl/probe", json={"proxy": "", "force_direct": True}, headers=hdrs, timeout=5)
            assert r_pr.status_code == 200
            mock_probe.assert_called_once_with(proxy="")

        r_del = cli.delete(f"{base}/api/intl/accounts/uid_oauth_001", headers=hdrs, timeout=5)
        assert r_del.status_code == 200
        assert cli.get(f"{base}/api/intl/accounts", timeout=5).json()["accounts"] == []
    finally:
        cli.close()
        server.shutdown()
        server.server_close()
        app.scheduler.stop()
        app.runner.shutdown()
        thread.join(timeout=3)


def test_agent2api_export_schema_and_roundtrip_cn_and_intl(tmp_path):
    """验证国内版与国际版 Agent2API 批量导出严格满足反代网关契约（id/uid/provider/驼峰令牌/毫秒过期），且可无损导回本面板。"""
    from panel.storage import INTL_EXPORT_FORMATS, parse_intl_credential_payload

    assert "agent2api" in CREDENTIAL_EXPORT_FORMATS
    assert "agent2api" in INTL_EXPORT_FORMATS
    assert "magpie" in CREDENTIAL_EXPORT_FORMATS
    assert "magpie" in INTL_EXPORT_FORMATS
    assert len(INTL_EXPORT_FORMATS) == 8

    store = PanelStore(tmp_path)
    p1, p2 = "13800001234", "15000005678"
    at1 = make_fake_jwt(typ="Bearer", user=p1, sub="cn-uid-aaa-001", exp_offset_days=20, tag="a2a1a")
    rt1 = make_fake_jwt(typ="Offline", user=p1, sub="cn-uid-aaa-001", exp_offset_days=28, tag="a2a1r")
    at2 = make_fake_jwt(typ="Bearer", user=p2, sub="cn-uid-bbb-002", exp_offset_days=15, tag="a2a2a")
    rt2 = make_fake_jwt(typ="Offline", user=p2, sub="cn-uid-bbb-002", exp_offset_days=25, tag="a2a2r")
    store.upsert_account(p1, at1, rt1, remark="国内主力号", enabled=True)
    store.upsert_account(p2, at2, rt2, remark="", enabled=False)

    # 1. 国内版 Agent2API 批量导出结构校验
    cn_exp = store.export_accounts_credentials(fmt="agent2api", scope="all", rt_only=False, include_remark=True)
    assert cn_exp["count"] == 2
    assert cn_exp["filename"].endswith(".json")
    cn_doc = json.loads(cn_exp["content"])
    assert cn_doc["version"] == 2
    assert isinstance(cn_doc["exportedAt"], int) and cn_doc["exportedAt"] > 10**12
    assert isinstance(cn_doc["accounts"], list) and len(cn_doc["accounts"]) == 2

    by_uid = {item["uid"]: item for item in cn_doc["accounts"]}
    assert set(by_uid.keys()) == {"cn-uid-aaa-001", "cn-uid-bbb-002"}
    rec1 = by_uid["cn-uid-aaa-001"]
    assert rec1["id"] == "user-cn-uid-aaa-001"
    assert rec1["provider"] == "workbuddy"
    assert rec1["edition"] == "cn"
    assert rec1["name"] == "国内主力号"
    assert rec1["nickname"] == "138****34"
    assert rec1["accessToken"] == at1
    assert rec1["refreshToken"] == rt1
    assert isinstance(rec1["expiresAt"], int) and rec1["expiresAt"] > 10**12
    assert isinstance(rec1["refreshExpiresAt"], int) and rec1["refreshExpiresAt"] > 10**12
    assert rec1["domain"] == "" and rec1["endpoint"] == "" and rec1["prefixPath"] == "" and rec1["platform"] == ""
    assert rec1["type"] == "personal" and rec1["enabled"] is True and rec1["proxy"] is None

    rec2 = by_uid["cn-uid-bbb-002"]
    assert rec2["id"] == "user-cn-uid-bbb-002"
    assert rec2["name"] == "150****78"
    assert rec2["enabled"] is False

    # 2. 国内版导回本面板：必须反推出真实 11 位手机号，绝不把 user-cn-uid-* 当手机号，且无备注账号不被脱敏号污染
    re_cn = parse_credential_payload(cn_exp["content"], filename=cn_exp["filename"])
    assert re_cn["errors"] == []
    re_by_phone = {x["phone"]: x for x in re_cn["items"]}
    assert set(re_by_phone.keys()) == {p1, p2}
    assert re_by_phone[p1]["remark"] == "国内主力号"
    assert re_by_phone[p2]["remark"] == ""
    assert re_by_phone[p2]["enabled"] is False

    # 3. 国际版 Agent2API 批量导出结构校验（provider=workbuddy-intl，绝不串入国内版）
    iat = make_fake_intl_jwt(sub="intl-uid-9901", exp_offset_days=25, tag="ia2a")
    irt = make_fake_intl_jwt(sub="intl-uid-9901", exp_offset_days=360, tag="ia2r")
    store.upsert_intl_account("intl-uid-9901", iat, irt, remark="国际谷歌号", nickname="AliceIntl", enabled=True)

    intl_exp = store.export_intl_accounts_credentials(fmt="agent2api", scope="all")
    assert intl_exp["count"] == 1
    intl_doc = json.loads(intl_exp["content"])
    assert intl_doc["version"] == 2
    irec = intl_doc["accounts"][0]
    assert irec["id"] == "user-intl-uid-9901"
    assert irec["provider"] == "workbuddy-intl"
    assert irec["edition"] == "intl"
    assert irec["uid"] == "intl-uid-9901"
    assert irec["name"] == "国际谷歌号"
    assert irec["nickname"] == "AliceIntl"
    assert irec["accessToken"] == iat
    assert irec["refreshToken"] == irt
    assert isinstance(irec["expiresAt"], int) and irec["expiresAt"] > 10**12
    assert isinstance(irec["refreshExpiresAt"], int) and irec["refreshExpiresAt"] > 10**12

    # 4. 国际版导回本面板无损还原原始 uid（不带 user- 前缀）
    re_intl = parse_intl_credential_payload(intl_exp["content"], filename=intl_exp["filename"])
    assert re_intl["errors"] == []
    assert len(re_intl["items"]) == 1
    assert re_intl["items"][0]["uid"] == "intl-uid-9901"
    assert re_intl["items"][0]["access_token"] == iat
    assert re_intl["items"][0]["refresh_token"] == irt


def test_version_compare_and_local_panel_meta_fallback(tmp_path):
    """核验语义版本号比较、panel_meta 优先读取、install.conf 与 .git 回退及异常仓库过滤。"""
    from panel.version_checker import compare_versions, read_local_panel_info

    assert compare_versions("v1.10.0", "v1.2.0") == 1
    assert compare_versions("1.4.0", "v1.4.0") == 0
    assert compare_versions("v1.3.9", "1.4.0") == -1
    assert compare_versions("v64", "v63") == 1
    assert compare_versions("", "1.4.0") == 0

    # 1. 优先读取 panel_meta.json，且自动拦截非法仓库与路径穿越分支
    install_root = tmp_path / "inst"
    app_root = install_root / "app"
    app_root.mkdir(parents=True)
    (app_root / "panel_meta.json").write_text(
        json.dumps(
            {
                "panel_repo": "bad/repo/with/slash",
                "panel_ref": "../escape",
                "commit_sha": "abcdef1234567890abcdef1234567890abcdef12",
                "script_version": "1.4.0",
                "installed_at": "2026-12-17 21:50:00",
            }
        ),
        encoding="utf-8",
    )
    info = read_local_panel_info(app_root, install_root)
    assert info["repo"] == "yys9253462-gif/checkin-hub"
    assert info["ref"] == "main"
    assert info["commit_sha"] == "abcdef12"
    assert info["script_version"] == "1.4.0"

    # 2. 无 panel_meta.json 时自动回退到 install.conf 与 .git/HEAD
    (app_root / "panel_meta.json").unlink()
    (install_root / "install.conf").write_text(
        "SAVED_APP_REPO=demo-owner/custom-panel\nSAVED_APP_REF=release\nSAVED_SCRIPT_VERSION=1.4.0\n",
        encoding="utf-8",
    )
    git_dir = app_root / ".git" / "refs" / "heads"
    git_dir.mkdir(parents=True)
    (app_root / ".git" / "HEAD").write_text("ref: refs/heads/release\n", encoding="utf-8")
    (git_dir / "release").write_text("11223344556677889900aabbccddeeff00112233\n", encoding="utf-8")
    info_fb = read_local_panel_info(app_root, install_root)
    assert info_fb["repo"] == "demo-owner/custom-panel"
    assert info_fb["ref"] == "release"
    assert info_fb["commit_sha"] == "11223344"


def test_check_panel_upstream_version_commit_ahead_and_rate_limit():
    """核验面板自身上游检查在更高版本、同版新提交、本地领先与 403 限流下的精准判定。"""
    from panel.version_checker import check_panel_upstream

    def _make_fake_get(remote_sha, remote_ver, remote_tag="", status=200):
        def _fake(_self, url, **_kwargs):
            resp = MagicMock()
            resp.status_code = status
            resp.headers = {"Content-Type": "application/json"}
            if status == 403:
                resp.headers["X-RateLimit-Remaining"] = "0"
                resp.headers["X-RateLimit-Reset"] = str(int(time.time()) + 120)
                resp.json.return_value = {"message": "API rate limit exceeded"}
                return resp
            if "/commits/" in url:
                resp.json.return_value = {
                    "sha": remote_sha,
                    "commit": {"message": "优化侧边栏版本检测\n详细说明", "author": {"date": "2026-12-17T13:50:00Z"}},
                }
            elif url.endswith("/releases/latest"):
                if remote_tag:
                    resp.json.return_value = {"tag_name": remote_tag}
                else:
                    resp.status_code = 404
                    resp.json.return_value = {"message": "Not Found"}
            else:
                resp.headers = {"Content-Type": "text/plain; charset=utf-8"}
                resp.text = f'PANEL_VERSION = "{remote_ver}"\n'
            return resp
        return _fake

    base_local = {
        "version": "1.4.0",
        "repo": "yys9253462-gif/checkin-hub",
        "ref": "main",
        "commit_sha": "aaaaaaaa",
    }

    # 1. 远端语义版本更高 -> version 更新
    with patch("panel.version_checker.requests.Session.get", new=_make_fake_get("bbbbbbbb11111111", "1.5.0", "v1.5.0")):
        res_ver = check_panel_upstream(base_local)
    assert res_ver["ok"] is True and res_ver["has_update"] is True and res_ver["update_kind"] == "version"
    assert res_ver["remote"]["version"] == "1.5.0"
    assert res_ver["remote"]["commit_message"] == "优化侧边栏版本检测"

    # 2. 同语义版但提交不同 -> commit 更新
    with patch("panel.version_checker.requests.Session.get", new=_make_fake_get("cccccccc22222222", "1.4.0")):
        res_cmt = check_panel_upstream(base_local)
    assert res_cmt["ok"] is True and res_cmt["has_update"] is True and res_cmt["update_kind"] == "commit"

    # 3. 本地版本高于远端 -> 判定 ahead，绝不误报可更新
    with patch("panel.version_checker.requests.Session.get", new=_make_fake_get("dddddddd33333333", "1.3.0")):
        res_ahead = check_panel_upstream(base_local)
    assert res_ahead["ok"] is True and res_ahead["has_update"] is False and res_ahead["update_kind"] == "ahead"

    # 4. 同版且同提交 -> latest
    with patch("panel.version_checker.requests.Session.get", new=_make_fake_get("aaaaaaaa44444444", "1.4.0")):
        res_latest = check_panel_upstream(base_local)
    assert res_latest["ok"] is True and res_latest["has_update"] is False and res_latest["update_kind"] == "latest"

    # 5. 403 限流返回中文提示
    with patch("panel.version_checker.requests.Session.get", new=_make_fake_get("aaaaaaaa44444444", "1.4.0", status=403)):
        res_rl = check_panel_upstream(base_local)
    assert res_rl["ok"] is False and res_rl["has_update"] is False and "403" in res_rl["message"] and "限流" in res_rl["message"]


def test_version_api_dual_source_throttle_and_engine_update_sync(tmp_path):
    """核验版本接口鉴权、双源脚本版本解析、手动冷却节流与引擎更新后的实时缓存同步。"""
    import urllib.error
    import urllib.request

    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    (engine_dir / "workbuddy_daily.py").write_text(
        '# -*- coding: utf-8 -*-\n"""全能签到脚本 v3.60"""\ndef auto_refresh():\n    pass\ndef main():\n    pass\n',
        encoding="utf-8",
    )
    (engine_dir / "upstream_meta.json").write_text(
        json.dumps({"upstream_repo": "L0NE-6/WorkBuddy-Daily", "release_tag": "v63", "commit_sha": "11111111aaaa", "synced_at": "2026-12-17 10:00:00"}),
        encoding="utf-8",
    )

    app = PanelApp(data_dir=str(data_dir), engine_dir=str(engine_dir), auto_version_check=False)
    app.auth.set_password("VerCheck2026!", clear_sessions=True)
    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"

    def _req(method, path, payload=None, cookie="", csrf=True):
        headers = {}
        data = None
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-Requested-With"] = "fetch"
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return r.status, json.loads(r.read().decode("utf-8")), r.headers
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8")), e.headers
            finally:
                e.close()

    try:
        # 1. 未登录访问版本接口必须返回 401
        st_unauth, _, _ = _req("GET", "/api/version/status", csrf=False)
        assert st_unauth == 401

        # 2. 登录获取会话凭证
        st_login, _, hdrs = _req("POST", "/api/auth/login", {"password": "VerCheck2026!"})
        assert st_login == 200
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]

        # 3. 总览接口自动携带 panel_meta 与 version_check
        st_ov, ov_data, _ = _req("GET", "/api/overview", cookie=cookie)
        assert st_ov == 200
        assert ov_data["panel_meta"]["version"] == ov_data["version"]
        assert ov_data["version_check"]["status"] == "idle"
        assert ov_data["version_check"]["engine"]["local"]["script_version"] == "v3.60"

        # 4. 触发双源检查：模拟面板有新版本 9.9.0 且上游引擎更新至 v3.62 / v64
        def _fake_dual_get(_self, url, **_kwargs):
            resp = MagicMock()
            resp.status_code = 200
            resp.headers = {"Content-Type": "application/json"}
            if "checkin-hub" in url:
                if "/commits/" in url:
                    resp.json.return_value = {"sha": "99999999abcdef01", "commit": {"message": "发布新面板", "author": {"date": "2026-12-17T14:00:00Z"}}}
                elif url.endswith("/releases/latest"):
                    resp.json.return_value = {"tag_name": "v9.9.0"}
                else:
                    resp.headers = {"Content-Type": "text/plain"}
                    resp.text = 'PANEL_VERSION = "9.9.0"\n'
            else:
                if "/commits/" in url:
                    resp.json.return_value = {"sha": "22222222bbbbcccc", "commit": {"message": "上游升级 v3.62", "author": {"date": "2026-12-17T14:05:00Z"}}}
                elif url.endswith("/releases/latest"):
                    resp.json.return_value = {"tag_name": "v64"}
                else:
                    resp.headers = {"Content-Type": "text/plain"}
                    resp.text = '"""全能签到脚本 v3.62"""\n'
            return resp

        with patch("panel.version_checker.requests.Session.get", new=_fake_dual_get), \
             patch("panel.runner.requests.Session.get", new=_fake_dual_get):
            st_chk, chk_data, _ = _req("POST", "/api/version/check", {"force": True}, cookie=cookie)
            assert st_chk == 200
            assert chk_data["status"] == "ready"
            assert chk_data["any_update"] is True
            assert chk_data["panel"]["has_update"] is True
            assert chk_data["panel"]["remote"]["version"] == "9.9.0"
            assert chk_data["engine"]["has_update"] is True
            assert chk_data["engine"]["remote"]["script_version"] == "v3.62"
            assert chk_data["engine"]["remote"]["release_tag"] == "v64"

            # 5. 15 秒内再次手动强制检查必须命中节流保护，避免打爆远端接口限额
            st_thr, thr_data, _ = _req("POST", "/api/version/check", {"force": True}, cookie=cookie)
            assert st_thr == 200
            assert thr_data.get("throttled") is True

        # 6. 模拟引擎升级追平后，notify_engine_updated 立即消除引擎更新标记
        app.version_checker.notify_engine_updated({
            "exists": True,
            "script_version": "v3.62",
            "intl_exists": False,
            "intl_version": "未安装",
            "upstream_repo": "L0NE-6/WorkBuddy-Daily",
            "release_tag": "v64",
            "commit_sha": "22222222",
            "synced_at": "2026-12-17 21:55:00",
        })
        st_after, after_data, _ = _req("GET", "/api/version/status", cookie=cookie)
        assert st_after == 200
        assert after_data["engine"]["has_update"] is False
        assert after_data["panel"]["has_update"] is True
        assert after_data["any_update"] is True
    finally:
        app.version_checker.stop()
        server.shutdown()
        server.server_close()


def test_sms_relogin_recovers_expired_account_and_preserves_history(tmp_path):
    """核验凭据失效账号通过短信重新登录后，立即解除失效状态、返回 relogin=True 并保留原备注与历史统计。"""
    import urllib.error
    import urllib.request

    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    (engine_dir / "workbuddy_daily.py").write_text(
        '# -*- coding: utf-8 -*-\n"""全能签到脚本 v3.61"""\ndef auto_refresh():\n    pass\ndef main():\n    pass\n',
        encoding="utf-8",
    )

    app = PanelApp(data_dir=str(data_dir), engine_dir=str(engine_dir), auto_version_check=False)
    app.auth.set_password("ReloginTest2026!", clear_sessions=True)

    phone = "13300001184"
    old_at = make_fake_jwt(typ="Bearer", user=phone, exp_offset_days=22)
    old_rt = make_fake_jwt(typ="Offline", user=phone, exp_offset_days=24)
    app.store.upsert_account(phone, old_at, old_rt, remark="主力号", enabled=True)
    # 模拟运行时服务端吊销触发 auth_failed（与线上 133****84 场景一致）
    vault = app.store.load_vault()
    vault[phone]["last_status"] = "auth_failed"
    vault[phone]["last_message"] = "凭据失效，请重新短信登录"
    vault[phone]["last_summary"] = {"credits_num": 2916.4, "level": "2", "checkin_streak": 74}
    app.store.save_vault(vault)
    before = app.store.list_accounts_public()[0]
    assert before["health"] == "expired"
    assert before["health_label"] == "凭据失效"

    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"

    def _req(method, path, payload=None, cookie=""):
        headers = {"X-Requested-With": "fetch"}
        data = None
        if cookie:
            headers["Cookie"] = cookie
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return r.status, json.loads(r.read().decode("utf-8")), r.headers
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8")), e.headers
            finally:
                e.close()

    try:
        st_l, _, hdrs = _req("POST", "/api/auth/login", {"password": "ReloginTest2026!"})
        assert st_l == 200
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]

        new_at = make_fake_jwt(typ="Bearer", user=phone, exp_offset_days=28)
        new_rt = make_fake_jwt(typ="Offline", user=phone, exp_offset_days=30)
        fake_res = {
            "ok": True,
            "phone": phone,
            "access_token": new_at,
            "refresh_token": new_rt,
            "message": "登录成功",
        }
        with patch("panel.server.login_with_sms", return_value=fake_res):
            st_re, re_data, _ = _req(
                "POST",
                "/api/accounts/sms/login",
                {"phone": phone, "sms_code": "123456", "remark": "", "verify_refresh": True},
                cookie=cookie,
            )
        assert st_re == 200
        assert re_data["ok"] is True
        assert re_data["relogin"] is True
        assert "重新登录成功" in re_data["message"]
        acc_after = re_data["account"]
        assert acc_after["health"] == "healthy"
        assert acc_after["health_label"] == "正常"
        assert acc_after["remark"] == "主力号"
        assert acc_after["last_summary"]["credits_num"] == 2916.4
        assert acc_after["last_summary"]["checkin_streak"] == 74
    finally:
        app.version_checker.stop()
        server.shutdown()
        server.server_close()


def test_parse_intl_run_output_timestamped_credits_expiry_and_preserve(tmp_path):
    """核验国际版带 [HH:MM:SS] 时间戳前缀的 ⏰ 积分到期行精准解析，以及空回传不覆盖已有到期数据。"""
    from datetime import datetime, timedelta, timezone
    from panel.runner import parse_intl_run_output

    bj_today = datetime.now(timezone(timedelta(hours=8))).date()
    d1 = (bj_today + timedelta(days=1)).strftime("%m-%d")
    d2 = (bj_today + timedelta(days=2)).strftime("%m-%d")
    d7 = (bj_today + timedelta(days=7)).strftime("%m-%d")

    uid = "f09e-intl-uid-0001"
    log_text = "\n".join(
        [
            f"[{bj_today.isoformat()} 11:27:51] 启动国际版任务 #72 | 触发来源：manual | 模式：query | 目标账号数：1",
            "[11:27:51] 👥 账号数: 1",
            "[11:27:51] 👤 [1] teyircom@gmail.com  token=<密钥已脱敏>",
            "[11:27:52]    💰 积分 1105 → 1105（仅查询）",
            f"[11:27:52]    ⏰ {d1} 到期 30 分（1 天后）｜{d2} 到期 30 分（2 天后）｜7 天内共 6 批 180 分｜{d7} 到期 375 分（7 天后）",
            "[11:27:53]    探测: 今日已领取",
            "[11:27:53]    🌱 成长: 连登 24 天",
        ]
    )
    parsed = parse_intl_run_output(log_text, [uid], mode="query", exit_code=0)
    assert parsed["overall_status"] == "success"
    summary = parsed["account_results"][uid]["summary"]
    assert summary["credits_num"] == 1105.0
    assert summary["credits_expiry"].startswith(f"⏰ {d1} 到期 30 分")
    assert "[11:27:52]" not in summary["credits_expiry"]
    detail = summary["credits_expiry_detail"]
    assert detail["has_data"] is True
    assert detail["nearest_date"] == d1
    assert detail["nearest_points"] == 30
    # 第 7 天恰好在 7 天窗口边界（7 天后），故 7 天内可视分批之和为 30+30+375=435 > 180
    assert detail["soon_points"] >= 180
    assert detail["soon_batches"] == 6
    assert len(detail["buckets"]) == 3

    # 回写国际版保险库后，若后续一次仅活跃上报未返回到期行，不得把已查到的到期数据清空
    store = PanelStore(str(tmp_path / "data"))
    iat = make_fake_intl_jwt(sub=uid, exp_offset_days=30, tag="ie1")
    irt = make_fake_intl_jwt(sub=uid, exp_offset_days=360, tag="ie2")
    store.upsert_intl_account(uid, iat, irt, remark="teyircom@gmail.com", nickname="teyircom")
    store.sync_back_from_intl_engine_state([uid], parsed["account_results"])

    pub1 = store.list_intl_accounts_public()[0]
    assert pub1["last_summary"]["credits_expiry"].startswith(f"⏰ {d1} 到期 30 分")
    assert pub1["last_summary"]["credits_expiry_detail"]["has_data"] is True

    # 模拟一次没有查到到期行的后续运行（credits_expiry=""）
    log_no_exp = "\n".join(
        [
            "[12:00:01] 👤 [1] teyircom@gmail.com  token=<密钥已脱敏>",
            "[12:00:02]    活跃上报: ✅ 活跃上报成功，连登 24 天",
        ]
    )
    parsed2 = parse_intl_run_output(log_no_exp, [uid], mode="report_only", exit_code=0)
    store.sync_back_from_intl_engine_state([uid], parsed2["account_results"])
    pub2 = store.list_intl_accounts_public()[0]
    assert pub2["last_summary"]["credits_expiry"].startswith(f"⏰ {d1} 到期 30 分")
    assert pub2["last_summary"]["credits_expiry_detail"]["has_data"] is True
    assert pub2["last_summary"]["report_ok"] is True


def test_magpie_export_and_lossless_reimport_for_cn_and_intl(tmp_path):
    """核验国内版与国际版 Magpie 专用导出严格对齐 @magpie-community/opencode-workbuddy-auth 协议且支持无损回导。"""
    from panel.storage import parse_intl_credential_payload

    store = PanelStore(str(tmp_path / "data"))

    # 1. 国内版 Magpie 专用导出校验（domain 必为 copilot.tencent.com，毫秒时间戳，access/refresh/uid 齐全）
    p1 = "13800131234"
    p2 = "15000135678"
    at1 = make_fake_jwt(typ="Bearer", user=p1, sub="cn-magpie-uid-001", exp_offset_days=25)
    rt1 = make_fake_jwt(typ="Offline", user=p1, sub="cn-magpie-uid-001", exp_offset_days=28)
    at2 = make_fake_jwt(typ="Bearer", user=p2, sub="cn-magpie-uid-002", exp_offset_days=25)
    rt2 = make_fake_jwt(typ="Offline", user=p2, sub="cn-magpie-uid-002", exp_offset_days=28)
    store.upsert_account(p1, at1, rt1, remark="国内主力号", enabled=True)
    store.upsert_account(p2, at2, rt2, remark="", enabled=True)

    cn_exp = store.export_accounts_credentials(fmt="magpie", scope="all", rt_only=False, include_remark=True)
    assert cn_exp["count"] == 2
    assert cn_exp["filename"].endswith(".json") and "-magpie-" in cn_exp["filename"]
    cn_list = json.loads(cn_exp["content"])
    assert isinstance(cn_list, list) and len(cn_list) == 2

    by_uid = {item["uid"]: item for item in cn_list}
    assert set(by_uid.keys()) == {"cn-magpie-uid-001", "cn-magpie-uid-002"}
    m1 = by_uid["cn-magpie-uid-001"]
    assert m1["type"] == "oauth"
    assert m1["access"] == at1
    assert m1["refresh"] == rt1
    assert m1["domain"] == "copilot.tencent.com"
    assert m1["tokenType"] == "Bearer"
    assert m1["accountId"] == "国内主力号"
    assert m1["nickname"] == "国内主力号"
    assert isinstance(m1["expires"], int) and m1["expires"] > 10**12
    assert isinstance(m1["refreshExpiresAt"], int) and m1["refreshExpiresAt"] > 10**12

    m2 = by_uid["cn-magpie-uid-002"]
    assert m2["accountId"] == "150****78"

    # 国内版 Magpie JSON 无损回导本面板：自动反推真实手机号且脱敏号不污染备注
    re_cn = parse_credential_payload(cn_exp["content"], filename=cn_exp["filename"])
    assert re_cn["errors"] == []
    re_by_phone = {x["phone"]: x for x in re_cn["items"]}
    assert set(re_by_phone.keys()) == {p1, p2}
    assert re_by_phone[p1]["access_token"] == at1
    assert re_by_phone[p1]["refresh_token"] == rt1
    assert re_by_phone[p1]["remark"] == "国内主力号"
    assert re_by_phone[p2]["remark"] == ""

    # 2. 国际版 Magpie 专用导出校验（domain 必为 www.workbuddy.ai，防串区）
    iat = make_fake_intl_jwt(sub="intl-magpie-uid-8801", exp_offset_days=30, tag="mg1")
    irt = make_fake_intl_jwt(sub="intl-magpie-uid-8801", exp_offset_days=360, tag="mg2")
    store.upsert_intl_account(
        "intl-magpie-uid-8801", iat, irt, remark="teyircom@gmail.com", nickname="TeyirUser", enabled=True
    )

    intl_exp = store.export_intl_accounts_credentials(fmt="magpie", scope="all")
    assert intl_exp["count"] == 1
    assert intl_exp["filename"].endswith(".json") and "-magpie-" in intl_exp["filename"]
    intl_list = json.loads(intl_exp["content"])
    assert isinstance(intl_list, list) and len(intl_list) == 1
    mi = intl_list[0]
    assert mi["type"] == "oauth"
    assert mi["access"] == iat
    assert mi["refresh"] == irt
    assert mi["domain"] == "www.workbuddy.ai"
    assert mi["tokenType"] == "Bearer"
    assert mi["uid"] == "intl-magpie-uid-8801"
    assert mi["accountId"] == "teyircom@gmail.com"
    assert mi["nickname"] == "TeyirUser"
    assert isinstance(mi["expires"], int) and mi["expires"] > 10**12
    assert isinstance(mi["refreshExpiresAt"], int) and mi["refreshExpiresAt"] > 10**12

    # 国际版 Magpie JSON 无损回导本面板：access/refresh/uid/remark 完整保留
    re_intl = parse_intl_credential_payload(intl_exp["content"], filename=intl_exp["filename"])
    assert re_intl["errors"] == []
    assert len(re_intl["items"]) == 1
    assert re_intl["items"][0]["uid"] == "intl-magpie-uid-8801"
    assert re_intl["items"][0]["access_token"] == iat
    assert re_intl["items"][0]["refresh_token"] == irt
    assert re_intl["items"][0]["remark"] == "teyircom@gmail.com"


# ══════════════════ 多平台总控台 v2.0.0 全栈单测 ══════════════════


def test_multi_platform_registry_and_isolated_vault_roundtrip(tmp_path):
    """核验 8 平台注册表、6 大新平台物理隔离保险库、多格式导入导出往返与前端视图彻底脱敏。"""
    from panel.platforms import (
        ALL_PLATFORM_IDS,
        GENERIC_PLATFORM_IDS,
        PLATFORM_ORDER,
        export_platform_credentials,
        parse_platform_import_payload,
    )

    assert len(PLATFORM_ORDER) == 8
    assert set(GENERIC_PLATFORM_IDS) == {"raccoon", "qoder_cn", "qoder_global", "minimax", "trae", "doubaowork"}
    assert ALL_PLATFORM_IDS == set(PLATFORM_ORDER)

    store = PanelStore(str(tmp_path / "data"))
    # 确保原有 WorkBuddy 双区保险库不受任何影响
    assert store.vault_path.exists()
    assert store.intl_vault_path.exists()

    fake_rc_at = make_fake_jwt(typ="Bearer", user="rc-user", sub="rc-sub-fake-001", exp_offset_days=2)
    fake_rc_rt = "rc-rt-FAKE-0000-TEST-ONLY-SECRET"
    fake_q_at = "dt-FAKE-0000-QODER-ACCESS-TEST-ONLY"
    fake_q_rt = "drt-FAKE-0000-QODER-REFRESH-TEST-ONLY"
    fake_mm_at = "mmoat_FAKE_0000_MINIMAX_ACCESS_TEST_ONLY"
    fake_mm_rt = "mmrt_FAKE_0000_MINIMAX_REFRESH_TEST_ONLY"
    fake_tr_rt = "tr-rt-FAKE-0000-TRAE-TEST-ONLY"
    fake_tr_pem = "-----BEGIN EC PRIVATE KEY-----\nFAKE-KEY-BODY-TEST-ONLY\n-----END EC PRIVATE KEY-----"
    fake_db_cookie = "sessionid=FAKE_0000_SESSION_TEST_ONLY; sessionid_ss=FAKE_0000_SS_TEST_ONLY; uid_tt=fake_uid_99"

    # 1. 商汤小浣熊：桌面 auth.json 导入 -> 脱敏检查 -> Magpie / lines / auth_json 导出往返
    rc_raw = json.dumps({"access_token": fake_rc_at, "refresh_token": fake_rc_rt, "officeIdentity": "org-test-01"})
    rc_parsed = parse_platform_import_payload("raccoon", rc_raw, default_remark="小浣熊主力")
    assert rc_parsed["errors"] == [] and len(rc_parsed["items"]) == 1
    rc_pub = store.platforms.upsert_account("raccoon", rc_parsed["items"][0], source="import")
    assert fake_rc_at not in json.dumps(rc_pub, ensure_ascii=False)
    assert fake_rc_rt not in json.dumps(rc_pub, ensure_ascii=False)
    assert rc_pub["has_refresh"] is True
    for fmt in ("lines", "env", "json", "auth_json", "magpie"):
        exp = export_platform_credentials("raccoon", store.platforms.load_vault("raccoon"), fmt)
        assert exp["count"] == 1
        re_p = parse_platform_import_payload("raccoon", exp["content"])
        assert len(re_p["items"]) == 1 and re_p["items"][0]["credentials"]["refresh_token"] == fake_rc_rt

    # 2. Qoder 双区物理隔离：分别导入国内与国际，vault 文件物理分离
    qcn_p = parse_platform_import_payload("qoder_cn", f"QODER_TOKENS=国内号|{fake_q_at}|{fake_q_rt}")
    qgl_p = parse_platform_import_payload("qoder_global", f"国际号|{fake_q_at}_g|{fake_q_rt}_g|uid_g_88")
    assert len(qcn_p["items"]) == 1 and len(qgl_p["items"]) == 1
    store.platforms.upsert_account("qoder_cn", qcn_p["items"][0])
    store.platforms.upsert_account("qoder_global", qgl_p["items"][0])
    assert len(store.platforms.list_accounts_public("qoder_cn")) == 1
    assert len(store.platforms.list_accounts_public("qoder_global")) == 1
    assert fake_q_at not in json.dumps(store.platforms.list_accounts_public("qoder_cn"))

    # 3. MiniMax 桌面 Shared MCode auth.json 导入 + auth_json 导出往返
    mm_raw = json.dumps({
        "schemaVersion": 1,
        "records": {
            "com.minimax.mcode.oauth.prod.cn\0fakeacct": {
                "accessToken": fake_mm_at,
                "refreshToken": fake_mm_rt,
                "expiresAtMs": int((time.time() + 3600) * 1000),
                "generation": 4,
            }
        },
    })
    mm_p = parse_platform_import_payload("minimax", mm_raw, default_remark="MM编程")
    assert len(mm_p["items"]) == 1 and mm_p["items"][0]["credentials"]["generation"] == 4
    mm_pub = store.platforms.upsert_account("minimax", mm_p["items"][0])
    assert fake_mm_at not in json.dumps(mm_pub) and fake_mm_rt not in json.dumps(mm_pub)
    mm_exp = export_platform_credentials("minimax", store.platforms.load_vault("minimax"), "auth_json")
    assert "records" in json.loads(mm_exp["content"])

    # 4. Trae TRAE_ACCOUNTS JSON 导入（含设备私钥 PEM）与彻底脱敏
    tr_raw = json.dumps([{
        "name": "Trae主力",
        "refreshToken": fake_tr_rt,
        "uid": "trae-uid-01",
        "deviceKeyPem": fake_tr_pem,
        "devicePubPem": "-----BEGIN PUBLIC KEY-----\nFAKE-PUB\n-----END PUBLIC KEY-----",
        "machineId": "mid-fake-01",
    }])
    tr_p = parse_platform_import_payload("trae", tr_raw)
    assert len(tr_p["items"]) == 1
    tr_pub = store.platforms.upsert_account("trae", tr_p["items"][0])
    assert "PRIVATE KEY" not in json.dumps(tr_pub) and fake_tr_rt not in json.dumps(tr_pub)
    tr_exp = export_platform_credentials("trae", store.platforms.load_vault("trae"), "trae_accounts")
    assert json.loads(tr_exp["content"])[0]["refreshToken"] == fake_tr_rt

    # 5. 豆包工作 Cookie 导入与脱敏（拦截缺 sessionid 的无效 Cookie）
    db_bad = parse_platform_import_payload("doubaowork", "坏号|foo=bar; hello=world")
    assert len(db_bad["items"]) == 0 and len(db_bad["errors"]) == 1
    db_ok = parse_platform_import_payload("doubaowork", f"豆包主力|{fake_db_cookie}")
    assert len(db_ok["items"]) == 1
    db_pub = store.platforms.upsert_account("doubaowork", db_ok["items"][0])
    assert "FAKE_0000_SESSION_TEST_ONLY" not in json.dumps(db_pub)

    # 确认原有双区保险库仍完全干净为零
    assert store.list_accounts_public() == []
    assert store.list_intl_accounts_public() == []


def test_multi_platform_strict_log_parsers_no_false_green():
    """核验 5 大新平台严格日志解析：成功/已签/失效/限流/滑块合规提醒精确归类，绝不假绿。"""
    from panel.platforms import RACCOON_OFFICIAL_HOME_URL, parse_platform_run_output

    # 1. 商汤小浣熊：账号 1 成功、账号 2 遇 2026-12-09 滑块未自动发放（给官网直达链接）、账号 3 失效
    rc_recs = [
        ("rc_1", {"remark": "号1"}),
        ("rc_2", {"remark": "号2"}),
        ("rc_3", {"remark": "号3"}),
    ]
    rc_log = "\n".join([
        "[08:00:01] 👤 [1] 号1  token=eyJ****1111  身份=个人",
        "[08:00:02]    ✅ 每日积分 +300；21天打卡：已打卡 7 天",
        "[08:00:03] 👤 [2] 号2  token=eyJ****2222  身份=个人",
        "[08:00:04]    ℹ️ 上游今日每日积分尚未发放；积分任务 1/2",
        "[08:00:05] 👤 [3] 号3  token=eyJ****3333  身份=个人",
        "[08:00:06]    ❌ 异常: refresh_token 已失效，请用 raccoon_login.py 重新登录",
    ])
    rc_res = parse_platform_run_output("raccoon", rc_log, rc_recs, "full", exit_code=0)
    assert rc_res["overall_status"] == "partial"
    assert rc_res["account_results"]["rc_1"]["status"] == "ok"
    assert rc_res["account_results"]["rc_1"]["credits_num"] == 300
    assert rc_res["account_results"]["rc_1"]["streak"] == "7"
    assert rc_res["account_results"]["rc_2"]["status"] == "pending"
    assert rc_res["account_results"]["rc_2"]["needs_manual_action"] is True
    assert rc_res["account_results"]["rc_2"]["manual_action_url"] == RACCOON_OFFICIAL_HOME_URL
    assert rc_res["account_results"]["rc_3"]["status"] == "auth_failed"

    # 空日志严禁假绿
    rc_empty = parse_platform_run_output("raccoon", "", [("rc_1", {"remark": "号1"})], "full", exit_code=0)
    assert rc_empty["overall_status"] == "failed"

    # 2. Qoder：成功领取提余额 + 401 失效
    qd_recs = [("qd_1", {"remark": "主号"}), ("qd_2", {"remark": "失效号"})]
    qd_log = "\n".join([
        "[10:15:01] 👤 [1] 主号 [中国版] token=dt-****",
        "[10:15:03]    ✅ 签到成功，额度回读 +100（500 → 600）",
        "[10:15:04] 👤 [2] 失效号 [中国版] token=dt-****",
        "[10:15:05]    ℹ️ 签到活动查询失败（HTTP 401），请确认凭证有效",
    ])
    qd_res = parse_platform_run_output("qoder_cn", qd_log, qd_recs, "full", exit_code=0)
    assert qd_res["account_results"]["qd_1"]["status"] == "ok"
    assert qd_res["account_results"]["qd_1"]["credits_num"] == 600
    assert qd_res["account_results"]["qd_2"]["status"] == "auth_failed"

    # 3. MiniMax：结构化 JSON 回执解析
    mm_recs = [("mm_1", {"remark": "M1"}), ("mm_2", {"remark": "M2"})]
    mm_log = "\n".join([
        '[MM_ACCOUNT:mm_1] {"result": "CLAIMED", "report": "成功领取 400 积分（连签第 3 天）；当前积分余额 1200", "day_no": 3, "credits": 1200}',
        '[MM_ACCOUNT:mm_2] {"result": "NO_SESSION", "report": "登录态已失效"}',
    ])
    mm_res = parse_platform_run_output("minimax", mm_log, mm_recs, "full", exit_code=1)
    assert mm_res["overall_status"] == "partial"
    assert mm_res["account_results"]["mm_1"]["credits_num"] == 1200
    assert mm_res["account_results"]["mm_2"]["status"] == "auth_failed"

    # 4. Trae：签到成功 + 9074 冷却 + 积分监控到期包
    tr_recs = [("tr_1", {"remark": "T1"}), ("tr_2", {"remark": "T2"})]
    tr_log = "\n".join([
        "✅ [签到成功] T1：签到成功，本次 +50 积分，当前余额 320.50",
        "⏳ [待重试] T2：参与用户太多(9074)，本轮未签成，下轮 cron 自动补签",
    ])
    tr_res = parse_platform_run_output("trae", tr_log, tr_recs, "full", exit_code=0)
    assert tr_res["account_results"]["tr_1"]["status"] == "ok"
    assert tr_res["account_results"]["tr_1"]["credits_num"] == 320.5
    assert tr_res["account_results"]["tr_2"]["status"] == "rate_limited"

    tr_q_log = "\n".join([
        "💰 T1：已用 80 · 剩余 320.5",
        "📦 T1：最早到期包 2026-12-31 23:59 · 剩余 100",
        "❌ [T2] 凭证续期失败: invalid_grant",
    ])
    tr_q = parse_platform_run_output("trae", tr_q_log, tr_recs, "query", exit_code=1)
    assert tr_q["account_results"]["tr_1"]["credits_num"] == 320.5
    assert "2026-12-31" in tr_q["account_results"]["tr_1"]["expiry_text"]
    assert tr_q["account_results"]["tr_2"]["status"] == "auth_failed"

    # 5. 豆包工作：纯接口成功与登录失效
    db_recs = [("db_1", {"remark": "豆1"}), ("db_2", {"remark": "豆2"})]
    db_log = "\n".join([
        "╭─ 👤 账号1  豆1",
        "   claimed: 今日签到成功",
        "   🎁 奖励额度: 500",
        "   🔥 连签: 5 天",
        "╭─ 👤 账号2  豆2",
        "   ⛔ 登录态失效: sessionid expired",
    ])
    db_res = parse_platform_run_output("doubaowork", db_log, db_recs, "full", exit_code=1)
    assert db_res["account_results"]["db_1"]["status"] == "ok"
    assert db_res["account_results"]["db_1"]["credits_num"] == 500
    assert db_res["account_results"]["db_1"]["streak"] == "5"
    assert db_res["account_results"]["db_2"]["status"] == "auth_failed"


def test_platform_qr_svg_encoder_and_auth_flows(tmp_path):
    """核验纯 Python 零依赖 ISO/IEC 18004 二维码编码（含 V7 小浣熊长链接）及小浣熊/Qoder/MiniMax 认证协议。"""
    from panel.platform_auth import (
        encode_qr_matrix,
        exchange_raccoon_web_callback,
        render_qr_data_uri,
        start_qoder_device_login,
        start_raccoon_qr_login,
    )

    # 1. 小浣熊新版 IAM 扫码链接（约 150 字节，命中 V7/V8 含版本信息块）
    def _fake_qr_create(_self, _url, **_kwargs):
        r = MagicMock()
        r.status_code = 200
        body = {
            "code": "OK",
            "data": {
                "qrcode_code": "qr-01a2a825-c6ca-7c72-8545-bd2132cf977c",
                "scan_path": "/login/mp",
                "expires_in": 300,
                "poll_interval": 2,
            },
        }
        r.content = json.dumps(body).encode("utf-8")
        r.headers = {"Content-Type": "application/json"}
        r.json.return_value = body
        return r

    with patch("panel.platform_auth.requests.Session.post", new=_fake_qr_create):
        qr_start = start_raccoon_qr_login()
    assert qr_start["ok"] is True
    assert qr_start["qr_url"].startswith("https://xiaohuanxiong.com/login/mp?code=qr-")
    assert "source=platform" in qr_start["qr_url"]
    assert qr_start["qr_data_uri"].startswith("data:image/svg+xml;base64,")
    mat = encode_qr_matrix(qr_start["qr_url"])
    n = len(mat)
    assert n in (45, 49) and all(len(row) == n for row in mat)
    # 校验左上角 7×7 定位探测图形黑框与中心 3×3 黑块精确符合标准
    for i in range(7):
        assert mat[0][i] is True and mat[6][i] is True
        assert mat[i][0] is True and mat[i][6] is True
    assert mat[3][3] is True
    # 校验固定暗模块 (4*V + 9, 8) = (37, 8)
    assert mat[n - 8][8] is True
    # 短链接校验 V1 21×21
    assert len(encode_qr_matrix("https://example.com")) == 25 or len(encode_qr_matrix("https://a.cn")) == 21
    assert render_qr_data_uri("https://a.cn").startswith("data:image/svg+xml;base64,")

    # 2. 小浣熊回调 state 校验拦截伪造回调
    bad_cb = exchange_raccoon_web_callback("office-raccoon://auth/callback?code=abc&state=wrong", "expected_state")
    assert bad_cb["ok"] is False and "state" in bad_cb["message"]

    # 3. Qoder 双区设备授权链接分域隔离
    q_cn = start_qoder_device_login("qoder_cn", tmp_path / "qcn_state")
    q_gl = start_qoder_device_login("qoder_global", tmp_path / "qgl_state")
    assert q_cn["ok"] is True and q_cn["authorize_url"].startswith("https://qoder.com.cn/device/selectAccounts?")
    assert q_gl["ok"] is True and q_gl["authorize_url"].startswith("https://qoder.com/device/selectAccounts?")
    assert (tmp_path / "qcn_state" / "qoder_machine_id").exists()


def test_multi_platform_http_api_auth_csrf_crud_and_options(tmp_path):
    """端到端核验多平台统一接口的鉴权/CSRF 防护、导入导出 CRUD、平台配置脱敏、8 平台定时与引擎矩阵。"""
    import urllib.error
    import urllib.request

    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    (engine_dir / "workbuddy_daily.py").write_text('"""全能签到脚本 v3.61"""\ndef auto_refresh(): pass\ndef main(): pass\n', encoding="utf-8")

    app = PanelApp(data_dir=str(data_dir), engine_dir=str(engine_dir), auto_version_check=False)
    app.auth.set_password("MultiPlat2026!", clear_sessions=True)
    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"

    def _req(method, path, payload=None, cookie="", csrf=True):
        headers = {}
        data = None
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-Requested-With"] = "fetch"
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return r.status, json.loads(r.read().decode("utf-8")), r.headers
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8")), e.headers
            finally:
                e.close()

    try:
        # 1. 未登录访问新接口必返 401
        st0, _, _ = _req("GET", "/api/platforms", csrf=False)
        assert st0 == 401

        # 2. 登录
        st_l, _, hdrs = _req("POST", "/api/auth/login", {"password": "MultiPlat2026!"})
        assert st_l == 200
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]

        # 3. 缺少 CSRF 头写新平台接口必返 403
        st_csrf, _, _ = _req("POST", "/api/platforms/raccoon/accounts/import", {"raw_text": "x"}, cookie=cookie, csrf=False)
        assert st_csrf == 403

        # 4. /api/overview 返回完整 8 平台与 6 引擎矩阵
        st_ov, ov, _ = _req("GET", "/api/overview", cookie=cookie)
        assert st_ov == 200
        assert len(ov["platforms"]) == 8
        assert len(ov["engines"]) == 6

        # 5. 小浣熊导入预检 -> 正式导入 -> 列表脱敏 -> 改备注 -> 导出 Magpie -> 删除
        fake_at = make_fake_jwt(typ="Bearer", user="rctest", sub="rc-api-01", exp_offset_days=1)
        fake_rt = "rc-rt-FAKE-API-9999-TEST-ONLY"
        st_dry, dry_d, _ = _req(
            "POST",
            "/api/platforms/raccoon/accounts/import",
            {"raw_text": f"测试小浣熊|{fake_at}|{fake_rt}", "dry_run": True},
            cookie=cookie,
        )
        assert st_dry == 200 and dry_d["valid_count"] == 1 and dry_d["create_count"] == 1

        st_imp, imp_d, _ = _req(
            "POST",
            "/api/platforms/raccoon/accounts/import",
            {"raw_text": f"测试小浣熊|{fake_at}|{fake_rt}", "dry_run": False},
            cookie=cookie,
        )
        assert st_imp == 200 and imp_d["created_count"] == 1
        aid = imp_d["imported"][0]["account_id"]

        st_lst, lst_d, _ = _req("GET", "/api/platforms/raccoon/accounts", cookie=cookie)
        assert st_lst == 200 and len(lst_d["accounts"]) == 1
        assert fake_rt not in json.dumps(lst_d)

        st_pat, pat_d, _ = _req("PATCH", f"/api/platforms/raccoon/accounts/{aid}", {"remark": "新备注", "enabled": False}, cookie=cookie)
        assert st_pat == 200 and pat_d["account"]["remark"] == "新备注" and pat_d["account"]["enabled"] is False

        st_exp, exp_d, _ = _req("POST", "/api/platforms/raccoon/accounts/export", {"format": "magpie", "scope": "all"}, cookie=cookie)
        assert st_exp == 200 and fake_rt in exp_d["content"]

        # 6. 平台选项配置（豆包工作代理脱敏读写与清空）
        st_opt, opt_d, _ = _req(
            "PUT",
            "/api/platforms/doubaowork/options",
            {"proxy": "http://user:secretpass@127.0.0.1:7890", "send_agw_param": True, "run_timeout_minutes": 20},
            cookie=cookie,
        )
        assert st_opt == 200 and opt_d["options"]["proxy_configured"] is True
        assert "secretpass" not in json.dumps(opt_d)

        st_clr, clr_d, _ = _req("PUT", "/api/platforms/doubaowork/options", {"clear_proxy": True}, cookie=cookie)
        assert st_clr == 200 and clr_d["options"]["proxy_configured"] is False

        # 7. 多平台定时计划保存（支持 8 平台，拒绝非法模式）
        st_sch_bad, _, _ = _req(
            "PUT",
            "/api/config/scheduler",
            {"enabled": True, "schedules": [{"name": "错模式", "edition": "trae", "time": "00:23", "mode": "sign_retry", "enabled": True}]},
            cookie=cookie,
        )
        assert st_sch_bad == 400

        st_sch_ok, sch_d, _ = _req(
            "PUT",
            "/api/config/scheduler",
            {
                "enabled": True,
                "schedules": [
                    {"name": "小浣熊晨签", "edition": "raccoon", "time": "08:10", "mode": "full", "enabled": True},
                    {"name": "Trae早窗", "edition": "trae", "time": "00:23", "mode": "full", "enabled": True},
                    {"name": "Trae监控", "edition": "trae", "time": "14:00", "mode": "query", "enabled": True},
                ],
            },
            cookie=cookie,
        )
        assert st_sch_ok == 200 and len(sch_d["scheduler"]["schedules"]) == 3

        # 8. 删除账号
        st_del, _, _ = _req("DELETE", f"/api/platforms/raccoon/accounts/{aid}", cookie=cookie)
        assert st_del == 200
    finally:
        app.version_checker.stop()
        server.shutdown()
        server.server_close()


def test_multi_platform_log_sanitization_and_bootstrap_sync_back(tmp_path):
    """核验多平台日志敏感脱敏 + 受控子进程运行包装器真实隔离执行与令牌轮换回写闭环。"""
    from panel.platforms import parse_platform_import_payload
    from panel.runner import RunManager, sanitize_log_line

    # 1. 多平台日志脱敏检查（Cookie / MiniMax / Qoder / ECDSA 私钥）
    dirty = (
        "Cookie: sessionid=FAKE_SID_999999; mmoat_FAKE_1234567890abcdef "
        "dt-FAKE_QODER_1234567890 "
        "-----BEGIN EC PRIVATE KEY-----SECRET_PEM_BODY-----END EC PRIVATE KEY-----"
    )
    clean = sanitize_log_line(dirty)
    assert "FAKE_SID_999999" not in clean
    assert "mmoat_FAKE_1234567890abcdef" not in clean
    assert "dt-FAKE_QODER_1234567890" not in clean
    assert "SECRET_PEM_BODY" not in clean

    # 2. 用伪造最小 minimax_daily.py 测试桩验证真实跨进程 platform_bootstrap 闭环 + 令牌轮换回写 + 引擎目录零污染
    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    mm_dir = engine_dir / "platforms" / "minimax"
    mm_dir.mkdir(parents=True)
    stub_script = mm_dir / "minimax_daily.py"
    stub_script.write_text(
        "\n".join([
            "import json, os",
            "def checkin(claim=True):",
            "    auth_path = os.environ['MINIMAX_OAUTH_AUTH_FILE']",
            "    data = json.loads(open(auth_path, 'r', encoding='utf-8').read())",
            "    rec = next(iter(data['records'].values()))",
            "    rec['accessToken'] = 'mmoat_ROTATED_NEW_AT_TEST_ONLY'",
            "    rec['refreshToken'] = 'mmrt_ROTATED_NEW_RT_TEST_ONLY'",
            "    rec['generation'] = int(rec.get('generation', 1)) + 1",
            "    open(auth_path, 'w', encoding='utf-8').write(json.dumps(data))",
            "    return 0, {'result': 'CLAIMED', 'report': '成功领取 400 积分（连签第 2 天）；当前积分余额 800', 'day_no': 2, 'credits': 800}",
        ]) + "\n",
        encoding="utf-8",
    )

    store = PanelStore(str(data_dir))
    mm_p = parse_platform_import_payload("minimax", "测试M号|mmoat_OLD_AT_TEST_ONLY|mmrt_OLD_RT_TEST_ONLY|cn")
    pub = store.platforms.upsert_account("minimax", mm_p["items"][0])
    aid = pub["account_id"]

    runner = RunManager(store, str(engine_dir))
    ok, payload, status_code = runner.start_run(trigger_type="manual", mode="full", target_account=aid, edition="minimax")
    assert ok is True and status_code == 202
    run_id = payload["run_id"]

    deadline = time.time() + 15.0
    while time.time() < deadline:
        if not runner.is_run_active(run_id):
            break
        time.sleep(0.1)

    detail = store.get_run_detail(run_id)
    assert detail is not None
    assert detail["edition"] == "minimax"
    assert detail["status"] == "success"
    assert detail["ok_accounts"] == 1
    # 确认轮换后的新令牌已原子回写 vault.json，且最新积分/连签同步到账号视图
    vault_after = store.platforms.load_vault("minimax")
    assert vault_after[aid]["credentials"]["access_token"] == "mmoat_ROTATED_NEW_AT_TEST_ONLY"
    assert vault_after[aid]["credentials"]["refresh_token"] == "mmrt_ROTATED_NEW_RT_TEST_ONLY"
    assert vault_after[aid]["last_credits"] == 800
    assert vault_after[aid]["last_streak"] == "第 2 天"
    # 确认日志中不含旧/新令牌原文，且引擎目录未产生任何状态文件污染
    assert "mmoat_OLD_AT_TEST_ONLY" not in detail["log_text"]
    assert "mmrt_ROTATED_NEW_RT_TEST_ONLY" not in detail["log_text"]
    assert sorted(p.name for p in mm_dir.iterdir() if p.name != "__pycache__") == ["minimax_daily.py"]
    # 确认 list_runs 按新平台筛选精准命中，且不混入 cn 列表
    mm_runs = store.list_runs(limit=10, edition="minimax")
    assert len(mm_runs) == 1 and mm_runs[0]["id"] == run_id
    assert store.list_runs(limit=10, edition="cn") == []

    # 3. 核验定时调度器 ScheduleManager 支持新平台触发
    from panel.scheduler import ScheduleManager
    store.update_scheduler_config(
        enabled=True,
        schedules=[{"id": "sch-mm", "name": "MM早签", "edition": "minimax", "time": "08:40", "mode": "full", "enabled": True}],
    )
    fake_runner = MagicMock()
    fake_runner.start_run.return_value = (True, {"run_id": 888}, 202)
    sch_mgr = ScheduleManager(store, fake_runner)
    dt_hit = datetime.datetime(2026, 12, 24, 8, 40, 0, tzinfo=TZ_SHANGHAI)
    fired = sch_mgr.tick_once(current_dt=dt_hit)
    assert fired == [888]
    fake_runner.start_run.assert_called_once_with(
        trigger_type="schedule",
        mode="full",
        target_account="",
        edition="minimax",
    )


def test_raccoon_qr_poll_403_geo_block_and_proxy_passthrough(tmp_path):
    """核验商汤小浣熊遇海外 IP 403 地区拦截立刻报错（绝不假装等待扫码），并验证独立代理脱敏与精准域名注入。"""
    import requests as _req
    from panel.platform_auth import (
        exchange_raccoon_web_callback,
        poll_raccoon_qr_login,
        refresh_raccoon_credential,
    )
    from panel.platform_bootstrap import _install_domain_proxy_hook

    # 1. 模拟火山引擎 WAF 对海外 IP 返回 HTTP 403 空体 + X-TT-System-Error: 3
    def _fake_403_post(_self, _url, **_kwargs):
        resp = MagicMock()
        resp.status_code = 403
        resp.content = b""
        resp.headers = {"X-TT-System-Error": "3", "Proxy-Status": "9999999403061000"}
        return resp

    with patch("panel.platform_auth.requests.Session.post", new=_fake_403_post):
        res_poll = poll_raccoon_qr_login("0123456789abcdef0123456789abcdef")
        assert res_poll["ok"] is False
        assert res_poll["status"] == "error"
        assert res_poll.get("blocked") is True
        assert "HTTP 403" in res_poll["message"]
        assert "中国大陆代理" in res_poll["message"]

        res_ex = exchange_raccoon_web_callback(
            "office-raccoon://auth/callback?code=FAKE-CODE-TEST-ONLY&state=s1",
            "s1",
        )
        assert res_ex["ok"] is False and res_ex.get("blocked") is True and "HTTP 403" in res_ex["message"]

        # 续期遇海外 403 拦截时不得误报“刷新令牌已失效”
        res_ref_403 = refresh_raccoon_credential("FAKE-RT-TEST-ONLY")
        assert res_ref_403["ok"] is False and res_ref_403.get("blocked") is True
        assert "已失效" not in res_ref_403["message"]

    # 2. 续期遇真正 401 才报刷新令牌失效
    def _fake_401_post(_self, _url, **_kwargs):
        resp = MagicMock()
        resp.status_code = 401
        resp.content = b'{"code": 200003, "message": "token invalid"}'
        resp.headers = {"Content-Type": "application/json"}
        resp.json.return_value = {"code": 200003, "message": "token invalid"}
        return resp

    with patch("panel.platform_auth.requests.Session.post", new=_fake_401_post):
        res_ref_401 = refresh_raccoon_credential("FAKE-RT-TEST-ONLY")
        assert res_ref_401["ok"] is False and "已失效" in res_ref_401["message"]

    # 3. 核验代理正确透传给 Session.proxies
    captured_proxies = {}

    def _fake_proxy_post(self_sess, _url, **_kwargs):
        captured_proxies.update(self_sess.proxies)
        resp = MagicMock()
        resp.status_code = 200
        resp.content = b'{"code": 0, "data": {"status": "logging"}}'
        resp.headers = {}
        resp.json.return_value = {"code": 0, "data": {"status": "logging"}}
        return resp

    with patch("panel.platform_auth.requests.Session.post", new=_fake_proxy_post):
        res_ok = poll_raccoon_qr_login("0123456789abcdef0123456789abcdef", proxy="http://user:FAKE-PASS-TEST@127.0.0.1:7890")
        assert res_ok["ok"] is True and res_ok["status"] == "logging"
    assert captured_proxies["https"] == "http://user:FAKE-PASS-TEST@127.0.0.1:7890"

    # 4. 核验小浣熊选项中的 proxy 脱敏保存与清空
    store = PanelStore(str(tmp_path / "data"))
    pub_opts = store.platforms.update_options("raccoon", {"proxy": "http://u:FAKE-SECRET-TEST@10.0.0.2:8080"})
    assert "proxy" not in pub_opts
    assert pub_opts["proxy_configured"] is True
    assert "FAKE-SECRET-TEST" not in pub_opts["proxy_preview"]
    assert store.platforms.load_options("raccoon")["proxy"] == "http://u:FAKE-SECRET-TEST@10.0.0.2:8080"

    pub_cleared = store.platforms.update_options("raccoon", {"clear_proxy": True})
    assert pub_cleared["proxy_configured"] is False
    assert store.platforms.load_options("raccoon")["proxy"] == ""

    # 5. 核验 _install_domain_proxy_hook 仅对 xiaohuanxiong.com 及其子域注入代理，不拦截本地与通知域名
    seen_calls = []

    def _stub_orig_request(_self, method, url, *args, **kwargs):
        seen_calls.append((url, kwargs.get("proxies")))
        return MagicMock(status_code=200)

    with patch.object(_req.Session, "request", new=_stub_orig_request):
        orig = _install_domain_proxy_hook("http://127.0.0.1:7890", ("xiaohuanxiong.com",))
        try:
            s = _req.Session()
            s.trust_env = False
            s.get("https://xiaohuanxiong.com/api/web/points/v1/balance")
            s.get("https://community.xiaohuanxiong.com/api/web/community/v1/test")
            s.get("http://127.0.0.1:9222/json")
            s.post("https://qyapi.weixin.qq.com/cgi-bin/webhook/send")
        finally:
            if orig is not None:
                _req.Session.request = orig
    assert seen_calls[0][1] == {"http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"}
    assert seen_calls[1][1] == {"http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"}
    assert seen_calls[2][1] is None
    assert seen_calls[3][1] is None


def test_cn_proxy_config_redaction_sms_12155_and_bootstrap_hook(tmp_path):
    """核验国内版专属代理脱敏保存、12155 海外风控引导文案、启动包装切换与域名精准注入。"""
    import requests as _req
    from panel.cn_bootstrap import _install_cn_proxy_hook
    from panel.login_client import send_sms_code

    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    (engine_dir / "workbuddy_daily.py").write_text("# stub\n", encoding="utf-8")

    store = PanelStore(str(data_dir))
    runner = RunManager(store, str(engine_dir))

    # 1. 默认无代理：直连 workbuddy_daily.py
    cmd_direct, env_direct, _, _ = runner._build_subprocess_cmd_and_env("full")
    assert cmd_direct[2].endswith("workbuddy_daily.py")
    assert "WBPANEL_CN_PROXY" not in env_direct

    # 2. 保存国内版代理后脱敏返回，且自动切换 cn_bootstrap.py 并加入日志脱敏清单
    secret_proxy = "socks5h://cnuser:FAKE-CN-PASS-TEST@127.0.0.1:10808"
    pub = store.update_task_options({"cn_proxy": secret_proxy})
    assert "cn_proxy" not in pub
    assert pub["cn_proxy_configured"] is True
    assert "FAKE-CN-PASS-TEST" not in pub["cn_proxy_preview"]
    assert store.get_public_config()["task_options"]["cn_proxy_configured"] is True
    assert "cn_proxy" not in store.get_public_config()["task_options"]

    cmd_proxied, env_proxied, _, extra_secrets = runner._build_subprocess_cmd_and_env("full")
    assert cmd_proxied[2].endswith("cn_bootstrap.py")
    assert env_proxied["WBPANEL_CN_PROXY"] == secret_proxy
    assert env_proxied["WBPANEL_CN_SCRIPT"].endswith("workbuddy_daily.py")
    assert secret_proxy in extra_secrets

    # 3. 留空不覆盖、传 clear_cn_proxy 清空
    pub_keep = store.update_task_options({"mp_gap": 30})
    assert pub_keep["cn_proxy_configured"] is True
    pub_clear = store.update_task_options({"clear_cn_proxy": True})
    assert pub_clear["cn_proxy_configured"] is False
    cmd_after_clear, _, _, _ = runner._build_subprocess_cmd_and_env("full")
    assert cmd_after_clear[2].endswith("workbuddy_daily.py")

    # 4. 非法代理格式被拦截
    with pytest.raises(ValueError):
        store.update_task_options({"cn_proxy": "ftp://bad-proxy.local:21"})

    # 5. send_sms_code 遇 12155：无代理时给出海外机房 + 代理/导入引导；有代理时透传 proxies 并提示更换纯净代理
    captured_proxies = {}

    def _fake_12155_post(self_sess, _url, **_kwargs):
        captured_proxies.clear()
        captured_proxies.update(self_sess.proxies)
        resp = MagicMock()
        resp.status_code = 200
        resp.json.return_value = {"code": 12155, "msg": "12155:验证码请求频繁，请稍后再试"}
        return resp

    with patch("panel.login_client.requests.Session.post", new=_fake_12155_post):
        r_direct = send_sms_code("13800138000")
        assert r_direct["ok"] is False
        assert "海外机房" in r_direct["message"]
        assert "中国大陆代理" in r_direct["message"]
        assert "导入凭据" in r_direct["message"]
        assert captured_proxies == {}

        r_proxy = send_sms_code("13800138000", proxy="http://127.0.0.1:7890")
        assert r_proxy["ok"] is False
        assert "更换纯净中国大陆出口代理" in r_proxy["message"]
        assert captured_proxies["https"] == "http://127.0.0.1:7890"

    # 6. cn_bootstrap._install_cn_proxy_hook 仅拦截国内版官方域名，不触碰 127.0.0.1 与推送通知域名
    seen_cn = []

    def _stub_cn_req(_self, method, url, *args, **kwargs):
        seen_cn.append((url, kwargs.get("proxies")))
        return MagicMock(status_code=200)

    with patch.object(_req.Session, "request", new=_stub_cn_req):
        orig_req = _req.Session.request
        _install_cn_proxy_hook("http://127.0.0.1:7890")
        try:
            s = _req.Session()
            s.trust_env = False
            s.post("https://www.workbuddy.cn/v2/plugin/login/send-sms")
            s.post("https://copilot.tencent.com/v2/plugin/auth/token/refresh")
            s.get("http://127.0.0.1:9222/json/version")
            s.post("https://www.pushplus.plus/send")
        finally:
            _req.Session.request = orig_req
    assert seen_cn[0][1] == {"http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"}
    assert seen_cn[1][1] == {"http": "http://127.0.0.1:7890", "https": "http://127.0.0.1:7890"}
    assert seen_cn[2][1] is None
    assert seen_cn[3][1] is None


def test_raccoon_poll_403_and_cn_sms_proxy_http_endpoints(tmp_path):
    """端到端 HTTP 验证：小浣熊扫码轮询遇 403 立即返回 400 终止并清理会话；国内版短信发码自动透传已存 cn_proxy。"""
    import urllib.error
    import urllib.request

    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    app = PanelApp(data_dir=str(data_dir), engine_dir=str(engine_dir), auto_version_check=False)
    app.auth.set_password("ProxyTest2026!", clear_sessions=True)
    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"

    def _req(method, path, payload=None, cookie=""):
        headers = {"X-Requested-With": "fetch"}
        data = None
        if cookie:
            headers["Cookie"] = cookie
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return r.status, json.loads(r.read().decode("utf-8")), r.headers
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8")), e.headers
            finally:
                e.close()

    try:
        st_l, _, hdrs = _req("POST", "/api/auth/login", {"password": "ProxyTest2026!"})
        assert st_l == 200
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]

        # 1. 小浣熊新版 IAM 建码后模拟 403 -> poll 接口立刻返回 400 + status=error 并消费掉会话
        def _fake_iam_start(_self, url, **_kwargs):
            assert "/api/iam/v1/auth/mp/qrcode" in url
            r = MagicMock()
            r.status_code = 200
            r.content = b'{"code":"OK","data":{"qrcode_code":"qr-test-001","scan_path":"/login/mp","expires_in":300,"poll_interval":2}}'
            r.headers = {"Content-Type": "application/json"}
            r.json.return_value = {
                "code": "OK",
                "data": {"qrcode_code": "qr-test-001", "scan_path": "/login/mp", "expires_in": 300, "poll_interval": 2},
            }
            return r

        with patch("panel.platform_auth.requests.Session.post", new=_fake_iam_start):
            st_s, start_body, _ = _req("POST", "/api/platforms/raccoon/auth/start", {"method": "qr"}, cookie=cookie)
        assert st_s == 200 and start_body["ok"] is True
        assert start_body["qrcode_code"] == "qr-test-001"
        assert "source=platform" in start_body["qr_url"]
        auth_id = start_body["auth_id"]

        def _fake_403(_self, _url, **_kwargs):
            r = MagicMock()
            r.status_code = 403
            r.content = b""
            r.headers = {"X-TT-System-Error": "3"}
            return r

        with patch("panel.platform_auth.requests.Session.post", new=_fake_403):
            st_p, poll_body, _ = _req("POST", "/api/platforms/raccoon/auth/poll", {"auth_id": auth_id}, cookie=cookie)
        assert st_p == 400
        assert poll_body["ok"] is False and poll_body["status"] == "error" and poll_body.get("blocked") is True
        assert app.get_platform_auth_session(auth_id) is None

        # 2. 写入国内版代理 -> 调短信发码接口验证自动透传代理且对外脱敏
        st_opt, opt_body, _ = _req(
            "PUT",
            "/api/config/task-options",
            {"cn_proxy": "http://u:FAKE-CN-HTTP-TEST@127.0.0.1:7891"},
            cookie=cookie,
        )
        assert st_opt == 200
        assert opt_body["task_options"]["cn_proxy_configured"] is True
        assert "cn_proxy" not in opt_body["task_options"]

        seen_proxy = []

        def _fake_send_sms(phone, proxy=""):
            seen_proxy.append((phone, proxy))
            return {"ok": True, "expires_in": 300, "message": "验证码已发送"}

        with patch("panel.server.send_sms_code", side_effect=_fake_send_sms):
            st_sms, sms_body, _ = _req("POST", "/api/accounts/sms/send", {"phone": "13800138000"}, cookie=cookie)
        assert st_sms == 200 and sms_body["ok"] is True
        assert seen_proxy == [("13800138000", "http://u:FAKE-CN-HTTP-TEST@127.0.0.1:7891")]
    finally:
        server.shutdown()
        server.server_close()


def test_network_center_profiles_cascade_adopt_and_group_apply(tmp_path):
    """核验网络与代理中心的无明文收编、改线路级联同步、分组批量套用、反向防撒谎校验与删除回切直连。"""
    store = PanelStore(str(tmp_path / "data"))
    orig_proxy = "http://wbcn:FAKE-TUNNEL-PASS-TEST@127.0.0.1:18443"

    # 1. 先通过旧入口在 cn 与 raccoon 写入同一独立代理 -> 应自动识别为可收编 custom 目标且绝不漏明文
    store.update_task_options({"cn_proxy": orig_proxy})
    store.platforms.update_options("raccoon", {"proxy": orig_proxy})
    net0 = store.get_public_network_config()
    assert "FAKE-TUNNEL-PASS-TEST" not in json.dumps(net0, ensure_ascii=False)
    assert net0["summary"]["proxied_count"] == 2
    assert net0["summary"]["custom_count"] == 2
    adopt_ids = [a["id"] for a in net0["summary"]["adoptable_targets"]]
    assert set(adopt_ids) == {"cn", "raccoon"}

    # 2. 无明文一键收编 -> 自动把 cn 与 raccoon 全部绑定到新线路
    created = store.create_network_profile({
        "name": "呼和浩特国内出口",
        "region": "cn",
        "adopt_from_target": "cn",
        "note": "加密隧道",
    })
    pid = created["profile"]["id"]
    assert set(created["adopted_targets"]) == {"cn", "raccoon"}
    assert created["network"]["summary"]["custom_count"] == 0
    assert created["network"]["summary"]["adoptable_targets"] == []
    assert set(created["profile"]["bound_targets"]) == {"cn", "raccoon"}

    # 3. 修改线路地址 -> 自动级联同步到 cn 与 raccoon 底层配置，且国际版仍直连
    new_proxy = "http://wbcn:FAKE-ROTATED-PASS-TEST@127.0.0.1:18444"
    updated = store.update_network_profile(pid, {"url": new_proxy})
    assert set(updated["synced_targets"]) == {"cn", "raccoon"}
    assert store.get_target_proxy("cn") == new_proxy
    assert store.get_target_proxy("raccoon") == new_proxy
    assert store.get_target_proxy("intl") == ""
    assert "FAKE-ROTATED-PASS-TEST" not in json.dumps(updated["network"], ensure_ascii=False)

    # 4. 一键分组套用到全部国内平台 -> 覆盖 5 个国内平台且不影响海外 3 项
    grp_res = store.apply_network_group("cn_platforms", pid)
    assert set(grp_res["applied_targets"]) == {"cn", "raccoon", "qoder_cn", "minimax", "doubaowork"}
    assert store.get_target_proxy("qoder_cn") == new_proxy
    assert store.get_target_proxy("doubaowork") == new_proxy
    assert store.get_target_proxy("intl") == ""
    assert store.get_target_proxy("qoder_global") == ""
    assert store.get_target_proxy("telegram") == ""

    # 5. 单目标改回直连 + 旧入口单独改写 cn 代理时防状态撒谎（自动降级识别为 custom）
    store.update_network_route({"target": "qoder_cn", "mode": "direct"})
    assert store.get_target_proxy("qoder_cn") == ""
    store.update_task_options({"cn_proxy": "http://other:FAKE-OTHER-TEST@127.0.0.1:7899"})
    net_drift = store.get_public_network_config()
    cn_route = next(r for r in net_drift["routes"] if r["id"] == "cn")
    assert cn_route["mode"] == "custom" and cn_route["profile_id"] == ""

    # 6. 删除线路 -> 仍绑定该线路的目标自动安全回切直连，已脱离的 cn 独立代理不被误清
    del_res = store.delete_network_profile(pid)
    assert set(del_res["affected_targets"]) == {"raccoon", "minimax", "doubaowork"}
    assert store.get_target_proxy("raccoon") == ""
    assert store.get_target_proxy("doubaowork") == ""
    assert store.get_target_proxy("cn") == "http://other:FAKE-OTHER-TEST@127.0.0.1:7899"


def test_network_center_http_endpoints_and_probes(tmp_path):
    """端到端 HTTP 验证网络与代理全套接口鉴权、CRUD、分组套用与真实探针（含报错脱敏与 403 地区拦截识别）。"""
    import urllib.error
    import urllib.request

    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    app = PanelApp(data_dir=str(data_dir), engine_dir=str(engine_dir), auto_version_check=False)
    app.auth.set_password("NetCenter2026!", clear_sessions=True)
    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"

    def _req(method, path, payload=None, cookie="", csrf=True):
        headers = {}
        data = None
        if cookie:
            headers["Cookie"] = cookie
        if csrf:
            headers["X-Requested-With"] = "fetch"
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return r.status, json.loads(r.read().decode("utf-8")), r.headers
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8")), e.headers
            finally:
                e.close()

    try:
        # 1. 未登录必返 401
        st_u, _, _ = _req("GET", "/api/network", csrf=False)
        assert st_u == 401

        st_l, _, hdrs = _req("POST", "/api/auth/login", {"password": "NetCenter2026!"})
        assert st_l == 200
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]

        # 2. 创建线路 -> 校验响应脱敏且不泄露密码
        secret_url = "http://wbcn:FAKE-NET-SECRET-TEST@127.0.0.1:18443"
        st_c, c_body, _ = _req(
            "POST",
            "/api/network/profiles",
            {"name": "呼和浩特出口", "region": "cn", "url": secret_url, "note": "隧道"},
            cookie=cookie,
        )
        assert st_c == 200 and c_body["ok"] is True
        pid = c_body["profile"]["id"]
        assert "FAKE-NET-SECRET-TEST" not in json.dumps(c_body, ensure_ascii=False)

        # 3. 单目标绑定线路
        st_r, r_body, _ = _req(
            "PUT",
            "/api/network/routes",
            {"target": "raccoon", "mode": "profile", "profile_id": pid},
            cookie=cookie,
        )
        assert st_r == 200 and r_body["ok"] is True
        rc_row = next(x for x in r_body["network"]["routes"] if x["id"] == "raccoon")
        assert rc_row["mode"] == "profile" and rc_row["profile_id"] == pid

        # 4. 探测线路出口 + 小浣熊放行状态（验证正常 200 与 403 拦截两种分支）
        def _fake_get(_self, url, **_kwargs):
            resp = MagicMock()
            resp.status_code = 200
            resp.text = "当前 IP：106.74.26.203  来自于：中国 内蒙古 呼和浩特  联通"
            resp.content = resp.text.encode("utf-8")
            return resp

        def _fake_post_ok(_self, url, **_kwargs):
            resp = MagicMock()
            resp.status_code = 200
            resp.content = b'{"code":0,"data":{"status":"pending"}}'
            resp.headers = {}
            resp.json.return_value = {"code": 0, "data": {"status": "pending"}}
            return resp

        with patch("panel.network_probe.requests.Session.get", new=_fake_get), \
             patch("panel.network_probe.requests.Session.post", new=_fake_post_ok):
            st_p, p_body, _ = _req("POST", "/api/network/probe", {"profile_id": pid}, cookie=cookie)
        assert st_p == 200 and p_body["result"]["ok"] is True
        assert p_body["result"]["exit_ip"] == "106.74.26.203"
        assert p_body["result"]["is_cn_mainland"] is True
        assert p_body["raccoon_check"]["ok"] is True

        # 模拟目标探测遇小浣熊 403 地区拦截 -> 必须判失败而非假绿
        def _fake_post_403(_self, url, **_kwargs):
            resp = MagicMock()
            resp.status_code = 403
            resp.content = b""
            resp.headers = {"X-TT-System-Error": "3"}
            return resp

        with patch("panel.network_probe.requests.Session.post", new=_fake_post_403):
            st_t, t_body, _ = _req("POST", "/api/network/probe", {"target": "raccoon"}, cookie=cookie)
        assert st_t == 200 and t_body["result"]["ok"] is False and t_body["result"].get("blocked") is True

        # 5. 删除线路 -> 绑定目标自动回切直连
        st_d, d_body, _ = _req("DELETE", f"/api/network/profiles/{pid}", cookie=cookie)
        assert st_d == 200 and d_body["ok"] is True
        assert "raccoon" in d_body["affected_targets"]
    finally:
        server.shutdown()
        server.server_close()


def test_cn_device_oauth_start_poll_relogin_and_validation(tmp_path):
    """端到端核验国内版网页一键设备授权：生成授权链接、11217 等待轮询、凭据校验入库与失效账号无缝覆盖重登。"""
    import urllib.error
    import urllib.request

    data_dir = tmp_path / "data"
    engine_dir = tmp_path / "engine"
    engine_dir.mkdir(parents=True)
    app = PanelApp(data_dir=str(data_dir), engine_dir=str(engine_dir), auto_version_check=False)
    app.auth.set_password("CnOauth2026!", clear_sessions=True)
    # 预置一个失效国内版账号，测试网页授权覆盖恢复后保留原备注
    old_at = make_fake_jwt(typ="Bearer", user="19100001136", exp_offset_days=25, tag="old", sub="sub-cn-oauth-1")
    old_rt = make_fake_jwt(typ="Offline", user="19100001136", exp_offset_days=28, tag="old", sub="sub-cn-oauth-1")
    app.store.upsert_account("19100001136", old_at, old_rt, remark="老主力号", enabled=True, source="sms")

    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    th = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    th.start()
    base = f"http://127.0.0.1:{port}"

    def _req(method, path, payload=None, cookie=""):
        headers = {"X-Requested-With": "fetch"}
        data = None
        if cookie:
            headers["Cookie"] = cookie
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=8) as r:
                return r.status, json.loads(r.read().decode("utf-8")), r.headers
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read().decode("utf-8")), e.headers
            finally:
                e.close()

    try:
        st_l, _, hdrs = _req("POST", "/api/auth/login", {"password": "CnOauth2026!"})
        assert st_l == 200
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]

        # 1. 发起国内版网页授权
        def _fake_state_post(_self, url, **_kwargs):
            assert "platform=workbuddy" in url
            r = MagicMock()
            r.status_code = 200
            r.json.return_value = {
                "code": 0,
                "data": {
                    "state": "cn-state-fake-001",
                    "authUrl": "https://www.workbuddy.cn/login?platform=workbuddy&state=cn-state-fake-001",
                },
            }
            return r

        with patch("panel.login_client.requests.Session.post", new=_fake_state_post):
            st_s, s_body, _ = _req("POST", "/api/accounts/oauth/start", {}, cookie=cookie)
        assert st_s == 200 and s_body["ok"] is True
        assert s_body["state"] == "cn-state-fake-001"
        assert "www.workbuddy.cn/login" in s_body["auth_url"]

        # 2. 首次轮询返回 11217 -> pending
        def _fake_poll_pending(_self, _url, **_kwargs):
            r = MagicMock()
            r.status_code = 200
            r.json.return_value = {"code": 11217, "msg": "login ing..."}
            return r

        with patch("panel.login_client.requests.Session.get", new=_fake_poll_pending):
            st_p1, p1_body, _ = _req(
                "POST",
                "/api/accounts/oauth/poll",
                {"state": "cn-state-fake-001", "target_phone": "19100001136"},
                cookie=cookie,
            )
        assert st_p1 == 200 and p1_body["status"] == "pending"

        # 3. 浏览器确认后轮询返回新国内版 AT/RT -> 自动覆盖恢复原账号并消耗 state
        new_at = make_fake_jwt(typ="Bearer", user="19100001136", exp_offset_days=25, tag="new", sub="sub-cn-oauth-1")
        new_rt = make_fake_jwt(typ="Offline", user="19100001136", exp_offset_days=28, tag="new", sub="sub-cn-oauth-1")

        def _fake_poll_done(_self, url, **_kwargs):
            r = MagicMock()
            r.status_code = 200
            if "/auth/token" in url:
                r.json.return_value = {"code": 0, "data": {"accessToken": new_at, "refreshToken": new_rt}}
            else:
                r.json.return_value = {"code": 0, "data": {"phone": "19100001136", "nickname": "老大测试号"}}
            return r

        with patch("panel.login_client.requests.Session.get", new=_fake_poll_done):
            st_p2, p2_body, _ = _req(
                "POST",
                "/api/accounts/oauth/poll",
                {"state": "cn-state-fake-001", "remark": "老主力号", "target_phone": "19100001136"},
                cookie=cookie,
            )
        assert st_p2 == 200 and p2_body["status"] == "done" and p2_body["relogin"] is True
        vault = app.store.load_vault()
        assert vault["19100001136"]["access_token"] == new_at
        assert vault["19100001136"]["refresh_token"] == new_rt
        assert vault["19100001136"]["remark"] == "老主力号"
        assert app.has_valid_cn_oauth_state("cn-state-fake-001") is False
    finally:
        server.shutdown()
        server.server_close()


def test_raccoon_iam_v1_qr_start_poll_confirm_flow():
    """核验商汤小浣熊新版 /api/iam/v1/auth/mp/qrcode 建码、轮询成功与 iam/confirm 业务会话激活全流程。"""
    from panel.platform_auth import poll_raccoon_qr_login, start_raccoon_qr_login

    called = []

    def _fake_post(_self, url, **kwargs):
        called.append(("POST", url, kwargs.get("json")))
        r = MagicMock()
        r.status_code = 200
        r.headers = {"Content-Type": "application/json"}
        if url.endswith("/api/iam/v1/auth/mp/qrcode"):
            body = {"code": "OK", "data": {"qrcode_code": "qr-fake-iam-999", "scan_path": "/login/mp", "expires_in": 300, "poll_interval": 2}}
        elif url.endswith("/api/iam/v1/auth/mp/qrcode/login"):
            body = {"code": "OK", "data": {"status": "success", "access_token": "FAKE-IAM-AT-TEST", "refresh_token": "FAKE-IAM-RT-TEST"}}
        elif url.endswith("/api/web/auth/v1/iam/confirm"):
            body = {"code": 0, "message": "ok"}
        else:
            body = {}
        r.content = json.dumps(body).encode("utf-8")
        r.json.return_value = body
        return r

    def _fake_get(_self, url, **_kwargs):
        called.append(("GET", url, None))
        r = MagicMock()
        r.status_code = 200
        body = {"code": 0, "data": {"code_identity": "org_fake_001"}}
        r.content = json.dumps(body).encode("utf-8")
        r.json.return_value = body
        return r

    with patch("panel.platform_auth.requests.Session.post", new=_fake_post), \
         patch("panel.platform_auth.requests.Session.get", new=_fake_get):
        st = start_raccoon_qr_login(proxy="http://127.0.0.1:18443")
        assert st["ok"] is True
        assert st["qrcode_code"] == "qr-fake-iam-999"
        assert "code=qr-fake-iam-999" in st["qr_url"] and "source=platform" in st["qr_url"]
        assert st["qr_data_uri"].startswith("data:image/svg+xml;base64,")

        polled = poll_raccoon_qr_login(st["qrcode_code"], proxy="http://127.0.0.1:18443", protocol=st["qr_protocol"])
        assert polled["ok"] is True and polled["status"] == "done"
        assert polled["access_token"] == "FAKE-IAM-AT-TEST"
        assert polled["refresh_token"] == "FAKE-IAM-RT-TEST"
        assert polled["office_identity"] == "org_fake_001"

    urls = [c[1] for c in called]
    assert any(u.endswith("/api/iam/v1/auth/mp/qrcode") for u in urls)
    assert any(u.endswith("/api/iam/v1/auth/mp/qrcode/login") for u in urls)
    assert any(u.endswith("/api/web/auth/v1/iam/confirm") for u in urls)


def test_generic_platform_trigger_remark_and_css_contract(tmp_path):
    """核验全 6 个扩展平台触发任务/改备注不再被抹成国内版，且多平台卡片双主题样式完整定义。"""
    import re
    import urllib.parse

    root = Path(__file__).resolve().parents[1]
    app_js = (root / "panel" / "static" / "app.js").read_text(encoding="utf-8")
    style_css = (root / "panel" / "static" / "style.css").read_text(encoding="utf-8")

    # 1) 前端 triggerRun 与 openRemarkModal 必须支持扩展平台，禁止双版区硬编码吞掉 minimax/raccoon 等
    m_trig = re.search(r"async function triggerRun\([^\)]*\)\s*\{[\s\S]{0,420}", app_js)
    assert m_trig is not None
    assert 'edition === "intl" ? "intl" : "cn"' not in m_trig.group(0)
    assert "isGenericPlatform" in m_trig.group(0)

    m_rem = re.search(r"function openRemarkModal\([^\)]*\)\s*\{[\s\S]{0,420}", app_js)
    assert m_rem is not None
    assert 'edition === "intl" ? "intl" : "cn"' not in m_rem.group(0)
    assert "isGenericPlatform" in m_rem.group(0)

    # 2) 多平台管理行与仪表盘卡片核心类名必须在样式表有完整定义，且无悬空变量
    for cls in (
        ".phone-avatar",
        ".acc-row-head",
        ".acc-row-identity",
        ".acc-id-stack",
        ".acc-id-line",
        ".credit-pill",
        ".acc-status-tail",
        ".account-card-top",
        ".account-id-block",
        ".account-id-copy",
        ".credit-hero-box",
        ".account-last-msg",
    ):
        assert cls in style_css, f"样式表缺少必要多平台类名：{cls}"
    assert "var(--surface)" not in style_css
    assert "var(--muted)" not in style_css
    assert "var(--card)" not in style_css
    assert "var(--text)" not in style_css
    assert "var(--border)" not in style_css

    # 3) 后端真实路由联调：MiniMax 单账号改备注与单账号启动签到任务均应命中对应平台而非报国内版账号不存在
    app = PanelApp(data_dir=str(tmp_path / "data"), engine_dir=str(root / "engine"), auto_version_check=False)
    app.auth.set_password("test-password-123", clear_sessions=True)
    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    t_srv = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t_srv.start()
    try:
        def _req(method, path, payload=None, cookie=""):
            data = json.dumps(payload).encode("utf-8") if payload is not None else None
            headers = {"X-Requested-With": "fetch"}
            if data is not None:
                headers["Content-Type"] = "application/json"
            if cookie:
                headers["Cookie"] = cookie
            req = urllib.request.Request(base_url + path, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read().decode("utf-8")), dict(e.headers)
                finally:
                    e.close()

        st_l, _, hdrs = _req("POST", "/api/auth/login", {"password": "test-password-123"})
        assert st_l == 200
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]

        saved = app.store.platforms.upsert_account(
            "minimax",
            {
                "account_id": "minimax-test-58a09c",
                "label": "MiniMax(国内) 58a09c",
                "credentials": {
                    "access_token": "mmoat_FAKE_TEST_ONLY_0001",
                    "refresh_token": "rt_FAKE_TEST_ONLY_0001",
                    "site": "cn",
                },
            },
        )
        aid = saved.get("account_id") or saved.get("id")

        # 改备注与暂停/恢复
        st_patch, body_patch, _ = _req(
            "PATCH",
            "/api/platforms/minimax/accounts/" + urllib.parse.quote(aid, safe=""),
            {"remark": "编程主号测试"},
            cookie=cookie,
        )
        assert st_patch == 200 and body_patch["ok"] is True
        assert body_patch["account"]["remark"] == "编程主号测试"

        # 单账号触发 MiniMax 签到（仅屏蔽真实子进程执行，完整走通 HTTP 线程、路由与 MiniMax 账号匹配）
        ran_calls = []

        def _fake_exec_worker(run_id, mode, selected_keys, ed, _intl_env, _generic_records):
            ran_calls.append((run_id, mode, list(selected_keys), ed))
            with app.runner._state_lock:
                app.runner._current_run_id = None
                app.runner._current_meta = None
                app.runner._current_worker = None

        with patch.object(app.runner, "_execute_worker", side_effect=_fake_exec_worker):
            st_run, body_run, _ = _req(
                "POST",
                "/api/runs/start",
                {"mode": "full", "target_account": aid, "edition": "minimax"},
                cookie=cookie,
            )
            if app.runner._current_worker is not None:
                app.runner._current_worker.join(timeout=2.0)
        assert st_run == 202 and body_run["ok"] is True and body_run["edition"] == "minimax"
        assert len(ran_calls) == 1 and ran_calls[0][1] == "full" and ran_calls[0][2] == [aid] and ran_calls[0][3] == "minimax"
    finally:
        server.shutdown()
        server.server_close()


def test_panel_self_upgrade_capability_api_and_guards(tmp_path):
    """端到端核验网页端脱钩一键升级能力探测、并发/签到冲突拦截、systemd-run 拉起参数与状态日志读取。"""
    import urllib.error
    import urllib.request
    from panel.self_upgrade import PanelSelfUpgradeManager

    root = Path(__file__).resolve().parents[1]
    install_root = tmp_path / "inst"
    app_root = install_root / "app"
    data_dir = install_root / "data"
    app_root.mkdir(parents=True)
    data_dir.mkdir(parents=True)

    # 1) 未满足标准部署条件（缺 install.conf）时应优雅降级为 supported=False
    mgr = PanelSelfUpgradeManager(app_root, data_dir)
    cap_unready = mgr.probe_capability()
    assert cap_unready["supported"] is False and cap_unready["reason"]

    # 2) 模拟标准 Linux systemd + root 环境，验证 HTTP 接口完整契约与脱钩拉起参数
    (install_root / "install.conf").write_text("SAVED_PORT=8765\n", encoding="utf-8")
    fake_installer = install_root / "install.sh"
    fake_installer.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")

    app = PanelApp(data_dir=str(data_dir), engine_dir=str(root / "engine"), auto_version_check=False)
    app.self_upgrader = mgr
    app.auth.set_password("SelfUpgrade2026!", clear_sessions=True)
    server = create_server(app, "127.0.0.1", 0)
    port = server.server_address[1]
    base_url = f"http://127.0.0.1:{port}"
    t_srv = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    t_srv.start()

    try:
        def _req(method, path, payload=None, cookie=""):
            data = json.dumps(payload).encode("utf-8") if payload is not None else None
            headers = {"X-Requested-With": "fetch"}
            if data is not None:
                headers["Content-Type"] = "application/json"
            if cookie:
                headers["Cookie"] = cookie
            req = urllib.request.Request(base_url + path, data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=5) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
            except urllib.error.HTTPError as e:
                try:
                    return e.code, json.loads(e.read().decode("utf-8")), dict(e.headers)
                finally:
                    e.close()

        st_l, _, hdrs = _req("POST", "/api/auth/login", {"password": "SelfUpgrade2026!"})
        assert st_l == 200
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]

        fake_cap = {
            "supported": True,
            "reason": "已就绪",
            "installer_path": str(fake_installer),
            "install_root": str(install_root),
            "command": "sudo wbcheckin --upgrade --yes",
        }

        # 2a) 有签到任务运行中必须返回 409 拦截，避免拦腰砍断正在签到的账号
        with patch.object(mgr, "probe_capability", return_value=fake_cap), \
             patch.object(app.runner, "get_active_state", return_value={"running": True, "run_id": 99}):
            st_busy, body_busy, _ = _req("POST", "/api/panel/upgrade/start", {}, cookie=cookie)
        assert st_busy == 409 and body_busy["ok"] is False and "签到任务" in body_busy["message"]

        # 2b) 正常发起脱钩升级，校验 systemd-run 关键参数、环境变量与状态落盘
        captured_cmds = []

        def _fake_subproc_run(cmd, **kwargs):
            captured_cmds.append(list(cmd))
            r = MagicMock()
            r.returncode = 0
            r.stdout = "Running as unit: wbcheckin-web-upgrade-test.service\n"
            r.stderr = ""
            return r

        with patch.object(mgr, "probe_capability", return_value=fake_cap), \
             patch("panel.self_upgrade.shutil.which", return_value="/usr/bin/systemd-run"), \
             patch("panel.self_upgrade.subprocess.run", side_effect=_fake_subproc_run):
            st_go, body_go, _ = _req("POST", "/api/panel/upgrade/start", {}, cookie=cookie)
        assert st_go == 202 and body_go["ok"] is True
        assert body_go["upgrade"]["state"] == "starting" and body_go["upgrade"]["active"] is True
        assert len(captured_cmds) == 1
        cmd0 = captured_cmds[0]
        assert cmd0[0] == "/usr/bin/systemd-run"
        assert "--no-block" in cmd0 and "--collect" in cmd0
        assert any(a.startswith("--unit=wbcheckin-web-upgrade-") for a in cmd0)
        assert any(a == f"--setenv=WB_UPGRADE_INSTALLER={fake_installer}" for a in cmd0)
        assert any(a == f"--setenv=WB_UPGRADE_STATUS_FILE={mgr.status_path}" for a in cmd0)

        # 2c) 升级进行中再次点击必须返回 409 防重入
        with patch.object(mgr, "probe_capability", return_value=fake_cap), \
             patch("panel.self_upgrade._is_systemd_unit_active", return_value=True):
            st_dup, body_dup, _ = _req("POST", "/api/panel/upgrade/start", {}, cookie=cookie)
        assert st_dup == 409 and body_dup["ok"] is False

        # 2d) 写入带 ANSI 颜色符的日志并核验状态轮询接口正确去色并返回终态
        mgr.log_path.write_text("\x1b[32m✓ 升级完成，全部健康核验通过！\x1b[0m\n", encoding="utf-8")
        st_payload = json.loads(mgr.status_path.read_text(encoding="utf-8"))
        st_payload.update({"state": "succeeded", "stage": "升级完成", "to_version": "2.1.6", "to_commit": "abcdef12"})
        mgr.status_path.write_text(json.dumps(st_payload, ensure_ascii=False), encoding="utf-8")

        with patch.object(mgr, "probe_capability", return_value=fake_cap):
            st_q, body_q, _ = _req("GET", "/api/panel/upgrade/status", cookie=cookie)
        assert st_q == 200 and body_q["ok"] is True
        assert body_q["upgrade"]["state"] == "succeeded" and body_q["upgrade"]["active"] is False
        assert body_q["upgrade"]["log_lines"] == ["✓ 升级完成，全部健康核验通过！"]
    finally:
        server.shutdown()
        server.server_close()


def test_install_script_preserve_newer_engines_guard(tmp_path):
    """核验 install.sh 内置的保高引擎保护逻辑：真实目录 engine/platforms/ 下线上较新保留、仓库大版本更新采用新版、坏语法拦截。"""
    import re
    import subprocess as sp

    root = Path(__file__).resolve().parents[1]
    script_text = (root / "install.sh").read_text(encoding="utf-8")
    assert "preserve_newer_engines" in script_text
    assert "write_upgrade_status" in script_text
    assert "WB_UPGRADE_STATUS_FILE" in script_text

    # 精确提取 preserve_newer_engines 中的内联 Python 逻辑并真实运行验证
    m = re.search(
        r"preserve_newer_engines\(\)\s*\{[\s\S]*?<<'PYEOF'[^\n]*\n([\s\S]*?)\nPYEOF",
        script_text,
    )
    assert m is not None, "未能提取 preserve_newer_engines 逻辑"
    py_code = m.group(1)

    # 场景 A：线上较新（WorkBuddy v3.61 胜过仓库 v3.57；engine/platforms/raccoon 线上标签与版本更新）-> 必须保留线上高版本
    old_e = tmp_path / "old_eng"
    new_e = tmp_path / "new_eng"
    (old_e / "platforms" / "raccoon").mkdir(parents=True)
    (new_e / "platforms" / "raccoon").mkdir(parents=True)
    (old_e / "platforms" / "qoder").mkdir(parents=True)
    (new_e / "platforms" / "qoder").mkdir(parents=True)

    (old_e / "workbuddy_daily.py").write_text('"""WorkBuddy Daily - 全能签到脚本 v3.61"""\n# ONLINE_HIGH\n', encoding="utf-8")
    (old_e / "workbuddy_intl_daily.py").write_text("# INTL_ONLINE_HIGH\n", encoding="utf-8")
    (old_e / "upstream_meta.json").write_text(
        json.dumps({"release_tag": "v67", "commit_sha": "aaa1111", "updated_at": "2026-12-30T10:00:00Z"}),
        encoding="utf-8",
    )
    (old_e / "platforms" / "raccoon" / "raccoon_daily.py").write_text(
        'SCRIPT_VERSION = "2.4.0"\n# RACCOON_ONLINE_NEWER\n',
        encoding="utf-8",
    )
    (old_e / "platforms" / "raccoon" / "upstream_meta.json").write_text(
        json.dumps({"release_tag": "v2.4.0", "commit_sha": "bbb2222", "updated_at": "2026-12-30T10:00:00Z"}),
        encoding="utf-8",
    )
    # 场景 C（同轮一并核验）：线上 qoder 标签看似更高，但脚本语法损坏 -> 必须被 ast.parse 拦截并采用仓库新版
    (old_e / "platforms" / "qoder" / "qoder_daily.py").write_text(
        "def broken_syntax(:\n    pass\n",
        encoding="utf-8",
    )
    (old_e / "platforms" / "qoder" / "upstream_meta.json").write_text(
        json.dumps({"release_tag": "v9.9.9", "commit_sha": "ccc3333", "updated_at": "2026-12-31T00:00:00Z"}),
        encoding="utf-8",
    )

    (new_e / "workbuddy_daily.py").write_text('"""WorkBuddy Daily - 全能签到脚本 v3.57"""\n# REPO_OLD\n', encoding="utf-8")
    (new_e / "workbuddy_intl_daily.py").write_text("# INTL_REPO_OLD\n", encoding="utf-8")
    (new_e / "upstream_meta.json").write_text(
        json.dumps({"release_tag": "v65", "commit_sha": "aaa0000", "updated_at": "2026-12-20T10:00:00Z"}),
        encoding="utf-8",
    )
    (new_e / "platforms" / "raccoon" / "raccoon_daily.py").write_text(
        'SCRIPT_VERSION = "2.1.0"\n# RACCOON_REPO_OLD\n',
        encoding="utf-8",
    )
    (new_e / "platforms" / "raccoon" / "upstream_meta.json").write_text(
        json.dumps({"release_tag": "v2.1.0", "commit_sha": "bbb1111", "updated_at": "2026-12-20T10:00:00Z"}),
        encoding="utf-8",
    )
    (new_e / "platforms" / "qoder" / "qoder_daily.py").write_text(
        'SCRIPT_VERSION = "1.2.0"\n# QODER_REPO_VALID\n',
        encoding="utf-8",
    )
    (new_e / "platforms" / "qoder" / "upstream_meta.json").write_text(
        json.dumps({"release_tag": "v1.2.0", "commit_sha": "ccc1111", "updated_at": "2026-12-20T10:00:00Z"}),
        encoding="utf-8",
    )

    r1 = sp.run([sys.executable, "-c", py_code, str(old_e), str(new_e)], capture_output=True, text=True)
    assert r1.returncode == 0
    assert "ONLINE_HIGH" in (new_e / "workbuddy_daily.py").read_text(encoding="utf-8")
    assert "INTL_ONLINE_HIGH" in (new_e / "workbuddy_intl_daily.py").read_text(encoding="utf-8")
    assert (new_e / "upstream_meta.json").is_file()
    assert "RACCOON_ONLINE_NEWER" in (new_e / "platforms" / "raccoon" / "raccoon_daily.py").read_text(encoding="utf-8")
    assert "QODER_REPO_VALID" in (new_e / "platforms" / "qoder" / "qoder_daily.py").read_text(encoding="utf-8")

    # 场景 B：仓库大版本更新（WorkBuddy v3.65 > 线上 v3.61；小浣熊 v3.0.0 > 线上 v2.4.0）-> 必须采用仓库新版源码
    (new_e / "workbuddy_daily.py").write_text('"""WorkBuddy Daily - 全能签到脚本 v3.65"""\n# REPO_MAJOR_NEW\n', encoding="utf-8")
    (new_e / "upstream_meta.json").write_text(
        json.dumps({"release_tag": "v70", "commit_sha": "ddd9999", "updated_at": "2026-12-31T08:00:00Z"}),
        encoding="utf-8",
    )
    (new_e / "platforms" / "raccoon" / "raccoon_daily.py").write_text(
        'SCRIPT_VERSION = "3.0.0"\n# RACCOON_REPO_MAJOR\n',
        encoding="utf-8",
    )
    (new_e / "platforms" / "raccoon" / "upstream_meta.json").write_text(
        json.dumps({"release_tag": "v3.0.0", "commit_sha": "eee9999", "updated_at": "2026-12-31T08:00:00Z"}),
        encoding="utf-8",
    )
    r2 = sp.run([sys.executable, "-c", py_code, str(old_e), str(new_e)], capture_output=True, text=True)
    assert r2.returncode == 0
    assert "REPO_MAJOR_NEW" in (new_e / "workbuddy_daily.py").read_text(encoding="utf-8")
    assert "RACCOON_REPO_MAJOR" in (new_e / "platforms" / "raccoon" / "raccoon_daily.py").read_text(encoding="utf-8")


def test_generic_platforms_agent2api_and_magpie_export_roundtrip(tmp_path):
    """核验 6 个扩展平台的 Agent2API 与 Magpie 专用导出协议防串区精准性，及全部格式双向无损回导。"""
    from panel.platforms import (
        PLATFORM_EXPORT_FORMATS,
        export_platform_credentials,
        parse_platform_import_payload,
    )

    store = PanelStore(str(tmp_path / "data"))
    pm = store.platforms

    # 1) 商汤小浣熊：Agent2API 批量导入（provider=raccoon）导出与无损回导
    rc_at = make_fake_jwt(typ="Bearer", user="rc-user-1", sub="rc-sub-001", exp_offset_days=25)
    rc_rt = make_fake_jwt(typ="Offline", user="rc-user-1", sub="rc-sub-001", exp_offset_days=30)
    pm.upsert_account(
        "raccoon",
        {
            "account_id": "rc_001",
            "label": "小浣熊主力",
            "remark": "小浣熊主力",
            "credentials": {
                "access_token": rc_at,
                "refresh_token": rc_rt,
                "office_identity": "org_team_99",
                "user_sub": "rc-sub-001",
            },
        },
    )
    rc_a2a = export_platform_credentials("raccoon", pm.load_vault("raccoon"), "agent2api")
    rc_doc = json.loads(rc_a2a["content"])
    assert rc_doc["version"] == 2 and len(rc_doc["accounts"]) == 1
    assert rc_doc["accounts"][0]["provider"] == "raccoon"
    assert rc_doc["accounts"][0]["accessToken"] == rc_at
    assert rc_doc["accounts"][0]["officeIdentity"] == "org_team_99"
    rc_back = parse_platform_import_payload("raccoon", rc_a2a["content"])
    assert not rc_back["errors"] and len(rc_back["items"]) == 1
    assert rc_back["items"][0]["credentials"]["access_token"] == rc_at
    assert rc_back["items"][0]["credentials"]["office_identity"] == "org_team_99"

    # 2) Qoder 国内与国际：Agent2API + Magpie 双格式导出防串区与无损回导
    for pid, a2a_prov, a2a_ed, mp_prov, mp_dom in (
        ("qoder_cn", "qoder", "cn", "qoder-cn", "qoder.com.cn"),
        ("qoder_global", "qoder-intl", "intl", "qoder", "qoder.com"),
    ):
        pm.upsert_account(
            pid,
            {
                "account_id": f"{pid}_001",
                "label": f"{pid}测试号",
                "remark": f"{pid}测试号",
                "credentials": {
                    "access_token": f"dt-FAKE-{pid}-AT",
                    "refresh_token": f"drt-FAKE-{pid}-RT",
                    "uid": f"uid-{pid}-88",
                },
            },
        )
        vault = pm.load_vault(pid)
        exp_a2a = export_platform_credentials(pid, vault, "agent2api")
        doc_a2a = json.loads(exp_a2a["content"])
        assert doc_a2a["version"] == 2 and doc_a2a["accounts"][0]["provider"] == a2a_prov
        assert doc_a2a["accounts"][0]["edition"] == a2a_ed
        assert doc_a2a["accounts"][0]["userId"] == f"uid-{pid}-88"
        back_a2a = parse_platform_import_payload(pid, exp_a2a["content"])
        assert not back_a2a["errors"] and back_a2a["items"][0]["credentials"]["access_token"] == f"dt-FAKE-{pid}-AT"
        assert back_a2a["items"][0]["credentials"]["uid"] == f"uid-{pid}-88"

        exp_mp = export_platform_credentials(pid, vault, "magpie")
        arr_mp = json.loads(exp_mp["content"])
        assert isinstance(arr_mp, list) and arr_mp[0]["type"] == "oauth"
        assert arr_mp[0]["provider"] == mp_prov and arr_mp[0]["domain"] == mp_dom
        assert arr_mp[0]["access"] == f"dt-FAKE-{pid}-AT" and arr_mp[0]["refresh"] == f"drt-FAKE-{pid}-RT"
        back_mp = parse_platform_import_payload(pid, exp_mp["content"])
        assert not back_mp["errors"] and back_mp["items"][0]["credentials"]["refresh_token"] == f"drt-FAKE-{pid}-RT"

    # 3) MiniMax 编程版：国内站 + 国际站混排自动区分 provider/domain 且双向无损回导
    pm.upsert_account(
        "minimax",
        {
            "account_id": "mm_cn_01",
            "label": "MiniMax国内",
            "remark": "MiniMax国内",
            "site": "cn",
            "credentials": {
                "access_token": "mmoat_FAKE_CN_001",
                "refresh_token": "rt_FAKE_CN_001",
                "expires_at_ms": 1800000000000,
                "site": "cn",
                "real_user_id": "mm-u-cn",
            },
        },
    )
    pm.upsert_account(
        "minimax",
        {
            "account_id": "mm_gl_02",
            "label": "MiniMax国际",
            "remark": "MiniMax国际",
            "site": "global",
            "credentials": {
                "access_token": "mmoat_FAKE_GL_002",
                "refresh_token": "rt_FAKE_GL_002",
                "expires_at_ms": 1800000005000,
                "site": "global",
                "real_user_id": "mm-u-gl",
            },
        },
    )
    mm_vault = pm.load_vault("minimax")
    mm_a2a = export_platform_credentials("minimax", mm_vault, "agent2api")
    mm_a2a_doc = json.loads(mm_a2a["content"])
    assert mm_a2a_doc["version"] == 2 and len(mm_a2a_doc["accounts"]) == 2
    prov_by_tok = {x["accessToken"]: x["provider"] for x in mm_a2a_doc["accounts"]}
    assert prov_by_tok["mmoat_FAKE_CN_001"] == "minimax-code"
    assert prov_by_tok["mmoat_FAKE_GL_002"] == "minimax-code-global"
    mm_back_a2a = parse_platform_import_payload("minimax", mm_a2a["content"])
    assert not mm_back_a2a["errors"] and len(mm_back_a2a["items"]) == 2
    sites_back = {x["credentials"]["access_token"]: x["site"] for x in mm_back_a2a["items"]}
    assert sites_back == {"mmoat_FAKE_CN_001": "cn", "mmoat_FAKE_GL_002": "global"}

    mm_mp = export_platform_credentials("minimax", mm_vault, "magpie")
    mm_mp_arr = json.loads(mm_mp["content"])
    assert len(mm_mp_arr) == 2
    dom_by_tok = {x["access"]: (x["provider"], x["domain"]) for x in mm_mp_arr}
    assert dom_by_tok["mmoat_FAKE_CN_001"] == ("minimax-code", "agent.minimax.cn")
    assert dom_by_tok["mmoat_FAKE_GL_002"] == ("minimax-code-global", "agent.minimax.io")
    mm_back_mp = parse_platform_import_payload("minimax", mm_mp["content"])
    assert not mm_back_mp["errors"] and len(mm_back_mp["items"]) == 2
    sites_mp_back = {x["credentials"]["access_token"]: x["site"] for x in mm_back_mp["items"]}
    assert sites_mp_back == {"mmoat_FAKE_CN_001": "cn", "mmoat_FAKE_GL_002": "global"}

    # 4) Trae：Agent2API + Magpie 双格式完整保留设备证明密钥并无损回导
    fake_pem = "-----BEGIN TEST FAKE KEY-----\nFAKE-TEST-ONLY-0000\n-----END TEST FAKE KEY-----"
    pm.upsert_account(
        "trae",
        {
            "account_id": "tr_01",
            "label": "Trae主力",
            "remark": "Trae主力",
            "credentials": {
                "accessToken": make_fake_jwt(typ="Bearer", user="tr1", sub="tr-sub-1", exp_offset_days=10),
                "refreshToken": "tr-FAKE-RT-001",
                "uid": "tr-uid-1",
                "deviceId": "1234567890",
                "machineId": "mach-fake-01",
                "deviceKeyPem": fake_pem,
            },
        },
    )
    tr_vault = pm.load_vault("trae")
    tr_a2a = export_platform_credentials("trae", tr_vault, "agent2api")
    tr_a2a_doc = json.loads(tr_a2a["content"])
    assert tr_a2a_doc["accounts"][0]["provider"] == "trae"
    assert tr_a2a_doc["accounts"][0]["deviceKeyPem"] == fake_pem
    tr_back_a2a = parse_platform_import_payload("trae", tr_a2a["content"])
    assert not tr_back_a2a["errors"] and tr_back_a2a["items"][0]["credentials"]["deviceKeyPem"] == fake_pem

    tr_mp = export_platform_credentials("trae", tr_vault, "magpie")
    tr_mp_arr = json.loads(tr_mp["content"])
    assert tr_mp_arr[0]["provider"] == "trae-cn" and tr_mp_arr[0]["domain"] == "trae.cn"
    assert tr_mp_arr[0]["deviceKeyPem"] == fake_pem
    tr_back_mp = parse_platform_import_payload("trae", tr_mp["content"])
    assert not tr_back_mp["errors"] and tr_back_mp["items"][0]["credentials"]["refreshToken"] == "tr-FAKE-RT-001"

    # 5) 豆包工作：Agent2API 批量导出与无损回导，且诚实不提供 Magpie 假选项
    assert "agent2api" in PLATFORM_EXPORT_FORMATS["doubaowork"]
    assert "magpie" not in PLATFORM_EXPORT_FORMATS["doubaowork"]
    pm.upsert_account(
        "doubaowork",
        {
            "account_id": "db_01",
            "label": "豆包主号",
            "remark": "豆包主号",
            "credentials": {
                "cookie": "sessionid=FAKE-DB-SID-001; sessionid_ss=FAKE-DB-SID-001",
                "device_id": "db-dev-01",
                "web_id": "db-web-01",
            },
        },
    )
    db_a2a = export_platform_credentials("doubaowork", pm.load_vault("doubaowork"), "agent2api")
    db_doc = json.loads(db_a2a["content"])
    assert db_doc["version"] == 2 and db_doc["accounts"][0]["provider"] == "doubaowork"
    assert "sessionid=FAKE-DB-SID-001" in db_doc["accounts"][0]["cookie"]
    db_back = parse_platform_import_payload("doubaowork", db_a2a["content"])
    assert not db_back["errors"] and "sessionid=FAKE-DB-SID-001" in db_back["items"][0]["credentials"]["cookie"]


def test_one_liner_install_script_and_readme_contract():
    """核验 README 首屏一条命令交互安装与 install.sh 普通用户自动提权及向下兼容锚点完整无误。"""
    root = Path(__file__).resolve().parents[1]
    readme = (root / "README.md").read_text(encoding="utf-8")
    install_sh = (root / "install.sh").read_text(encoding="utf-8")

    # 1) README 顶部第一屏即可直接看到极简一条命令交互安装（含主源与国内镜像）
    first_section = readme[:1800]
    assert "bash <(curl -fsSL https://raw.githubusercontent.com/yys9253462-gif/checkin-hub/main/install.sh)" in first_section
    assert "bash <(curl -fsSL https://cdn.jsdelivr.net/gh/yys9253462-gif/checkin-hub@main/install.sh)" in first_section

    # 2) install.sh 具备普通用户自动提权函数、临时引导清理与旧版升级兼容锚点
    assert "auto_elevate_if_needed()" in install_sh
    assert "WB_ELEVATED_ONCE=1" in install_sh
    assert "WB_BOOTSTRAP_TMP" in install_sh
    assert "Checkin Hub 多平台自动签到总控台" in install_sh
    # 必须保留旧版升级脚本 grep 校验锚点，防止存量老实例原地升级被拒
    assert "WorkBuddy 自动签到管理面板" in install_sh















