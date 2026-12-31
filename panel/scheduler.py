# -*- coding: utf-8 -*-
"""内置轻量定时调度器：固定按北京时间触发，支持多平台并发拉起、忙时排队防丢单与全平台异常退避自愈。"""

import datetime
import threading

from .platforms import ALL_PLATFORM_IDS, PLATFORM_ORDER
from .runner import RunManager
from .storage import (
    PanelStore,
    TZ_SHANGHAI,
    build_account_checkin_status,
    now_shanghai,
)

# 忙时排队有效期（60 分钟内空闲立即自动补跑，过期或跨天自动清理）
PENDING_QUEUE_TTL_SEC = 60 * 60
# 国内版上游补签队列自动触发防抖间隔（秒）
CN_SIGN_RETRY_DEBOUNCE_SEC = 120
# 全 8 平台可恢复异常自动退避补签冷却时间（15 分钟）与每日单平台上限
AUTO_RETRY_COOLDOWN_SEC = 15 * 60
AUTO_RETRY_MAX_PER_DAY = 2
RECOVERABLE_CHECKIN_STATES = frozenset({"failed", "cancelled", "rate_limited"})


def _parse_hhmm(raw_time: str):
    """解析 24 小时制时间文本（兼容手工未补零如 8:00），返回 (时, 分, 规范化HH:MM) 或 None。"""
    t_str = str(raw_time or "").strip()
    parts = t_str.split(":")
    if len(parts) != 2:
        return None
    try:
        hh, mm = int(parts[0]), int(parts[1])
    except ValueError:
        return None
    if not (0 <= hh <= 23 and 0 <= mm <= 59):
        return None
    return hh, mm, f"{hh:02d}:{mm:02d}"


def _normalize_shanghai_dt(current_dt: datetime.datetime = None) -> datetime.datetime:
    """规范化任意时间对象为北京时间（无时区视为东八区，其他时区自动换算）。"""
    if current_dt is None:
        return now_shanghai()
    if current_dt.tzinfo is None:
        return current_dt.replace(tzinfo=TZ_SHANGHAI)
    return current_dt.astimezone(TZ_SHANGHAI)


def _parse_shanghai_ts(ts_str: str) -> int:
    """将北京时间字符串解析为秒级时间戳，解析失败返回 0。"""
    text = str(ts_str or "").strip()
    if not text:
        return 0
    for fmt, slen in (("%Y-%m-%d %H:%M:%S", 19), ("%Y-%m-%d %H:%M", 16)):
        try:
            dt = datetime.datetime.strptime(text[:slen], fmt).replace(tzinfo=TZ_SHANGHAI)
            return int(dt.timestamp())
        except ValueError:
            continue
    return 0


class ScheduleManager:
    """后台常驻定时触发器：支持多平台并发调度、忙时防丢单队列、国内补签守护与全平台退避自愈。"""

    def __init__(self, store: PanelStore, runner: RunManager):
        self.store = store
        self.runner = runner
        self._stop_event = threading.Event()
        self._thread = None
        self._last_fired = {}
        self._pending_queue = []
        self._last_cn_sign_retry_ts = None
        self._auto_retry_state = {}
        self._lock = threading.Lock()

    def start(self) -> None:
        """启动后台调度守护线程。"""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._loop, daemon=True, name="wb-scheduler")
            self._thread.start()

    def stop(self) -> None:
        """通知后台调度线程退出。"""
        self._stop_event.set()
        with self._lock:
            th = self._thread
        if th is not None:
            th.join(timeout=3)

    def _loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.tick_once()
            except Exception:
                pass
            self._stop_event.wait(10.0)

    def _prune_last_fired_locked(self, today_prefix: str, active_ids: set) -> None:
        """定期清理过期或已被删除计划的触发记录，防止字典常驻内存缓慢增长。"""
        if len(self._last_fired) <= 32:
            return
        stale = [
            sid
            for sid, mk in self._last_fired.items()
            if (not str(mk).startswith(today_prefix)) or (sid not in active_ids)
        ]
        for sid in stale:
            self._last_fired.pop(sid, None)

    def _prune_pending_queue_locked(self, today_str: str, now_ts: int, enabled_ids: set = None) -> None:
        """清理跨天、超时超过 60 分钟或已被停用删除的排队定时任务。"""
        kept = []
        for item in self._pending_queue:
            if item.get("date") != today_str:
                continue
            if now_ts > int(item.get("expires_ts") or 0):
                continue
            if enabled_ids is not None and item.get("id") not in enabled_ids:
                continue
            kept.append(item)
        self._pending_queue = kept

    def _is_edition_active(self, edition: str) -> bool:
        """检查指定平台当前是否存在运行中的任务（兼容单测桩对象）。"""
        ed = str(edition or "cn").strip().lower()
        has_fn = getattr(self.runner, "has_active_edition", None)
        if callable(has_fn):
            try:
                return bool(has_fn(ed))
            except Exception:
                return False
        state_fn = getattr(self.runner, "get_active_state", None)
        if callable(state_fn):
            try:
                act = state_fn() or {}
                runs = act.get("runs")
                if isinstance(runs, list):
                    return any(
                        str(r.get("edition") or "cn").strip().lower() == ed
                        for r in runs
                        if isinstance(r, dict)
                    )
                return bool(act.get("running") and str(act.get("edition") or "cn").strip().lower() == ed)
            except Exception:
                return False
        return False

    def _collect_platform_raw_entries(self, edition: str) -> list:
        """读取指定平台保险库中的原始账号条目，供异常自愈补签判定使用。"""
        ed = str(edition or "cn").strip().lower()
        try:
            if ed == "cn":
                vault = self.store.load_vault()
            elif ed == "intl":
                vault = self.store.load_intl_vault()
            else:
                vault = self.store.platforms.load_vault(ed)
        except Exception:
            return []
        return [v for v in (vault or {}).values() if isinstance(v, dict)]

    def _start_scheduled_item(self, edition: str, mode: str) -> tuple:
        """按兼容老单测的调用签名向执行器拉起定时任务。"""
        if edition != "cn":
            return self.runner.start_run(
                trigger_type="schedule",
                mode=mode,
                target_account="",
                edition=edition,
            )
        return self.runner.start_run(
            trigger_type="schedule",
            mode=mode,
            target_account="",
        )

    def _tick_cn_sign_retry_watchdog(self, now_ts: int, triggered: list, triggered_editions: set) -> None:
        """守护上游国内版补签队列：一旦有当日到点项且国内版空闲（含 120 秒防抖），自动触发轻量补签。"""
        if "cn" in triggered_editions:
            return
        if not self.store.has_due_cn_sign_retry(now_ts=now_ts):
            return
        with self._lock:
            last_ts = self._last_cn_sign_retry_ts
            if last_ts is not None and (now_ts - last_ts) < CN_SIGN_RETRY_DEBOUNCE_SEC:
                return
        if self._is_edition_active("cn"):
            return
        ok, payload, status_code = self.runner.start_run(
            trigger_type="schedule",
            mode="sign_retry",
            target_account="",
        )
        if ok:
            with self._lock:
                self._last_cn_sign_retry_ts = now_ts
            triggered.append(payload["run_id"])
            triggered_editions.add("cn")
        elif status_code != 409:
            with self._lock:
                self._last_cn_sign_retry_ts = now_ts

    def _tick_recoverable_auto_retry(
        self,
        today_str: str,
        now_ts: int,
        triggered: list,
        triggered_editions: set,
    ) -> None:
        """全 8 平台通用临时故障自动退避补签自愈（15 分钟冷却、每日每平台至多 2 次、严禁重试失效凭据或人工滑块）。"""
        for pid in PLATFORM_ORDER:
            if pid in triggered_editions:
                continue
            with self._lock:
                rec = self._auto_retry_state.get(pid)
                if rec and rec.get("date") == today_str:
                    if int(rec.get("count") or 0) >= AUTO_RETRY_MAX_PER_DAY:
                        continue
                    if (now_ts - int(rec.get("last_trigger_ts") or 0)) < AUTO_RETRY_COOLDOWN_SEC:
                        continue

            entries = self._collect_platform_raw_entries(pid)
            if not entries:
                continue

            fail_timestamps = []
            for ent in entries:
                if not ent.get("enabled", True):
                    continue
                cs = build_account_checkin_status(ent, today_str=today_str)
                if cs.get("is_today") and cs.get("state") in RECOVERABLE_CHECKIN_STATES:
                    ts_ck = _parse_shanghai_ts(cs.get("time", ""))
                    ts_run = _parse_shanghai_ts(ent.get("last_run_at", ""))
                    eff_ts = max(ts_ck, ts_run)
                    if eff_ts > 0:
                        fail_timestamps.append(eff_ts)

            if not fail_timestamps:
                continue

            latest_fail_ts = max(fail_timestamps)
            if (now_ts - latest_fail_ts) < AUTO_RETRY_COOLDOWN_SEC:
                continue

            if self._is_edition_active(pid):
                continue

            ok, payload, status_code = self.runner.start_run(
                trigger_type="auto_retry",
                mode="full",
                target_account="",
                edition=pid,
                only_unsuccessful=True,
            )
            if ok:
                with self._lock:
                    prev = self._auto_retry_state.get(pid)
                    prev_cnt = int(prev.get("count") or 0) if (prev and prev.get("date") == today_str) else 0
                    self._auto_retry_state[pid] = {
                        "date": today_str,
                        "count": prev_cnt + 1,
                        "last_trigger_ts": now_ts,
                    }
                triggered.append(payload["run_id"])
                triggered_editions.add(pid)
            elif status_code != 409:
                with self._lock:
                    prev = self._auto_retry_state.get(pid)
                    prev_cnt = int(prev.get("count") or 0) if (prev and prev.get("date") == today_str) else 0
                    self._auto_retry_state[pid] = {
                        "date": today_str,
                        "count": prev_cnt,
                        "last_trigger_ts": now_ts,
                    }

    def tick_once(self, current_dt: datetime.datetime = None) -> list:
        """检查当前分钟命中的全部定时计划、消费忙时防丢单队列并运行异常补签自愈，返回本次触发的任务编号列表。"""
        now_dt = _normalize_shanghai_dt(current_dt)
        now_ts = int(now_dt.timestamp())
        cfg = self.store.load_config().get("scheduler") or {}
        if not cfg.get("enabled", True):
            return []

        hm = now_dt.strftime("%H:%M")
        today_str = now_dt.strftime("%Y-%m-%d")
        minute_key = f"{today_str} {hm}"
        today_prefix = f"{today_str} "
        schedules = cfg.get("schedules") or []
        active_ids = set()
        enabled_ids = set()
        for item in schedules:
            if not isinstance(item, dict):
                continue
            parsed_tm = _parse_hhmm(item.get("time"))
            fallback_id = parsed_tm[2] if parsed_tm is not None else str(item.get("time") or "").strip()
            sid = str(item.get("id") or fallback_id)
            active_ids.add(sid)
            if item.get("enabled", True):
                enabled_ids.add(sid)

        with self._lock:
            self._prune_last_fired_locked(today_prefix, active_ids)
            self._prune_pending_queue_locked(today_str, now_ts, enabled_ids=enabled_ids)

            existing_qkeys = {q["queue_key"] for q in self._pending_queue}
            for item in schedules:
                if not isinstance(item, dict) or not item.get("enabled", True):
                    continue
                parsed_tm = _parse_hhmm(item.get("time"))
                if parsed_tm is None or parsed_tm[2] != hm:
                    continue
                sid = str(item.get("id") or parsed_tm[2])
                if self._last_fired.get(sid) == minute_key:
                    continue
                qkey = f"{sid}|{minute_key}"
                if qkey in existing_qkeys:
                    continue
                mode = str(item.get("mode") or "full")
                edition = str(item.get("edition") or "cn").strip().lower()
                if edition not in ALL_PLATFORM_IDS:
                    edition = "cn"
                self._pending_queue.append(
                    {
                        "queue_key": qkey,
                        "id": sid,
                        "name": str(item.get("name") or parsed_tm[2]),
                        "time": parsed_tm[2],
                        "mode": mode,
                        "edition": edition,
                        "minute_key": minute_key,
                        "date": today_str,
                        "enqueued_ts": now_ts,
                        "expires_ts": now_ts + PENDING_QUEUE_TTL_SEC,
                    }
                )
                existing_qkeys.add(qkey)

            queue_snapshot = list(self._pending_queue)

        triggered = []
        triggered_editions = set()
        remove_qkeys = set()
        fired_marks = []

        # 逐项并发拉起队列中的定时计划：跨平台不互阻，遇到 409 留队等待下次补跑，400/500 立即出队防空转
        for q_item in queue_snapshot:
            edition = q_item["edition"]
            mode = q_item["mode"]
            ok, payload, status_code = self._start_scheduled_item(edition, mode)
            if ok:
                remove_qkeys.add(q_item["queue_key"])
                fired_marks.append((q_item["id"], q_item["minute_key"]))
                triggered.append(payload["run_id"])
                triggered_editions.add(edition)
            elif status_code != 409:
                remove_qkeys.add(q_item["queue_key"])
                fired_marks.append((q_item["id"], q_item["minute_key"]))

        if remove_qkeys or fired_marks:
            with self._lock:
                if remove_qkeys:
                    self._pending_queue = [
                        q for q in self._pending_queue if q["queue_key"] not in remove_qkeys
                    ]
                for sid, mk in fired_marks:
                    self._last_fired[sid] = mk

        # 守护国内版上游补签队列（workbuddy_sign_retry.json）
        self._tick_cn_sign_retry_watchdog(now_ts, triggered, triggered_editions)

        # 全 8 平台可恢复临时失败自动退避补签自愈（15 分钟冷却，每日最多 2 次）
        self._tick_recoverable_auto_retry(today_str, now_ts, triggered, triggered_editions)

        return triggered

    def get_next_run_info(self, current_dt: datetime.datetime = None) -> dict:
        """计算下一次即将触发的定时计划、倒计时秒数以及忙时排队中的计划清单。"""
        now_dt = _normalize_shanghai_dt(current_dt)
        now_ts = int(now_dt.timestamp())
        today_str = now_dt.strftime("%Y-%m-%d")
        cfg = self.store.load_config().get("scheduler") or {}

        with self._lock:
            self._prune_pending_queue_locked(today_str, now_ts)
            queued_items = [
                {
                    "id": q["id"],
                    "name": q["name"],
                    "time": q["time"],
                    "mode": q["mode"],
                    "edition": q["edition"],
                    "minute_key": q["minute_key"],
                }
                for q in self._pending_queue
            ]

        if not cfg.get("enabled", True):
            return {
                "enabled": False,
                "next_run": None,
                "queued_count": 0,
                "queued_items": [],
            }

        candidates = []
        for item in cfg.get("schedules") or []:
            if not isinstance(item, dict) or not item.get("enabled", True):
                continue
            parsed_tm = _parse_hhmm(item.get("time"))
            if parsed_tm is None:
                continue
            hh, mm, norm_time = parsed_tm
            target = now_dt.replace(hour=hh, minute=mm, second=0, microsecond=0)
            if target <= now_dt:
                target = target + datetime.timedelta(days=1)
            delta_sec = int((target - now_dt).total_seconds())
            raw_ed = str(item.get("edition") or "cn").strip().lower()
            safe_ed = raw_ed if raw_ed in ALL_PLATFORM_IDS else "cn"
            candidates.append(
                (
                    delta_sec,
                    {
                        "id": item.get("id", ""),
                        "name": item.get("name", norm_time),
                        "time": norm_time,
                        "mode": item.get("mode", "full"),
                        "edition": safe_ed,
                        "next_at": target.astimezone(TZ_SHANGHAI).strftime("%Y-%m-%d %H:%M"),
                        "in_seconds": delta_sec,
                    },
                )
            )

        if not candidates:
            return {
                "enabled": True,
                "next_run": None,
                "queued_count": len(queued_items),
                "queued_items": queued_items,
            }
        candidates.sort(key=lambda x: x[0])
        return {
            "enabled": True,
            "next_run": candidates[0][1],
            "queued_count": len(queued_items),
            "queued_items": queued_items,
        }
