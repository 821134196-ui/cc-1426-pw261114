"""两种配置核对策略。

策略 A：逐文件通知（PerFileNotifier）
  只盯 inotify 事件——文件一落地就宣告该文件“已生效”。
  它看不到进程是否真的成功装载，也看不到文件之间是否同代，
  因此“新主文件 + 旧引用”的混合组合、撕裂读、失败保留旧设置都会误报。

策略 B：按整套配置确认（WholeConfigConfirmer）
  以部署时刻为代次栅栏（fence），只接受栅栏之后、且进程实际采用的
  文件哈希集与目标全套完全一致的成功代次；任何失败/旧代次/部分匹配
  都不算成功，并报告进程保留下来的旧设置。
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request

from config_audit import model
from config_audit.watch import make_watcher


def http_get(base: str, path: str, timeout: float = 3.0) -> dict:
    with urllib.request.urlopen(base + path, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def http_post(base: str, path: str, timeout: float = 5.0) -> dict:
    req = urllib.request.Request(base + path, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


class PerFileNotifier:
    """策略 A：基于逐文件 inotify 通知做核对。"""

    name = "per-file 通知"

    def __init__(self, config_dir: str, bases: list[str]):
        self.config_dir = config_dir
        self.bases = bases
        self._watcher = make_watcher(config_dir)
        self.notified: dict[str, float] = {}  # 文件名 -> 首次观察到通知的时间
        self.claim_time: float | None = None

    def pump(self) -> None:
        for name in self._watcher.read_events():
            self.notified.setdefault(name, time.time())

    def claim_complete(self, target_hashes: dict[str, str]) -> dict | None:
        """目标文件全部收到过通知 → 宣告整套生效（这正是缺陷所在）。"""
        if self.claim_time is not None:
            return None
        self.pump()
        if all(name in self.notified for name in target_hashes):
            self.claim_time = max(self.notified[name] for name in target_hashes)
            return {"verdict": "confirmed", "at": self.claim_time,
                    "basis": "全部文件收到 inotify 通知", "mode": "all-notified"}
        return None

    def claim_any(self, target_hashes: dict[str, str]) -> dict | None:
        """更激进的现实做法：任一目标文件收到通知就宣称整套已生效。

        混合代次/撕裂读场景里，单文件通知与进程实际组合之间的差距
        就是这种核对方式的误报来源。
        """
        if self.claim_time is not None:
            return None
        self.pump()
        hit = [name for name in target_hashes if name in self.notified]
        if hit:
            self.claim_time = min(self.notified[name] for name in hit)
            return {"verdict": "confirmed", "at": self.claim_time,
                    "basis": f"文件 {hit} 收到 inotify 通知即宣称整套生效",
                    "mode": "any-notified", "notified_files": hit}
        return None

    def close(self) -> None:
        self._watcher.close()


class WholeConfigConfirmer:
    """策略 B：按整套配置确认，带部署代次栅栏。"""

    name = "整套配置确认"

    def __init__(self, config_dir: str, bases: list[str], fence_ts: float,
                 target_hashes: dict[str, str], expected_view: dict):
        self.config_dir = config_dir
        self.bases = bases
        self.fence_ts = fence_ts                  # 部署开始时刻：早于它的回执一律不接受
        self.target_hashes = target_hashes        # 目标全套文件哈希
        self.expected_view = expected_view        # 目标生效视图，用于报告残留旧设置

    def confirm(self, deadline: float) -> dict:
        """轮询所有进程，直到全部确认或超时。

        每个进程独立判定，返回每个进程的实际文件组合、生效视图与差异。
        """
        pending = set(self.bases)
        result = {
            "verdict": "pending",
            "fence_ts": self.fence_ts,
            "per_process": {},
        }
        while time.time() < deadline:
            for base in list(pending):
                try:
                    state = http_get(base, "/state")
                except (urllib.error.URLError, TimeoutError, OSError):
                    continue
                outcome = self._judge(base, state)
                result["per_process"][base] = outcome
                # 只有 confirmed 是终态；stuck_on_old_config 只是“当前快照未达标”，
                # 必须继续轮询到 deadline，给服务去抖/装载/恢复留出时间，
                # 否则会在服务即将收敛的瞬间误判并提前退出。
                if outcome["verdict"] == "confirmed":
                    pending.discard(base)
            if not pending:
                break
            time.sleep(0.02)

        for base in list(pending):  # 超时仍未收敛：取最后状态做一次判定
            try:
                state = http_get(base, "/state")
            except (urllib.error.URLError, TimeoutError, OSError):
                result["per_process"][base] = {"verdict": "unreachable"}
                continue
            outcome = self._judge(base, state)
            outcome["verdict"] = "timeout"
            result["per_process"][base] = outcome

        verdicts = {v["verdict"] for v in result["per_process"].values()}
        if verdicts and verdicts <= {"confirmed"}:
            result["verdict"] = "confirmed"
        elif "stuck_on_old_config" in verdicts:
            result["verdict"] = "stuck_on_old_config"
        else:
            result["verdict"] = "timeout"
        return result

    def _judge(self, base: str, state: dict) -> dict:
        """单进程判定。三条硬规则：

        1. 只看栅栏之后产生的代次，上一次加载的回执不能宣告本次成功；
        2. 成功代次实际采用的文件哈希集必须与目标全套完全一致
           （部分匹配 = 新旧混搭，拒绝）；
        3. 装载失败不替换生效态，必须把保留下来的旧设置和失败原因报出来。
        """
        attempts_after_fence = [a for a in state["attempts"] if a["ts"] >= self.fence_ts]
        latest = attempts_after_fence[-1] if attempts_after_fence else None
        active_hashes = state.get("active_hashes") or {}
        effective = state.get("effective")

        common = {
            "pid": state["pid"],
            "current_gen": state["gen"],
            "active_hashes": active_hashes,
            "matching_files": sorted(
                name for name, h in active_hashes.items()
                if self.target_hashes.get(name) == h
            ),
            "missing_or_stale_files": sorted(
                name for name in self.target_hashes
                if active_hashes.get(name) != self.target_hashes[name]
            ),
        }

        if latest is not None and latest["status"] == "ok" \
                and latest.get("effective_hashes") == self.target_hashes:
            return {**common, "verdict": "confirmed", "gen": latest["gen"]}

        # 未确认：报告失败回执与进程保留下来的旧设置
        failure = None
        if latest is not None and latest["status"] == "error":
            failure = {"gen": latest["gen"], "error": latest["error"],
                       "partial_files": sorted(latest["files"])}
        retained_diff = (
            model.diff_views(effective, self.expected_view) if effective is not None else None
        )
        return {
            **common,
            "verdict": "stuck_on_old_config",
            "failure": failure,
            "retained_effective": effective,
            "retained_diff": retained_diff,
            "fenced_out_attempts": len(state["attempts"]) - len(attempts_after_fence),
        }


def naive_receipt_check(base: str, fence_ts: float) -> dict:
    """反面教材：不设栅栏、只拿“最新一张回执且是 200/ok”就宣布成功。

    快速连续两次部署时，部署 B 可能拿到部署 A 的成功回执，
    本函数用于暴露这种误报路径。
    """
    state = http_get(base, "/state")
    attempts = state["attempts"]
    if not attempts:
        return {"verdict": "no_receipt"}
    latest = attempts[-1]
    return {
        "verdict": "confirmed" if latest["status"] == "ok" else "failed",
        "gen": latest["gen"],
        "receipt_ts": latest["ts"],
        "stale": latest["ts"] < fence_ts,  # True 即拿上一次加载回执宣告本次成功
        "active_hashes": state["active_hashes"],
    }
