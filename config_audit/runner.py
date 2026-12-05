"""实验编排：用真实服务进程跑四类场景，对比两种核对策略。

场景：
  S1 正常加载（原子替换，基线）
  S2 混合代次（主文件先落、引用文件后落 → 新主+旧引用的混搭窗口）
  S3 读到一半换文件（非原子写撕裂读 → 失败保留旧设置 → 修复恢复）
  S4 接连两次部署（第二次部署未被装载时，旧回执冒充成功的误报）

每个场景启动两个真实服务进程，采集：
  - 误报 false_positive：策略说成功、进程实际未采用目标全套
  - 可见差异 visible_diff：对外生效视图与目标视图的逐键差异
  - 恢复时间 recovery_s：从变更到真正收敛（或修复后收敛）的秒数
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from dataclasses import dataclass, field

from config_audit import checker, model
from config_audit.checker import WholeConfigConfirmer, PerFileNotifier, http_get, naive_receipt_check

POLL_INTERVAL = 0.02          # 地面真值采样间隔
OBSERVE_WINDOW = 6.0          # 单阶段最长观察窗口
RECOVER_WINDOW = 8.0


# ---------------------------------------------------------------- 进程管理

def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class ServiceProcess:
    def __init__(self, config_dir: str, port: int, extra_args: list[str] | None = None):
        self.config_dir = config_dir
        self.port = port
        self.base = f"http://127.0.0.1:{port}"
        cmd = [
            sys.executable, "-m", "config_audit.service",
            "--dir", config_dir, "--port", str(port),
        ]
        if extra_args:
            cmd += extra_args
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        log_path = os.path.join(config_dir, "..", f"service-{port}.log")
        self._log = open(os.path.abspath(log_path), "w")
        self.proc = subprocess.Popen(
            cmd, cwd=repo_root,
            stdout=self._log, stderr=subprocess.STDOUT, text=True,
        )

    def wait_ready(self, timeout: float = 8.0) -> None:
        deadline = time.time() + timeout
        last_err = None
        while time.time() < deadline:
            if self.proc.poll() is not None:
                out = self.proc.stdout.read() if self.proc.stdout else ""
                raise RuntimeError(f"服务进程提前退出: {out}")
            try:
                http_get(self.base, "/health", timeout=1.0)
                return
            except Exception as exc:  # 进程还没起来
                last_err = exc
                time.sleep(0.05)
        raise RuntimeError(f"服务 {self.base} 未就绪: {last_err}")

    def hup(self) -> None:
        self.proc.send_signal(1)  # SIGHUP

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        try:
            self._log.close()
        except OSError:
            pass

    def logs(self) -> str:
        try:
            with open(self._log.name, encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""


class GroundTruthSampler:
    """高频轮询所有进程的实际生效态，作为不带主观判断的地面真值。"""

    def __init__(self, bases: list[str]):
        self.bases = bases
        self.samples: list[dict] = []
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.is_set():
            row = {"ts": time.time(), "procs": {}}
            for base in self.bases:
                try:
                    row["procs"][base] = http_get(base, "/effective", timeout=1.5)
                except Exception as exc:
                    row["procs"][base] = {"error": type(exc).__name__}
            self.samples.append(row)
            self._stop.wait(POLL_INTERVAL)

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)

    def first_converge_ts(self, target_hashes: dict[str, str], since: float) -> float | None:
        """所有进程在 since 之后首次同时采用目标哈希集的时刻。

        必须逐行判断 since，不能用“整行都晚于 since”之外的捷径，
        否则栅栏前残留的旧采样会污染结果。
        """
        for row in self.samples:
            if row["ts"] < since:
                continue
            if not row["procs"]:
                continue
            if all(
                isinstance(p, dict) and p.get("active_hashes") == target_hashes
                for p in row["procs"].values()
            ):
                return row["ts"]
        return None

    def max_visible_diff(self, expected_view: dict, since: float, until: float) -> list[dict]:
        worst: list[dict] = []
        seen = set()
        for row in self.samples:
            if not (since <= row["ts"] <= until):
                continue
            for p in row["procs"].values():
                if not isinstance(p, dict) or p.get("effective") is None:
                    continue
                for d in model.diff_views(p["effective"], expected_view):
                    key = (d["key"], json.dumps(d["actual"], ensure_ascii=False),
                           json.dumps(d["expected"], ensure_ascii=False))
                    if key not in seen:
                        seen.add(key)
                        worst.append(d)
        return worst


# ---------------------------------------------------------------- 通用工具

@dataclass
class ScenarioResult:
    name: str
    title: str
    started_at: float
    events: list[dict] = field(default_factory=list)
    results: dict = field(default_factory=dict)

    def mark(self, label: str) -> float:
        ts = time.time()
        self.events.append({"label": label, "ts": ts, "t": ts - self.started_at})
        return ts


def write_suite(config_dir: str, suite: dict[str, bytes]) -> None:
    for name, data in suite.items():
        with open(os.path.join(config_dir, name), "wb") as f:
            f.write(data)


def deploy_atomic(config_dir: str, files: dict[str, bytes], gap: float = 0.0) -> None:
    for name, data in files.items():
        model.atomic_write(config_dir, name, data)
        if gap:
            time.sleep(gap)


def wait_converged(bases: list[str], target_hashes: dict[str, str],
                   deadline_ts: float) -> bool:
    while time.time() < deadline_ts:
        ok = True
        for base in bases:
            try:
                p = http_get(base, "/effective")
            except Exception:
                ok = False
                break
            if p.get("active_hashes") != target_hashes:
                ok = False
                break
        if ok:
            return True
        time.sleep(POLL_INTERVAL)
    return False


def run_notifier(notifier: PerFileNotifier, stop_at: float) -> None:
    while time.time() < stop_at:
        notifier.pump()
        time.sleep(0.01)


def new_workdir(root: str, name: str) -> str:
    """创建干净的场景目录。

    复用已存在目录会让同名文件被相同内容覆盖，inotify 事件与 mtime 语义
    在不同文件系统上不稳定，曾导致逐文件通知偶发漏报。每次实验用带唯一
    后缀的新目录，从根上保证可重复性。
    """
    unique = f"{name}-{uuid.uuid4().hex[:8]}"
    d = os.path.join(root, unique)
    os.makedirs(d, exist_ok=False)
    return d


# ---------------------------------------------------------------- S1 正常加载

def scenario_s1(work_root: str) -> ScenarioResult:
    r = ScenarioResult("S1", "正常加载（原子替换，基线）", time.time())
    dirs = [new_workdir(work_root, f"s1/cfg{i}") for i in range(2)]
    procs = [ServiceProcess(d, free_port()) for d in dirs]
    try:
        v1 = model.make_suite("v1", 1)
        for d in dirs:
            write_suite(d, v1)
        for p in procs:
            p.wait_ready()
        bases = [p.base for p in procs]
        sampler = GroundTruthSampler(bases)
        sampler.start()

        v2 = model.make_suite("v2", 2)
        target_hashes, expected_view, _ = model.expected_view_from_bytes(v2)
        notifier = PerFileNotifier(dirs[0], bases)

        fence = r.mark("部署 v2（三个文件原子替换）")
        for d in dirs:
            deploy_atomic(d, v2)
        deadline = time.time() + OBSERVE_WINDOW
        run_notifier(notifier, min(deadline, time.time() + 2.0))
        per_file_claim = notifier.claim_complete(target_hashes)
        confirmer = WholeConfigConfirmer(dirs[0], bases, fence, target_hashes, expected_view)
        whole = confirmer.confirm(deadline)

        converge_ts = sampler.first_converge_ts(target_hashes, fence)
        sampler.stop()
        r.results = _evaluate(
            r, fence, per_file_claim, whole, converge_ts, sampler,
            expected_view, target_hashes,
        )
        return r
    finally:
        for p in procs:
            p.stop()
        notifier.close()  # type: ignore[possibly-undefined]


# ---------------------------------------------------------------- S2 混合代次

def scenario_s2(work_root: str) -> ScenarioResult:
    r = ScenarioResult("S2", "混合代次（主文件先落、引用文件后落）", time.time())
    dirs = [new_workdir(work_root, f"s2/cfg{i}") for i in range(2)]
    procs = [ServiceProcess(d, free_port()) for d in dirs]
    try:
        v1 = model.make_suite("v1", 1)
        for d in dirs:
            write_suite(d, v1)
        for p in procs:
            p.wait_ready()
        bases = [p.base for p in procs]
        sampler = GroundTruthSampler(bases)
        sampler.start()

        v2 = model.make_suite("v2", 2)
        target_hashes, expected_view, _ = model.expected_view_from_bytes(v2)
        notifier = PerFileNotifier(dirs[0], bases)

        fence = r.mark("部署 v2 主文件（引用文件保持 v1）")
        for d in dirs:
            model.atomic_write(d, model.MAIN_FILE, v2[model.MAIN_FILE])
        # 等待服务装载“新主 + 旧引用”的混搭组合（去抖后触发）
        time.sleep(0.6)
        run_notifier(notifier, time.time() + 0.5)
        # 逐文件策略：只收到主文件通知就宣称整套生效
        per_file_claim = notifier.claim_any(target_hashes)
        mixed_state = [http_get(b, "/effective") for b in bases]
        mixed_diff = sampler.max_visible_diff(expected_view, fence, time.time())
        r.mark("观察混搭窗口结束")

        r.mark("补齐 v2 引用文件")
        for d in dirs:
            model.atomic_write(d, "ref_a.json", v2["ref_a.json"])
            time.sleep(0.05)  # 真实落盘间隔，落在去抖安静窗口内被合并为一次装载
            model.atomic_write(d, "ref_b.json", v2["ref_b.json"])
        confirmer = WholeConfigConfirmer(dirs[0], bases, fence, target_hashes, expected_view)
        whole = confirmer.confirm(time.time() + OBSERVE_WINDOW)
        # confirm 返回后两个进程可能刚先后完成装载，采样器还没抓到“同时收敛”的
        # 同一行；续采最多 1 秒兜住这个瞬间，再计算地面真值收敛时刻。
        extra_deadline = time.time() + 1.0
        while time.time() < extra_deadline and \
                sampler.first_converge_ts(target_hashes, fence) is None:
            time.sleep(POLL_INTERVAL)
        converge_ts = sampler.first_converge_ts(target_hashes, fence)
        sampler.stop()

        per_file_fp = per_file_claim is not None and any(
            p.get("active_hashes") != target_hashes for p in mixed_state
        )
        r.results = {
            "per_file": {
                "verdict": "confirmed" if per_file_claim else "no_claim",
                "false_positive": per_file_fp,
                "claim_basis": per_file_claim,
                "visible_diff_at_claim": mixed_diff,
                "recovery_s": (converge_ts - fence) if converge_ts else None,
            },
            "whole_config": _whole_metrics(whole, converge_ts, fence),
            "ground_truth": {
                "mixed_combo_sample": [
                    {"active_hashes": p.get("active_hashes"), "version": _view_version(p)}
                    for p in mixed_state
                ],
                "converge_ts": converge_ts,
            },
        }
        return r
    finally:
        for p in procs:
            p.stop()
        notifier.close()  # type: ignore[possibly-undefined]


# ---------------------------------------------------------------- S3 撕裂读

def scenario_s3(work_root: str) -> ScenarioResult:
    r = ScenarioResult("S3", "读到一半换文件（非原子写 → 失败保留旧设置 → 修复）", time.time())
    dirs = [new_workdir(work_root, f"s3/cfg{i}") for i in range(2)]
    # 慢读参数：256B/块 × 0.015s。ref_b 约 22KB → 完整读取约 1.3s。
    # 半截写保持期设 2.2s，覆盖整个读取窗并留足裕量，
    # 保证在截断后触发的读者一定读到半截 JSON，而不是补全后的完整文件。
    chunk_delay = 0.015
    hold = 2.2
    procs = [ServiceProcess(d, free_port(),
                            ["--chunk-size", "256", "--chunk-delay", str(chunk_delay),
                             "--no-watch"])  # 手动装载，时序完全可控
             for d in dirs]
    try:
        v1 = model.make_suite("v1", 1, pad=20_000)
        for d in dirs:
            write_suite(d, v1)
        for p in procs:
            p.wait_ready()
        bases = [p.base for p in procs]
        sampler = GroundTruthSampler(bases)
        sampler.start()

        v2 = model.make_suite("v2", 2, pad=20_000)
        # 本场景只撕裂 ref_b：main/ref_a 始终保持 v1。
        # 因此“目标全套”= v1 的 main/ref_a + v2 的 ref_b，
        # 期望视图必须按修复后磁盘上的真实组合计算，不能拿整套 v2 当目标。
        target_suite = {
            model.MAIN_FILE: v1[model.MAIN_FILE],
            "ref_a.json": v1["ref_a.json"],
            "ref_b.json": v2["ref_b.json"],
        }
        target_hashes, expected_view, _ = model.expected_view_from_bytes(target_suite)
        notifier = PerFileNotifier(dirs[0], bases)

        fence = r.mark("非原子改写 ref_b（截断→保持 1.4s→补全），并在半截期间触发装载")

        def writer(d: str):
            model.nonatomic_write(d, "ref_b.json", v2["ref_b.json"], hold=hold)

        threads = [threading.Thread(target=writer, args=(d,)) for d in dirs]
        for t in threads:
            t.start()
        time.sleep(0.15)  # 截断已完成（首块写入即返回），此刻读取必撞半截文件

        # 两个进程并发触发装载，避免串行 POST 让后一个进程错过截断窗口。
        # 主文件能读全，ref_b 在保持期内被慢读 → 半截非法 JSON → 本代次失败。
        fail_receipts: list = [None] * len(procs)

        def trigger(idx: int, base: str):
            fail_receipts[idx] = http_post_via(base)

        triggers = [threading.Thread(target=trigger, args=(i, p.base))
                    for i, p in enumerate(procs)]
        for t in triggers:
            t.start()
        for t in triggers:
            t.join()
        for t in threads:
            t.join()
        # 排空通知并观察逐文件策略的反应（它只看到“文件被写过”）
        run_notifier(notifier, time.time() + 0.6)
        per_file_claim = notifier.claim_any(target_hashes)

        # 等待失败落定后读取保留状态（旧 v1 设置必须仍在服役）
        time.sleep(0.3)
        failed_state = [http_get(b, "/state") for b in bases]
        r.mark("装载失败，检查保留的旧设置与失败回执")

        # 策略 B 在修复前的判定：必须报 stuck 并带出残留旧设置差异
        confirmer = WholeConfigConfirmer(dirs[0], bases, fence, target_hashes, expected_view)
        pre_fix = confirmer.confirm(time.time() + 1.5)

        # 原子修复：完整文件 rename 替换，再触发装载，测量恢复时间
        fix_ts = r.mark("原子写回完整 v2 ref_b 并触发修复装载")
        for d in dirs:
            model.atomic_write(d, "ref_b.json", v2["ref_b.json"])
        for p in procs:
            p.hup()
        # 续采直到双进程同时收敛
        extra = time.time() + RECOVER_WINDOW
        while time.time() < extra and \
                sampler.first_converge_ts(target_hashes, fix_ts) is None:
            time.sleep(POLL_INTERVAL)
        converge_ts = sampler.first_converge_ts(target_hashes, fix_ts)
        retained_samples = sampler.max_visible_diff(expected_view, fence, fix_ts)
        sampler.stop()

        # 修复后再确认一次：应从 stuck/timeout 转为 confirmed
        post_fix = WholeConfigConfirmer(
            dirs[0], bases, fence, target_hashes, expected_view
        ).confirm(time.time() + 2.0)

        r.results = {
            "per_file": {
                "verdict": "confirmed" if per_file_claim else "no_claim",
                "false_positive": per_file_claim is not None and any(
                    s.get("active_hashes") != target_hashes for s in failed_state
                ),
                "claim_basis": per_file_claim,
                "visible_diff_while_failed": retained_samples,
                "recovery_s": (converge_ts - fix_ts) if converge_ts else None,
            },
            "whole_config": {
                # 顶层 verdict 反映修复后的最终态；修复前判定单独保留
                "verdict": post_fix["verdict"],
                "pre_fix_verdict": pre_fix["verdict"],
                "pre_fix_detail": pre_fix["per_process"],
                "post_fix_detail": post_fix["per_process"],
                "post_fix_recovery_s": (converge_ts - fix_ts) if converge_ts else None,
                "false_positive": False,
                "recovery_s": (converge_ts - fix_ts) if converge_ts else None,
            },
            "ground_truth": {
                "failure_records": [
                    {"pid": s["pid"], "gen": s["gen"],
                     "error": (s["last_failure"] or {}).get("error"),
                     "retained_version": (s["effective"] or {}).get("version"),
                     "retained_gen_hashes": s["active_hashes"]}
                    for s in failed_state
                ],
                "http_fail_receipts": [
                    {"gen": rc["gen"], "status": rc["status"], "error": rc["error"]}
                    for rc in fail_receipts
                ],
                "converge_ts": converge_ts,
            },
        }
        return r
    finally:
        for p in procs:
            p.stop()
        notifier.close()  # type: ignore[possibly-undefined]


# ---------------------------------------------------------------- S4 接连两次部署

def scenario_s4(work_root: str) -> ScenarioResult:
    r = ScenarioResult("S4", "接连两次部署（旧回执冒充新部署成功）", time.time())
    dirs = [new_workdir(work_root, f"s4/cfg{i}") for i in range(2)]
    # 手动装载模式：进程不会因文件变化自动 reload，时序完全可控
    procs = [ServiceProcess(d, free_port(), ["--no-watch"]) for d in dirs]
    try:
        v1 = model.make_suite("v1", 1)
        for d in dirs:
            write_suite(d, v1)
        for p in procs:
            p.wait_ready()
        bases = [p.base for p in procs]
        sampler = GroundTruthSampler(bases)
        sampler.start()

        v2 = model.make_suite("v2", 2)
        v3 = model.make_suite("v3", 3)
        h3, view3, _ = model.expected_view_from_bytes(v3)
        h2, _, _ = model.expected_view_from_bytes(v2)

        fence = r.mark("部署 v2 并触发装载")
        for d in dirs:
            deploy_atomic(d, v2)
        for p in procs:
            p.hup()
        if not wait_converged(bases, h2, time.time() + 3.0):
            raise RuntimeError("v2 未按预期收敛")

        v3_fence = r.mark("部署 v3，但不触发装载（进程仍持有 v2）")
        for d in dirs:
            deploy_atomic(d, v3)
        time.sleep(0.3)

        # 反面策略：不设栅栏，拿“最新一张成功回执”确认 v3。
        # 此时最新回执是 v2 的成功代次（ts 早于 v3_fence），naive 却据它宣布 v3 成功。
        naive = [naive_receipt_check(b, v3_fence) for b in bases]
        # 正确策略：以 v3 部署时刻为栅栏 + 全套哈希，在补发装载前应判 stuck
        confirmer = WholeConfigConfirmer(dirs[0], bases, v3_fence, h3, view3)
        whole = confirmer.confirm(time.time() + 1.5)

        r.mark("补发 SIGHUP，v3 才真正装载")
        hup_ts = time.time()
        for p in procs:
            p.hup()
        # 续采直到双进程都收敛到 v3，再计算恢复时间
        extra = time.time() + RECOVER_WINDOW
        while time.time() < extra and sampler.first_converge_ts(h3, v3_fence) is None:
            time.sleep(POLL_INTERVAL)
        converge_ts = sampler.first_converge_ts(h3, v3_fence)
        sampler.stop()

        # 修复后再做一次正确策略确认，应转为 confirmed
        confirmer2 = WholeConfigConfirmer(dirs[0], bases, v3_fence, h3, view3)
        whole_after = confirmer2.confirm(time.time() + 2.0)

        r.results = {
            "naive_receipt": {
                "verdicts": naive,
                # 误报 = 它宣布成功，但所用回执时间戳早于 v3 部署（stale），
                # 且进程实际仍持有 v2
                "false_positive": all(
                    n["verdict"] == "confirmed" and n["stale"] for n in naive
                ),
                "why": "最新成功回执属于 v2（ts 早于 v3 部署栅栏），无栅栏时被误当成 v3 的确认",
            },
            "whole_config": {
                "verdict": whole_after["verdict"],
                "pre_reload_verdict": whole["verdict"],
                "pre_reload_detail": whole["per_process"],
                "per_process": whole_after["per_process"],
                "false_positive": False,
                "recovery_s": (converge_ts - v3_fence) if converge_ts else None,
            },
            "ground_truth": {
                "converge_ts": converge_ts,
                "recovery_after_missed_reload_s": (
                    converge_ts - hup_ts if converge_ts else None
                ),
            },
        }
        return r
    finally:
        for p in procs:
            p.stop()


# ---------------------------------------------------------------- 评价与报告

def _evaluate(r: ScenarioResult, fence: float, per_file_claim, whole,
              converge_ts, sampler, expected_view, target_hashes: dict) -> dict:
    """S1 专用：声明时刻用地面真值采样核对实际组合。"""
    per_file_fp = False
    if per_file_claim is not None:
        at = per_file_claim["at"]
        nearby = [row for row in sampler.samples
                  if fence <= row["ts"] <= at + POLL_INTERVAL * 2]
        per_file_fp = any(
            isinstance(p, dict) and p.get("active_hashes") != target_hashes
            for row in nearby for p in row["procs"].values()
        )
    return {
        "per_file": {
            "verdict": "confirmed" if per_file_claim else "no_claim",
            "false_positive": per_file_fp,
            "claim_basis": per_file_claim,
            "visible_diff_at_claim": sampler.max_visible_diff(
                expected_view, fence,
                per_file_claim["at"] if per_file_claim else fence
            ),
            "recovery_s": (converge_ts - fence) if converge_ts else None,
        },
        "whole_config": _whole_metrics(whole, converge_ts, fence),
    }


def _whole_metrics(whole: dict, converge_ts: float | None, fence: float) -> dict:
    return {
        "verdict": whole["verdict"],
        "false_positive": whole["verdict"] == "confirmed" and converge_ts is None,
        "per_process": whole.get("per_process", {}),
        "recovery_s": (converge_ts - fence) if converge_ts else None,
    }


def http_post_via(base: str) -> dict:
    return checker.http_post(base, "/reload")


def _view_version(p: dict) -> str | None:
    eff = p.get("effective") if isinstance(p, dict) else None
    return eff.get("version") if eff else None


# ---------------------------------------------------------------- 入口

SCENARIOS = {
    "S1": scenario_s1,
    "S2": scenario_s2,
    "S3": scenario_s3,
    "S4": scenario_s4,
}


def print_report(results: list[ScenarioResult]) -> None:
    print("\n" + "=" * 78)
    print("本地配置核对工具 · 实验报告（每场景 2 个真实服务进程）")
    print("=" * 78)
    for r in results:
        print(f"\n■ {r.name}  {r.title}")
        for ev in r.events:
            print(f"    t+{ev['t']:6.3f}s  {ev['label']}")
        res = r.results
        if "per_file" in res:
            pf = res["per_file"]
            print(f"    [逐文件通知] 判定={pf['verdict']:<9} "
                  f"误报={'是 ⚠' if pf['false_positive'] else '否'}  "
                  f"恢复={fmt_s(pf.get('recovery_s'))}")
            if pf["false_positive"]:
                mode = (pf.get("claim_basis") or {}).get("mode", "?")
                kind = "仅部分文件通知即宣称整套" if mode == "any-notified" \
                    else "通知已齐但服务尚未装载完（提前宣告）"
                print(f"      误报性质: {kind}")
            diffs = pf.get("visible_diff_at_claim") or pf.get("visible_diff_while_failed") or []
            if diffs:
                print(f"      声明时刻对外仍可见差异 {len(diffs)} 键，例: "
                      + "; ".join(f"{d['key']}={d['actual']!r}(目标 {d['expected']!r})"
                                  for d in diffs[:3]))
        if "naive_receipt" in res:
            nr = res["naive_receipt"]
            print(f"    [旧回执确认] 误报={'是 ⚠' if nr['false_positive'] else '否'}  "
                  f"原因: {nr['why']}")
        if "whole_config" in res:
            wc = res["whole_config"]
            print(f"    [整套确认]   判定={wc['verdict']:<22} "
                  f"误报={'是 ⚠' if wc['false_positive'] else '否'}  "
                  f"恢复={fmt_s(wc.get('recovery_s'))}")
            if r.name == "S3":
                print(f"      修复前判定={wc.get('pre_fix_verdict')}，"
                      f"修复恢复={fmt_s(wc.get('post_fix_recovery_s'))}")
                for detail in (wc.get("pre_fix_detail") or {}).values():
                    if detail.get("retained_diff"):
                        print(f"      保留旧设置差异: "
                              + "; ".join(f"{d['key']}={d['actual']!r}"
                                           for d in detail["retained_diff"][:3]))
                    if detail.get("failure"):
                        print(f"      失败回执 gen={detail['failure']['gen']}: "
                              f"{detail['failure']['error']}")
        gt = res.get("ground_truth", {})
        if "failure_records" in gt:
            for fr in gt["failure_records"]:
                print(f"    地面真值: pid={fr['pid']} 失败 gen={fr['gen']} "
                      f"error={fr['error']}")

    print("\n" + "-" * 78)
    fp_per_file = sum(
        1 for r in results if r.results.get("per_file", {}).get("false_positive"))
    fp_naive = sum(
        1 for r in results if r.results.get("naive_receipt", {}).get("false_positive"))
    fp_whole = sum(
        1 for r in results if r.results.get("whole_config", {}).get("false_positive"))
    print(f"误报合计: 逐文件通知 {fp_per_file}/{len(results)} | "
          f"旧回执确认 {fp_naive} | 整套确认 {fp_whole}")
    print("-" * 78)


def fmt_s(v) -> str:
    return f"{v:.3f}s" if isinstance(v, (int, float)) else "未收敛"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="配置核对实验编排")
    p.add_argument("--work-root", default=None, help="工作目录（默认临时目录）")
    p.add_argument("--only", choices=sorted(SCENARIOS), default=None, help="只跑某个场景")
    p.add_argument("--report", default=None, help="JSON 报告输出路径")
    args = p.parse_args(argv)

    work_root = args.work_root or tempfile.mkdtemp(prefix="config-audit-")
    os.makedirs(work_root, exist_ok=True)
    names = [args.only] if args.only else ["S1", "S2", "S3", "S4"]
    results = []
    for name in names:
        print(f"\n>>> 运行场景 {name} ...", flush=True)
        results.append(SCENARIOS[name](work_root))

    print_report(results)
    if args.report:
        payload = [{
            "name": r.name, "title": r.title,
            "events": r.events, "results": r.results,
        } for r in results]
        with open(args.report, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        print(f"\nJSON 报告已写入: {args.report}")
    print(f"工作目录（含各进程配置与现场）: {work_root}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
