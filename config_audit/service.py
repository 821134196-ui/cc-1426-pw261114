"""被测服务进程（真实进程）。

行为模型，对应现实中“主配置 + 引用文件”的热加载服务：
- 监听配置目录（inotify/轮询），变更后去抖再整套装载；
- 每次装载生成单调递增的代次 gen，留下完整回执（读了哪些文件、
  各自的哈希、成功/失败）；
- 任何一步失败（文件缺失、JSON 非法、引用文件缺失）都不替换生效态，
  旧设置继续对外服务，且失败回执永久保留到下次成功为止；
- 支持按块慢读，制造“读到一半文件被改写”的时间窗；
- 仅用标准库。
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from config_audit import model
from config_audit.watch import make_watcher, PollWatcher

MAX_ATTEMPTS = 60


class ServiceState:
    def __init__(self, config_dir: str, chunk_size: int, chunk_delay: float, use_inotify: bool):
        self.config_dir = config_dir
        self.chunk_size = chunk_size
        self.chunk_delay = chunk_delay
        self.use_inotify = use_inotify
        self.lock = threading.RLock()
        self.gen = 0
        self.effective: dict | None = None          # 当前生效视图；从未成功时为 None
        self.active_hashes: dict[str, str] = {}      # 生效视图对应的文件组合哈希
        self.attempts: list[dict] = []               # 分代次加载回执（环形截断）
        self.last_failure: dict | None = None        # 最近一次失败（成功后清空）
        self.started_at = time.time()

    def reload_all(self, trigger: str) -> dict:
        """整套装载：读主文件 → 按引用清单逐个读引用文件 → 合并生效。

        任一步抛错即判定本代次失败，生效态保持不变。
        """
        with self.lock:
            gen = self.gen + 1
            attempt = {
                "gen": gen,
                "trigger": trigger,
                "ts": time.time(),
                "status": "ok",
                "error": None,
                "files": {},
                "effective_hashes": None,
            }
            main_path = os.path.join(self.config_dir, model.MAIN_FILE)
            try:
                main_bytes, main_info = model.slow_read(
                    main_path, self.chunk_size, self.chunk_delay
                )
                attempt["files"][model.MAIN_FILE] = main_info
                main_doc = json.loads(main_bytes.decode("utf-8"))

                refs = main_doc.get("references", [])
                if not isinstance(refs, list):
                    raise ValueError("main.json 的 references 必须是数组")
                ref_docs = {}
                for name in refs:
                    if not isinstance(name, str) or not name.endswith(".json"):
                        raise ValueError(f"非法引用名: {name!r}")
                    raw, info = model.slow_read(
                        os.path.join(self.config_dir, name),
                        self.chunk_size,
                        self.chunk_delay,
                    )
                    attempt["files"][name] = info
                    ref_docs[name] = json.loads(raw.decode("utf-8"))

                view = model.merge_configs(main_doc, ref_docs)
                hashes = {name: info["sha256"] for name, info in attempt["files"].items()}
            except Exception as exc:  # 装载失败：保留旧设置，记录失败回执
                attempt["status"] = "error"
                attempt["error"] = f"{type(exc).__name__}: {exc}"
                self.gen = gen
                self.last_failure = attempt
                self._append(attempt)
                return dict(attempt)

            # 全部成功才提交生效态
            self.gen = gen
            self.effective = view
            self.active_hashes = hashes
            attempt["effective_hashes"] = dict(hashes)
            self.last_failure = None
            self._append(attempt)
            return dict(attempt)

    def _append(self, attempt: dict) -> None:
        self.attempts.append(attempt)
        if len(self.attempts) > MAX_ATTEMPTS:
            del self.attempts[:-MAX_ATTEMPTS]

    def snapshot(self) -> dict:
        with self.lock:
            return {
                "pid": os.getpid(),
                "gen": self.gen,
                "effective": self.effective,
                "active_hashes": dict(self.active_hashes),
                "last_failure": None if self.last_failure is None else dict(self.last_failure),
                "attempts": [dict(a) for a in self.attempts],
                "uptime": time.time() - self.started_at,
            }


def run_watch_loop(state: ServiceState, stop: threading.Event) -> None:
    """监听线程：事件读取与装载解耦。

    独立的排空线程持续读 inotify fd 放入队列，本线程只做去抖和装载。
    否则装载期间（尤其慢读）不读 fd，内核会合并同 inode 事件，
    连续两次替换的第二次通知可能被吞掉，导致服务停在混合代次。
    """
    watcher = make_watcher(state.config_dir) if state.use_inotify else PollWatcher(state.config_dir)
    # 安静窗口去抖，采用最朴素可靠的“轮询单调计数”，不依赖条件变量的边沿唤醒，
    # 从根上消除 set/clear、notify/wait 之间的漏唤醒竞态。
    # drain 线程只递增计数与最后事件时间；主循环每 20ms 轮询一次。
    quiet = 0.2
    box = {"event_count": 0, "last_event_ts": 0.0}
    block = threading.Lock()
    processed = 0

    def drain():
        while not stop.is_set():
            try:
                names = watcher.read_events()
            except OSError:
                names = []
            if names:
                if os.environ.get("CONFIG_AUDIT_DEBUG"):
                    print(f"[service pid={os.getpid()}] inotify 事件 {names}", flush=True)
                with block:
                    box["event_count"] += 1
                    box["last_event_ts"] = time.time()
            stop.wait(0.02)

    drainer = threading.Thread(target=drain, daemon=True)
    drainer.start()

    while not stop.is_set():
        with block:
            count = box["event_count"]
            last = box["last_event_ts"]
        if count == processed:
            stop.wait(0.02)  # 没有未处理事件
            continue
        if time.time() - last < quiet:
            stop.wait(0.02)  # 安静窗口未满；期间新事件会刷新 last，自动重新计时
            continue
        # 窗口满且无新事件：锁外装载，水位推进到当前计数
        processed = count
        rec = state.reload_all(trigger="watch")
        print(f"[service pid={os.getpid()}] 热加载 gen={rec['gen']} "
              f"status={rec['status']}"
              + (f" error={rec['error']}" if rec["error"] else ""), flush=True)
    watcher.close()


class Handler(BaseHTTPRequestHandler):
    server_version = "ConfigAuditService/1.0"

    def log_message(self, fmt, *args):  # 安静一点，关键日志自己打
        pass

    def _send(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # 高频轮询的客户端可能提前关闭连接；这不是服务故障，安静丢弃即可
            try:
                self.wfile.close()
            except OSError:
                pass

    def handle_one_request(self):
        # 吞掉客户端断开导致的连接级异常，避免堆栈污染服务日志
        try:
            return super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True
            return None

    def do_GET(self):
        state: ServiceState = self.server.state  # type: ignore[attr-defined]
        if self.path == "/state":
            self._send(200, state.snapshot())
        elif self.path == "/effective":
            snap = state.snapshot()
            self._send(200, {"gen": snap["gen"], "effective": snap["effective"],
                             "active_hashes": snap["active_hashes"]})
        elif self.path == "/health":
            self._send(200, {"ok": True})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        state: ServiceState = self.server.state  # type: ignore[attr-defined]
        if self.path == "/reload":
            record = state.reload_all(trigger="http")
            # 注意：HTTP 层始终 200，成败在回执 status 字段里——
            # 只看“有回执”不看内容的核对方式会被这里误导
            self._send(200, record)
        else:
            self._send(404, {"error": "not found"})


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="配置热加载被测服务")
    p.add_argument("--dir", required=True, help="配置目录")
    p.add_argument("--port", type=int, required=True, help="监听端口")
    p.add_argument("--chunk-size", type=int, default=64, help="慢读块大小（字节）")
    p.add_argument("--chunk-delay", type=float, default=0.0, help="每块读取后的延迟（秒）")
    p.add_argument("--no-inotify", action="store_true", help="强制使用轮询监听")
    p.add_argument("--no-watch", action="store_true",
                   help="不启动目录监听，只接受 SIGHUP/HTTP 触发（手动装载模式）")
    args = p.parse_args(argv)

    state = ServiceState(args.dir, args.chunk_size, args.chunk_delay, not args.no_inotify)

    # 首次装载：失败也继续启动，以 None 生效态等待后续修复
    first = state.reload_all(trigger="startup")
    print(f"[service pid={os.getpid()}] 首次装载 gen={first['gen']} status={first['status']}"
          + (f" error={first['error']}" if first["error"] else ""), flush=True)

    stop = threading.Event()
    if args.no_watch:
        print(f"[service pid={os.getpid()}] 手动装载模式：不监听目录，仅接受 SIGHUP/POST /reload",
              flush=True)
    else:
        watcher_thread = threading.Thread(
            target=run_watch_loop, args=(state, stop), daemon=True
        )
        watcher_thread.start()

    def on_hup(signum, frame):
        record = state.reload_all(trigger="sighup")
        print(f"[service pid={os.getpid()}] SIGHUP 装载 gen={record['gen']} "
              f"status={record['status']}", flush=True)

    signal.signal(signal.SIGHUP, on_hup)

    httpd = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    httpd.state = state  # type: ignore[attr-defined]
    print(f"[service pid={os.getpid()}] 监听 http://127.0.0.1:{args.port} 目录={args.dir} "
          f"慢读={args.chunk_size}B/块,{args.chunk_delay}s", flush=True)
    try:
        httpd.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
