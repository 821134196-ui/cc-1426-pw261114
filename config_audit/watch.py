"""文件变更监听：优先 inotify，不支持时退化为 mtime 轮询。

核对工具和服务进程都用它。inotify 用 ctypes 直接调用 libc，
不引入任何第三方依赖；容器/WSL 等受限环境自动回退。
"""

from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import struct
import time

# inotify 常量（见 inotify(7)）
IN_MODIFY = 0x00000002
IN_CLOSE_WRITE = 0x00000008
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_MOVED_FROM = 0x00000040
WATCH_MASK = IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_MOVED_FROM
_EVENT_HEADER = struct.Struct("iIII")  # wd, mask, cookie, len


class InotifyWatcher:
    """基于 inotify 的目录监听，只报告 *.json 文件。"""

    def __init__(self, directory: str):
        self.directory = directory
        libc_name = ctypes.util.find_library("c")
        self._libc = ctypes.CDLL(libc_name, use_errno=True)
        self._libc.inotify_init1.restype = ctypes.c_int
        self._libc.inotify_init1.argtypes = [ctypes.c_int]
        self._libc.inotify_add_watch.restype = ctypes.c_int
        self._libc.inotify_add_watch.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_uint32]
        self._libc.read.restype = ctypes.c_ssize_t
        self._libc.read.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
        fd = self._libc.inotify_init1(os.O_NONBLOCK)
        if fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 失败")
        self._fd = fd
        wd = self._libc.inotify_add_watch(fd, directory.encode(), WATCH_MASK)
        if wd < 0:
            e = ctypes.get_errno()
            os.close(fd)
            raise OSError(e, f"inotify_add_watch 失败: {directory}")

    def read_events(self) -> list[str]:
        """非阻塞读取当前已到达的事件，返回受影响文件名（去重）。"""
        buf = ctypes.create_string_buffer(8192)
        names: list[str] = []
        while True:
            n = self._libc.read(self._fd, buf, len(buf))
            if n < 0:
                e = ctypes.get_errno()
                if e in (errno.EAGAIN, errno.EWOULDBLOCK):
                    break
                raise OSError(e, "inotify read 失败")
            offset = 0
            while offset + _EVENT_HEADER.size <= n:
                wd, mask, cookie, name_len = _EVENT_HEADER.unpack_from(buf.raw, offset)
                offset += _EVENT_HEADER.size
                raw_name = buf.raw[offset : offset + name_len].rstrip(b"\x00")
                offset += name_len
                if raw_name:
                    name = raw_name.decode("utf-8", "replace")
                    if name.endswith(".json"):
                        names.append(name)
        return list(dict.fromkeys(names))

    def close(self) -> None:
        try:
            os.close(self._fd)
        except OSError:
            pass


class PollWatcher:
    """mtime/size 轮询兜底，接口与 InotifyWatcher 对齐。"""

    def __init__(self, directory: str, interval: float = 0.05):
        self.directory = directory
        self.interval = interval
        self._snap = self._scan()

    def _scan(self) -> dict[str, tuple[int, int]]:
        out = {}
        try:
            for name in os.listdir(self.directory):
                if name.endswith(".json"):
                    st = os.stat(os.path.join(self.directory, name))
                    out[name] = (st.st_mtime_ns, st.st_size)
        except FileNotFoundError:
            pass
        return out

    def read_events(self) -> list[str]:
        now = self._scan()
        changed = [name for name, sig in now.items() if self._snap.get(name) != sig]
        self._snap = now
        return changed

    def close(self) -> None:
        pass


def make_watcher(directory: str):
    """优先 inotify；不可用时返回轮询实现。"""
    try:
        return InotifyWatcher(directory)
    except (OSError, AttributeError):
        return PollWatcher(directory)
