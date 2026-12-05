"""配置文件数据模型与磁盘操作。

服务进程与核对工具共用同一套合并/指纹/差异逻辑，保证“期望视图”和
“实际生效视图”口径一致，差异只可能来自进程实际加载到的文件组合。
"""

from __future__ import annotations

import hashlib
import json
import os
import time

MAIN_FILE = "main.json"
REF_FILES = ("ref_a.json", "ref_b.json")


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def slow_read(path: str, chunk_size: int, chunk_delay: float):
    """按块读取文件，可在每块之间注入延迟。

    延迟让“读到一半时文件被改写”的时间窗足够大，便于稳定复现撕裂读。
    返回 (data, stat_info)，stat 取打开文件描述符上的 fstat，
    即使读取过程中路径被 rename/截断，描述的仍是实际读到的那个 inode。
    """
    parts: list[bytes] = []
    with open(path, "rb") as f:
        st = os.fstat(f.fileno())
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            parts.append(chunk)
            if chunk_delay:
                time.sleep(chunk_delay)
    data = b"".join(parts)
    info = {
        "path": path,
        "sha256": sha256_of(data),
        "size": len(data),
        "mtime_ns": st.st_mtime_ns,
        "inode": st.st_ino,
    }
    return data, info


def merge_configs(main_doc: dict, ref_docs: dict) -> dict:
    """主文件 + 引用文件合并为生效视图。

    引用文件按文件名排序后合并，后者覆盖同名键——因此“新主文件 + 旧引用”
    会产出一份合法但语义错误的混合配置，这正是要抓的差异类型。
    """
    effective = {
        "version": main_doc.get("version"),
        "features": dict(main_doc.get("features", {})),
        "limits": dict(main_doc.get("limits", {})),
        "sources": list(main_doc.get("sources", [])),
        "origin": {},
    }
    for name in sorted(ref_docs):
        doc = ref_docs[name]
        effective["features"].update(doc.get("features", {}))
        effective["limits"].update(doc.get("limits", {}))
        effective["sources"].extend(doc.get("sources", []))
        effective["origin"][name] = {"version": doc.get("version")}
    return effective


def expected_view_from_bytes(suite: dict[str, bytes]):
    """对内存中的一套文件（文件名 -> 内容）计算哈希集与期望生效视图。"""
    main_doc = json.loads(suite[MAIN_FILE].decode("utf-8"))
    hashes = {name: sha256_of(data) for name, data in suite.items()}
    ref_docs = {
        name: json.loads(suite[name].decode("utf-8"))
        for name in main_doc.get("references", [])
    }
    return hashes, merge_configs(main_doc, ref_docs), {"main": main_doc, "refs": ref_docs}


def expected_view(config_dir: str):
    """读取磁盘上的目标全套配置，返回 (文件哈希集, 期望生效视图, 原始文档)。

    核对工具以这里算出的哈希集作为“整套配置”的唯一标准。
    """
    main_path = os.path.join(config_dir, MAIN_FILE)
    with open(main_path, "rb") as f:
        main_bytes = f.read()
    main_doc = json.loads(main_bytes.decode("utf-8"))
    hashes = {MAIN_FILE: sha256_of(main_bytes)}
    ref_docs = {}
    for name in main_doc.get("references", []):
        with open(os.path.join(config_dir, name), "rb") as f:
            raw = f.read()
        hashes[name] = sha256_of(raw)
        ref_docs[name] = json.loads(raw.decode("utf-8"))
    return hashes, merge_configs(main_doc, ref_docs), {"main": main_doc, "refs": ref_docs}


def flatten(view: dict, prefix: str = "") -> dict:
    out: dict = {}
    for key, value in view.items():
        full = f"{prefix}.{key}" if prefix else key
        if isinstance(value, dict):
            out.update(flatten(value, full))
        else:
            out[full] = value
    return out


def diff_views(actual: dict, expected: dict) -> list[dict]:
    """逐键对比两份生效视图，返回可见差异列表。"""
    a = flatten(actual)
    e = flatten(expected)
    rows = []
    for key in sorted(set(a) | set(e)):
        av, ev = a.get(key, "<缺失>"), e.get(key, "<缺失>")
        if av != ev:
            rows.append({"key": key, "actual": av, "expected": ev})
    return rows


def make_suite(version: str, index: int, pad: int = 0, broken: str | None = None) -> dict[str, bytes]:
    """生成一套相互引用的配置文件（文件名 -> 内容）。

    每个版本都有可辨识的特征键值，差异对比时能清楚看到来源文件。
    pad 用于把引用文件撑大，制造可被慢读覆盖的时间窗。
    """
    main = {
        "version": version,
        "references": list(REF_FILES),
        "features": {"main_flag": version},
        "limits": {"main_qps": 1000 * index},
        "sources": [f"main-{version}"],
    }
    ref_a = {
        "version": version,
        "features": {"alpha_mode": version},
        "limits": {"alpha_budget": 100 * index},
        "sources": [f"alpha-{version}"],
    }
    ref_b = {
        "version": version,
        "features": {"beta_mode": version},
        "limits": {"beta_budget": 50 * index},
        "sources": [f"beta-{version}"],
    }
    if pad:
        ref_a["_pad"] = "x" * pad
    files = {
        MAIN_FILE: _dumps(main),
        "ref_a.json": _dumps(ref_a),
        "ref_b.json": _dumps(ref_b),
    }
    if broken:
        if broken not in files:
            raise ValueError(f"未知文件: {broken}")
        # 截断内容 → 非法 JSON，用于确定性加载失败
        files[broken] = files[broken][: max(8, len(files[broken]) // 2)]
    return files


def _dumps(obj: dict) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode("utf-8")


def atomic_write(config_dir: str, name: str, data: bytes) -> None:
    """同目录临时文件 + rename，原子替换（读者只会看到旧版或新版完整文件）。"""
    tmp = os.path.join(config_dir, f".{name}.tmp.{os.getpid()}")
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, os.path.join(config_dir, name))


def nonatomic_write(config_dir: str, name: str, data: bytes, hold: float) -> None:
    """非原子写：先截断写前半段，保持 hold 秒再写后半段。

    保持期间任何读者都能观察到半截文件（撕裂读），用于复现真实世界里
    “直接重写而不是 rename 替换”的部署事故。
    """
    path = os.path.join(config_dir, name)
    half = len(data) // 2
    with open(path, "wb") as f:
        f.write(data[:half])
        f.flush()
        time.sleep(hold)
        f.write(data[half:])
        f.flush()
        os.fsync(f.fileno())
