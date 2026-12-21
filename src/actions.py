"""Scavenger v0.8.0 执行模块：进 Windows 回收站、安全移动（防重名）、操作日志与撤销。

安全铁律：
  * 绝不调用 os.remove / os.unlink / shutil.rmtree 永久删除任何文件。
  * 删除一律走 Windows 原生 SHFileOperationW（FO_DELETE + FOF_ALLOWUNDO）进回收站。
  * 重复文件夹每组至少强制保留 1 份，前端弹窗 + 后端执行双重校验。
  * 移动遇到重名自动重命名（文件名 (1).ext），绝不覆盖已有文件。
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
from ctypes import wintypes
from datetime import datetime
from pathlib import Path
from typing import Callable

VERSION = "0.8.0"

# Windows SHFileOperationW 常量
FO_DELETE = 3
FOF_SILENT = 0x0004
FOF_NOCONFIRMATION = 0x0010
FOF_ALLOWUNDO = 0x0040
FOF_NOERRORUI = 0x0400
FOF_WANTNUKEWARNING = 0x4000

# 无论如何都拒绝删除的系统关键文件名（最后一道硬护栏）
HARD_PROTECTED_FILES = {
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "boottel.dat",
    "dumpstack.log",
    "dumpstack.log.tmp",
    "bootmgr",
    "bootnxt",
}

# 同一路径命中多类时的优先级：高危永远优先，避免乱码文件/不确定程序被自动勾选成临时/空文件。
CATEGORY_PRIORITY = {
    "garbled_files": 0,
    "duplicate_folders": 1,
    "uncertain_exe": 2,
    "installer_leftovers": 3,
    "temp_files": 4,
    "empty_items": 5,
    "organize": 6,
}

DEFAULT_SELECTED_CATEGORIES = {"temp_files", "empty_items", "organize"}
HIGH_RISK_CATEGORIES = {"garbled_files", "duplicate_folders", "uncertain_exe"}


class _SHFILEOPSTRUCTW(ctypes.Structure):
    # Win32 (32-bit) 使用 1 字节对齐；Win64 (64-bit) 使用默认 8 字节对齐。
    if ctypes.sizeof(ctypes.c_void_p) == 4:
        _pack_ = 1
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("wFunc", wintypes.UINT),
        ("pFrom", wintypes.LPCWSTR),
        ("pTo", wintypes.LPCWSTR),
        ("fFlags", wintypes.WORD),
        ("fAnyOperationsAborted", wintypes.BOOL),
        ("hNameMappings", wintypes.LPVOID),
        ("lpszProgressTitle", wintypes.LPCWSTR),
    ]


def norm_path(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def is_hard_protected(path: Path) -> bool:
    """最后一道硬护栏：盘符根目录、Windows 目录、用户主目录、关键系统文件一律拒绝。"""
    try:
        resolved = path.resolve()
    except OSError:
        return True
    if len(resolved.parts) <= 1:
        return True
    if resolved == Path.home().resolve():
        return True
    if os.name == "nt" and resolved == Path("C:/Windows").resolve():
        return True
    if resolved.name.lower() in HARD_PROTECTED_FILES:
        return True
    return False


def send_to_recycle_bin(path: Path) -> tuple[bool, str]:
    """用 Windows 原生 SHFileOperationW 把文件或文件夹移入回收站（可还原）。"""
    if os.name != "nt":
        return False, "当前仅支持 Windows 原生回收站 API"
    if not path.exists():
        return False, "文件已不存在，跳过"
    if is_hard_protected(path):
        return False, f"命中安全硬护栏，拒绝删除：{path}"

    abs_path = str(path.resolve())
    # pFrom 必须双 NUL 结尾；create_unicode_buffer 会自动多补一个 NUL。
    buf = ctypes.create_unicode_buffer(abs_path + "\0")
    op = _SHFILEOPSTRUCTW()
    op.hwnd = None
    op.wFunc = FO_DELETE
    op.pFrom = ctypes.cast(buf, wintypes.LPCWSTR)
    op.pTo = None
    op.fFlags = (
        FOF_ALLOWUNDO
        | FOF_NOCONFIRMATION
        | FOF_SILENT
        | FOF_NOERRORUI
        | FOF_WANTNUKEWARNING
    )
    op.fAnyOperationsAborted = False
    op.hNameMappings = None
    op.lpszProgressTitle = None

    shell32 = ctypes.windll.shell32
    shell32.SHFileOperationW.argtypes = [ctypes.POINTER(_SHFILEOPSTRUCTW)]
    shell32.SHFileOperationW.restype = ctypes.c_int

    res = shell32.SHFileOperationW(ctypes.byref(op))
    if res != 0:
        return False, f"移入回收站失败（Windows 错误码 0x{res:X}，可能被占用或权限不足）"
    if op.fAnyOperationsAborted:
        return False, "操作被取消或中止"
    return True, "已移入回收站"


def unique_dest(dest: Path) -> Path:
    """目标路径若已存在，自动改成 '文件名 (1).ext'，绝不覆盖已有文件。"""
    if not dest.exists():
        return dest
    stem = dest.stem
    suffix = dest.suffix
    parent = dest.parent
    idx = 1
    while True:
        candidate = parent / f"{stem} ({idx}){suffix}"
        if not candidate.exists():
            return candidate
        idx += 1


def safe_move(src: Path, dest: Path) -> tuple[bool, str, str]:
    """把文件安全移动到目标路径（不覆盖），返回 (是否成功, 实际目标路径, 说明)。"""
    if not src.exists():
        return False, "", "源文件已不存在，跳过"
    if is_hard_protected(src):
        return False, "", f"命中安全硬护栏，拒绝移动：{src}"
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        final_dest = unique_dest(dest)
        shutil.move(str(src), str(final_dest))
        return True, str(final_dest), "已移动"
    except OSError as exc:
        return False, "", f"移动失败（可能被占用或权限不足）：{exc}"


def build_plan(scan_result: dict) -> tuple[list[dict], dict[str, list[str]]]:
    """把 scan() 结果整理成去重后的操作计划清单，以及重复文件夹分组表。"""
    by_path: dict[str, dict] = {}
    dup_groups: dict[str, list[str]] = {}

    for f in scan_result.get("findings", []):
        cat = f["category"]
        if cat == "root_missing":
            continue
        np = norm_path(f["path"])
        if cat == "duplicate_folders" and f.get("group_id"):
            gid = f["group_id"]
            grp = dup_groups.setdefault(gid, [])
            if np not in grp:
                grp.append(np)

        item = dict(f)
        item["norm_path"] = np
        item["action"] = "move" if cat == "organize" else "recycle"
        item["default_selected"] = cat in DEFAULT_SELECTED_CATEGORIES
        item["high_risk"] = cat in HIGH_RISK_CATEGORIES

        prev = by_path.get(np)
        if prev is None or CATEGORY_PRIORITY.get(cat, 99) < CATEGORY_PRIORITY.get(prev["category"], 99):
            by_path[np] = item

    plan = list(by_path.values())
    return plan, dup_groups


def validate_duplicate_selection(
    selected_items: list[dict], dup_groups: dict[str, list[str]]
) -> list[str]:
    """检查重复文件夹勾选情况：每组至少必须保留 1 份，返回所有违规提示。"""
    selected_by_group: dict[str, set[str]] = {}
    for item in selected_items:
        if item.get("category") == "duplicate_folders" and item.get("group_id"):
            gid = item["group_id"]
            selected_by_group.setdefault(gid, set()).add(
                item.get("norm_path") or norm_path(item["path"])
            )

    errors: list[str] = []
    for gid, chosen in selected_by_group.items():
        all_members = dup_groups.get(gid, [])
        if all_members and len(chosen) >= len(all_members):
            sample_name = Path(all_members[0]).name
            errors.append(
                f"重复组 {gid}（{sample_name}，共 {len(all_members)} 份）不能全部删除，请至少取消勾选 1 份保留。"
            )
    return errors


def _has_selected_ancestor(np: str, recycled_dirs: set[str]) -> bool:
    p = Path(np)
    return any(norm_path(anc) in recycled_dirs for anc in p.parents)


def execute_plan(
    selected_items: list[dict],
    dup_groups: dict[str, list[str]],
    roots: list[str],
    log_dir: Path,
    dry_run: bool = False,
    recycle_fn: Callable[[Path], tuple[bool, str]] | None = None,
) -> dict:
    """执行已确认的计划。dry_run=True 时不改动任何文件、不写日志文件。"""
    violations = validate_duplicate_selection(selected_items, dup_groups)
    if violations:
        raise ValueError("\n".join(violations))

    trash = recycle_fn or send_to_recycle_bin
    operations: list[dict] = []
    recycled_dirs: set[str] = set()
    summary = {"deleted": 0, "moved": 0, "skipped": 0, "failed": 0, "dry_run": 0}

    # 先处理重复文件夹/目录，再处理其他项，避免已进回收站的目录子项重复报错。
    ordered = sorted(
        selected_items,
        key=lambda x: (0 if x.get("category") == "duplicate_folders" else 1, len(x["path"])),
    )

    for item in ordered:
        src = Path(item["path"])
        np = item.get("norm_path") or norm_path(src)
        action = item["action"]
        cat = item["category"]
        size = item.get("size", 0)
        dest_str = item.get("dest_path", "")

        if _has_selected_ancestor(np, recycled_dirs):
            summary["skipped"] += 1
            operations.append({
                "action": action, "category": cat, "src": str(src), "dest": dest_str,
                "size": size, "status": "skipped", "message": "父文件夹已移入回收站，跳过",
            })
            continue

        if dry_run:
            summary["dry_run"] += 1
            operations.append({
                "action": action, "category": cat, "src": str(src), "dest": dest_str,
                "size": size, "status": "dry_run",
                "message": "演练模式：将移入回收站" if action == "recycle" else f"演练模式：将移到 {dest_str}",
            })
            continue

        if action == "none" or item.get("light") == "red":
            summary["skipped"] += 1
            operations.append({
                "action": "none", "category": cat, "src": str(src), "dest": "",
                "size": size, "status": "skipped",
                "message": "红灯保护项，禁止自动删除，请按正规步骤卸载",
            })
            continue

        if action == "recycle":
            was_dir = src.is_dir()
            ok, msg = trash(src)
            if ok:
                summary["deleted"] += 1
                if was_dir:
                    recycled_dirs.add(np)
                status = "ok"
            elif "不存在" in msg or "跳过" in msg:
                summary["skipped"] += 1
                status = "skipped"
            else:
                summary["failed"] += 1
                status = "failed"
            operations.append({
                "action": "recycle", "category": cat, "src": str(src), "dest": "回收站",
                "size": size, "status": status, "message": msg,
            })
        elif action == "move":
            if not dest_str:
                summary["failed"] += 1
                operations.append({
                    "action": "move", "category": cat, "src": str(src), "dest": "",
                    "size": size, "status": "failed", "message": "缺少目标路径",
                })
                continue
            ok, final_dest, msg = safe_move(src, Path(dest_str))
            if ok:
                summary["moved"] += 1
                status = "ok"
            elif "不存在" in msg or "跳过" in msg:
                summary["skipped"] += 1
                status = "skipped"
            else:
                summary["failed"] += 1
                status = "failed"
            operations.append({
                "action": "move", "category": cat, "src": str(src), "dest": final_dest or dest_str,
                "size": size, "status": status, "message": msg,
            })

    report = {
        "version": VERSION,
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "roots": roots,
        "dry_run": dry_run,
        "summary": summary,
        "operations": operations,
    }

    if not dry_run and operations:
        log_dir.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().strftime("%Y-%m-%d_%H%M%S")
        log_path = unique_dest(log_dir / f"run_{ts}.json")
        log_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        report["log_path"] = str(log_path)

    return report


def _try_remove_empty_organize_dirs(moved_dest: Path) -> None:
    """只清理因撤销而变空的 待整理_YYYY-MM-DD 子目录与目录本身（Path.rmdir 绝不删非空目录）。"""
    parent = moved_dest.parent
    grandparent = parent.parent
    for d in (parent, grandparent):
        if d.name.startswith("待整理_") or d.parent.name.startswith("待整理_"):
            try:
                d.rmdir()
            except OSError:
                break


def undo_log(log_path: Path, dry_run: bool = False) -> dict:
    """根据执行日志，把“整理移动”的文件一键移回原位；回收站项提示到系统回收站还原。"""
    data = json.loads(log_path.read_text(encoding="utf-8"))
    ops = data.get("operations", [])
    restored = 0
    skipped = 0
    failed = 0
    recycled_count = sum(1 for o in ops if o.get("action") == "recycle" and o.get("status") == "ok")
    details: list[dict] = []

    for op in reversed(ops):
        if op.get("action") != "move" or op.get("status") != "ok":
            continue
        src = Path(op["src"])
        dest = Path(op["dest"])
        if not dest.exists():
            skipped += 1
            details.append({"from": str(dest), "to": str(src), "status": "skipped", "message": "整理后的文件已不存在"})
            continue
        if src.exists():
            skipped += 1
            details.append({"from": str(dest), "to": str(src), "status": "skipped", "message": "原位置已有同名文件，为防覆盖跳过"})
            continue
        if dry_run:
            restored += 1
            details.append({"from": str(dest), "to": str(src), "status": "dry_run", "message": "演练模式：将移回原位"})
            continue
        try:
            src.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(str(dest), str(src))
            _try_remove_empty_organize_dirs(dest)
            restored += 1
            details.append({"from": str(dest), "to": str(src), "status": "ok", "message": "已还原"})
        except OSError as exc:
            failed += 1
            details.append({"from": str(dest), "to": str(src), "status": "failed", "message": str(exc)})

    return {
        "log_path": str(log_path),
        "dry_run": dry_run,
        "restored": restored,
        "skipped": skipped,
        "failed": failed,
        "recycled_in_log": recycled_count,
        "details": details,
    }
