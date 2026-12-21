"""Scavenger（文件清道夫）— v0.8.0

支持四种子命令：
  * scan    ：只扫描，不删除、不移动，列出候选垃圾 + 整理建议。
  * clean   ：扫描后弹出确认清单窗口，确认后再把选中垃圾移入 Windows 回收站、
              把选中整理项移到 待整理_YYYY-MM-DD/<家>/，并写操作日志。
              加 --dry-run 可只演练不真动。
  * undo    ：按操作日志把“整理移动”的文件一键移回原位。
  * remnant ：按软件关键词定点扫描卸载残留（只读：目录/注册表/应用包/后台/DLL 占用）。

用法：
    python src/cleaner.py scan [--roots <桌面> <下载>] [--report report.json]
    python src/cleaner.py clean [--roots <桌面> <下载>] [--dry-run]
    python src/cleaner.py undo [logs/run_YYYY-MM-DD_HHMMSS.json] [--dry-run]
    python src/cleaner.py remnant <关键词> [--exact] [--report report.json] [--gui]

安全护栏：
  * 拒绝扫描系统盘根目录、C:\\Windows、用户主目录本身。
  * 白名单目录与系统关键文件（rules.json）一律跳过。
  * 删除一律进 Windows 回收站（SHFileOperationW），绝不永久删除。
  * 乱码与重复文件夹默认不勾选，每组重复文件夹强制至少保留 1 份，勾选高危项需二次确认。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import date, datetime
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from actions import VERSION, build_plan, execute_plan, norm_path, undo_log
from triage import (
    build_triage,
    format_triage_cli,
    infer_mystery_dir_owner,
    is_mystery_dir_name,
)

HERE = SRC_DIR.parent
RULES_PATH = HERE / "rules.json"
DEFAULT_LOG_DIR = HERE / "logs"


def load_rules(path: Path = RULES_PATH) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def default_roots() -> list[Path]:
    home = Path.home()
    return [home / "Desktop", home / "Downloads"]


# 拒绝扫描的危险根目录：系统盘根目录、Windows 目录、用户主目录本身。
FORBIDDEN_ROOTS = {
    Path("C:/"),
    Path("C:/Windows"),
    Path("/"),
    Path.home(),
}


def is_forbidden(root: Path) -> bool:
    try:
        resolved = root.resolve()
    except OSError:
        return True
    if resolved in FORBIDDEN_ROOTS:
        return True
    return resolved == Path("C:/Windows").resolve() if os.name == "nt" else False


def is_garbled(name: str, markers: list[str]) -> bool:
    """文件名含无法正常显示的字符（替换符、常见乱码串）。"""
    if "\ufffd" in name:
        return True
    return any(m and m in name for m in markers)


def has_companion_files(
    dirpath: Path,
    exe_name: str,
    inst_rule: dict,
    whitelist_dirs: set[str],
    whitelist_files: set[str],
) -> bool:
    """检查独立软件目录下是否存在配套文件（dll/配置/数据）或非空资源子目录。"""
    companion_exts = {e.lower() for e in inst_rule.get("companion_extensions", [])}
    companion_dirs = {d.lower() for d in inst_rule.get("companion_dir_names", [])}
    exe_lower = exe_name.lower()

    try:
        entries = list(dirpath.iterdir())
    except OSError:
        return False

    for entry in entries:
        ename_lower = entry.name.lower()
        if ename_lower == exe_lower:
            continue
        try:
            is_dir = entry.is_dir()
        except OSError:
            continue

        if is_dir:
            if ename_lower in whitelist_dirs:
                continue
            try:
                sub_entries = [
                    sub
                    for sub in entry.iterdir()
                    if sub.name.lower() not in whitelist_files
                    and sub.name.lower() not in whitelist_dirs
                ]
            except OSError:
                continue
            if not sub_entries:
                continue
            if ename_lower in companion_dirs:
                return True
            for sub in sub_entries:
                try:
                    if sub.is_file() and sub.suffix.lower() in companion_exts:
                        return True
                except OSError:
                    continue
        else:
            if ename_lower in whitelist_files:
                continue
            if entry.suffix.lower() in companion_exts:
                return True

    return False


def classify_exe(
    fp: Path,
    root: Path,
    inst_rule: dict,
    whitelist_dirs: set[str] | None = None,
    whitelist_files: set[str] | None = None,
) -> tuple[str, str]:
    """判定 .msi / .exe 的归属：installer / portable / uncertain / other。"""
    wl_dirs = whitelist_dirs if whitelist_dirs is not None else set()
    wl_files = whitelist_files if whitelist_files is not None else set()
    suffix = fp.suffix.lower()

    always_exts = {e.lower() for e in inst_rule.get("always_extensions", [])}
    if suffix in always_exts:
        return "installer", "安装包留在桌面/下载里，请确认软件已装好再删"

    keyword_exts = {
        e.lower()
        for e in inst_rule.get("keyword_extensions", inst_rule.get("extensions", []))
    }
    if suffix not in keyword_exts:
        return "other", ""

    name_lower = fp.name.lower()
    parent_lower = fp.parent.name.lower()
    download_dir_names = {
        d.lower() for d in inst_rule.get("download_dir_names", ["downloads", "下载"])
    }
    loose_dir_names = {
        d.lower() for d in inst_rule.get("loose_dir_names", ["desktop", "桌面"])
    }

    in_download_dir = parent_lower in download_dir_names
    in_independent_dir = (
        fp.parent != root
        and not in_download_dir
        and parent_lower not in loose_dir_names
    )

    uninstall_kws = [
        k.lower()
        for k in (
            list(inst_rule.get("uninstall_keywords", []))
            + list(inst_rule.get("exclude_keywords", []))
        )
        if k
    ]
    install_kws = [k.lower() for k in inst_rule.get("name_keywords", []) if k]

    hits_uninstall = any(k in name_lower or k in parent_lower for k in uninstall_kws)
    hits_install = bool(install_kws) and any(k in name_lower for k in install_kws)

    companion = False
    if in_independent_dir:
        companion = has_companion_files(fp.parent, fp.name, inst_rule, wl_dirs, wl_files)
        if not companion and parent_lower in {"uninstaller", "uninstall"}:
            grand = fp.parent.parent
            grand_lower = grand.name.lower()
            if (
                grand != root
                and grand_lower not in download_dir_names
                and grand_lower not in loose_dir_names
            ):
                try:
                    siblings = [
                        s
                        for s in grand.iterdir()
                        if s.name.lower() != parent_lower
                        and s.name.lower() not in wl_files
                        and s.name.lower() not in wl_dirs
                    ]
                    if siblings:
                        companion = True
                except OSError:
                    pass

    if hits_uninstall:
        if in_independent_dir and companion:
            return "portable", "独立软件目录内的卸载程序，受保护跳过"
        return "uncertain", "孤立卸载程序，无法确认所属软件是否仍在使用，请人工核对"

    if in_independent_dir and companion:
        if hits_install:
            return "uncertain", "文件名含安装词但同目录存在配套文件，信号冲突请人工核对"
        return "portable", "独立目录且有配套文件，判定为便携/绿色软件，跳过保护"

    if hits_install:
        return "installer", "安装包留在桌面/下载里，请确认软件已装好再删"

    return "uncertain", "无法确认是安装包还是绿色软件，只进高危待确认，绝不自动删除或移走"


def is_installer(fp: Path, inst_rule: dict, root: Path | None = None) -> bool:
    """兼容旧接口：仅当判定为安装包残留时返回 True。"""
    kind, _ = classify_exe(fp, root or fp.parent, inst_rule)
    return kind == "installer"


def home_for(suffix: str, homes: dict[str, list[str]]) -> str | None:
    suffix = suffix.lower()
    for home_name, exts in homes.items():
        if suffix in [e.lower() for e in exts]:
            return home_name
    return None


def scan(roots: list[Path], rules: dict) -> dict:
    cats = rules["categories"]
    homes = rules["homes"]
    org_rule = rules.get("organize", {})
    ignore_org_exts = {e.lower() for e in org_rule.get("ignore_extensions", [])}
    collect_root_files = org_rule.get("collect_root_files", True)
    whitelist_dirs = {d.lower() for d in rules["whitelist"]["dir_names"]}
    whitelist_files = {n.lower() for n in rules["whitelist"].get("file_names", [])}
    triage_cfg = rules.get("triage", {})
    project_markers = {m.lower() for m in triage_cfg.get("project_markers", [".git", "package.json", "pyproject.toml"])}
    mystery_min_bytes = int(triage_cfg.get("mystery_dir_min_bytes", 1048576))
    inst_rule = cats["installer_leftovers"]
    download_dir_names = {d.lower() for d in inst_rule.get("download_dir_names", ["downloads", "下载"])}
    loose_dir_names = {d.lower() for d in inst_rule.get("loose_dir_names", ["desktop", "桌面"])}
    ignore_empty_files = {
        n.lower() for n in cats.get("empty_items", {}).get("ignore_file_names", [])
    }
    temp_exts = {e.lower() for e in cats["temp_files"]["extensions"]}
    temp_prefixes = cats["temp_files"]["name_prefixes"]
    garbled_markers = cats["garbled_files"]["markers"]
    findings: list[dict] = []
    seen_folders: dict[str, list[Path]] = {}
    denied: list[dict] = []
    denied_seen: set[str] = set()
    portable_dirs_map: dict[str, dict] = {}
    project_dirs_norms: set[str] = set()
    dir_sizes_by_norm: dict[str, int] = {}
    mystery_dirs: list[dict] = []

    def _record_denied(path_str: str, err: OSError) -> None:
        np = norm_path(path_str)
        if np in denied_seen:
            return
        denied_seen.add(np)
        denied.append({
            "path": path_str,
            "error": str(err),
            "reason": "无权限或无法读取，可能遗漏该目录下内容",
        })

    def whitelisted_dir(p: Path) -> bool:
        return any(part.lower() in whitelist_dirs for part in p.parts)

    for root in roots:
        if not root.exists():
            findings.append({"path": str(root), "category": "root_missing",
                             "reason": "这个文件夹不存在，跳过", "size": 0})
            continue
        visited_dirs: list[Path] = []
        dir_direct_files: dict[Path, list[tuple[str, int]]] = {}
        dir_children: dict[Path, list[Path]] = {}

        def _on_walk_error(err: OSError, _root: Path = root) -> None:
            _record_denied(str(err.filename or _root), err)

        for dirpath, dirnames, filenames in os.walk(root, onerror=_on_walk_error):
            dirpath_p = Path(dirpath)
            # 在白名单过滤前识别项目目录（避免 .git 被过滤后漏判）
            if dirpath_p != root:
                raw_entry_names = {n.lower() for n in dirnames} | {n.lower() for n in filenames}
                if raw_entry_names & project_markers:
                    project_dirs_norms.add(norm_path(dirpath_p))
            # 白名单目录：不进去（Windows 下忽略大小写）。
            dirnames[:] = [d for d in dirnames if d.lower() not in whitelist_dirs]
            rel_dir = dirpath_p.relative_to(root) if dirpath_p != root else Path(".")
            if whitelisted_dir(rel_dir):
                dirnames[:] = []
                continue

            visited_dirs.append(dirpath_p)
            dir_children[dirpath_p] = [dirpath_p / d for d in dirnames]
            direct_files: list[tuple[str, int]] = []

            if dirpath_p != root and is_garbled(dirpath_p.name, garbled_markers):
                findings.append({"path": str(dirpath_p), "category": "garbled_files",
                                 "reason": "文件夹名乱码，只进待确认清单，宁可漏掉也不错删",
                                 "size": 0})

            # 空文件夹（叶子空目录；os.walk 自底向上不好判，这里只记叶子）。
            if not dirnames and not filenames and dirpath_p != root:
                findings.append({"path": str(dirpath_p), "category": "empty_items",
                                 "reason": "空文件夹", "size": 0})
            for name in filenames:
                if name.lower() in whitelist_files:
                    continue
                fp = dirpath_p / name
                try:
                    size = fp.stat().st_size
                except OSError as exc:
                    if isinstance(exc, PermissionError) or getattr(exc, "winerror", None) == 5:
                        _record_denied(str(fp), exc)
                    continue
                direct_files.append((name, size))
                suffix = fp.suffix.lower()
                rel = str(fp)
                is_junk = False

                if size == 0 and name.lower() not in ignore_empty_files:
                    findings.append({"path": rel, "category": "empty_items",
                                     "reason": "0 字节文件（可能是占位/标记文件）", "size": 0})
                    is_junk = True
                if suffix in temp_exts or any(name.startswith(p) for p in temp_prefixes):
                    findings.append({"path": rel, "category": "temp_files",
                                     "reason": f"疑似临时文件（{suffix or name}）", "size": size})
                    is_junk = True
                exe_kind, exe_reason = classify_exe(
                    fp, root, inst_rule, whitelist_dirs, whitelist_files
                )
                if exe_kind == "installer":
                    parent_lower = dirpath_p.name.lower()
                    in_indep_dir = (
                        dirpath_p != root
                        and parent_lower not in download_dir_names
                        and parent_lower not in loose_dir_names
                    )
                    companion_flag = in_indep_dir and has_companion_files(
                        dirpath_p, fp.name, inst_rule, whitelist_dirs, whitelist_files
                    )
                    findings.append({"path": rel, "category": "installer_leftovers",
                                     "reason": exe_reason,
                                     "size": size,
                                     "has_companion": companion_flag})
                    is_junk = True
                elif exe_kind == "uncertain":
                    findings.append({"path": rel, "category": "uncertain_exe",
                                     "reason": exe_reason,
                                     "size": size})
                    is_junk = True
                elif exe_kind == "portable":
                    # 便携/绿色软件及独立目录卸载器：既不进清理，也不进整理，直接跳过保护并记录红灯目录
                    is_junk = True
                    owner_dir = dirpath_p
                    if dirpath_p.name.lower() in {"uninstaller", "uninstall"} and dirpath_p.parent != root:
                        owner_dir = dirpath_p.parent
                    owner_np = norm_path(owner_dir)
                    rec = portable_dirs_map.setdefault(
                        owner_np,
                        {
                            "path": str(owner_dir),
                            "exes": [],
                            "reason": exe_reason,
                            "size": 0,
                        },
                    )
                    if fp.name not in rec["exes"]:
                        rec["exes"].append(fp.name)
                if is_garbled(name, garbled_markers):
                    findings.append({"path": rel, "category": "garbled_files",
                                     "reason": "文件名乱码，只进待确认清单，宁可漏掉也不错删",
                                     "size": size})
                    is_junk = True

                # 整理建议：已判为垃圾候选或忽略扩展名（如快捷方式）的不进整理清单；
                # 仅处理两类已知扩展名文件：1) 放错分类文件夹；2) 散落在扫描根目录顶层的已知类型文件。
                # 未知扩展名不进整理，避免被默认移走。
                if not is_junk and suffix not in ignore_org_exts:
                    home = home_for(suffix, homes)
                    if home is not None:
                        parent_hint = dirpath_p.name
                        misplaced = parent_hint in homes and parent_hint != home
                        loose_in_root = collect_root_files and dirpath_p == root
                        if misplaced or loose_in_root:
                            dest_rel = f"待整理_{date.today():%Y-%m-%d}/{home}/{name}"
                            dest_abs = root / f"待整理_{date.today():%Y-%m-%d}" / home / name
                            if misplaced:
                                reason = f"本该在“{home}”里，却放在“{parent_hint}”文件夹"
                            else:
                                reason = f"散落在 {root.name} 顶层，建议归到“{home}”"
                            findings.append({"path": rel, "category": "organize",
                                             "reason": reason, "size": size,
                                             "proposed_dest": dest_rel,
                                             "dest_path": str(dest_abs),
                                             "root": str(root)})

            dir_direct_files[dirpath_p] = direct_files

        # 单遍自底向上计算文件夹指纹与逻辑大小（O(N)，避免对深目录反复 rglob）。
        dir_fp: dict[Path, str] = {}
        dir_logical_bytes: dict[Path, int] = {}
        for d in reversed(visited_dirs):
            entries = [f"F:{fname}:{fsize}" for fname, fsize in sorted(dir_direct_files[d])]
            total_bytes = sum(fsize for _, fsize in dir_direct_files[d])
            for child in sorted(dir_children[d], key=lambda p: p.name):
                cfp = dir_fp.get(child, "")
                if cfp:
                    entries.append(f"D:{child.name}:{cfp}")
                total_bytes += dir_logical_bytes.get(child, 0)
            dir_logical_bytes[d] = total_bytes
            dir_sizes_by_norm[norm_path(d)] = total_bytes
            if entries:
                fp_val = hashlib.md5("\n".join(entries).encode("utf-8", "replace")).hexdigest()
                dir_fp[d] = fp_val
                if d != root:
                    seen_folders.setdefault(fp_val, []).append(d)
            else:
                dir_fp[d] = ""

        # 顶层神秘大目录（UUID / 随机串命名且达到阈值）尝试归属推断，推断不出标「归属不明」
        for d in visited_dirs:
            if d.parent != root:
                continue
            d_norm = norm_path(d)
            if d_norm in portable_dirs_map or d_norm in project_dirs_norms:
                continue
            if not is_mystery_dir_name(d.name):
                continue
            d_bytes = dir_logical_bytes.get(d, 0)
            if d_bytes < mystery_min_bytes:
                continue
            owner, evidence = infer_mystery_dir_owner(d, rules)
            mystery_dirs.append({
                "path": str(d),
                "name": d.name,
                "size": d_bytes,
                "attribution": owner or "归属不明",
                "evidence": evidence,
                "inferred": bool(owner),
            })

    # 先找出所有同名且内容清单相同的重复组，再去掉父目录已重复时的嵌套子目录。
    dup_groups: list[list[Path]] = []
    all_dup_paths: set[Path] = set()
    for fingerprint, folders in seen_folders.items():
        if len(folders) > 1 and fingerprint:
            names = {f.name for f in folders}
            if len(names) == 1:
                dup_groups.append(folders)
                all_dup_paths.update(folders)

    def has_dup_ancestor(p: Path) -> bool:
        return any(anc in all_dup_paths for anc in p.parents)

    group_idx = 0
    for folders in dup_groups:
        # 如果这一组里的每个文件夹都已经包含在某个重复父目录下，就不重复展开子目录。
        if all(has_dup_ancestor(f) for f in folders):
            continue
        group_idx += 1
        gid = f"dup-{group_idx}"
        for f in folders:
            try:
                mtime = datetime.fromtimestamp(f.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
            except OSError:
                mtime = "-"
            findings.append({"path": str(f), "category": "duplicate_folders",
                             "reason": f"疑似重复文件夹：与 {len(folders) - 1} 个同名文件夹仅文件名+大小清单相同，未核对文件内容，动手前必须弹窗确认",
                             "size": 0, "group_id": gid, "group_size": len(folders),
                             "mtime": mtime})

    # 整理便携软件目录列表并去掉嵌套子目录重复项
    portable_dirs: list[dict] = []
    portable_norms_all = set(portable_dirs_map.keys())
    for p_norm, p_rec in portable_dirs_map.items():
        if any(norm_path(anc) in portable_norms_all for anc in Path(p_rec["path"]).parents):
            continue
        p_rec["size"] = dir_sizes_by_norm.get(p_norm, 0)
        portable_dirs.append(p_rec)
    portable_dirs.sort(key=lambda x: (-x.get("size", 0), x["path"]))
    mystery_dirs.sort(key=lambda x: (-x.get("size", 0), x["path"]))

    seen_candidate_sizes: dict[str, int] = {}
    for f in findings:
        if f["category"] == "organize":
            continue
        np = os.path.normcase(os.path.abspath(f["path"]))
        seen_candidate_sizes[np] = max(seen_candidate_sizes.get(np, 0), f["size"])
    total = sum(seen_candidate_sizes.values())
    by_cat: dict[str, int] = {}
    for f in findings:
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1

    triage_input = {
        "findings": findings,
        "portable_dirs": portable_dirs,
        "mystery_dirs": mystery_dirs,
        "project_dirs": [str(p) for p in sorted(project_dirs_norms)],
        "dir_sizes": dir_sizes_by_norm,
        "denied": denied,
    }
    triage_data = build_triage(triage_input, rules)
    return {
        "roots": [str(r) for r in roots],
        "total_candidate_bytes": total,
        "by_category": by_cat,
        "findings": findings,
        "denied": denied,
        "portable_dirs": portable_dirs,
        "mystery_dirs": mystery_dirs,
        "top5": triage_data["top5"],
        "triage": triage_data,
    }


def _latest_log(log_dir: Path) -> Path | None:
    if not log_dir.exists():
        return None
    logs = sorted(log_dir.glob("run_*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
    return logs[0] if logs else None


def _cmd_scan(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    roots = args.roots if args.roots is not None else default_roots()
    for r in roots:
        if is_forbidden(r):
            print(f"拒绝扫描：{r}（系统盘根目录 / Windows / 用户主目录不能扫）", file=sys.stderr)
            return 2
    result = scan(roots, rules)
    print(f"v{VERSION} 扫描完成（只扫描，没有删、没有移任何文件）")
    print(f"扫描范围：{', '.join(result['roots'])}")
    print(f"候选文件逻辑大小（按路径去重，非预计释放空间）：{result['total_candidate_bytes'] / 1024 / 1024:.2f} MB")
    for cat, n in result["by_category"].items():
        label = rules["categories"].get(cat, {}).get("label", cat)
        print(f"  {label}（{cat}）：{n} 项")
    print(format_triage_cli(result, rules))
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(result, fh, ensure_ascii=False, indent=2)
        print(f"报告已存到：{args.report}")
    return 0


def _cmd_clean(args: argparse.Namespace) -> int:
    rules = load_rules(args.rules)
    roots = args.roots if args.roots is not None else default_roots()
    for r in roots:
        if is_forbidden(r):
            print(f"拒绝扫描：{r}（系统盘根目录 / Windows / 用户主目录不能扫）", file=sys.stderr)
            return 2

    result = scan(roots, rules)
    plan, dup_groups = build_plan(result)
    if not plan:
        print(f"v{VERSION}：扫描范围 {', '.join(result['roots'])} 很干净，没有需要清理或整理的项目。")
        return 0

    if args.dry_run:
        default_sel = [i for i in plan if i["default_selected"]]
        default_unsel = [i for i in plan if not i["default_selected"]]
        report = execute_plan(
            default_sel, dup_groups, result["roots"], args.log_dir, dry_run=True
        )
        print(f"v{VERSION} 演练模式（--dry-run，没有删除或移动任何文件）")
        print(f"扫描范围：{', '.join(result['roots'])}")
        print(f"默认勾选将执行：{len(default_sel)} 项；默认不勾选（需手动确认）：{len(default_unsel)} 项")
        for op in report["operations"]:
            arrow = f" → {op['dest']}" if op["action"] == "move" else " → Windows 回收站"
            print(f"  [默认勾·{op['category']}] {op['src']}{arrow}")
        for item in default_unsel:
            tag = "高危·默认不勾" if item["high_risk"] else "默认不勾"
            print(f"  [{tag}·{item['category']}] {item['path']} — {item['reason']}")
        return 0

    from confirm_ui import confirm_plan_dialog, show_result_dialog

    selected = confirm_plan_dialog(plan, dup_groups, result["roots"], scan_result=result)
    if not selected:
        print("已取消，没有删除或移动任何文件。")
        return 0

    report = execute_plan(
        selected, dup_groups, result["roots"], args.log_dir, dry_run=False
    )
    s = report["summary"]
    print(
        f"v{VERSION} 执行完成：移入回收站 {s['deleted']} 项，整理移动 {s['moved']} 项，"
        f"跳过 {s['skipped']} 项，失败 {s['failed']} 项。"
    )
    if report.get("log_path"):
        print(f"操作日志：{report['log_path']}")
    show_result_dialog(report)
    return 0


def _cmd_undo(args: argparse.Namespace) -> int:
    log_path = args.log
    if log_path is None:
        log_path = _latest_log(args.log_dir)
        if log_path is None:
            print(f"在 {args.log_dir} 里没找到操作日志（run_*.json）。", file=sys.stderr)
            return 1
    if not log_path.exists():
        print(f"日志文件不存在：{log_path}", file=sys.stderr)
        return 1

    res = undo_log(log_path, dry_run=args.dry_run)
    prefix = "演练模式（--dry-run，未实际移动）" if args.dry_run else "撤销完成"
    print(f"v{VERSION} {prefix}（日志：{res['log_path']}）")
    print(f"  移回原位：{res['restored']} 项，跳过：{res['skipped']} 项，失败：{res['failed']} 项")
    for d in res["details"]:
        print(f"  [{d['status']}] {d['from']} → {d['to']}（{d['message']}）")
    if res["recycled_in_log"]:
        print(
            f"提示：该次日志中另有 {res['recycled_in_log']} 项已移入 Windows 回收站，"
            "如需还原请打开桌面“回收站”右键还原。"
        )
    return 0


def _cmd_remnant(args: argparse.Namespace) -> int:
    from remnant_scan import format_remnant_report, scan_remnants, validate_keyword

    rules = load_rules(args.rules)
    rem_rules = rules.get("remnant_scan", {})
    ok, err = validate_keyword(args.keyword, rem_rules)
    if not ok:
        print(f"拒绝扫描：{err}", file=sys.stderr)
        return 2

    result = scan_remnants(
        args.keyword,
        rules,
        exact=args.exact,
        extra_roots=args.extra_roots,
        skip_runtime=args.skip_runtime,
        skip_appx=args.skip_appx,
        skip_locks=args.skip_locks,
    )
    print(format_remnant_report(result))

    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(result, fh, ensure_ascii=False, indent=2)
        print(f"报告已存到：{args.report}")

    if args.gui:
        from confirm_ui import show_remnant_report_dialog

        show_remnant_report_dialog(result)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=f"文件清道夫 v{VERSION}：先扫描、弹窗确认后再清理（进回收站）与整理；支持软件卸载残留只读探针。"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan_p = sub.add_parser("scan", help="只扫描不改动，列出候选清单")
    scan_p.add_argument("--roots", nargs="*", type=Path, default=None,
                        help="要扫的文件夹，默认桌面和下载")
    scan_p.add_argument("--report", type=Path, default=None, help="把 JSON 报告存到这个文件")
    scan_p.add_argument("--rules", type=Path, default=RULES_PATH, help="规则文件路径")

    clean_p = sub.add_parser("clean", help="扫描并弹窗确认后执行清理（进回收站）与整理")
    clean_p.add_argument("--roots", nargs="*", type=Path, default=None,
                         help="要扫的文件夹，默认桌面和下载")
    clean_p.add_argument("--rules", type=Path, default=RULES_PATH, help="规则文件路径")
    clean_p.add_argument("--dry-run", action="store_true",
                         help="演练模式：只打印默认计划，不弹窗、不改动任何文件")
    clean_p.add_argument("--log-dir", type=Path, default=DEFAULT_LOG_DIR,
                         help="操作日志保存目录（默认项目下 logs/）")

    undo_p = sub.add_parser("undo", help="按操作日志把“整理移动”的文件一键移回原位")
    undo_p.add_argument("log", nargs="?", type=Path, default=None,
                        help="日志文件路径，不填则默认取最近一次日志")
    undo_p.add_argument("--dry-run", action="store_true", help="只预览会还原哪些文件，不实际移动")
    undo_p.add_argument("--log-dir", type=Path, default=DEFAULT_LOG_DIR,
                        help="日志目录（未指定具体文件时从此目录找最新日志）")

    rem_p = sub.add_parser("remnant", help="按软件关键词定点扫描卸载残留（只读，不动任何文件或注册表）")
    rem_p.add_argument("keyword", type=str, help="要排查的软件关键词（如 adspower、baidu）")
    rem_p.add_argument("--exact", action="store_true", help="关闭别名扩展，仅匹配输入关键词本身")
    rem_p.add_argument("--extra-roots", nargs="*", type=Path, default=None,
                       help="额外追加扫描的自定义目录")
    rem_p.add_argument("--report", type=Path, default=None, help="把 JSON 报告存到这个文件")
    rem_p.add_argument("--gui", action="store_true", help="打开只读可视化报告窗口")
    rem_p.add_argument("--rules", type=Path, default=RULES_PATH, help="规则文件路径")
    rem_p.add_argument("--skip-runtime", action="store_true", help="跳过进程/服务/计划任务探测")
    rem_p.add_argument("--skip-appx", action="store_true", help="跳过隐藏 Windows 应用包探测")
    rem_p.add_argument("--skip-locks", action="store_true", help="跳过 DLL 占用溯源探测")

    args = parser.parse_args(argv)
    if args.cmd == "scan":
        return _cmd_scan(args)
    if args.cmd == "clean":
        return _cmd_clean(args)
    if args.cmd == "undo":
        return _cmd_undo(args)
    if args.cmd == "remnant":
        return _cmd_remnant(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
