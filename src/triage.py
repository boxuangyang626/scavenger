"""Scavenger v0.8.0 — 三灯决策分级模块（纯 Python 标准库，只读无副作用）。

借鉴「三灯 = 清理决策清单」思路：
  * 绿灯（green）：可放心清 — 仅纯临时/缓存类，给出「约」预估释放空间与需关闭进程提示。
  * 黄灯（yellow）：需你判断 — 疑似重复文件夹、乱码、空项、整理移动、无配套安装包、神秘大目录；
    默认全不勾选，删项只准移入回收站（绝不直接删），整理项可 undo。
  * 红灯（red）：别手删 — uncertain_exe、便携软件目录、带配套文件的安装包；
    仅展示「为什么不建议手删」与正规处置步骤，无删除动作（action="none"）。
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from actions import norm_path

LIGHT_LABELS = {
    "green": "绿灯·可放心清",
    "yellow": "黄灯·需你判断",
    "red": "红灯·别手删",
}

LIGHT_ICONS = {
    "green": "🟢",
    "yellow": "🟡",
    "red": "🔴",
}

LIGHT_SEVERITY = {
    "red": 0,
    "yellow": 1,
    "green": 2,
}

CATEGORY_SEVERITY = {
    "portable_app_dir": 0,
    "uncertain_exe": 1,
    "garbled_files": 2,
    "duplicate_folders": 3,
    "installer_leftovers": 4,
    "mystery_dir": 5,
    "empty_items": 6,
    "temp_files": 7,
    "organize": 8,
}

_UUID_RE = re.compile(
    r"^[{\[]?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}[}\]]?$"
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
_ALNUM_ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,}$")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")
_TOKEN_SPLIT_RE = re.compile(r"[^a-z0-9\u4e00-\u9fff]+")

_GENERIC_EXE_STEMS = {
    "setup",
    "install",
    "installer",
    "update",
    "updater",
    "unins",
    "uninst",
    "uninstall",
    "uninstaller",
    "helper",
    "main",
    "app",
    "run",
    "start",
    "launch",
    "launcher",
    "crashpad",
    "crashpad_handler",
    "vc_redist",
    "vcredist",
}


def format_size(size: int) -> str:
    """将字节数格式化为易读字符串。"""
    if size <= 0:
        return "0 B"
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    if size < 1024 * 1024 * 1024:
        return f"{size / 1024 / 1024:.2f} MB"
    return f"{size / 1024 / 1024 / 1024:.2f} GB"


def is_mystery_dir_name(name: str) -> bool:
    """判断目录名是否为 UUID / 长十六进制 / 随机串命名。"""
    if not name or name.startswith("待整理_"):
        return False
    if any(ch.isspace() for ch in name):
        return False
    if _CJK_RE.search(name):
        return False
    if _UUID_RE.match(name):
        return True
    if _HEX_RE.match(name):
        return True
    if not _ALNUM_ID_RE.match(name):
        return False
    has_alpha = any(c.isalpha() for c in name)
    has_digit = any(c.isdigit() for c in name)
    if not (has_alpha and has_digit):
        return False
    compact = name.replace("-", "").replace("_", "")
    transitions = sum(
        1
        for a, b in zip(compact, compact[1:])
        if a.isalpha() != b.isalpha()
    )
    if transitions >= 3:
        return True
    # 长串且含数字、不含连字符英文词组模式
    if len(compact) >= 20 and "-" not in name and "_" not in name:
        return True
    return False


def _build_app_hint_map(rules: dict) -> dict[str, str]:
    hints: dict[str, str] = {}
    raw_hints = rules.get("triage", {}).get("known_app_hints", {})
    for k, v in raw_hints.items():
        if k and v:
            hints[k.lower()] = str(v)
    aliases = rules.get("remnant_scan", {}).get("aliases", {})
    for canonical, terms in aliases.items():
        display = hints.get(canonical.lower()) or canonical
        for t in terms:
            tl = t.lower()
            if tl not in hints and len(tl) >= 4:
                hints[tl] = display
    return hints


def _match_hint(text: str, hint_map: dict[str, str]) -> str | None:
    if not text:
        return None
    low = text.lower()
    tokens = [tok for tok in _TOKEN_SPLIT_RE.split(low) if tok]
    # 优先匹配较长关键词，减少误命中
    for key in sorted(hint_map, key=len, reverse=True):
        if _CJK_RE.search(key) or len(key) >= 5:
            if key in low:
                return hint_map[key]
        else:
            if key in tokens:
                return hint_map[key]
    return None


def _read_manifest_clues(fp: Path) -> list[str]:
    """轻量读取小型清单/配置文件（最多 4096 字节），只读提取应用名线索。"""
    clues: list[str] = []
    suffix = fp.suffix.lower()
    name_low = fp.name.lower()
    if name_low not in {"package.json", "manifest.json"} and suffix != ".ini":
        return clues
    try:
        raw = fp.read_bytes()[:4096]
    except OSError:
        return clues
    text = raw.decode("utf-8", errors="ignore")
    if suffix == ".json":
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                for field in ("name", "productName", "ProductName", "displayName", "author"):
                    val = obj.get(field)
                    if isinstance(val, str) and val.strip():
                        clues.append(val.strip()[:80])
        except json.JSONDecodeError:
            clues.append(text[:400])
    else:
        for line in text.splitlines():
            low = line.strip().lower()
            if any(
                low.startswith(prefix)
                for prefix in ("productname=", "companyname=", "appname=", "name=")
            ):
                clues.append(line.strip()[:80])
    return clues


def infer_mystery_dir_owner(dirpath: Path, rules: dict) -> tuple[str | None, str]:
    """尝试从同目录配套文件、子文件名及小型清单中推断神秘大目录所属应用。

    推断不出则返回 (None, "")，调用方必须标记为「归属不明」并进黄灯，禁止猜成绿灯。
    """
    hint_map = _build_app_hint_map(rules)
    name_low = dirpath.name.lower()
    meaningful_exes: list[str] = []

    # 1. 同目录配套文件（文件名包含目录名或同前缀）
    try:
        parent_entries = list(dirpath.parent.iterdir())
    except OSError:
        parent_entries = []
    for entry in parent_entries:
        if entry == dirpath:
            continue
        el = entry.name.lower()
        if name_low in el or (len(name_low) >= 8 and el.startswith(name_low[:8])):
            matched = _match_hint(entry.name, hint_map)
            if matched:
                return matched, f"同目录配套线索：{entry.name}"

    # 2. 目录内部子文件名（最多 2 层，严格只读）
    candidates: list[Path] = []
    try:
        for entry in dirpath.iterdir():
            candidates.append(entry)
            try:
                is_dir = entry.is_dir()
            except OSError:
                is_dir = False
            if is_dir:
                try:
                    for sub in entry.iterdir():
                        candidates.append(sub)
                except OSError:
                    continue
    except OSError:
        return None, ""

    # 优先检查关键扩展名文件
    priority_exts = {".exe", ".dll", ".msi", ".lnk", ".pak", ".ini", ".json"}
    candidates.sort(key=lambda p: (0 if p.suffix.lower() in priority_exts else 1, p.name.lower()))

    for cand in candidates:
        matched = _match_hint(cand.name, hint_map)
        if matched:
            return matched, f"子文件线索：{cand.name}"

        if cand.suffix.lower() == ".exe":
            stem = cand.stem
            stem_low = stem.lower()
            if (
                stem_low not in _GENERIC_EXE_STEMS
                and not stem_low.startswith("unins")
                and not is_mystery_dir_name(stem)
                and len(stem) >= 3
            ):
                meaningful_exes.append(cand.name)

    # 3. 轻量读取小型清单文件（package.json / manifest.json / *.ini）
    for cand in candidates:
        try:
            if not cand.is_file():
                continue
        except OSError:
            continue
        for clue in _read_manifest_clues(cand):
            matched = _match_hint(clue, hint_map)
            if matched:
                return matched, f"清单文件线索（{cand.name}）：{clue}"

    if meaningful_exes:
        first_exe = meaningful_exes[0]
        return Path(first_exe).stem, f"目录内可执行文件：{first_exe}"

    return None, ""


def _close_process_hints(path_str: str, rules: dict) -> list[str]:
    proc_hints = rules.get("triage", {}).get("process_hints", {})
    if not proc_hints:
        return []
    parts_low = [p.lower() for p in Path(path_str).parts]
    joined = " ".join(parts_low)
    tokens = {tok for tok in _TOKEN_SPLIT_RE.split(joined) if tok}
    found: list[str] = []
    for key, label in proc_hints.items():
        kl = key.lower()
        hit = (kl in joined) if len(kl) >= 5 else (kl in tokens)
        if hit and label not in found:
            found.append(label)
    return found


def _is_same_or_child(np: str, ancestor_norms: set[str]) -> bool:
    for anc in ancestor_norms:
        if np == anc:
            return True
        sep = os.sep
        prefix = anc if anc.endswith(sep) else anc + sep
        if np.startswith(prefix):
            return True
    return False


def _is_protected_from_green(
    path_str: str,
    portable_dir_norms: set[str],
    project_dir_norms: set[str],
    protected_dir_names: set[str],
) -> tuple[bool, str]:
    p = Path(path_str)
    for part in p.parts:
        if part.lower() in protected_dir_names:
            return True, f"位于受保护目录（{part}）内，禁止判为绿灯缓存"
    np = norm_path(path_str)
    if _is_same_or_child(np, portable_dir_norms):
        return True, "位于便携/绿色软件目录内，禁止判为绿灯缓存"
    if _is_same_or_child(np, project_dir_norms):
        return True, "位于代码项目目录内，禁止判为绿灯缓存"
    return False, ""


def _red_guidance(category: str, item: dict) -> tuple[str, list[str]]:
    if category == "portable_app_dir":
        return (
            "检测到独立软件目录及配套文件（DLL/配置/资源子目录），属于便携/绿色软件目录，直接删除会同时丢失程序与本地配置数据。",
            [
                "1. 先关闭该软件所有正在运行的进程",
                "2. 备份目录内的配置文件、存档或用户数据（如 config/data/profile）",
                "3. 若目录内自带卸载器（unins*/Uninstall.exe），优先运行自带卸载器；纯绿色软件备份数据后再由用户手动移走",
            ],
        )
    if category == "installer_leftovers":
        return (
            "该安装包同目录存在配套文件或资源子目录，可能是解压后的安装环境或软件自带修复包，直接手删易破坏周边组件。",
            [
                "1. 先确认该软件是否已通过正规方式安装完成且不再需要修复/离线包",
                "2. 若需卸载对应软件，优先使用软件自带卸载器或「Windows 设置 → 应用 → 已安装的应用」",
                "3. 确认整套解压包无用后，再整体移至回收站或备份目录",
            ],
        )
    # uncertain_exe 或其他红灯项
    return (
        "无法确认该 .exe 是安装包、单文件绿色软件还是卸载器，直接删除可能导致软件无法启动或卸载功能丢失。",
        [
            "1. 先确认该程序是否仍在日常使用，右键查看「属性 → 详细信息」核对发行商与产品名",
            "2. 若为已安装软件的组件，请通过「Windows 设置 → 应用 → 已安装的应用」正规卸载",
            "3. 若确认为残留软件，可先运行 python src/cleaner.py remnant <软件名> 排查全量残留",
        ],
    )


def _merge_candidate(by_path: dict[str, dict], entry: dict) -> None:
    np = entry["norm_path"]
    prev = by_path.get(np)
    if prev is None:
        by_path[np] = entry
        return
    merged_size = max(prev.get("size", 0), entry.get("size", 0))
    prev_rank = (LIGHT_SEVERITY.get(prev["light"], 9), CATEGORY_SEVERITY.get(prev["category"], 99))
    new_rank = (LIGHT_SEVERITY.get(entry["light"], 9), CATEGORY_SEVERITY.get(entry["category"], 99))
    if new_rank < prev_rank:
        entry["size"] = merged_size
        by_path[np] = entry
    else:
        prev["size"] = merged_size


def build_triage(scan_result: dict, rules: dict) -> dict:
    """将 scan() 结果构建为三灯决策视图与按路径去重的 Top5 大户榜。"""
    triage_cfg = rules.get("triage", {})
    protected_dir_names = {
        d.lower()
        for d in triage_cfg.get(
            "protected_green_dir_names",
            [".git", "node_modules", "__pycache__", ".venv", "venv", ".svn", ".hg"],
        )
    }
    portable_dirs = scan_result.get("portable_dirs", [])
    mystery_dirs = scan_result.get("mystery_dirs", [])
    project_dirs = scan_result.get("project_dirs", [])
    dir_sizes = scan_result.get("dir_sizes", {})
    denied = scan_result.get("denied", [])

    portable_dir_norms = {norm_path(d["path"]) for d in portable_dirs}
    project_dir_norms = {norm_path(p) for p in project_dirs}

    by_path: dict[str, dict] = {}

    # 1. 便携软件目录 -> 红灯（禁止删除动作）
    for pd in portable_dirs:
        np = norm_path(pd["path"])
        why, steps = _red_guidance("portable_app_dir", pd)
        _merge_candidate(
            by_path,
            {
                "path": pd["path"],
                "norm_path": np,
                "name": Path(pd["path"]).name,
                "category": "portable_app_dir",
                "light": "red",
                "light_label": LIGHT_LABELS["red"],
                "action": "none",
                "deletable": False,
                "default_selected": False,
                "high_risk": True,
                "size": int(pd.get("size", dir_sizes.get(np, 0))),
                "reason": pd.get("reason", "独立目录且有配套文件，判定为便携/绿色软件目录"),
                "why_not_delete": why,
                "recommended_steps": steps,
                "exes": list(pd.get("exes", [])),
            },
        )

    # 2. 神秘大目录（UUID / 随机串）-> 黄灯（推断不出标「归属不明」，绝不猜成绿灯）
    for md in mystery_dirs:
        np = norm_path(md["path"])
        attr = md.get("attribution") or "归属不明"
        evidence = md.get("evidence", "")
        reason = f"疑似神秘命名大目录｜归属：{attr}"
        if evidence:
            reason += f"（{evidence}）"
        _merge_candidate(
            by_path,
            {
                "path": md["path"],
                "norm_path": np,
                "name": Path(md["path"]).name,
                "category": "mystery_dir",
                "light": "yellow",
                "light_label": LIGHT_LABELS["yellow"],
                "action": "recycle",
                "deletable": True,
                "default_selected": False,
                "high_risk": True,
                "size": int(md.get("size", dir_sizes.get(np, 0))),
                "reason": reason,
                "attribution": attr,
                "evidence": evidence,
            },
        )

    # 3. findings 逐项分级
    for f in scan_result.get("findings", []):
        cat = f.get("category", "")
        if cat == "root_missing":
            continue
        fp = f["path"]
        np = norm_path(fp)
        raw_size = int(f.get("size", 0))
        logical_size = max(raw_size, int(dir_sizes.get(np, 0)))

        base = dict(f)
        base["norm_path"] = np
        base["name"] = Path(fp).name
        base["size"] = logical_size

        if cat == "uncertain_exe":
            why, steps = _red_guidance("uncertain_exe", f)
            base.update(
                {
                    "light": "red",
                    "light_label": LIGHT_LABELS["red"],
                    "action": "none",
                    "deletable": False,
                    "default_selected": False,
                    "high_risk": True,
                    "why_not_delete": why,
                    "recommended_steps": steps,
                }
            )
            _merge_candidate(by_path, base)
        elif cat == "installer_leftovers" and f.get("has_companion"):
            why, steps = _red_guidance("installer_leftovers", f)
            base.update(
                {
                    "light": "red",
                    "light_label": LIGHT_LABELS["red"],
                    "action": "none",
                    "deletable": False,
                    "default_selected": False,
                    "high_risk": True,
                    "why_not_delete": why,
                    "recommended_steps": steps,
                }
            )
            _merge_candidate(by_path, base)
        elif cat == "temp_files":
            is_prot, prot_reason = _is_protected_from_green(
                fp, portable_dir_norms, project_dir_norms, protected_dir_names
            )
            if is_prot:
                # 绝不将项目目录 / .git / node_modules / 便携软件目录判成绿灯缓存
                base.update(
                    {
                        "light": "yellow",
                        "light_label": LIGHT_LABELS["yellow"],
                        "action": "recycle",
                        "deletable": True,
                        "default_selected": False,
                        "high_risk": False,
                        "reason": f"{f.get('reason', '')}（{prot_reason}）",
                    }
                )
            else:
                hints = _close_process_hints(fp, rules)
                base.update(
                    {
                        "light": "green",
                        "light_label": LIGHT_LABELS["green"],
                        "action": "recycle",
                        "deletable": True,
                        "default_selected": True,
                        "high_risk": False,
                        "close_processes": hints,
                    }
                )
            _merge_candidate(by_path, base)
        elif cat == "duplicate_folders":
            base.update(
                {
                    "light": "yellow",
                    "light_label": LIGHT_LABELS["yellow"],
                    "action": "recycle",
                    "deletable": True,
                    "default_selected": False,
                    "high_risk": True,
                }
            )
            _merge_candidate(by_path, base)
        elif cat == "garbled_files":
            base.update(
                {
                    "light": "yellow",
                    "light_label": LIGHT_LABELS["yellow"],
                    "action": "recycle",
                    "deletable": True,
                    "default_selected": False,
                    "high_risk": True,
                }
            )
            _merge_candidate(by_path, base)
        elif cat == "organize":
            base.update(
                {
                    "light": "yellow",
                    "light_label": LIGHT_LABELS["yellow"],
                    "action": "move",
                    "deletable": False,
                    "default_selected": False,
                    "high_risk": False,
                }
            )
            _merge_candidate(by_path, base)
        else:
            # empty_items, 无配套 installer_leftovers 等
            base.update(
                {
                    "light": "yellow",
                    "light_label": LIGHT_LABELS["yellow"],
                    "action": "recycle",
                    "deletable": True,
                    "default_selected": False,
                    "high_risk": False,
                }
            )
            _merge_candidate(by_path, base)

    green_items: list[dict] = []
    yellow_items: list[dict] = []
    red_items: list[dict] = []
    for item in by_path.values():
        if item["light"] == "green":
            green_items.append(item)
        elif item["light"] == "red":
            red_items.append(item)
        else:
            yellow_items.append(item)

    sort_key = lambda x: (-int(x.get("size", 0)), x["path"])
    green_items.sort(key=sort_key)
    yellow_items.sort(key=sort_key)
    red_items.sort(key=sort_key)

    green_bytes = sum(int(i.get("size", 0)) for i in green_items)
    green_procs: list[str] = []
    for i in green_items:
        for p in i.get("close_processes", []):
            if p not in green_procs:
                green_procs.append(p)

    green_summary = {
        "count": len(green_items),
        "estimated_reclaim_bytes": green_bytes,
        "estimated_reclaim_text": f"约 {format_size(green_bytes)}",
        "close_processes": green_procs,
    }

    # Top5 大户榜（by_path 已按规范化路径去重，每条只计一次逻辑大小）
    all_unique = sorted(
        (i for i in by_path.values() if int(i.get("size", 0)) > 0),
        key=lambda x: (-int(x.get("size", 0)), x["path"]),
    )
    top5 = [
        {
            "name": i.get("name") or Path(i["path"]).name,
            "path": i["path"],
            "size": int(i.get("size", 0)),
            "light": i["light"],
            "light_label": i["light_label"],
            "category": i["category"],
        }
        for i in all_unique[:5]
    ]

    return {
        "green": green_items,
        "yellow": yellow_items,
        "red": red_items,
        "green_summary": green_summary,
        "top5": top5,
        "top5_note": "按路径去重后的逻辑大小，非预计释放空间",
        "denied_note": "以下目录没读全，可能遗漏" if denied else "",
    }


def build_triage_from_plan(plan: list[dict], rules: dict | None = None) -> dict:
    """兼容兜底：当确认窗口仅收到 build_plan() 列表时构建三灯视图。"""
    pseudo_findings: list[dict] = []
    for item in plan:
        pseudo_findings.append(dict(item))
    return build_triage(
        {
            "findings": pseudo_findings,
            "portable_dirs": [],
            "mystery_dirs": [],
            "project_dirs": [],
            "dir_sizes": {},
            "denied": [],
        },
        rules or {},
    )


def format_triage_cli(result: dict, rules: dict) -> str:
    """将三灯决策视图、Top5 大户榜与 denied 遗漏提示格式化为可读终端输出。"""
    triage = result.get("triage") or build_triage(result, rules)
    lines: list[str] = []

    # 1. Top5 大户榜
    top5 = triage.get("top5", [])
    lines.append("")
    lines.append(f"【Top5 大户榜】（{triage.get('top5_note', '按路径去重后的逻辑大小，非预计释放空间')}）")
    if top5:
        for idx, item in enumerate(top5, 1):
            icon = LIGHT_ICONS.get(item["light"], "")
            lines.append(
                f"  {idx}. {item['name']} — {format_size(item['size'])} — {icon} {item['light_label']}（{item['path']}）"
            )
    else:
        lines.append("  （暂无占用大于 0 字节的候选项）")

    # 2. 绿灯
    gs = triage["green_summary"]
    proc_txt = f"｜建议先关闭：{', '.join(gs['close_processes'])}" if gs["close_processes"] else ""
    lines.append("")
    lines.append(
        f"🟢 绿灯「可放心清」：{gs['count']} 项（预计释放 {gs['estimated_reclaim_text']}）{proc_txt}"
    )
    for item in triage["green"]:
        p_hint = f" [先关: {', '.join(item['close_processes'])}]" if item.get("close_processes") else ""
        lines.append(
            f"  [绿灯·{item['category']}] {format_size(item['size'])} | {item['path']} — {item.get('reason', '')}{p_hint}"
        )

    # 3. 黄灯
    lines.append("")
    lines.append(
        f"🟡 黄灯「需你判断」：{len(triage['yellow'])} 项（默认不勾选；删项仅移入回收站，整理项可 undo）"
    )
    for item in triage["yellow"]:
        if item["action"] == "move":
            act = f"整理移动 → {item.get('proposed_dest', '')}"
        else:
            act = "移入回收站"
        lines.append(
            f"  [黄灯·{item['category']}] {format_size(item['size'])} | {item['path']} — {item.get('reason', '')}（动作：{act}）"
        )

    # 4. 红灯
    lines.append("")
    lines.append(
        f"🔴 红灯「别手删」：{len(triage['red'])} 项（无删除动作，仅展示原因与正规处置步骤）"
    )
    for item in triage["red"]:
        lines.append(f"  [红灯·{item['category']}] {format_size(item['size'])} | {item['path']}")
        lines.append(f"      为什么别手删：{item.get('why_not_delete', '')}")
        steps = item.get("recommended_steps", [])
        if steps:
            lines.append(f"      正规处置步骤：{'；'.join(steps)}")

    # 5. denied 遗漏提示
    denied = result.get("denied", [])
    if denied:
        lines.append("")
        lines.append(f"⚠ 以下目录没读全，可能遗漏（共 {len(denied)} 项）：")
        for d in denied:
            lines.append(f"  - {d['path']}（{d.get('error', '无权限')}）")

    return "\n".join(lines)
