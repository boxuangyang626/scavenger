"""Scavenger v0.7.0 — 软件卸载残留定点探针（只读版）。

纯 Python 标准库实现，零第三方依赖。根据用户指定的软件关键词，定点扫描：
  1. 文件系统残留（AppData / Local / Packages / Programs / ProgramData / Program Files / 开始菜单 / 桌面下载 / 各盘根目录及非系统盘一层子目录）
  2. Windows 注册表残留（winreg 只读：Software / Uninstall / 自启 / 右键菜单 / 侧边栏 / ProgID / 定向 CLSID / 打开方式劫持 / 浏览器 NativeHost）
  3. 隐藏 Windows 应用包（MSIX / Get-AppxPackage）
  4. 后台驻留（进程 / Windows 服务 / 计划任务）
  5. DLL 文件占用溯源（tasklist /m）

安全底线：
  * 100% 只读：绝不删除、修改任何文件、注册表项或进程。
  * 绝不把用户输入拼接到 PowerShell 命令字符串中，所有过滤均在 Python 侧完成。
  * 绝不遍历整个 HKLM\\SOFTWARE\\Classes\\CLSID，仅根据命中的 GUID 定向查询。
  * 拒绝过短关键词及系统/代理核心关键词，避免误扫半台电脑。
"""

from __future__ import annotations

import csv
import ctypes
import io
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from actions import HARD_PROTECTED_FILES, VERSION

if os.name == "nt":
    import winreg
else:
    winreg = None  # type: ignore[assignment]

GUID_RE = re.compile(r"^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$")
DRIVE_FIXED = 3

CATEGORY_LABELS = {
    "filesystem": "文件与目录",
    "registry": "注册表",
    "appx": "隐藏应用包",
    "process": "运行进程",
    "service": "系统服务",
    "task": "计划任务",
    "locked_file": "文件占用",
}

_APPX_PS_SCRIPT = (
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
    "Get-AppxPackage | Select-Object Name,PackageFullName,InstallLocation,Status | "
    "ConvertTo-Json -Compress"
)

_RUNTIME_PS_SCRIPT = (
    "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
    "$procs = @(Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine); "
    "$svcs = @(Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName); "
    "$tasks = @(Get-ScheduledTask | ForEach-Object { "
    "[PSCustomObject]@{ TaskPath=$_.TaskPath; TaskName=$_.TaskName; State=\"$($_.State)\"; "
    "Actions=(($_.Actions | ForEach-Object { \"$($_.Execute) $($_.Arguments)\" }) -join '; ') } }); "
    "[PSCustomObject]@{ processes=$procs; services=$svcs; tasks=$tasks } | "
    "ConvertTo-Json -Depth 4 -Compress"
)

_SKIP_FS_INNER_DIRS = {"$recycle.bin", "system volume information"}

RunnerFn = Callable[[list[str]], tuple[int, bytes, bytes]]


def _has_cjk(text: str) -> bool:
    return any("\u3400" <= ch <= "\u9fff" for ch in text)


def validate_keyword(keyword: str, rem_rules: dict) -> tuple[bool, str]:
    """校验用户输入的软件关键词：防空、防过短、防核心系统与代理关键词。"""
    kw = (keyword or "").strip()
    if not kw:
        return False, "关键词不能为空。"

    min_len = 2 if _has_cjk(kw) else int(rem_rules.get("min_keyword_length", 3))
    if len(kw) < min_len:
        kind = "中文" if _has_cjk(kw) else "英文/字符"
        return False, f"关键词“{kw}”过短（{kind}至少需要 {min_len} 个字符），为防误扫已拒绝。"

    protected = {p.lower() for p in rem_rules.get("protected_keywords", []) if p}
    if kw.lower() in protected:
        return False, f"关键词“{kw}”属于受保护的系统/核心或网络代理组件，禁止扫描。"

    return True, ""


def expand_terms(keyword: str, rem_rules: dict, exact: bool = False) -> list[str]:
    """将关键词扩展为去重的小写搜索词列表；exact=True 时关闭别名扩展。"""
    kw = keyword.strip().lower()
    if not kw:
        return []
    terms: list[str] = [kw]
    if not exact:
        aliases_map = rem_rules.get("aliases", {})
        for key, vals in aliases_map.items():
            if key.lower() == kw:
                for v in vals:
                    vl = str(v).strip().lower()
                    if vl and vl not in terms:
                        terms.append(vl)
                break
    return terms


def matches_terms(text: str | None, terms: list[str]) -> bool:
    if not text or not terms:
        return False
    low = text.lower()
    return any(t in low for t in terms)


def _norm_key(path: str | Path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def _decode_bytes(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("gbk", errors="replace")


def _default_runner(cmd: list[str], timeout: int = 30) -> tuple[int, bytes, bytes]:
    kwargs: dict[str, Any] = {
        "capture_output": True,
        "timeout": timeout,
        "check": False,
    }
    if os.name == "nt":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(cmd, **kwargs)
        return proc.returncode, proc.stdout or b"", proc.stderr or b""
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, b"", str(exc).encode("utf-8", errors="replace")


def _parse_json_list(text: str) -> list[dict]:
    s = (text or "").strip().lstrip("\ufeff")
    if not s or s.lower() == "null":
        return []
    data = json.loads(s)
    if data is None:
        return []
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return []


def _format_size(size: int) -> str:
    if size <= 0:
        return "-"
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    if size < 1024 * 1024 * 1024:
        return f"{size / 1024 / 1024:.2f} MB"
    return f"{size / 1024 / 1024 / 1024:.2f} GB"


# ---------------------------------------------------------------------------
# Probe 1: 文件系统残留
# ---------------------------------------------------------------------------

def _list_fixed_drives() -> list[Path]:
    if os.name != "nt":
        return []
    drives: list[Path] = []
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        get_drive_type = ctypes.windll.kernel32.GetDriveTypeW
        for i in range(26):
            if mask & (1 << i):
                root_str = f"{chr(ord('A') + i)}:\\"
                if get_drive_type(root_str) == DRIVE_FIXED:
                    drives.append(Path(root_str))
    except OSError:
        pass
    return drives


def default_search_specs(rem_rules: dict) -> list[tuple[Path, int]]:
    """构建定点扫描目录清单：(目录路径, 最大扫描层级)。"""
    specs: list[tuple[Path, int]] = []
    seen: set[str] = set()

    def add(raw: str | Path | None, depth: int) -> None:
        if not raw:
            return
        p = Path(raw)
        key = _norm_key(p)
        if key not in seen:
            seen.add(key)
            specs.append((p, depth))

    env = os.environ
    userprofile = env.get("USERPROFILE") or str(Path.home())
    appdata = env.get("APPDATA")
    localappdata = env.get("LOCALAPPDATA")
    programdata = env.get("ProgramData")
    prog_files = env.get("ProgramFiles")
    prog_files_x86 = env.get("ProgramFiles(x86)")
    public = env.get("PUBLIC")
    sys_drive = (env.get("SystemDrive") or "C:").rstrip("\\/").lower()

    if appdata:
        add(appdata, 1)
        add(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs", 2)
        add(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup", 1)
    if localappdata:
        add(localappdata, 1)
        add(Path(localappdata) / "Packages", 1)
        add(Path(localappdata) / "Programs", 1)
    add(Path(userprofile) / "AppData" / "LocalLow", 1)
    if programdata:
        add(programdata, 1)
        add(Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs", 2)
        add(Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp", 1)
    if prog_files:
        add(prog_files, 1)
    if prog_files_x86:
        add(prog_files_x86, 1)
    add(Path(userprofile) / "Desktop", 1)
    add(Path(userprofile) / "Downloads", 1)
    if public:
        add(Path(public) / "Desktop", 1)

    skip_drive_subdirs = {
        s.lower() for s in rem_rules.get("skip_drive_subdirs", []) if s
    }

    for drive in _list_fixed_drives():
        add(drive, 1)
        for pf_name in ("Program Files", "Program Files (x86)"):
            pf_dir = drive / pf_name
            if pf_dir.is_dir():
                add(pf_dir, 1)

        drive_tag = drive.drive.rstrip("\\/").lower()
        if drive_tag != sys_drive:
            try:
                for entry in os.scandir(drive):
                    try:
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                    except OSError:
                        continue
                    if entry.name.lower() in skip_drive_subdirs:
                        continue
                    add(Path(entry.path), 1)
            except OSError:
                pass

    return specs


def _fs_requires_admin(path: Path) -> bool:
    """判断删除该文件系统路径是否大概率需要管理员权限。"""
    if os.name != "nt":
        return False
    norm = _norm_key(path)
    env = os.environ
    admin_prefixes = [
        env.get("ProgramFiles"),
        env.get("ProgramFiles(x86)"),
        env.get("ProgramData"),
        env.get("SystemRoot") or r"C:\Windows",
    ]
    for pref in admin_prefixes:
        if pref:
            np = _norm_key(pref)
            if norm == np or norm.startswith(np.rstrip("\\/") + "\\"):
                return True

    # C:\ 根目录下的非 Users 项（如 C:\.ADSPOWER_GLOBAL）
    sys_drive = (env.get("SystemDrive") or "C:").rstrip("\\/").lower()
    if path.drive.rstrip("\\/").lower() == sys_drive:
        parts = [p.lower() for p in path.parts]
        if len(parts) >= 2 and parts[1] != "users":
            return True
    return False


def _measure_dir_and_dlls(
    dirpath: Path,
    max_files: int,
    max_dlls: int = 20,
) -> tuple[int, int, bool, list[str], list[dict]]:
    """统计目录大小（受文件数上限保护）、顶层子项预览，并采集前 2 层 DLL 候选。"""
    total_size = 0
    file_count = 0
    truncated = False
    sample_children: list[str] = []
    dll_candidates: list[dict] = []
    seen_dlls: set[str] = set()

    try:
        with os.scandir(dirpath) as it:
            for entry in it:
                if len(sample_children) < 8:
                    sample_children.append(entry.name)
                try:
                    if (
                        entry.is_file(follow_symlinks=False)
                        and entry.name.lower().endswith(".dll")
                        and len(dll_candidates) < max_dlls
                    ):
                        dk = _norm_key(entry.path)
                        if dk not in seen_dlls:
                            seen_dlls.add(dk)
                            dll_candidates.append(
                                {
                                    "dll_name": entry.name,
                                    "dll_path": entry.path,
                                    "owner_path": str(dirpath),
                                }
                            )
                except OSError:
                    continue
    except OSError:
        return 0, 0, False, [], []

    stack: list[tuple[Path, int]] = [(dirpath, 0)]
    while stack:
        cur, depth = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if depth < 64:
                                stack.append((Path(entry.path), depth + 1))
                        elif entry.is_file(follow_symlinks=False):
                            file_count += 1
                            try:
                                total_size += entry.stat(follow_symlinks=False).st_size
                            except OSError:
                                pass
                            if (
                                depth <= 2
                                and entry.name.lower().endswith(".dll")
                                and len(dll_candidates) < max_dlls
                            ):
                                dk = _norm_key(entry.path)
                                if dk not in seen_dlls:
                                    seen_dlls.add(dk)
                                    dll_candidates.append(
                                        {
                                            "dll_name": entry.name,
                                            "dll_path": entry.path,
                                            "owner_path": str(dirpath),
                                        }
                                    )
                            if file_count >= max_files:
                                truncated = True
                                return total_size, file_count, truncated, sample_children, dll_candidates
                    except OSError:
                        continue
        except OSError:
            continue

    return total_size, file_count, truncated, sample_children, dll_candidates


def probe_filesystem(
    terms: list[str],
    rem_rules: dict,
    *,
    search_specs: list[tuple[Path, int]] | None = None,
    extra_roots: list[Path] | None = None,
) -> tuple[list[dict], list[dict]]:
    """按定点目录清单扫描匹配关键词的残留文件与目录，返回 (findings, dll_candidates)。"""
    specs: list[tuple[Path, int]] = list(
        search_specs if search_specs is not None else default_search_specs(rem_rules)
    )
    if extra_roots:
        for er in extra_roots:
            specs.append((Path(er), 2))

    max_files = int(rem_rules.get("max_size_walk_files", 5000))
    matched_dirs: set[str] = set()
    seen_paths: set[str] = set()
    findings: list[dict] = []
    dll_candidates: list[dict] = []
    seen_dll_paths: set[str] = set()

    def _add_dll(cand: dict) -> None:
        dk = _norm_key(cand["dll_path"])
        if dk not in seen_dll_paths:
            seen_dll_paths.add(dk)
            dll_candidates.append(cand)

    def _has_matched_ancestor(p: Path) -> bool:
        for anc in p.parents:
            if _norm_key(anc) in matched_dirs:
                return True
        return False

    def _walk_spec(base: Path, max_depth: int, cur_depth: int) -> None:
        if cur_depth > max_depth or not base.exists():
            return
        if _norm_key(base) in matched_dirs or _has_matched_ancestor(base):
            return
        try:
            with os.scandir(base) as it:
                entries = list(it)
        except OSError:
            return

        for entry in entries:
            name_low = entry.name.lower()
            if name_low in HARD_PROTECTED_FILES:
                continue
            ep = Path(entry.path)
            ek = _norm_key(ep)
            if ek in seen_paths or _has_matched_ancestor(ep):
                continue

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
                is_file = entry.is_file(follow_symlinks=False) if not is_dir else False
            except OSError:
                continue

            if is_dir and name_low in _SKIP_FS_INNER_DIRS:
                continue

            if matches_terms(entry.name, terms):
                seen_paths.add(ek)
                if is_dir:
                    matched_dirs.add(ek)
                    sz, fcnt, trunc, children, dlls = _measure_dir_and_dlls(ep, max_files)
                    for d in dlls:
                        _add_dll(d)
                    cnt_note = f"{fcnt}+ 文件（达统计上限）" if trunc else f"{fcnt} 个文件"
                    sample_note = f" | 子项：{', '.join(children[:5])}" if children else " | 空目录"
                    findings.append(
                        {
                            "category": "filesystem",
                            "subcat": "dir",
                            "path": str(ep),
                            "size": sz,
                            "file_count": fcnt,
                            "size_truncated": trunc,
                            "requires_admin": _fs_requires_admin(ep),
                            "detail": f"匹配目录（{cnt_note}）{sample_note}",
                            "sample_children": children,
                            "locked_by": [],
                        }
                    )
                elif is_file:
                    try:
                        sz = entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        sz = 0
                    if name_low.endswith(".dll"):
                        _add_dll(
                            {
                                "dll_name": entry.name,
                                "dll_path": str(ep),
                                "owner_path": str(ep),
                            }
                        )
                    findings.append(
                        {
                            "category": "filesystem",
                            "subcat": "file",
                            "path": str(ep),
                            "size": sz,
                            "file_count": 1,
                            "size_truncated": False,
                            "requires_admin": _fs_requires_admin(ep),
                            "detail": "匹配文件",
                            "sample_children": [],
                            "locked_by": [],
                        }
                    )
            elif is_dir and cur_depth < max_depth:
                _walk_spec(ep, max_depth, cur_depth + 1)

    for spec_path, spec_depth in specs:
        _walk_spec(spec_path, spec_depth, 1)

    # 二次去重：若先前扫进了子项、后来其父目录被命中（例如 spec 顺序交错），移除被父目录覆盖的项
    if matched_dirs:
        pruned: list[dict] = []
        for f in findings:
            fp = Path(f["path"])
            if any(_norm_key(anc) in matched_dirs for anc in fp.parents):
                continue
            pruned.append(f)
        findings = pruned

    findings.sort(key=lambda x: (-int(x.get("size", 0)), x["path"].lower()))
    return findings, dll_candidates


# ---------------------------------------------------------------------------
# Probe 2: Windows 注册表残留（winreg 只读）
# ---------------------------------------------------------------------------

class WinRegBackend:
    """winreg 只读封装（强制 KEY_READ，支持 64/32 位视图）。"""

    def _hive_const(self, hive: str) -> Any:
        if hive == "HKCU":
            return winreg.HKEY_CURRENT_USER
        if hive == "HKLM":
            return winreg.HKEY_LOCAL_MACHINE
        raise ValueError(f"Unsupported hive: {hive}")

    def _flags(self, hive: str, view: int) -> int:
        flags = winreg.KEY_READ
        if hive == "HKLM":
            flags |= winreg.KEY_WOW64_32KEY if view == 32 else winreg.KEY_WOW64_64KEY
        return flags

    def key_exists(self, hive: str, subkey: str, view: int = 64) -> bool:
        try:
            with winreg.OpenKeyEx(self._hive_const(hive), subkey, 0, self._flags(hive, view)):
                return True
        except OSError:
            return False

    def enum_subkeys(self, hive: str, subkey: str, view: int = 64) -> list[str]:
        out: list[str] = []
        try:
            with winreg.OpenKeyEx(self._hive_const(hive), subkey, 0, self._flags(hive, view)) as k:
                idx = 0
                while True:
                    try:
                        out.append(winreg.EnumKey(k, idx))
                        idx += 1
                    except OSError:
                        break
        except OSError:
            return []
        return out

    def enum_values(self, hive: str, subkey: str, view: int = 64) -> list[tuple[str, Any]]:
        out: list[tuple[str, Any]] = []
        try:
            with winreg.OpenKeyEx(self._hive_const(hive), subkey, 0, self._flags(hive, view)) as k:
                idx = 0
                while True:
                    try:
                        name, val, _ = winreg.EnumValue(k, idx)
                        out.append((name, val))
                        idx += 1
                    except OSError:
                        break
        except OSError:
            return []
        return out

    def get_value(self, hive: str, subkey: str, value_name: str = "", view: int = 64) -> Any | None:
        try:
            with winreg.OpenKeyEx(self._hive_const(hive), subkey, 0, self._flags(hive, view)) as k:
                val, _ = winreg.QueryValueEx(k, value_name)
                return val
        except OSError:
            return None


def _reg_display_path(hive: str, subkey: str, view: int = 64) -> str:
    tag = " [32位]" if hive == "HKLM" and view == 32 and "wow6432node" not in subkey.lower() else ""
    return f"{hive}\\{subkey}{tag}"


def probe_registry(
    terms: list[str],
    *,
    backend: Any | None = None,
) -> tuple[list[dict], list[str]]:
    """定向扫描 Windows 注册表残留，返回 (findings, warnings)。绝不遍历 HKLM CLSID 全树。"""
    if backend is None:
        if os.name != "nt" or winreg is None:
            return [], []
        backend = WinRegBackend()

    findings: list[dict] = []
    warnings: list[str] = []
    seen: set[tuple[str, str, str, int]] = set()
    found_guids: set[str] = set()

    def add_finding(
        hive: str,
        subkey: str,
        subcat: str,
        detail: str,
        *,
        value_name: str = "",
        view: int = 64,
        dll_path: str = "",
    ) -> None:
        dedup_key = (hive.upper(), subkey.lower(), value_name.lower(), view if hive == "HKLM" else 64)
        if dedup_key in seen:
            return
        seen.add(dedup_key)
        disp = _reg_display_path(hive, subkey, view)
        if value_name:
            disp = f"{disp} -> {value_name}"
        rec: dict[str, Any] = {
            "category": "registry",
            "subcat": subcat,
            "hive": hive,
            "key_path": subkey,
            "value_name": value_name,
            "view": view,
            "path": disp,
            "size": 0,
            "requires_admin": hive.upper() == "HKLM",
            "detail": detail,
            "locked_by": [],
        }
        if dll_path:
            rec["dll_path"] = dll_path
        findings.append(rec)

    def maybe_harvest_guid(raw: Any) -> None:
        if isinstance(raw, str):
            s = raw.strip()
            if GUID_RE.match(s):
                found_guids.add(s)

    # 1. Software 厂商键（检查子键是否有非目标兄弟软件并提示警告）
    for hive, base, view in (
        ("HKCU", "Software", 64),
        ("HKLM", "SOFTWARE", 64),
        ("HKLM", "SOFTWARE", 32),
    ):
        for sk in backend.enum_subkeys(hive, base, view):
            if matches_terms(sk, terms):
                full_sk = f"{base}\\{sk}"
                children = backend.enum_subkeys(hive, full_sk, view)
                non_matching = [c for c in children if not matches_terms(c, terms)]
                child_note = f" | 子键：{', '.join(children[:6])}" if children else ""
                add_finding(
                    hive,
                    full_sk,
                    "software",
                    f"软件配置键{child_note}",
                    view=view,
                )
                if non_matching:
                    warnings.append(
                        f"注册表厂商键 {hive}\\{full_sk} 下还包含未匹配当前关键词的子键："
                        f"{', '.join(non_matching[:6])}，请确认是否为同厂商其它软件，避免误删。"
                    )

    # 2. Uninstall 卸载项
    for hive, base, view in (
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Uninstall", 64),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 64),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", 32),
    ):
        for sk in backend.enum_subkeys(hive, base, view):
            full_sk = f"{base}\\{sk}"
            disp_name = str(backend.get_value(hive, full_sk, "DisplayName", view) or "")
            publisher = str(backend.get_value(hive, full_sk, "Publisher", view) or "")
            inst_loc = str(backend.get_value(hive, full_sk, "InstallLocation", view) or "")
            uninst = str(backend.get_value(hive, full_sk, "UninstallString", view) or "")
            if any(matches_terms(x, terms) for x in (sk, disp_name, publisher, inst_loc, uninst)):
                detail = f"卸载项：{disp_name or sk}"
                if inst_loc:
                    detail += f" | 路径：{inst_loc}"
                add_finding(hive, full_sk, "uninstall", detail, view=view)

    # 3. 启动项 Run / RunOnce / StartupApproved
    run_roots = (
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Run", 64),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\RunOnce", 64),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", 64),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 64),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", 64),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", 64),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 32),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", 32),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", 32),
    )
    for hive, base, view in run_roots:
        for vname, vval in backend.enum_values(hive, base, view):
            val_str = vval if isinstance(vval, str) else ""
            if matches_terms(vname, terms) or matches_terms(val_str, terms):
                detail = "开机自启项"
                if val_str:
                    detail += f"：{val_str}"
                add_finding(hive, base, "startup", detail, value_name=vname, view=view)

    # 4. Shell 扩展与资源管理器侧边栏 NameSpace
    shell_roots = (
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace", 64, "namespace"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace", 64, "namespace"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\MyComputer\NameSpace", 32, "namespace"),
        ("HKCU", r"Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace", 64, "namespace"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace", 64, "namespace"),
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\ShellIconOverlayIdentifiers", 64, "shell_ext"),
        ("HKCU", r"Software\Classes\*\shellex\ContextMenuHandlers", 64, "context_menu"),
        ("HKLM", r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers", 64, "context_menu"),
        ("HKLM", r"SOFTWARE\Classes\Directory\shellex\ContextMenuHandlers", 64, "context_menu"),
        ("HKLM", r"SOFTWARE\Classes\Directory\Background\shellex\ContextMenuHandlers", 64, "context_menu"),
        ("HKLM", r"SOFTWARE\Classes\Folder\shellex\ContextMenuHandlers", 64, "context_menu"),
    )
    for hive, base, view, subcat in shell_roots:
        for sk in backend.enum_subkeys(hive, base, view):
            full_sk = f"{base}\\{sk}"
            def_val = backend.get_value(hive, full_sk, "", view)
            def_str = str(def_val) if def_val is not None else ""
            if matches_terms(sk, terms) or matches_terms(def_str, terms):
                maybe_harvest_guid(sk)
                maybe_harvest_guid(def_str)
                label = "侧边栏/此电脑图标" if subcat == "namespace" else "右键菜单/Shell 扩展"
                detail = f"{label}" + (f"（{def_str}）" if def_str else "")
                add_finding(hive, full_sk, subcat, detail, view=view)

    # Shell Extensions Approved
    approved_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Shell Extensions\Approved"
    for vname, vval in backend.enum_values("HKLM", approved_key, 64):
        val_str = vval if isinstance(vval, str) else ""
        if matches_terms(vname, terms) or matches_terms(val_str, terms):
            maybe_harvest_guid(vname)
            add_finding(
                "HKLM",
                approved_key,
                "shell_ext",
                f"已批准 Shell 扩展：{val_str}",
                value_name=vname,
                view=64,
            )

    # 5. ProgID / 协议 + 定向 CLSID 追踪
    for hive, cls_root, view in (
        ("HKCU", r"Software\Classes", 64),
        ("HKLM", r"SOFTWARE\Classes", 64),
    ):
        for sk in backend.enum_subkeys(hive, cls_root, view):
            if sk.startswith("."):
                continue
            if matches_terms(sk, terms):
                full_sk = f"{cls_root}\\{sk}"
                def_str = str(backend.get_value(hive, full_sk, "", view) or "")
                cmd_str = str(backend.get_value(hive, f"{full_sk}\\shell\\open\\command", "", view) or "")
                clsid_val = backend.get_value(hive, f"{full_sk}\\CLSID", "", view)
                maybe_harvest_guid(clsid_val)
                detail = "ProgID / 协议关联"
                if cmd_str:
                    detail += f" -> {cmd_str}"
                elif def_str:
                    detail += f"（{def_str}）"
                add_finding(hive, full_sk, "progid", detail, view=view)

    # HKCU CLSID（体积小，可直接检查常见路径字段）
    hkcu_clsid_root = r"Software\Classes\CLSID"
    for guid in backend.enum_subkeys("HKCU", hkcu_clsid_root, 64):
        gkey = f"{hkcu_clsid_root}\\{guid}"
        def_str = str(backend.get_value("HKCU", gkey, "", 64) or "")
        icon_str = str(backend.get_value("HKCU", f"{gkey}\\DefaultIcon", "", 64) or "")
        cmd_str = str(backend.get_value("HKCU", f"{gkey}\\Shell\\Open\\Command", "", 64) or "")
        target_str = str(
            backend.get_value("HKCU", f"{gkey}\\Instance\\InitPropertyBag", "TargetFolderPath", 64) or ""
        )
        if any(matches_terms(x, terms) for x in (def_str, icon_str, cmd_str, target_str)):
            maybe_harvest_guid(guid)
            hint = target_str or cmd_str or icon_str or def_str
            add_finding("HKCU", gkey, "clsid", f"用户 COM/侧边栏 CLSID：{hint}", view=64)

    # 定向查询已命中的 GUID（绝不枚举 HKLM\SOFTWARE\Classes\CLSID 全树）
    extra_guids: set[str] = set()
    for guid in sorted(found_guids):
        for view in (64, 32):
            c_key = f"SOFTWARE\\Classes\\CLSID\\{guid}"
            if backend.key_exists("HKLM", c_key, view):
                c_name = str(backend.get_value("HKLM", c_key, "", view) or "")
                inproc = str(backend.get_value("HKLM", f"{c_key}\\InprocServer32", "", view) or "")
                tl_ref = backend.get_value("HKLM", f"{c_key}\\TypeLib", "", view)
                app_ref = backend.get_value("HKLM", f"{c_key}\\AppID", "", view)
                if isinstance(tl_ref, str) and GUID_RE.match(tl_ref.strip()):
                    extra_guids.add(tl_ref.strip())
                if isinstance(app_ref, str) and GUID_RE.match(app_ref.strip()):
                    extra_guids.add(app_ref.strip())
                detail = f"COM CLSID：{c_name}" if c_name else "COM CLSID"
                if inproc:
                    detail += f" | DLL：{inproc}"
                dll_p = inproc if inproc.lower().endswith(".dll") else ""
                add_finding("HKLM", c_key, "clsid", detail, view=view, dll_path=dll_p)

    all_lookup_guids = sorted(found_guids | extra_guids)
    for guid in all_lookup_guids:
        for view in (64, 32):
            for kind, label in (("TypeLib", "类型库 TypeLib"), ("AppID", "COM AppID")):
                g_key = f"SOFTWARE\\Classes\\{kind}\\{guid}"
                if backend.key_exists("HKLM", g_key, view):
                    g_name = str(backend.get_value("HKLM", g_key, "", view) or "")
                    detail = f"{label}：{g_name}" if g_name else label
                    add_finding("HKLM", g_key, kind.lower(), detail, view=view)

    # 6. 被劫持的默认打开方式 / OpenWithList / Applications / RegisteredApplications
    file_exts_root = r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts"
    for ext in backend.enum_subkeys("HKCU", file_exts_root, 64):
        uc_key = f"{file_exts_root}\\{ext}\\UserChoice"
        prog_id = str(backend.get_value("HKCU", uc_key, "ProgID", 64) or "")
        if prog_id and matches_terms(prog_id, terms):
            add_finding(
                "HKCU",
                uc_key,
                "file_assoc_hijack",
                f"默认打开方式劫持（UserChoice -> {prog_id}）",
                value_name="ProgID",
                view=64,
            )

    apps_root = r"Software\Classes\Applications"
    for app_sk in backend.enum_subkeys("HKCU", apps_root, 64):
        if matches_terms(app_sk, terms):
            full_ak = f"{apps_root}\\{app_sk}"
            cmd_str = str(backend.get_value("HKCU", f"{full_ak}\\shell\\open\\command", "", 64) or "")
            detail = "应用打开方式项" + (f" -> {cmd_str}" if cmd_str else "")
            add_finding("HKCU", full_ak, "file_assoc", detail, view=64)

    reg_apps_key = r"Software\RegisteredApplications"
    for vname, vval in backend.enum_values("HKCU", reg_apps_key, 64):
        val_str = vval if isinstance(vval, str) else ""
        if matches_terms(vname, terms) or matches_terms(val_str, terms):
            add_finding(
                "HKCU",
                reg_apps_key,
                "registered_app",
                f"已注册应用：{val_str}",
                value_name=vname,
                view=64,
            )

    open_with_hits: list[tuple[str, str]] = []
    for ext in backend.enum_subkeys("HKCU", r"Software\Classes", 64):
        if not ext.startswith("."):
            continue
        ow_root = f"Software\\Classes\\{ext}\\OpenWithList"
        for sk in backend.enum_subkeys("HKCU", ow_root, 64):
            if matches_terms(sk, terms):
                open_with_hits.append((ext, f"{ow_root}\\{sk}"))

    if len(open_with_hits) > 5:
        sample_exts = ", ".join(e for e, _ in open_with_hits[:8])
        more = f" 等共 {len(open_with_hits)} 种扩展名"
        add_finding(
            "HKCU",
            r"Software\Classes\<ext>\OpenWithList",
            "open_with",
            f"右键“打开方式”残留（{sample_exts}{more}）",
            view=64,
        )
    else:
        for ext, ow_path in open_with_hits:
            add_finding(
                "HKCU",
                ow_path,
                "open_with",
                f"右键“打开方式”残留（{ext}）",
                view=64,
            )

    # 7. 浏览器 NativeMessagingHosts
    nm_roots = (
        ("HKCU", r"Software\Google\Chrome\NativeMessagingHosts", 64, "Chrome"),
        ("HKLM", r"SOFTWARE\Google\Chrome\NativeMessagingHosts", 64, "Chrome"),
        ("HKLM", r"SOFTWARE\Google\Chrome\NativeMessagingHosts", 32, "Chrome"),
        ("HKCU", r"Software\Microsoft\Edge\NativeMessagingHosts", 64, "Edge"),
        ("HKLM", r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts", 64, "Edge"),
        ("HKLM", r"SOFTWARE\Microsoft\Edge\NativeMessagingHosts", 32, "Edge"),
    )
    for hive, base, view, browser in nm_roots:
        for sk in backend.enum_subkeys(hive, base, view):
            full_sk = f"{base}\\{sk}"
            def_str = str(backend.get_value(hive, full_sk, "", view) or "")
            if matches_terms(sk, terms) or matches_terms(def_str, terms):
                add_finding(
                    hive,
                    full_sk,
                    "native_host",
                    f"{browser} 原生消息通信宿：{def_str or sk}",
                    view=view,
                )

    return findings, warnings


# ---------------------------------------------------------------------------
# Probe 3: 隐藏 Windows 应用包（MSIX / Get-AppxPackage）
# ---------------------------------------------------------------------------

def probe_appx(
    terms: list[str],
    *,
    runner: RunnerFn | None = None,
) -> list[dict]:
    """查询隐藏 MSIX/商店应用包并在 Python 侧按关键词过滤（不拼接用户输入）。"""
    if runner is None and os.name != "nt":
        return []
    run = runner or _default_runner
    rc, stdout, _ = run(["powershell", "-NoProfile", "-Command", _APPX_PS_SCRIPT])
    if rc != 0:
        return []
    try:
        items = _parse_json_list(_decode_bytes(stdout))
    except json.JSONDecodeError:
        return []

    findings: list[dict] = []
    for pkg in items:
        name = str(pkg.get("Name") or "")
        full_name = str(pkg.get("PackageFullName") or "")
        inst_loc = str(pkg.get("InstallLocation") or "")
        status = str(pkg.get("Status") or "")
        if matches_terms(f"{name} {full_name}", terms):
            findings.append(
                {
                    "category": "appx",
                    "subcat": "msix",
                    "path": full_name or name,
                    "size": 0,
                    "requires_admin": False,
                    "detail": f"隐藏 Windows 应用包（状态：{status or '未知'}）"
                    + (f" | {inst_loc}" if inst_loc else ""),
                    "install_location": inst_loc,
                    "locked_by": [],
                }
            )
    return findings


# ---------------------------------------------------------------------------
# Probe 4: 后台驻留（进程 / 服务 / 计划任务）
# ---------------------------------------------------------------------------

def probe_runtime(
    terms: list[str],
    *,
    runner: RunnerFn | None = None,
) -> list[dict]:
    """查询当前进程、Windows 服务与计划任务并在 Python 侧过滤（排除自身进程）。"""
    if runner is None and os.name != "nt":
        return []
    run = runner or _default_runner
    rc, stdout, _ = run(["powershell", "-NoProfile", "-Command", _RUNTIME_PS_SCRIPT])
    if rc != 0:
        return []
    raw_text = _decode_bytes(stdout).strip().lstrip("\ufeff")
    if not raw_text:
        return []
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError:
        return []
    if not isinstance(data, dict):
        return []

    def _as_list(val: Any) -> list[dict]:
        if isinstance(val, dict):
            return [val]
        if isinstance(val, list):
            return [x for x in val if isinstance(x, dict)]
        return []

    findings: list[dict] = []
    my_pid = os.getpid()

    # 进程
    for p in _as_list(data.get("processes")):
        pid = p.get("ProcessId")
        try:
            pid_int = int(pid)
        except (TypeError, ValueError):
            pid_int = -1
        if pid_int == my_pid:
            continue
        pname = str(p.get("Name") or "")
        exe = str(p.get("ExecutablePath") or "")
        cmdline = str(p.get("CommandLine") or "")
        cmd_low = cmdline.lower()
        if "cleaner.py" in cmd_low or "remnant_scan.py" in cmd_low:
            continue
        if matches_terms(f"{pname} {exe} {cmdline}", terms):
            findings.append(
                {
                    "category": "process",
                    "subcat": "process",
                    "path": f"{pname} (PID {pid_int})",
                    "size": 0,
                    "requires_admin": False,
                    "detail": exe or cmdline or "运行中进程",
                    "pid": pid_int,
                    "locked_by": [],
                }
            )

    # 服务
    for s in _as_list(data.get("services")):
        sname = str(s.get("Name") or "")
        dname = str(s.get("DisplayName") or "")
        state = str(s.get("State") or "")
        start_mode = str(s.get("StartMode") or "")
        pathname = str(s.get("PathName") or "")
        if matches_terms(f"{sname} {dname} {pathname}", terms):
            findings.append(
                {
                    "category": "service",
                    "subcat": "service",
                    "path": f"{sname}" + (f" ({dname})" if dname and dname != sname else ""),
                    "size": 0,
                    "requires_admin": True,
                    "detail": f"状态：{state} | 启动：{start_mode}" + (f" | {pathname}" if pathname else ""),
                    "locked_by": [],
                }
            )

    # 计划任务
    for t in _as_list(data.get("tasks")):
        tpath = str(t.get("TaskPath") or "")
        tname = str(t.get("TaskName") or "")
        state = str(t.get("State") or "")
        actions = str(t.get("Actions") or "")
        if matches_terms(f"{tpath} {tname} {actions}", terms):
            findings.append(
                {
                    "category": "task",
                    "subcat": "task",
                    "path": f"{tpath}{tname}",
                    "size": 0,
                    "requires_admin": True,
                    "detail": f"状态：{state}" + (f" | 动作：{actions}" if actions else ""),
                    "locked_by": [],
                }
            )

    return findings


# ---------------------------------------------------------------------------
# Probe 5: DLL 文件占用溯源（tasklist /m）
# ---------------------------------------------------------------------------

def probe_dll_locks(
    dll_candidates: list[dict],
    fs_findings: list[dict],
    *,
    runner: RunnerFn | None = None,
) -> list[dict]:
    """调用 tasklist /m 检查哪些进程正在加载残留 DLL，返回 locked_file 条目并回填 fs_findings。"""
    if not dll_candidates:
        return []
    if runner is None and os.name != "nt":
        return []
    run = runner or _default_runner

    by_dll_name: dict[str, list[dict]] = {}
    for cand in dll_candidates:
        name = str(cand.get("dll_name") or "").strip()
        if not name:
            continue
        key = name.lower()
        if key not in by_dll_name and len(by_dll_name) >= 15:
            continue
        by_dll_name.setdefault(key, []).append(cand)

    fs_by_norm = {_norm_key(f["path"]): f for f in fs_findings}
    lock_findings: list[dict] = []
    seen_locks: set[tuple[str, int]] = set()

    for dll_cands in by_dll_name.values():
        dll_name = dll_cands[0]["dll_name"]
        rc, stdout, _ = run(["tasklist", "/m", dll_name, "/fo", "csv", "/nh"])
        if rc != 0:
            continue
        text = _decode_bytes(stdout).strip()
        if not text:
            continue

        reader = csv.reader(io.StringIO(text))
        for row in reader:
            if len(row) < 2:
                continue
            proc_name = row[0].strip()
            pid_str = row[1].strip()
            if not pid_str.isdigit():
                continue
            pid_int = int(pid_str)
            sig = (dll_name.lower(), pid_int)
            if sig in seen_locks:
                continue
            seen_locks.add(sig)

            lock_info = {"name": proc_name, "pid": pid_int, "dll": dll_name}
            matched_paths: list[str] = []
            for cand in dll_cands:
                owner_norm = _norm_key(cand.get("owner_path") or cand["dll_path"])
                fs_item = fs_by_norm.get(owner_norm)
                if fs_item is not None:
                    locks = fs_item.setdefault("locked_by", [])
                    if lock_info not in locks:
                        locks.append(lock_info)
                dp = cand["dll_path"]
                if dp not in matched_paths:
                    matched_paths.append(dp)

            lock_findings.append(
                {
                    "category": "locked_file",
                    "subcat": "dll_lock",
                    "path": matched_paths[0] if matched_paths else dll_name,
                    "size": 0,
                    "requires_admin": False,
                    "detail": f"被进程占用：{proc_name} (PID {pid_int}) 正在加载 {dll_name}",
                    "locked_by": [lock_info],
                }
            )

    return lock_findings


# ---------------------------------------------------------------------------
# 总控与终端报告格式化
# ---------------------------------------------------------------------------

def scan_remnants(
    keyword: str,
    rules: dict,
    *,
    exact: bool = False,
    extra_roots: list[Path] | None = None,
    skip_runtime: bool = False,
    skip_appx: bool = False,
    skip_locks: bool = False,
) -> dict:
    """执行只读软件卸载残留全面扫描，返回结构化报告字典。"""
    t0 = time.perf_counter()
    rem_rules = rules.get("remnant_scan", {})
    ok, err = validate_keyword(keyword, rem_rules)
    if not ok:
        raise ValueError(err)

    terms = expand_terms(keyword, rem_rules, exact=exact)
    fs_findings, dll_candidates = probe_filesystem(terms, rem_rules, extra_roots=extra_roots)
    reg_findings, reg_warnings = probe_registry(terms)

    # 将定向 CLSID 中发现的 DLL 路径也纳入占用检测候选
    seen_dlls = {_norm_key(c["dll_path"]) for c in dll_candidates}
    for rf in reg_findings:
        dp = str(rf.get("dll_path") or "").strip()
        if dp and dp.lower().endswith(".dll"):
            dk = _norm_key(dp)
            if dk not in seen_dlls and Path(dp).is_file():
                seen_dlls.add(dk)
                dll_candidates.append(
                    {
                        "dll_name": Path(dp).name,
                        "dll_path": dp,
                        "owner_path": str(Path(dp).parent),
                    }
                )

    appx_findings = [] if skip_appx else probe_appx(terms)
    runtime_findings = [] if skip_runtime else probe_runtime(terms)
    lock_findings = [] if skip_locks else probe_dll_locks(dll_candidates, fs_findings)

    all_findings = fs_findings + reg_findings + appx_findings + runtime_findings + lock_findings
    elapsed_sec = round(time.perf_counter() - t0, 2)

    by_cat: dict[str, int] = {}
    for f in all_findings:
        cat = f["category"]
        by_cat[cat] = by_cat.get(cat, 0) + 1

    total_bytes = sum(int(f.get("size", 0)) for f in fs_findings)
    admin_count = sum(1 for f in all_findings if f.get("requires_admin"))
    locked_count = len(lock_findings)

    return {
        "version": VERSION,
        "mode": "remnant_scan_readonly",
        "keyword": keyword.strip(),
        "exact": exact,
        "terms": terms,
        "elapsed_sec": elapsed_sec,
        "summary": {
            "total_findings": len(all_findings),
            "total_bytes": total_bytes,
            "by_category": by_cat,
            "admin_count": admin_count,
            "locked_count": locked_count,
        },
        "warnings": reg_warnings,
        "findings": all_findings,
    }


def format_remnant_report(result: dict) -> str:
    """将残留扫描结果格式化为清晰易读的中文终端摘要。"""
    s = result["summary"]
    terms_txt = ", ".join(result["terms"])
    lines = [
        f"Scavenger v{result['version']} 软件卸载残留探针（只读模式，未改动任何文件/注册表/进程）",
        f"关键词：{result['keyword']}  |  搜索词（{'精确' if result['exact'] else '含别名'}）：{terms_txt}",
        f"耗时：{result['elapsed_sec']:.2f}s  |  共发现：{s['total_findings']} 项  |  "
        f"文件逻辑大小：{_format_size(s['total_bytes'])}  |  "
        f"需管理员：{s['admin_count']} 项  |  文件占用：{s['locked_count']} 项",
    ]

    warnings = result.get("warnings") or []
    if warnings:
        lines.append("\n[提示 / 警告]")
        for w in warnings:
            lines.append(f"  ! {w}")

    if s["total_findings"] == 0:
        lines.append("\n非常干净！没有发现匹配该软件的任何底层残留。")
        return "\n".join(lines)

    grouped: dict[str, list[dict]] = {}
    for f in result["findings"]:
        grouped.setdefault(f["category"], []).append(f)

    order = ["locked_file", "process", "service", "task", "appx", "filesystem", "registry"]
    for cat in order:
        items = grouped.get(cat)
        if not items:
            continue
        label = CATEGORY_LABELS.get(cat, cat)
        lines.append(f"\n=== {label}（{len(items)} 项）===")
        for item in items:
            tags: list[str] = []
            if item.get("requires_admin"):
                tags.append("需管理员")
            locks = item.get("locked_by") or []
            if locks and cat != "locked_file":
                lock_desc = ", ".join(f"{lk['name']}(PID {lk['pid']})" for lk in locks)
                tags.append(f"被占用: {lock_desc}")
            tag_str = f" [{' | '.join(tags)}]" if tags else ""
            size_str = f" ({_format_size(int(item['size']))})" if item.get("size", 0) > 0 else ""
            lines.append(f"  • {item['path']}{size_str}{tag_str}")
            if item.get("detail"):
                lines.append(f"      {item['detail']}")

    lines.append("\n提示：以上为只读扫描结果。可加 --report report.json 导出 JSON，或加 --gui 打开只读可视化报告窗口。")
    return "\n".join(lines)
