"""v0.7.0 软件卸载残留探针（只读版）单元测试。

全部测试使用临时目录与内存 mock，绝不接触真实用户文件或修改系统注册表。
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "src"))

import actions  # noqa: E402
import cleaner  # noqa: E402
import confirm_ui  # noqa: E402
import remnant_scan  # noqa: E402


class FakeRegBackend:
    """内存模拟注册表后端（区分 HKCU/HKLM 与 64/32 位视图）。"""

    def __init__(self, tree: dict[tuple[str, int], dict[str, dict[str, Any]]]) -> None:
        # tree[(hive, view)] = { "normalized_subkey_lower": { "__raw__": str, value_name: val, ... } }
        self._norm: dict[tuple[str, int], dict[str, dict[str, Any]]] = {}
        self._children: dict[tuple[str, int], dict[str, list[str]]] = {}
        for (hive, view), keys in tree.items():
            hkey = (hive.upper(), view)
            norm_keys = self._norm.setdefault(hkey, {})
            children_map = self._children.setdefault(hkey, {})
            for raw_path, vals in keys.items():
                parts = [p for p in raw_path.strip("\\").split("\\") if p]
                for i in range(len(parts)):
                    cur_raw = "\\".join(parts[: i + 1])
                    cur_low = cur_raw.lower()
                    if cur_low not in norm_keys:
                        norm_keys[cur_low] = {"__raw__": cur_raw, "__vals__": {}}
                    if i > 0:
                        parent_low = "\\".join(parts[:i]).lower()
                        clist = children_map.setdefault(parent_low, [])
                        if parts[i] not in clist:
                            clist.append(parts[i])
                norm_keys["\\".join(parts).lower()]["__vals__"].update(vals)

    def key_exists(self, hive: str, subkey: str, view: int = 64) -> bool:
        return subkey.strip("\\").lower() in self._norm.get((hive.upper(), view), {})

    def enum_subkeys(self, hive: str, subkey: str, view: int = 64) -> list[str]:
        return list(self._children.get((hive.upper(), view), {}).get(subkey.strip("\\").lower(), []))

    def enum_values(self, hive: str, subkey: str, view: int = 64) -> list[tuple[str, Any]]:
        rec = self._norm.get((hive.upper(), view), {}).get(subkey.strip("\\").lower())
        if not rec:
            return []
        return list(rec["__vals__"].items())

    def get_value(self, hive: str, subkey: str, value_name: str = "", view: int = 64) -> Any | None:
        rec = self._norm.get((hive.upper(), view), {}).get(subkey.strip("\\").lower())
        if not rec:
            return None
        return rec["__vals__"].get(value_name)


def test_keyword_validation_and_aliases():
    rules = cleaner.load_rules()
    rem = rules["remnant_scan"]

    # 过短英文拒绝
    for bad in ("", "  ", "a", "ab"):
        ok, msg = remnant_scan.validate_keyword(bad, rem)
        assert not ok, f"应当拒绝过短关键词：{bad!r}"
        assert msg

    # 2 字中文放行；1 字中文拒绝
    assert remnant_scan.validate_keyword("百度", rem)[0] is True
    assert remnant_scan.validate_keyword("百", rem)[0] is False

    # 核心系统与代理关键词拒绝
    for prot in ("windows", "system32", "clash", "wireguard", "Windows", "CLASH"):
        ok, msg = remnant_scan.validate_keyword(prot, rem)
        assert not ok, f"应当拒绝受保护关键词：{prot}"
        assert "受保护" in msg

    # 别名扩展与 --exact
    baidu_terms = remnant_scan.expand_terms("baidu", rem, exact=False)
    assert "baidu" in baidu_terms
    assert "yunshell" in baidu_terms
    assert "yunguanjia" in baidu_terms
    assert "baidunetdisk" in baidu_terms

    exact_terms = remnant_scan.expand_terms("baidu", rem, exact=True)
    assert exact_terms == ["baidu"]
    print("test_keyword_validation_and_aliases 通过！")


def test_filesystem_probe_isolation_and_dedup():
    rules = cleaner.load_rules()
    rem = rules["remnant_scan"]

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        # 匹配的顶层目录（含嵌套匹配子目录与 DLL）
        app_dir = root / "FakeStubbornApp"
        (app_dir / "nested_fakestubbornapp_cache").mkdir(parents=True)
        (app_dir / "FakeShell.dll").write_bytes(b"dll" * 100)
        (app_dir / "nested_fakestubbornapp_cache" / "data.bin").write_bytes(b"x" * 200)

        # 不匹配的普通目录 + 白名单目录
        other = root / "NormalApp"
        other.mkdir()
        (other / "FakeStubbornApp_setup.exe").write_bytes(b"setup" * 50)

        # 硬保护系统文件（即使名字符合也不得返回）
        (root / "pagefile.sys").write_bytes(b"sys")

        # 回收站目录应跳过
        rec = root / "$RECYCLE.BIN"
        rec.mkdir()
        (rec / "FakeStubbornApp_deleted").mkdir()

        # 同时传入父目录和嵌套子目录，验证去重（不得重复列出子项）
        specs = [(root, 2), (app_dir, 1)]
        terms = ["fakestubbornapp", "pagefile"]
        findings, dlls = remnant_scan.probe_filesystem(terms, rem, search_specs=specs)

        paths = {Path(f["path"]).name for f in findings}
        assert "FakeStubbornApp" in paths, paths
        assert "FakeStubbornApp_setup.exe" in paths, paths
        assert "nested_fakestubbornapp_cache" not in paths, f"已被父目录覆盖，不应重复列出：{paths}"
        assert "pagefile.sys" not in paths, f"硬保护系统文件不应命中：{paths}"
        assert "FakeStubbornApp_deleted" not in paths, f"回收站内容不应命中：{paths}"

        # 验证 DLL 候选提取
        dll_names = {d["dll_name"] for d in dlls}
        assert "FakeShell.dll" in dll_names, dll_names

        # 验证大小统计
        app_entry = next(f for f in findings if Path(f["path"]).name == "FakeStubbornApp")
        assert app_entry["size"] == 300 + 200
        assert app_entry["file_count"] == 2
    print("test_filesystem_probe_isolation_and_dedup 通过！")


def test_registry_probe_mock_backend():
    guid = "{6D85624F-305A-491D-8848-C1927AA0D790}"
    typelib_guid = "{75711486-6BB1-4C76-853A-F3B7763FACF4}"
    fake_tree = {
        ("HKCU", 64): {
            r"Software\Baidu\BaiduYunGuanjia": {},
            r"Software\Baidu\OtherSiblingApp": {},
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run": {
                "BaiduYunDetect": b"\x03\x00",
            },
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.jpg\UserChoice": {
                "ProgID": "BaiduNetdiskImageViewerAssociations",
            },
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\FileExts\.txt\UserChoice": {
                "ProgID": "txtfilelegacy",
            },
            r"Software\Classes\Applications\BaiduNetdisk.open\shell\open\command": {
                "": r'"D:\fake\BaiduNetdisk.exe" "%1"',
            },
            r"Software\RegisteredApplications": {
                "BaiduNetdiskImageViewer": r"Software\Baidu\BaiduNetdiskImageViewer\Capabilities",
            },
            r"Software\Classes\.mp4\OpenWithList\BaiduNetdisk.open": {},
        },
        ("HKLM", 64): {
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\BaiduApp": {
                "DisplayName": "百度网盘",
                "InstallLocation": r"D:\fake\BaiduNetdisk",
            },
            r"SOFTWARE\Classes\*\shellex\ContextMenuHandlers\YunShellExt": {
                "": guid,
            },
            rf"SOFTWARE\Classes\CLSID\{guid}": {
                "": "YunShellExtContextMenu Class",
            },
            rf"SOFTWARE\Classes\CLSID\{guid}\InprocServer32": {
                "": r"D:\fake\BaiduNetdisk\YunShellExtV164.dll",
            },
            rf"SOFTWARE\Classes\CLSID\{guid}\TypeLib": {
                "": typelib_guid,
            },
            rf"SOFTWARE\Classes\TypeLib\{typelib_guid}": {
                "": "YunShellExt 1.0 Type Library",
            },
        },
        ("HKLM", 32): {
            r"SOFTWARE\Baidu\BaiduYunGuanjia": {},
            rf"SOFTWARE\Classes\CLSID\{guid}\InprocServer32": {
                "": r"D:\fake\BaiduNetdisk\YunShellExtV1.dll",
            },
        },
    }

    backend = FakeRegBackend(fake_tree)
    terms = ["baidu", "baidunetdisk", "yunshell", "yunguanjia", "百度网盘"]
    findings, warnings = remnant_scan.probe_registry(terms, backend=backend)

    # 兄弟子键警告
    assert any("OtherSiblingApp" in w for w in warnings), warnings

    subcats = {f["subcat"] for f in findings}
    for expected in ("software", "uninstall", "startup", "context_menu", "clsid", "typelib", "file_assoc_hijack", "file_assoc", "registered_app", "open_with"):
        assert expected in subcats, f"缺少子类别 {expected}，实际：{subcats}"

    # 权限标记：HKLM 需管理员，HKCU 不需管理员
    for f in findings:
        assert f["requires_admin"] == (f["hive"] == "HKLM"), f

    # 不应误报正常 .txt 关联
    assert not any(".txt" in f["path"] for f in findings), findings

    # 验证定向 CLSID 追踪提取到 DLL 路径
    assert any("YunShellExtV164.dll" in f.get("dll_path", "") for f in findings), findings
    print("test_registry_probe_mock_backend 通过！")


def test_appx_runtime_and_dll_lock_parsers():
    terms = ["baidu", "yunshell"]

    # 1. probe_appx：空输出、单对象 dict、数组 list
    empty_runner = lambda cmd: (0, b"", b"")
    assert remnant_scan.probe_appx(terms, runner=empty_runner) == []

    single_json = json.dumps(
        {
            "Name": "BaiduNetdisk.DesktopSyncClient",
            "PackageFullName": "BaiduNetdisk.DesktopSyncClient_7.17.5.6_neutral__r5kxaep58dem0",
            "InstallLocation": r"C:\Program Files\WindowsApps\Baidu",
            "Status": "Ok",
        }
    ).encode("utf-8")
    appx_single = remnant_scan.probe_appx(terms, runner=lambda cmd: (0, single_json, b""))
    assert len(appx_single) == 1
    assert appx_single[0]["category"] == "appx"

    list_json = json.dumps(
        [
            {"Name": "Microsoft.Photos", "PackageFullName": "Microsoft.Photos_1", "Status": "Ok"},
            {"Name": "BaiduNetdisk.Sync", "PackageFullName": "BaiduNetdisk.Sync_1", "Status": "Ok"},
        ]
    ).encode("utf-8")
    appx_list = remnant_scan.probe_appx(terms, runner=lambda cmd: (0, list_json, b""))
    assert len(appx_list) == 1 and "BaiduNetdisk.Sync" in appx_list[0]["path"]

    # 2. probe_runtime：单对象/数组 + 排除自身进程与 cleaner.py/remnant_scan.py 命令行
    rt_json = json.dumps(
        {
            "processes": [
                {"ProcessId": os.getpid(), "Name": "python.exe", "CommandLine": "baidu"},
                {"ProcessId": 9991, "Name": "python.exe", "CommandLine": "python src/cleaner.py remnant baidu"},
                {"ProcessId": 9992, "Name": "BaiduDetect.exe", "ExecutablePath": r"D:\baidu\BaiduDetect.exe", "CommandLine": ""},
            ],
            "services": {"Name": "BaiduSvc", "DisplayName": "Baidu Service", "State": "Running", "StartMode": "Auto", "PathName": r"D:\baidu\svc.exe"},
            "tasks": [{"TaskPath": "\\", "TaskName": "BaiduUpdate", "State": "Ready", "Actions": r"D:\baidu\upd.exe"}],
        }
    ).encode("utf-8")
    rt_hits = remnant_scan.probe_runtime(terms, runner=lambda cmd: (0, rt_json, b""))
    rt_cats = [f["category"] for f in rt_hits]
    assert rt_cats.count("process") == 1, rt_hits
    assert "BaiduDetect.exe" in next(f["path"] for f in rt_hits if f["category"] == "process")
    assert rt_cats.count("service") == 1, rt_hits
    assert rt_cats.count("task") == 1, rt_hits

    # 3. probe_dll_locks：中文无匹配、英文无匹配、真实命中 LumeIconHost.exe
    fs_findings = [{"category": "filesystem", "path": r"D:\passion\BaiduNetdisk", "locked_by": []}]
    dll_cands = [{"dll_name": "YunShellExtV164.dll", "dll_path": r"D:\passion\BaiduNetdisk\YunShellExtV164.dll", "owner_path": r"D:\passion\BaiduNetdisk"}]

    zh_none = "信息: 没有运行的任务匹配指定标准。\r\n".encode("gbk")
    assert remnant_scan.probe_dll_locks(dll_cands, fs_findings, runner=lambda cmd: (0, zh_none, b"")) == []

    en_none = b"INFO: No tasks are running which match the specified criteria.\r\n"
    assert remnant_scan.probe_dll_locks(dll_cands, fs_findings, runner=lambda cmd: (0, en_none, b"")) == []

    hit_csv = b'"LumeIconHost.exe","30568","YunShellExtV164.dll"\r\n'
    locks = remnant_scan.probe_dll_locks(dll_cands, fs_findings, runner=lambda cmd: (0, hit_csv, b""))
    assert len(locks) == 1
    assert "LumeIconHost.exe" in locks[0]["detail"]
    assert "30568" in locks[0]["detail"]
    assert fs_findings[0]["locked_by"] == [{"name": "LumeIconHost.exe", "pid": 30568, "dll": "YunShellExtV164.dll"}]
    print("test_appx_runtime_and_dll_lock_parsers 通过！")


def test_cli_remnant_guardrails_and_readonly():
    # 安全拒绝测试（exit 2）
    for bad in ("ab", "windows", "clash"):
        r = subprocess.run(
            [sys.executable, str(HERE / "src" / "cleaner.py"), "remnant", bad],
            capture_output=True, text=True, encoding="utf-8",
        )
        assert r.returncode == 2, f"期望拒绝 {bad}，实际 returncode={r.returncode}, stderr={r.stderr}"
        assert "拒绝扫描" in r.stderr, r.stderr

    # 只读扫描测试（仅针对独一无二的假关键词）
    kw = "scavengertestxyz999"
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        fake_dir = tmp / f"{kw}_folder"
        fake_dir.mkdir()
        fake_file = fake_dir / "keep.txt"
        fake_file.write_text("hello", encoding="utf-8")
        report_path = tmp / "remnant_report.json"

        r = subprocess.run(
            [
                sys.executable, str(HERE / "src" / "cleaner.py"),
                "remnant", kw, "--exact",
                "--extra-roots", str(tmp),
                "--skip-runtime", "--skip-appx", "--skip-locks",
                "--report", str(report_path),
            ],
            capture_output=True, text=True, encoding="utf-8",
        )
        assert r.returncode == 0, r.stderr
        assert report_path.exists()
        data = json.loads(report_path.read_text(encoding="utf-8"))
        assert data["version"] == "0.7.0"
        assert data["mode"] == "remnant_scan_readonly"
        assert data["terms"] == [kw]
        assert any(f["category"] == "filesystem" and kw in f["path"].lower() for f in data["findings"]), data
        # 确保只读：文件完好无损
        assert fake_file.read_text(encoding="utf-8") == "hello"
    print("test_cli_remnant_guardrails_and_readonly 通过！")


def test_ui_symbol_exists():
    assert hasattr(confirm_ui, "show_remnant_report_dialog")
    assert confirm_ui.VERSION == actions.VERSION == "0.7.0"
    print("test_ui_symbol_exists 通过！")


if __name__ == "__main__":
    test_keyword_validation_and_aliases()
    test_filesystem_probe_isolation_and_dedup()
    test_registry_probe_mock_backend()
    test_appx_runtime_and_dll_lock_parsers()
    test_cli_remnant_guardrails_and_readonly()
    test_ui_symbol_exists()
    print(f"v{actions.VERSION} 全部软件卸载残留探针测试通过！")
