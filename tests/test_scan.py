"""v0.6.1 扫描逻辑测试：造一个假桌面跑一遍，五类都要能挑出来。"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent


def build_fixture(base: Path) -> Path:
    desktop = base / "Desktop"
    downloads = base / "Downloads"
    desktop.mkdir(parents=True)
    downloads.mkdir(parents=True)
    # 安装包残留 + 绿色免安装软件 + 软件卸载程序（后两者不应被误判为安装包）
    (downloads / "setup-1.2.3.exe").write_bytes(b"x" * 1024)
    (downloads / "tool.msi").write_bytes(b"x" * 512)
    (desktop / "Plain Craft Launcher.exe").write_bytes(b"x" * 2048)
    app_dir = desktop / "SomeApp"
    (app_dir / "uninstaller").mkdir(parents=True)
    (app_dir / "Uninstall.exe").write_bytes(b"x" * 512)
    (app_dir / "uninstaller" / "installer.exe").write_bytes(b"x" * 512)
    # 快捷方式 + 系统文件（绝不能进任何清单）
    (desktop / "App.lnk").write_bytes(b"lnk")
    (desktop / "Game.url").write_text("[InternetShortcut]")
    (desktop / "desktop.ini").write_text("[.ShellClassInfo]")
    (desktop / "pagefile.sys").write_bytes(b"sys" * 100)
    (desktop / "bootTel.dat").write_bytes(b"dat")
    (desktop / "DumpStack.log.tmp").write_bytes(b"tmp")
    wpsys = desktop / "WpSystem"
    wpsys.mkdir()
    (wpsys / "should_skip.tmp").write_text("skip")
    # 临时文件（不应重复进整理清单）
    (downloads / "crash.log").write_text("log")
    (desktop / "tempfile.tmp").write_text("tmp")
    (desktop / "~$paper.caj").write_text("lock")
    # 空文件 + 空文件夹 + 正常的 0 字节代码占位文件（不应被当成空垃圾）
    (desktop / "empty.txt").write_bytes(b"")
    (desktop / "空文件夹").mkdir()
    # 乱码文件 + 乱码文件夹
    (desktop / "锟斤拷报告.docx").write_text("x")
    (desktop / "锟斤拷目录").mkdir()
    (desktop / "锟斤拷目录" / "inside.txt").write_text("ok")
    # 放错地方：图片跑到“文档”文件夹里
    docs = desktop / "文档"
    docs.mkdir()
    (docs / "photo.jpg").write_bytes(b"y" * 10)
    # 没归类的顶层散落文件 + 有“家”的顶层散落文件
    (desktop / "mystery.xyz").write_text("?")
    (downloads / "helper.py").write_text("print('ok')")
    # 用户已建好的项目子文件夹（不应被拆散，且 0 字节 __init__.py 不算空垃圾）
    proj = desktop / "my-project"
    proj.mkdir()
    (proj / "__init__.py").write_bytes(b"")
    (proj / "app.py").write_text("print(1)")
    (proj / "index.html").write_text("<h1>hi</h1>")
    # 重复文件夹：同名、同内容清单（含嵌套子目录，子目录不应被重复展开）
    for parent in (desktop, downloads):
        dup = parent / "备份"
        sub = dup / "子层"
        sub.mkdir(parents=True)
        (dup / "a.txt").write_text("same")
        (sub / "b.txt").write_text("same2")
    return desktop


def test_scan_finds_all_five_categories():
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        desktop = build_fixture(base)
        downloads = base / "Downloads"
        report = base / "report.json"
        r = subprocess.run(
            [sys.executable, str(HERE / "src" / "cleaner.py"), "scan",
             "--roots", str(desktop), str(downloads), "--report", str(report)],
            capture_output=True, text=True, encoding="utf-8")
        assert r.returncode == 0, r.stderr
        assert "候选文件逻辑大小（按路径去重，非预计释放空间）" in r.stdout, r.stdout
        data = json.loads(report.read_text(encoding="utf-8"))
        cats = data["by_category"]
        for needed in ("installer_leftovers", "uncertain_exe", "temp_files", "empty_items",
                       "garbled_files", "duplicate_folders", "organize"):
            assert needed in cats, f"没挑出 {needed}：{cats}"
        all_names = {Path(f["path"]).name for f in data["findings"]}
        # 0. 系统文件 & WpSystem 绝对不能出现在任何清单里
        for forbidden in ("pagefile.sys", "bootTel.dat", "DumpStack.log.tmp", "should_skip.tmp"):
            assert forbidden not in all_names, f"系统文件被误报：{forbidden}"
        # 1. 绿色软件与独立目录下卸载器不应被判成安装包；桌面孤立 exe 归入不确定
        installers = {Path(f["path"]).name for f in data["findings"]
                      if f["category"] == "installer_leftovers"}
        assert installers == {"setup-1.2.3.exe", "tool.msi"}, installers
        uncertains = {Path(f["path"]).name for f in data["findings"]
                      if f["category"] == "uncertain_exe"}
        assert uncertains == {"Plain Craft Launcher.exe"}, uncertains
        # 1.5 临时规则收窄后：.log 和 ~$ 前缀不再算 temp_files，仅 .tmp/.cache 命中
        temps = {Path(f["path"]).name for f in data["findings"]
                 if f["category"] == "temp_files"}
        assert temps == {"tempfile.tmp"}, temps
        # 2. 快捷方式、desktop.ini、项目子目录、临时文件、.exe、未知后缀都不应进 organize；
        #    顶层已知类型散落文件、放错分类文件夹文件应进 organize
        org_map = {Path(f["path"]).name: f["proposed_dest"]
                   for f in data["findings"] if f["category"] == "organize"}
        assert set(org_map) == {
            "photo.jpg", "helper.py"
        }, org_map
        assert "mystery.xyz" not in org_map, "未知后缀不应进 organize"
        assert not any(
            f["path"].lower().endswith(".exe")
            for f in data["findings"]
            if f["category"] == "organize"
        ), "任何 .exe 都不应进入 organize"
        assert "/图片/photo.jpg" in org_map["photo.jpg"]
        assert "/代码脚本/helper.py" in org_map["helper.py"]
        # 3. 0 字节 __init__.py 不算空垃圾；空文件原因注明占位/标记文件
        empty_items = {Path(f["path"]).name: f["reason"] for f in data["findings"]
                       if f["category"] == "empty_items"}
        assert "__init__.py" not in empty_items, empty_items
        assert "占位/标记文件" in empty_items["empty.txt"], empty_items["empty.txt"]
        # 4. 重复文件夹只报顶层“备份”，不重复展开里面的“子层”，且明确说明未核对文件内容
        dup_items = [f for f in data["findings"] if f["category"] == "duplicate_folders"]
        dup_names = [Path(f["path"]).name for f in dup_items]
        assert dup_names == ["备份", "备份"], dup_names
        assert all("仅文件名+大小清单相同，未核对文件内容" in f["reason"] for f in dup_items)
        # 5. 乱码文件和乱码文件夹都能挑出
        garbled_names = {Path(f["path"]).name for f in data["findings"]
                         if f["category"] == "garbled_files"}
        assert garbled_names == {"锟斤拷报告.docx", "锟斤拷目录"}, garbled_names
        # 乱码文件、重复文件夹只进清单，不动文件：源文件都还在
        assert (desktop / "锟斤拷报告.docx").exists()
        assert (desktop / "备份" / "a.txt").exists()
        print("五类 + 整理建议 + 系统文件保护 + 去噪都通过，源文件一个没动。")
        print(json.dumps(cats, ensure_ascii=False))


def test_exe_classification():
    """覆盖安装包、便携绿色软件、不确定程序、卸载器保护、.exe 不进整理五大场景。"""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        desktop = base / "Desktop"
        downloads = base / "Downloads"
        desktop.mkdir()
        downloads.mkdir()

        # 1. 安装包残留（无配套且含安装关键词，或 .msi）
        (downloads / "setup-1.2.3.exe").write_bytes(b"1" * 100)
        (downloads / "tool.msi").write_bytes(b"1" * 100)
        (desktop / "AppInstaller.exe").write_bytes(b"1" * 100)
        only_setup_dir = downloads / "OnlySetupDir"
        only_setup_dir.mkdir()
        (only_setup_dir / "vcredist_x64.exe").write_bytes(b"1" * 100)
        # 扫描根目录顶层的普通 .json 不能让顶层 .exe 误判为便携软件
        (desktop / "notes.json").write_text("{}", encoding="utf-8")

        # 2. 便携/绿色软件（独立子文件夹 + 配套文件或非空资源子目录 -> 直接跳过保护）
        portable_app = desktop / "PortableApp"
        portable_app.mkdir()
        (portable_app / "MyApp.exe").write_bytes(b"1" * 100)
        (portable_app / "core.dll").write_bytes(b"dll")

        green_tool = downloads / "GreenTool"
        green_tool.mkdir()
        (green_tool / "tool.exe").write_bytes(b"1" * 100)
        (green_tool / "config.ini").write_text("[app]", encoding="utf-8")

        resource_app = desktop / "ResourceApp"
        (resource_app / "data").mkdir(parents=True)
        (resource_app / "launcher.exe").write_bytes(b"1" * 100)
        (resource_app / "data" / "save.txt").write_text("save", encoding="utf-8")

        json_app = desktop / "JsonApp"
        json_app.mkdir()
        (json_app / "reader.exe").write_bytes(b"1" * 100)
        (json_app / "settings.json").write_text("{}", encoding="utf-8")

        # 3. 不确定程序（无关键词单独 exe / 下载目录孤立卸载器 / 信号冲突）
        (downloads / "WeChat3.9.exe").write_bytes(b"1" * 100)
        (desktop / "Plain Craft Launcher.exe").write_bytes(b"1" * 100)
        (downloads / "unins000.exe").write_bytes(b"1" * 100)
        solo_folder = desktop / "SoloFolder"
        solo_folder.mkdir()
        (solo_folder / "unknown.exe").write_bytes(b"1" * 100)
        unpacked_setup = downloads / "UnpackedSetup"
        unpacked_setup.mkdir()
        (unpacked_setup / "setup.exe").write_bytes(b"1" * 100)
        (unpacked_setup / "data.pak").write_bytes(b"pak")

        # 4. 卸载器保护（位于独立软件目录且有配套 -> 跳过不报）
        installed_app = desktop / "InstalledApp"
        installed_app.mkdir()
        (installed_app / "unins000.exe").write_bytes(b"1" * 100)
        (installed_app / "app.dll").write_bytes(b"dll")

        some_app = desktop / "SomeApp"
        (some_app / "uninstaller").mkdir(parents=True)
        (some_app / "Uninstall.exe").write_bytes(b"1" * 100)
        (some_app / "uninstaller" / "installer.exe").write_bytes(b"1" * 100)

        report = base / "report_exe.json"
        r = subprocess.run(
            [sys.executable, str(HERE / "src" / "cleaner.py"), "scan",
             "--roots", str(desktop), str(downloads), "--report", str(report)],
            capture_output=True, text=True,
        )
        assert r.returncode == 0, r.stderr
        data = json.loads(report.read_text(encoding="utf-8"))
        findings = data["findings"]

        by_cat: dict[str, set[str]] = {}
        for f in findings:
            by_cat.setdefault(f["category"], set()).add(Path(f["path"]).name)

        assert by_cat.get("installer_leftovers") == {
            "setup-1.2.3.exe", "tool.msi", "AppInstaller.exe", "vcredist_x64.exe"
        }, by_cat.get("installer_leftovers")

        assert by_cat.get("uncertain_exe") == {
            "WeChat3.9.exe", "Plain Craft Launcher.exe", "unins000.exe", "unknown.exe", "setup.exe"
        }, by_cat.get("uncertain_exe")

        # 便携绿色软件 & 独立目录卸载器不得出现在任何候选清单中
        all_reported_paths = {Path(f["path"]) for f in findings}
        for protected_path in (
            portable_app / "MyApp.exe",
            green_tool / "tool.exe",
            resource_app / "launcher.exe",
            json_app / "reader.exe",
            installed_app / "unins000.exe",
            some_app / "Uninstall.exe",
            some_app / "uninstaller" / "installer.exe",
        ):
            assert protected_path not in all_reported_paths, f"不应误报受保护文件：{protected_path}"

        # 5. .exe 绝对不能出现在 organize 中
        org_exes = [
            f["path"] for f in findings
            if f["category"] == "organize" and f["path"].lower().endswith(".exe")
        ]
        assert not org_exes, f"organize 绝不允许包含 .exe：{org_exes}"
        print("exe 五类细分场景测试通过！")


def test_backup_not_temp():
    """临时规则收窄：.bak / .log / .dmp / ~$ 不进 temp_files，仅 .tmp / .cache 命中。"""
    sys.path.insert(0, str(HERE / "src"))
    import cleaner

    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        desktop = Path(td) / "Desktop"
        desktop.mkdir()
        (desktop / "important.bak").write_text("backup", encoding="utf-8")
        (desktop / "app.log").write_text("log", encoding="utf-8")
        (desktop / "crash.dmp").write_bytes(b"dmp")
        (desktop / "~$paper.caj").write_text("lock", encoding="utf-8")
        (desktop / "scratch.tmp").write_text("tmp", encoding="utf-8")
        (desktop / "web.cache").write_text("cache", encoding="utf-8")

        res = cleaner.scan([desktop], rules)
        temp_names = {Path(f["path"]).name for f in res["findings"] if f["category"] == "temp_files"}
        assert "important.bak" not in temp_names, temp_names
        assert "app.log" not in temp_names, temp_names
        assert "crash.dmp" not in temp_names, temp_names
        assert "~$paper.caj" not in temp_names, temp_names
        assert temp_names == {"scratch.tmp", "web.cache"}, temp_names
        print("test_backup_not_temp 通过！")


def test_unknown_suffix_no_move():
    """未知扩展名不进 organize；顶层已知类型散落文件与放错分类文件仍正常进 organize。"""
    sys.path.insert(0, str(HERE / "src"))
    import cleaner

    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        desktop = Path(td) / "Desktop"
        desktop.mkdir()
        # 未知扩展名（不在 rules.json homes 中）
        (desktop / "mystery.xyz").write_text("unknown", encoding="utf-8")
        (desktop / "thesis.caj").write_text("caj", encoding="utf-8")
        # 已知类型顶层散落文件（验证 loose_in_root 未被误杀）
        (desktop / "report.pdf").write_bytes(b"%PDF-1.4")
        (desktop / "helper.py").write_text("print(1)", encoding="utf-8")
        # 放错分类文件夹的文件（验证 misplaced 保留）
        docs = desktop / "文档"
        docs.mkdir()
        (docs / "pic.png").write_bytes(b"png")

        res = cleaner.scan([desktop], rules)
        org_map = {
            Path(f["path"]).name: f["proposed_dest"]
            for f in res["findings"]
            if f["category"] == "organize"
        }
        assert "mystery.xyz" not in org_map, org_map
        assert "thesis.caj" not in org_map, org_map
        assert set(org_map) == {"report.pdf", "helper.py", "pic.png"}, org_map
        assert "/文档/report.pdf" in org_map["report.pdf"]
        assert "/代码脚本/helper.py" in org_map["helper.py"]
        assert "/图片/pic.png" in org_map["pic.png"]
        print("test_unknown_suffix_no_move 通过！")


def test_candidate_size_dedup():
    """同一文件同时命中多类候选时，total_candidate_bytes 按路径去重只统计一次。"""
    sys.path.insert(0, str(HERE / "src"))
    import cleaner

    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        desktop = Path(td) / "Desktop"
        downloads = Path(td) / "Downloads"
        desktop.mkdir()
        downloads.mkdir()

        # 同时命中 temp_files 和 garbled_files（1234 字节）
        (desktop / "锟斤拷缓存.tmp").write_bytes(b"a" * 1234)
        # 单独命中 temp_files（500 字节）
        (desktop / "plain.tmp").write_bytes(b"b" * 500)
        # 仅进 organize（不计入 total_candidate_bytes）
        (desktop / "note.txt").write_bytes(b"c" * 9999)
        # 重复文件夹（duplicate_folders size=0）
        for parent in (desktop, downloads):
            dup = parent / "同清单"
            dup.mkdir()
            (dup / "x.txt").write_bytes(b"d" * 100)

        res = cleaner.scan([desktop, downloads], rules)
        dual_cats = {
            f["category"]
            for f in res["findings"]
            if Path(f["path"]).name == "锟斤拷缓存.tmp"
        }
        assert dual_cats == {"temp_files", "garbled_files"}, dual_cats
        assert res["total_candidate_bytes"] == 1234 + 500, res["total_candidate_bytes"]
        print("test_candidate_size_dedup 通过！")


def test_scan_preserves_files():
    """扫描只读不改：扫描前后目录树与文件内容完全一致。"""
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        desktop = build_fixture(base)
        downloads = base / "Downloads"

        def snapshot(roots: list[Path]) -> dict[str, bytes | None]:
            snap: dict[str, bytes | None] = {}
            for root in roots:
                for p in sorted(root.rglob("*")):
                    rel = str(p.relative_to(base))
                    snap[rel] = None if p.is_dir() else p.read_bytes()
            return snap

        before = snapshot([desktop, downloads])
        r = subprocess.run(
            [sys.executable, str(HERE / "src" / "cleaner.py"), "scan",
             "--roots", str(desktop), str(downloads)],
            capture_output=True, text=True, encoding="utf-8",
        )
        assert r.returncode == 0, r.stderr
        after = snapshot([desktop, downloads])
        assert before == after, "扫描后文件树或内容被意外改动"
        print("test_scan_preserves_files 通过！")


if __name__ == "__main__":
    test_scan_finds_all_five_categories()
    test_exe_classification()
    test_backup_not_temp()
    test_unknown_suffix_no_move()
    test_candidate_size_dedup()
    test_scan_preserves_files()
