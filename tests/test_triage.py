"""v0.8.0 三灯决策视图测试（全程在临时目录跑，绝不碰用户真实文件或回收站）。"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "src"))

import actions  # noqa: E402
import cleaner  # noqa: E402
import confirm_ui  # noqa: E402


def test_triage_green_temp():
    """纯 .tmp/.cache 进绿灯；项目目录/.git/node_modules/便携软件目录内的缓存绝不进绿灯。"""
    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        desktop = base / "Desktop"
        desktop.mkdir()

        # 普通临时文件 -> 绿灯
        (desktop / "scratch.tmp").write_bytes(b"t" * 512)
        (desktop / "browser_chrome.cache").write_bytes(b"c" * 256)

        # 项目目录（含 .git 与 package.json）内的 .tmp -> 绝不进绿灯
        proj = desktop / "my-web-app"
        (proj / ".git").mkdir(parents=True)
        (proj / "node_modules" / "pkg").mkdir(parents=True)
        (proj / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
        (proj / "build.tmp").write_bytes(b"p" * 100)
        (proj / ".git" / "idx.tmp").write_bytes(b"g" * 100)
        (proj / "node_modules" / "pkg" / "mod.cache").write_bytes(b"n" * 100)

        # 便携软件目录内的 .tmp -> 绝不进绿灯
        portable = desktop / "PortableTool"
        portable.mkdir()
        (portable / "Tool.exe").write_bytes(b"e" * 100)
        (portable / "lib.dll").write_bytes(b"d" * 100)
        (portable / "run.tmp").write_bytes(b"r" * 100)

        res = cleaner.scan([desktop], rules)
        triage = res["triage"]
        green_names = {Path(i["path"]).name for i in triage["green"]}
        assert green_names == {"scratch.tmp", "browser_chrome.cache"}, green_names

        for item in triage["green"]:
            assert item["light"] == "green"
            assert item["action"] == "recycle"
            assert item["default_selected"] is True

        gs = triage["green_summary"]
        assert gs["estimated_reclaim_bytes"] == 512 + 256
        assert "约" in gs["estimated_reclaim_text"], gs["estimated_reclaim_text"]
        assert "Chrome 浏览器" in gs["close_processes"], gs["close_processes"]

        # 项目目录里的 build.tmp 应降级进黄灯而非绿灯
        yellow_names = {Path(i["path"]).name for i in triage["yellow"]}
        assert "build.tmp" in yellow_names, yellow_names
        assert "run.tmp" not in green_names
        assert "idx.tmp" not in green_names
        assert "mod.cache" not in green_names
        print("test_triage_green_temp 通过！")


def test_triage_yellow_duplicate():
    """疑似重复文件夹、乱码、空项、整理移动全部进黄灯，默认不勾选，绝无直接删除动作。"""
    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        desktop = base / "Desktop"
        downloads = base / "Downloads"
        desktop.mkdir()
        downloads.mkdir()

        for parent in (desktop, downloads):
            dup = parent / "备份"
            dup.mkdir()
            (dup / "a.txt").write_bytes(b"x" * 200)

        (desktop / "锟斤拷文档.docx").write_bytes(b"g" * 100)
        (desktop / "empty.txt").write_bytes(b"")
        (downloads / "helper.py").write_text("print(1)", encoding="utf-8")

        res = cleaner.scan([desktop, downloads], rules)
        yellow = res["triage"]["yellow"]
        dup_items = [i for i in yellow if i["category"] == "duplicate_folders"]
        assert len(dup_items) == 2, yellow
        for item in dup_items:
            assert item["light"] == "yellow"
            assert item["default_selected"] is False
            assert item["action"] == "recycle"
            assert item["high_risk"] is True
            assert item["size"] == 200

        by_name = {Path(i["path"]).name: i for i in yellow}
        for name, expected_action in (
            ("锟斤拷文档.docx", "recycle"),
            ("empty.txt", "recycle"),
            ("helper.py", "move"),
        ):
            assert name in by_name, f"黄灯缺少 {name}：{list(by_name)}"
            assert by_name[name]["default_selected"] is False
            assert by_name[name]["action"] == expected_action
        print("test_triage_yellow_duplicate 通过！")


def test_triage_red_uncertain_exe():
    """uncertain_exe、便携软件目录、带配套文件的安装包全部进红灯，且无删除动作。"""
    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        desktop = base / "Desktop"
        downloads = base / "Downloads"
        log_dir = base / "logs"
        desktop.mkdir()
        downloads.mkdir()

        # uncertain_exe
        (desktop / "SoloTool.exe").write_bytes(b"1" * 100)
        (downloads / "unins000.exe").write_bytes(b"1" * 100)
        conflict_dir = downloads / "UnpackedSetup"
        conflict_dir.mkdir()
        (conflict_dir / "setup.exe").write_bytes(b"1" * 100)
        (conflict_dir / "data.pak").write_bytes(b"p" * 100)

        # 便携软件目录
        portable = desktop / "PortableApp"
        portable.mkdir()
        (portable / "MyApp.exe").write_bytes(b"1" * 100)
        (portable / "core.dll").write_bytes(b"d" * 300)

        # 带配套文件的 .msi 安装包
        msi_dir = downloads / "SuitePkg"
        msi_dir.mkdir()
        (msi_dir / "suite.msi").write_bytes(b"m" * 200)
        (msi_dir / "helper.dll").write_bytes(b"d" * 100)

        res = cleaner.scan([desktop, downloads], rules)
        red = res["triage"]["red"]
        red_names = {Path(i["path"]).name for i in red}
        for expected in ("SoloTool.exe", "unins000.exe", "setup.exe", "PortableApp", "suite.msi"):
            assert expected in red_names, f"红灯缺少 {expected}：{red_names}"

        for item in red:
            assert item["light"] == "red"
            assert item["action"] == "none"
            assert item["deletable"] is False
            assert item["default_selected"] is False
            assert item.get("why_not_delete"), item
            assert item.get("recommended_steps"), item

        # 后端护栏：即使把红灯项硬传给 execute_plan 也必须全部跳过
        trashed: list[Path] = []
        report = actions.execute_plan(
            red,
            {},
            res["roots"],
            log_dir,
            dry_run=False,
            recycle_fn=lambda p: (trashed.append(p), (True, "ok"))[1],
        )
        assert report["summary"]["deleted"] == 0, report
        assert report["summary"]["moved"] == 0, report
        assert report["summary"]["skipped"] == len(red), report
        assert not trashed
        assert confirm_ui.VERSION == actions.VERSION
        print("test_triage_red_uncertain_exe 通过！")


def test_top5_dedup():
    """多分类命中同一文件时，Top5 和总大小都只计一次。"""
    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        desktop = Path(td) / "Desktop"
        desktop.mkdir()

        # 同时命中 temp_files 与 garbled_files（10000 字节）
        (desktop / "锟斤拷大缓存.tmp").write_bytes(b"a" * 10000)
        (desktop / "f6000.tmp").write_bytes(b"b" * 6000)
        (desktop / "f4000.exe").write_bytes(b"c" * 4000)
        (desktop / "f3000.tmp").write_bytes(b"d" * 3000)
        (desktop / "f2000.txt").write_bytes(b"e" * 2000)
        (desktop / "f500.tmp").write_bytes(b"f" * 500)

        res = cleaner.scan([desktop], rules)
        top5 = res["top5"]
        assert len(top5) == 5, top5
        assert [i["name"] for i in top5] == [
            "锟斤拷大缓存.tmp",
            "f6000.tmp",
            "f4000.exe",
            "f3000.tmp",
            "f2000.txt",
        ], top5
        assert top5[0]["size"] == 10000
        assert top5[0]["light"] == "yellow"  # 高严重度优先
        # f2000.txt 仅进 organize，不计入 total_candidate_bytes
        assert res["total_candidate_bytes"] == 10000 + 6000 + 4000 + 3000 + 500

        # CLI 输出必须包含说明文案
        r = subprocess.run(
            [sys.executable, str(HERE / "src" / "cleaner.py"), "scan", "--roots", str(desktop)],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        assert r.returncode == 0, r.stderr
        assert "按路径去重后的逻辑大小，非预计释放空间" in r.stdout, r.stdout
        print("test_top5_dedup 通过！")


def test_denied_listed():
    """无权限目录必须出现在 denied 列表，并在 CLI 报告中明示遗漏提示。"""
    if os.name != "nt":
        raise RuntimeError("本测试需在 Windows 下运行以验证真实 NTFS ACL 拒读")
    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        desktop = Path(td) / "Desktop"
        desktop.mkdir()
        locked = desktop / "locked_dir"
        locked.mkdir()
        (locked / "secret.txt").write_text("hidden", encoding="utf-8")

        user = os.environ.get("USERNAME", "")
        principal = f"{user}" if user else "*S-1-1-0"
        acl_applied = False
        try:
            proc = subprocess.run(
                ["icacls", str(locked), "/deny", f"{principal}:(RD)"],
                capture_output=True,
                text=True,
            )
            assert proc.returncode == 0, f"icacls /deny 失败：{proc.stdout} {proc.stderr}"
            acl_applied = True

            # 确认在当前进程下真实触发 PermissionError
            denied_confirmed = False
            try:
                list(os.scandir(locked))
            except PermissionError:
                denied_confirmed = True
            assert denied_confirmed, "当前账户未受 icacls /deny 限制（可能具备管理员绕过特权）"

            res = cleaner.scan([desktop], rules)
            denied_paths = [os.path.normcase(os.path.abspath(d["path"])) for d in res["denied"]]
            assert os.path.normcase(os.path.abspath(str(locked))) in denied_paths, res["denied"]

            r = subprocess.run(
                [sys.executable, str(HERE / "src" / "cleaner.py"), "scan", "--roots", str(desktop)],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            assert r.returncode == 0, r.stderr
            assert "以下目录没读全，可能遗漏" in r.stdout, r.stdout
            assert "locked_dir" in r.stdout, r.stdout
        finally:
            if acl_applied:
                subprocess.run(
                    ["icacls", str(locked), "/remove:d", principal],
                    capture_output=True,
                    text=True,
                )
                subprocess.run(
                    ["icacls", str(locked), "/reset"],
                    capture_output=True,
                    text=True,
                )
    print("test_denied_listed 通过！")


def test_mystery_dir_attribution():
    """UUID/随机串顶层大目录尝试推断所属应用，推断不出标「归属不明」进黄灯，绝不猜成绿灯。"""
    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        desktop = Path(td) / "Desktop"
        desktop.mkdir()

        # 1. 可从子文件推断出微信
        known_uuid = desktop / "{A1B2C3D4-E5F6-4789-ABCD-EF0123456789}"
        known_uuid.mkdir()
        (known_uuid / "WeChatCore.dll").write_bytes(b"w" * (1100 * 1024))

        # 2. 无法推断 -> 归属不明
        unknown_hex = desktop / "9f8e7d6c5b4a3210fedcba9876543210"
        unknown_hex.mkdir()
        (unknown_hex / "blob_001.bin").write_bytes(b"u" * (1100 * 1024))

        res = cleaner.scan([desktop], rules)
        green_names = {Path(i["path"]).name for i in res["triage"]["green"]}
        assert known_uuid.name not in green_names
        assert unknown_hex.name not in green_names

        yellow_map = {Path(i["path"]).name: i for i in res["triage"]["yellow"]}
        assert known_uuid.name in yellow_map, yellow_map
        assert "微信" in yellow_map[known_uuid.name]["attribution"], yellow_map[known_uuid.name]
        assert yellow_map[known_uuid.name]["default_selected"] is False

        assert unknown_hex.name in yellow_map, yellow_map
        assert yellow_map[unknown_hex.name]["attribution"] == "归属不明", yellow_map[unknown_hex.name]
        assert yellow_map[unknown_hex.name]["default_selected"] is False
        assert yellow_map[unknown_hex.name]["action"] == "recycle"
        print("test_mystery_dir_attribution 通过！")


if __name__ == "__main__":
    test_triage_green_temp()
    test_triage_yellow_duplicate()
    test_triage_red_uncertain_exe()
    test_top5_dedup()
    test_denied_listed()
    test_mystery_dir_attribution()
    print(f"v{actions.VERSION} 全部三灯决策视图测试通过！")
