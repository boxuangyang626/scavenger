"""v0.6.2 执行、安全护栏与撤销测试（全程在临时目录跑，不碰真实回收站）。"""

import ctypes
import json
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE / "src"))

import actions  # noqa: E402
import cleaner  # noqa: E402
import confirm_ui  # noqa: E402


def test_struct_and_hard_protection():
    # Win64 SHFILEOPSTRUCTW 应为 56 字节（确保 ctypes 结构体对齐正确）
    if ctypes.sizeof(ctypes.c_void_p) == 8:
        assert ctypes.sizeof(actions._SHFILEOPSTRUCTW) == 56
    assert actions.is_hard_protected(Path("C:/"))
    assert actions.is_hard_protected(Path("D:/"))
    assert actions.is_hard_protected(Path.home())
    assert actions.is_hard_protected(Path("D:/pagefile.sys"))
    assert actions.is_hard_protected(Path("D:/bootTel.dat"))
    assert hasattr(confirm_ui, "confirm_plan_dialog")
    assert "uncertain_exe" in confirm_ui.CAT_LABELS
    assert confirm_ui.VERSION == actions.VERSION


def test_plan_priority_and_defaults():
    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        desktop = base / "Desktop"
        downloads = base / "Downloads"
        desktop.mkdir()
        downloads.mkdir()

        # 既是乱码又是 .tmp：必须归入高危乱码且默认不勾选！
        (desktop / "锟斤拷临时.tmp").write_text("important?")
        (desktop / "normal.tmp").write_text("tmp")
        (downloads / "setup-app.exe").write_bytes(b"1" * 100)
        (downloads / "WeChat3.9.exe").write_bytes(b"1" * 100)
        (desktop / "SoloTool.exe").write_bytes(b"1" * 100)
        (downloads / "unins000.exe").write_bytes(b"1" * 100)
        (desktop / "锟斤拷工具.exe").write_bytes(b"1" * 100)
        (downloads / "zero_uncertain.exe").write_bytes(b"")
        (downloads / "script.py").write_text("print(1)")

        res = cleaner.scan([desktop, downloads], rules)
        plan, _ = actions.build_plan(res)
        by_name = {Path(i["path"]).name: i for i in plan}

        assert by_name["锟斤拷临时.tmp"]["category"] == "garbled_files"
        assert by_name["锟斤拷临时.tmp"]["default_selected"] is False
        assert by_name["锟斤拷临时.tmp"]["high_risk"] is True

        assert by_name["锟斤拷工具.exe"]["category"] == "garbled_files"
        assert by_name["锟斤拷工具.exe"]["default_selected"] is False
        assert by_name["锟斤拷工具.exe"]["high_risk"] is True

        for u_name in ("WeChat3.9.exe", "SoloTool.exe", "unins000.exe", "zero_uncertain.exe"):
            assert by_name[u_name]["category"] == "uncertain_exe"
            assert by_name[u_name]["default_selected"] is False
            assert by_name[u_name]["high_risk"] is True
            assert by_name[u_name]["action"] == "recycle"

        assert by_name["normal.tmp"]["default_selected"] is True
        assert by_name["script.py"]["default_selected"] is True
        assert by_name["setup-app.exe"]["default_selected"] is False
        assert not any(
            i["path"].lower().endswith(".exe") and i["default_selected"]
            for i in plan
        ), "任何 .exe 都不应默认勾选"


def test_duplicate_guardrail_move_collision_and_undo():
    rules = cleaner.load_rules()
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        desktop = base / "Desktop"
        downloads = base / "Downloads"
        log_dir = base / "logs"
        desktop.mkdir()
        downloads.mkdir()

        # 重复文件夹（2 份）
        for parent in (desktop, downloads):
            dup = parent / "备份"
            dup.mkdir()
            (dup / "a.txt").write_text("same")

        # 顶层脚本 + 顶层已知类型文档 + 未知后缀文件（未知后缀不应被移动）
        (downloads / "helper.py").write_text("new-script")
        (desktop / "notes.txt").write_text("notes")
        (desktop / "mystery.xyz").write_text("xyz")
        today_dir = downloads / f"待整理_{date.today():%Y-%m-%d}" / "代码脚本"
        today_dir.mkdir(parents=True)
        (today_dir / "helper.py").write_text("existing-do-not-overwrite")

        # 临时文件
        (desktop / "junk.tmp").write_text("tmp")

        res = cleaner.scan([desktop, downloads], rules)
        plan, dup_groups = actions.build_plan(res)
        dup_items = [i for i in plan if i["category"] == "duplicate_folders"]
        assert len(dup_items) == 2

        # 护栏 1：试图把同一组重复文件夹全删 → 必须被拦下！
        errs = actions.validate_duplicate_selection(dup_items, dup_groups)
        assert errs, "应当拦截全删重复组"
        try:
            actions.execute_plan(dup_items, dup_groups, res["roots"], log_dir, dry_run=False)
            raise AssertionError("execute_plan 应拒绝全删重复组")
        except ValueError:
            pass

        # 护栏 2：只删 1 份重复文件夹 + 正常清理/整理（用 mock 回收站，不碰系统真实回收站）
        trashed: list[Path] = []

        def fake_recycle(p: Path) -> tuple[bool, str]:
            trashed.append(p)
            return True, "模拟已移入回收站"

        selected = [i for i in plan if i["default_selected"]] + [dup_items[0]]
        report = actions.execute_plan(
            selected, dup_groups, res["roots"], log_dir, dry_run=False, recycle_fn=fake_recycle
        )
        assert report["summary"]["deleted"] == 2  # junk.tmp + 1 份重复文件夹
        assert report["summary"]["moved"] == 2    # helper.py + notes.txt
        assert len(trashed) == 2
        assert "log_path" in report

        # 重名防覆盖验证：原有 helper.py 完好，新移过去的叫 helper (1).py；未知后缀 mystery.xyz 原地不动
        assert (today_dir / "helper.py").read_text() == "existing-do-not-overwrite"
        assert (today_dir / "helper (1).py").read_text() == "new-script"
        assert not (downloads / "helper.py").exists()
        assert not (desktop / "notes.txt").exists()
        assert (desktop / "mystery.xyz").read_text() == "xyz"

        # undo 演练模式不动文件
        log_path = Path(report["log_path"])
        dry_undo = actions.undo_log(log_path, dry_run=True)
        assert dry_undo["restored"] == 2
        assert not (downloads / "helper.py").exists()

        # 真正 undo：文件回到原位，原有 helper.py 仍在，空的 待整理 目录被清理
        real_undo = actions.undo_log(log_path, dry_run=False)
        assert real_undo["restored"] == 2
        assert real_undo["recycled_in_log"] == 2
        assert (downloads / "helper.py").read_text() == "new-script"
        assert (desktop / "notes.txt").read_text() == "notes"
        assert (desktop / "mystery.xyz").read_text() == "xyz"
        assert (today_dir / "helper.py").read_text() == "existing-do-not-overwrite"
        assert not (desktop / f"待整理_{date.today():%Y-%m-%d}").exists()


def test_cli_clean_dry_run_touches_nothing():
    with tempfile.TemporaryDirectory() as td:
        base = Path(td)
        desktop = base / "Desktop"
        downloads = base / "Downloads"
        log_dir = base / "logs"
        desktop.mkdir()
        downloads.mkdir()
        (desktop / "a.tmp").write_text("tmp")
        (downloads / "b.py").write_text("print(1)")
        (downloads / "WeChat3.9.exe").write_bytes(b"1" * 64)

        r = subprocess.run(
            [
                sys.executable, str(HERE / "src" / "cleaner.py"),
                "clean", "--roots", str(desktop), str(downloads),
                "--log-dir", str(log_dir), "--dry-run",
            ],
            capture_output=True, text=True, encoding="utf-8",
        )
        assert r.returncode == 0, r.stderr
        assert "演练模式" in r.stdout
        assert "[高危·默认不勾·uncertain_exe]" in r.stdout
        assert (desktop / "a.tmp").exists()
        assert (downloads / "b.py").exists()
        assert (downloads / "WeChat3.9.exe").exists()
        assert not log_dir.exists()


if __name__ == "__main__":
    test_struct_and_hard_protection()
    test_plan_priority_and_defaults()
    test_duplicate_guardrail_move_collision_and_undo()
    test_cli_clean_dry_run_touches_nothing()
    print(f"v{actions.VERSION} 全部执行/护栏/撤销测试通过！")
