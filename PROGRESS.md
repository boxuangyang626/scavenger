# Scavenger v0.8.0 — 三灯决策视图 PROGRESS

## 任务0：前提核验

- 仓库路径：`C:\Users\yang\Desktop\scavenger`
- 当前版本：**`v0.7.0`**（commit `cac74bc`，2026-12-20）；并非任务书所述的 `v0.6.3`。
  - `v0.6.4` 降误报四项（commit `b0a9999`）已全部落地：
    1. `.bak` / `.log` / `.dmp`（及 `~$` 前缀）已移出 `temp_files` 规则，仅保留 `.tmp`、`.cache`。
    2. `duplicate_folders` 显示名称已改为「疑似重复文件夹」，并注明仅比对文件名+大小清单。
    3. `scan()` 已移除 `unclassified` 分支，未知后缀不进整理。
    4. `total_candidate_bytes` 已按 `os.path.normcase(os.path.abspath(path))` 去重求和。
  - `v0.7.0` 只读软件卸载残留探针（`src/remnant_scan.py` + `tests/test_remnant.py`）已落地。
- 与宝宝确认方案：**升版本至 `v0.8.0`**；独立实现三灯决策层（`src/triage.py` + `scan()` 扩展 + `confirm_ui.py` 三灯界面），保持 `actions.build_plan()` 向后兼容（现有 `test_scan.py` / `test_actions.py` 不动），`tests/test_remnant.py` 中两处硬编码 `"0.7.0"` 改为比对 `actions.VERSION`。
- 现有测试基线（Python 3.14.0）：
  - `python -m unittest discover -s tests -v` 返回 `Ran 0 tests`（测试文件为脚本式断言函数，非 `unittest.TestCase`）。
  - README 记录的真命令全部跑通：
    - `python tests/test_scan.py`：6/6 通过，0 skipped
    - `python tests/test_actions.py`：4/4 通过，0 skipped
    - `python tests/test_remnant.py`：6/6 通过，0 skipped
  - 基线合计：**16 个测试，16 通过，0 失败，0 skipped**。

## 开工回执（≤10 行）

- 目标：在 `v0.7.0` 基础上升级为 `v0.8.0`，新增三灯决策视图（绿/黄/红）、Top5 大户榜、`denied` 遗漏提示、神秘大目录归属推断，不新增直接删除路径。
- 顺序：① 写 `PROGRESS.md` 与 `rules.json` 三灯配置 → ② 新建纯标准库 `src/triage.py` → ③ 在 `cleaner.py` / `actions.py` 接入三灯、`denied`、便携/项目/神秘目录检测与红灯护栏 → ④ 升级 `confirm_ui.py` 三灯弹窗 → ⑤ 补 `tests/test_triage.py` 与同步 `test_remnant.py` 版本断言 → ⑥ 更新 `CHANGELOG.md` / `README.md` → ⑦ 全量测试 + 静态安全检查 + 桌面/下载只读实测与文件无变化校验。
- 最大风险：Windows 管理员权限下 `icacls /deny` 可能无法触发真实 `PermissionError`；同时须确保旧 `build_plan()` 向后兼容且绿灯绝不误收项目/便携软件目录。

## 执行记录

- **步骤 1（开工回执 + rules.json）**：已完成任务 0 核验并创建 `PROGRESS.md`；`rules.json` 升至 `0.8.0`，新增 `triage` 配置段（神秘目录阈值 1 MB、项目标记、禁进绿灯目录名、清理前需关闭进程提示、常见应用归属线索）。
- **步骤 2（新建 `src/triage.py`）**：纯标准库实现三灯分级引擎（绿/黄/红）、`Top5` 路径去重逻辑大小榜、项目/便携/`.git`/`node_modules` 禁进绿灯护栏、红灯原因+正规处置步骤、神秘大目录归属推断（推断不出标「归属不明」进黄灯）与 CLI 输出格式化。
- **步骤 3（接入 `src/cleaner.py` 与 `src/actions.py`）**：
  - `actions.py` 版本升至 `0.8.0`，`execute_plan()` 增加红灯硬拦截（`action=="none"` 或 `light=="red"` 强制跳过）；保持 `build_plan()` 向后兼容。
  - `cleaner.py` 的 `scan()` 增加 `onerror` 与 `PermissionError` 收集到 `denied`、项目目录预检（白名单过滤 `.git` 之前）、便携软件目录收集、带配套文件安装包 `has_companion` 标记、目录逻辑大小计算、顶层神秘大目录归属推断及 `triage`/`top5` 输出；`_cmd_scan()` 接入三灯终端报告；`_cmd_clean()` 传递 `scan_result` 给弹窗。
  - `remnant_scan.py` 文件头注释版本同步为 `v0.8.0`（逻辑未改）。
- **步骤 4（升级 `src/confirm_ui.py`）**：升级为「绿灯 / 黄灯 / 红灯」三标签页确认窗口，顶部新增 Top5 大户榜与 `denied` 遗漏警示；黄灯强制默认不勾选、无全选按钮、无直接删除按钮；红灯只读展示（无勾选/删除按钮，双击查看完整指引）；保留回收站、重复组至少留 1 份与高危二次确认护栏。
- **步骤 5（测试与文档）**：
  - `tests/test_remnant.py` 两处硬编码 `"0.7.0"` 改为比对 `actions.VERSION`。
  - 新增 `tests/test_triage.py`（6 项测试）。
  - 首轮实跑 `test_denied_listed` 时，`icacls /deny "yang:(OI)(CI)R"` 连带拒绝了 `READ_CONTROL`，导致 `tempfile` 退出清理时报 `[WinError 5]`；已用 Win32 `SetFileSecurityW` 恢复并清理残留临时目录，同时将测试改为精准拒读目录列表的 `icacls /deny "yang:(RD)"` 与 `/reset` 恢复。
  - 更新 `CHANGELOG.md` 与 `README.md` 至 `v0.8.0`。
- **步骤 6（全量测试与静态安全检查）**：
  - `python tests/test_scan.py`：6/6 通过，0 skipped
  - `python tests/test_actions.py`：4/4 通过，0 skipped
  - `python tests/test_remnant.py`：6/6 通过，0 skipped
  - `python tests/test_triage.py`：6/6 通过，0 skipped
  - 合计：**22/22 通过，0 失败，0 skipped**（基线 16 → 22）。
  - 静态检查 `src\*.py`：无任何 `os.remove(` / `os.unlink(` / `shutil.rmtree(` 调用。

## 真实桌面 + 下载 scan-only 验收记录

- 命令：`python src/cleaner.py scan`（无 `--report`，纯只读标准输出）
- 耗时：`0.13s`，退出码：`0`
- 文件完整性核对：`BEFORE_COUNT=260 AFTER_COUNT=260 IDENTICAL=True`（扫描前后桌面与下载目录树、大小、修改时间完全一致）
- 遗漏目录（`denied`）：0 项

```text
v0.8.0 扫描完成（只扫描，没有删、没有移任何文件）
扫描范围：C:\Users\yang\Desktop, C:\Users\yang\Downloads
候选文件逻辑大小（按路径去重，非预计释放空间）：5.77 MB
  organize（organize）：4 项
  不确定程序（uncertain_exe）：1 项

【Top5 大户榜】（按路径去重后的逻辑大小，非预计释放空间）
  1. Plain Craft Launcher.exe — 5.77 MB — 🔴 红灯·别手删（C:\Users\yang\Desktop\Plain Craft Launcher.exe）
  2. MEMORY.md — 32.8 KB — 🟡 黄灯·需你判断（C:\Users\yang\Desktop\MEMORY.md）
  3. AGENTS.md — 11.4 KB — 🟡 黄灯·需你判断（C:\Users\yang\Desktop\AGENTS.md）
  4. SOUL.md — 5.9 KB — 🟡 黄灯·需你判断（C:\Users\yang\Desktop\SOUL.md）
  5. USER.md — 1.2 KB — 🟡 黄灯·需你判断（C:\Users\yang\Desktop\USER.md）

🟢 绿灯「可放心清」：0 项（预计释放 约 0 B）

🟡 黄灯「需你判断」：4 项（默认不勾选；删项仅移入回收站，整理项可 undo）
  [黄灯·organize] 32.8 KB | C:\Users\yang\Desktop\MEMORY.md — 散落在 Desktop 顶层，建议归到“文档”（动作：整理移动 → 待整理_2026-12-21/文档/MEMORY.md）
  [黄灯·organize] 11.4 KB | C:\Users\yang\Desktop\AGENTS.md — 散落在 Desktop 顶层，建议归到“文档”（动作：整理移动 → 待整理_2026-12-21/文档/AGENTS.md）
  [黄灯·organize] 5.9 KB | C:\Users\yang\Desktop\SOUL.md — 散落在 Desktop 顶层，建议归到“文档”（动作：整理移动 → 待整理_2026-12-21/文档/SOUL.md）
  [黄灯·organize] 1.2 KB | C:\Users\yang\Desktop\USER.md — 散落在 Desktop 顶层，建议归到“文档”（动作：整理移动 → 待整理_2026-12-21/文档/USER.md）

🔴 红灯「别手删」：1 项（无删除动作，仅展示原因与正规处置步骤）
  [红灯·uncertain_exe] 5.77 MB | C:\Users\yang\Desktop\Plain Craft Launcher.exe
      为什么别手删：无法确认该 .exe 是安装包、单文件绿色软件还是卸载器，直接删除可能导致软件无法启动或卸载功能丢失。
      正规处置步骤：1. 先确认该程序是否仍在日常使用，右键查看「属性 → 详细信息」核对发行商与产品名；2. 若为已安装软件的组件，请通过「Windows 设置 → 应用 → 已安装的应用」正规卸载；3. 若确认为残留软件，可先运行 python src/cleaner.py remnant <软件名> 排查全量残留
```

## 状态

- 已完成全部开发、测试、文档与只读验收。
- **未执行 `git push` / 未推 GitHub**，等待宝宝与萧萧验收确认。
