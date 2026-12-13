# Changelog

## v0.6.3 — 2026-12-13（便携软件识别与不确定 exe 保护）

- 新增 `classify_exe()` 与 `has_companion_files()`：位于独立软件子文件夹且同目录存在配套文件（`.dll/.ini/.cfg/.conf/.json/.xml/.dat/.db/.pak/.manifest/.so/.ocx/.pyd/.bin`）或非空资源子目录的 `.exe` 判定为便携/绿色软件，直接跳过保护（既不进清理也不进整理）。
- 独立软件目录内的 `unins/uninstall` 卸载程序继续保护不报；单独躺在下载/桌面等目录的孤立卸载程序归入 `uncertain_exe`。
- 新增 `uncertain_exe`（不确定程序）类别：归入「高危待确认」标签页，默认不勾选、无全选按钮、勾选执行前强制二次确认；覆盖无安装关键词的单独 `.exe`、孤立卸载器、以及含安装词但同目录有配套文件的信号冲突 `.exe`。
- 从 `rules.json` 的 `homes["安装包"]` 移除 `.exe` 并加入 `organize.ignore_extensions`，杜绝 `.exe` 进入默认勾选的整理列表。
- 下载目录名（`Downloads/下载`，忽略大小写）、桌面等散落目录名、卸载关键词、配套扩展名与资源子目录名全部外置到 `rules.json`。
- `src/confirm_ui.py` 窗口标题与结果提示统一引用 `actions.VERSION`，消除硬编码版本号。
- 新增 `tests/test_scan.py::test_exe_classification()` 并扩充 `tests/test_actions.py`，覆盖安装包、便携软件、不确定程序、卸载器保护及 `.exe` 不进整理五大场景。

## v0.6.2 — 2026-12-07（弹窗确认清理 + 进回收站 + 整理 + undo 撤销）

- 新增 `clean` 子命令：扫描后弹出 `tkinter` 三标签页确认窗口（清理 / 整理 / 高危待确认），点“确认执行”才动手；支持 `--dry-run` 演练模式。
- 默认勾选策略：临时文件、空文件/空文件夹、整理移动默认勾选；安装包残留、乱码文件/文件夹、重复文件夹默认**不勾选**。
- 安全删除：`src/actions.py` 通过 Windows 原生 `SHFileOperationW`（`ctypes`，零第三方依赖）移入回收站，代码里绝不永久删除；并内置系统路径与系统文件硬护栏。
- 高危护栏：高危标签页不提供“全选”按钮；重复文件夹每组强制至少保留 1 份（弹窗 + 后端双重拦截）；勾选乱码或重复文件夹时强制触发二次确认。
- 安全整理与 `undo`：整理就地移到 `待整理_YYYY-MM-DD/<家>/`，重名自动改名绝不覆盖；每次执行写入 `logs/run_*.json`，支持 `python src/cleaner.py undo` 一键把整理移动的文件还原回原位。
- 新增 `tests/test_actions.py` 覆盖高危优先级、重复组护栏、防重名移动、`undo` 与 `--dry-run`。

## v0.6.1 — 2026-12-07（只扫描版）

- 第一版：命令行扫描工具 `src/cleaner.py`，只扫描统计，**不删除、不移动**。
- 扫桌面 + 下载，五类：安装包残留、乱码文件、临时文件、空文件/空文件夹、重复文件夹。
- 整理建议：放错地方、没归类的文件，建议收到带日期的文件夹（如 `待整理_2026-12-07`），只列建议、不动手。
- 规则文件 `rules.json`：分类判定、按扩展名分的“家”、白名单，改规则不用改代码。
- 测试 `tests/test_scan.py`：造一个假桌面跑一遍，验证五类都能挑出来。
- 桌面 + 下载 + D 盘实测后优化：
  - 新增 `代码脚本` 家（`.py` / `.js` / `.html` / `.css` / `.c` / `.cpp` 等）；整理规则覆盖顶层散落文件、放错分类文件夹、顶层未归类扩展名，跳过快捷方式（`.lnk` / `.url`），不拆散子文件夹/代码项目，已命中垃圾候选的不重复进整理。
  - 安装包判定区分 `.msi` 和含安装关键词的 `.exe`，并通过 `exclude_keywords` 排除 `uninstall` / `uninstaller` / `uninst`，避免误伤绿色免安装软件和软件自带卸载程序。
  - 补齐 Windows 系统文件/目录白名单（`pagefile.sys`、`hiberfil.sys`、`swapfile.sys`、`bootTel.dat`、`DumpStack.log(.tmp)`、`WindowsApps`、`WpSystem` 等，忽略大小写）。
  - 空文件检测豁免 `__init__.py`、`.gitkeep` 等代码占位文件；乱码检测扩展到文件夹名。
  - 重复文件夹改为单遍自底向上指纹计算（D 盘全盘扫描从 3 分 51 秒提速到 15 秒），并去重嵌套子目录。

## 待做（v0.6.1 之后）

- 弹窗确认 + 删除（先放回收站）、移动到待整理文件夹。
- 微信/QQ 缓存规则。
- GUI（tkinter 还是 PyQt，待定）。
