# Changelog

## v0.8.0 — 2026-12-21（三灯决策视图）

- **新增 `src/triage.py`（纯标准库，只读无副作用）**：给扫描结果增加一层「绿 / 黄 / 红」三灯决策清单，不新增任何直接删除路径，且严格保持原有 `actions.build_plan()` 向后兼容。
  - **🟢 绿灯「可放心清」**：仅纯临时/缓存类（`.tmp`、`.cache`）；自动给出「约」预估释放空间与清理前需关闭的进程提示。硬保护：项目目录（含 `.git`/`package.json` 等标记）、`.git`/`node_modules`/`__pycache__`/`.venv` 与便携软件目录内的缓存绝不进绿灯。
  - **🟡 黄灯「需你判断」**：疑似重复文件夹、乱码文件/文件夹、空文件/空文件夹、整理移动、无配套文件的安装包与神秘大目录；弹窗硬规则默认全部不勾选、无全选按钮、删项只准移入回收站（绝不直接删），整理项可 `undo`。
  - **🔴 红灯「别手删」**：`uncertain_exe`、便携软件目录、以及带配套文件的安装包；`action="none"` 无删除动作，弹窗只读展示「为什么不建议手删」与正规处置步骤（不提供勾选或删除按钮），后端 `execute_plan()` 亦强制跳过红灯项。
- **Top5 大户榜**：`scan()` 返回 `top5` 并在终端报告和确认窗口顶部展示占用最大的 5 项（名称、逻辑大小、所属灯），按路径去重只计一次并注明「按路径去重后的逻辑大小，非预计释放空间」。
- **遗漏目录提示（`denied`）**：`os.walk(..., onerror=...)` 与 `stat()` 遇到无权限/不可读目录或文件时收集进 `denied` 列表，终端与窗口明示「以下目录没读全，可能遗漏」，绝不静默跳过。
- **神秘大目录归属推断**：对 UUID / 长十六进制 / 随机串命名的顶层大目录（默认 ≥1 MB），只读检查同目录配套文件、子文件名与小型清单推断所属应用；推断不出标「归属不明」进黄灯，绝不猜成绿灯。
- **升级 `src/confirm_ui.py`**：确认弹窗升级为「绿灯 / 黄灯 / 红灯」三标签页决策视图，顶部附 Top5 大户榜与 `denied` 遗漏警示；完整保留回收站、`undo`、每组重复文件夹至少留 1 份与高危二次确认护栏。
- **规则外置**：`rules.json` 版本升至 `0.8.0`，新增 `triage` 配置段（神秘目录阈值、项目标记、禁进绿灯目录名、关闭进程提示、常见应用线索）。
- **测试扩充**：新增 `tests/test_triage.py`（6 项：`test_triage_green_temp`、`test_triage_yellow_duplicate`、`test_triage_red_uncertain_exe`、`test_top5_dedup`、`test_denied_listed`、`test_mystery_dir_attribution`）；同步 `tests/test_remnant.py` 两处版本断言改为比对 `actions.VERSION`。

## v0.7.0 — 2026-12-20（软件卸载残留探针·只读版）

- **新增 `src/remnant_scan.py`（纯标准库，100% 只读）**：按软件关键词定点排查五类底层残留：
  1. **文件系统残留**：定点扫描 `AppData` / `Local` / `Packages` / `Programs` / `ProgramData` / `Program Files` / 开始菜单 / 桌面下载 / 各盘根目录及非系统盘一层子目录，支持父目录去重、大小统计上限与管理员权限标记。
  2. **Windows 注册表残留（`winreg` 只读）**：覆盖 64/32 位视图的 `Software`（含未匹配兄弟子键防误删警告）、`Uninstall`、开机自启（`Run` / `RunOnce` / `StartupApproved`）、右键菜单/侧边栏 `NameSpace`、ProgID/协议、定向 `{GUID}` CLSID / TypeLib / AppID 追踪（不遍历整个 `HKLM\SOFTWARE\Classes\CLSID`）、被劫持的 `FileExts\*\UserChoice` 打开方式、`OpenWithList` 与浏览器 `NativeMessagingHosts`。
  3. **隐藏 Windows 应用包（MSIX）**：通过固定 PowerShell 查询 `Get-AppxPackage` 并在 Python 侧过滤，杜绝命令注入。
  4. **后台驻留**：统一查询进程（自动排除自身与 `cleaner.py`/`remnant_scan.py`）、Windows 服务与计划任务。
  5. **DLL 文件占用溯源**：对发现的残留 DLL（含定向 CLSID 指向的 `InprocServer32` DLL）调用 `tasklist /m` 解析占用进程与 PID，直接标注“被哪个进程锁住”。
- **新增 `remnant` 子命令与安全护栏**：`python src/cleaner.py remnant <关键词> [--exact] [--extra-roots ...] [--report out.json] [--gui] [--skip-runtime] [--skip-appx] [--skip-locks]`；自动拒绝过短关键词（英文 < 3 字符、中文 < 2 字符）及系统/代理核心关键词。
- **新增只读可视化报告窗口**：`src/confirm_ui.py` 新增 `show_remnant_report_dialog()`，分「全部残留 / 文件与目录 / 注册表 / 应用包与后台 / 占用诊断」五页展示，支持导出 JSON 报告，不包含任何删除或修改按钮。
- **规则外置**：`rules.json` 版本升至 `0.7.0`，新增 `remnant_scan` 配置段（最小长度、受保护关键词、常见软件别名表、跳过目录、大小统计上限）。
- **测试扩充**：新增 `tests/test_remnant.py`（全内存 mock 与临时目录，零真实系统改动），覆盖关键词校验/别名、文件系统隔离去重、注册表 mock 与兄弟键警告、AppX/后台/DLL 占用解析、CLI 安全拒绝与只读报告、以及 GUI 接口符号检查。

## v0.6.4 — 2026-12-20（降低分类误报）

- **收窄临时文件规则**：`rules.json` 中 `temp_files.extensions` 移除 `.bak`、`.log`、`.dmp`，仅保留 `.tmp`、`.cache`；`name_prefixes` 移除 `~$`；显示名称改为「疑似临时文件」，降低默认勾选下的误删风险。
- **疑似重复文件夹措辞明确化**：`duplicate_folders` 显示名称改为「疑似重复文件夹」，原因与确认页明确注明「仅文件名+大小清单相同，未核对文件内容」；保留默认不勾选、高危二次确认与每组至少留 1 份护栏。
- **未知扩展名不进整理**：`src/cleaner.py` 的 `scan()` 移除 `unclassified`（「未归类」）分支，仅保留放错分类（`misplaced`）与顶层已知类型散落文件（`loose_in_root`），避免未知后缀文件被默认移走。
- **候选大小按路径去重**：`total_candidate_bytes` 按 `os.path.normcase(os.path.abspath(path))` 去重后再求和，避免同一文件命中多类时重复计数；终端输出文案更新为「候选文件逻辑大小（按路径去重，非预计释放空间）」。
- **细节与文档修正**：`garbled_files` 显示名称改为「疑似文件名乱码」；空文件原因注明可能是占位/标记文件；`README.md` 同步更新分类表、补充「候选不等于垃圾」说明，并修正规则外置说明（已有分类内改 JSON 即可，新增判定逻辑需改程序）。
- **测试扩充**：`tests/test_scan.py` 新增 `test_backup_not_temp`、`test_unknown_suffix_no_move`、`test_candidate_size_dedup`、`test_scan_preserves_files`。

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
