<p align="center">
  <img src="assets/scavenger-icon.png" alt="Scavenger Icon" width="128" />
</p>

# Scavenger（文件清道夫）— v0.8.0
Scavenger is a safety-first Windows file cleanup and organizing tool, written in pure Python (standard library only, zero dependencies). It finds installer leftovers, garbled filenames, temp files, empty items, duplicate folders, unknown executables, and mystery large dirs — then presents them in a three-light decision view (Green: safe temp / Yellow: review & recycle bin only / Red: do not delete by hand, read-only guidance) with a deduplicated Top5 list and denied-directory warnings before touching a single file. Deletions go to the Windows Recycle Bin (never permanent), organizing moves can be undone, and portable apps/projects are protected. It also includes a read-only targeted software remnant probe (`remnant`).

Windows 下的本地文件清理与整理工具，纯 Python 标准库实现，零第三方依赖。

它同时完成三件事：
1. **筛选候选垃圾与可疑程序**：识别五类常见候选冗余项（安装包残留、疑似文件名乱码、疑似临时文件、空文件/空文件夹、疑似重复文件夹）以及无法确定性质的独立 `.exe`（`uncertain_exe`），在确认窗口中勾选后移入 **Windows 回收站**。
2. **整理散落或放错位置的文件**：把桌面/下载顶层已知类型的散落文件、放错分类文件夹的文件按扩展名归类到 `待整理_YYYY-MM-DD/<家>/`（未知扩展名不进整理），并记录操作日志以支持 `undo` 一键移回原位。
3. **软件卸载残留定点探针（只读版）**：输入软件关键词（如 `adspower`、`baidu`），定点排查普通卸载清不掉的文件目录、注册表（`winreg` 只读）、隐藏 MSIX 应用包、后台进程/服务/计划任务以及被占用 DLL 的锁进程，不修改或删除任何内容。

---

## 安全原则

- **动手前必须确认**：所有删除与移动操作均先弹出三标签页窗口列出明细，点击“确认执行”后才执行；取消或直接关闭窗口不会改动任何文件。
- **保守的默认勾选策略**：默认仅勾选「疑似临时文件」「空文件/空文件夹」与「整理移动」；「安装包残留」「不确定程序」「疑似文件名乱码」「疑似重复文件夹」默认全部不勾选。
- **高危页二次确认与重复保护**：「高危待确认」标签页包含疑似文件名乱码、疑似重复文件夹与不确定程序，**默认全不勾选且不提供“全选”按钮**；勾选任何高危项执行前都会弹出二次确认框；每组重复文件夹在弹窗前端与执行后端均强制至少保留 1 份，禁止全部删除。
- **系统目录与关键文件硬保护**：拒绝扫描盘符根目录、`C:\Windows`、用户主目录本身；扫描阶段跳过 `rules.json` 中的系统/开发/聊天白名单目录及关键系统文件；执行阶段内置 `HARD_PROTECTED_FILES`（如 `pagefile.sys`、`hiberfil.sys`、`swapfile.sys`、`bootTel.dat`、`DumpStack.log.tmp`、`bootmgr`、`bootnxt`）硬护栏，绝不删除或移动。
- **可还原、不覆盖、不自动静默删除**：删除一律调用 Windows 原生 `SHFileOperationW`（`FO_DELETE` + `FOF_ALLOWUNDO`）移入系统回收站，绝不调用永久删除接口；整理移动遇重名自动改名为 `文件名 (1).ext`，绝不覆盖已有文件；便携/绿色软件及独立软件目录内的卸载程序直接跳过保护，`.exe` 绝不进入默认勾选的整理列表；工具完全离线运行，无联网行为。

---

## 三灯决策视图（v0.8.0）

| 灯色 | 含义 | 包含项 | 默认勾选 | 动作与护栏 |
| :--- | :--- | :--- | :--- | :--- |
| 🟢 绿灯 | 可放心清 | 纯临时/缓存类（`.tmp`、`.cache`；排除项目目录、`.git`、`node_modules`、便携软件目录） | 是 | 移入回收站；标「约」预估释放与需关闭进程提示 |
| 🟡 黄灯 | 需你判断 | 疑似重复文件夹、乱码、空文件/空文件夹、整理移动、无配套安装包、神秘大目录 | **否（无全选）** | 删项仅移入回收站（绝不直接删），整理可 `undo`；重复组至少留 1 份，高危二次确认 |
| 🔴 红灯 | 别手删 | `uncertain_exe`、便携软件目录、带配套文件的安装包 | 只读无勾选 | 无删除按钮与删除动作，仅展示原因与正规处置步骤 |

顶部同步提供 **Top5 大户榜**（按路径去重后的逻辑大小，非预计释放空间）以及无权限遗漏目录的 **denied 提示**（「以下目录没读全，可能遗漏」）。

---

## 分类说明

> **候选不等于垃圾**：扫描列出的所有条目只是按规则筛出的候选建议，动手前请在确认窗口中核对再勾选。

| 类别标识 | 显示名称 | 判定规则 | 弹窗页 | 默认勾选 | 执行动作 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `temp_files` | 疑似临时文件 | `.tmp`、`.cache` 文件（不包含 `.bak`/`.log`/`.dmp` 与 `~$` 锁文件） | 清理 | 是 | 移入回收站 |
| `empty_items` | 空文件/空文件夹 | 0 字节文件（可能是占位/标记文件；豁免 `__init__.py`、`.gitkeep`、`.keep`、`py.typed`）与叶子空文件夹 | 清理 | 是 | 移入回收站 |
| `installer_leftovers` | 安装包残留 | `.msi` 文件；或无配套文件且文件名含安装关键词（不含卸载词）的 `.exe` | 清理 | 否 | 移入回收站 |
| `uncertain_exe` | 不确定程序 | 无安装关键词的单独 `.exe`、下载/桌面孤立卸载器、或含安装词但同目录有配套文件的冲突 `.exe` | 高危待确认 | 否（无全选 + 二次确认） | 移入回收站 |
| `garbled_files` | 疑似文件名乱码 | 文件名或文件夹名含 `\ufffd`、`锟斤拷`、`烫烫烫`、`屯屯屯` 等异常字符 | 高危待确认 | 否（无全选 + 二次确认） | 移入回收站 |
| `duplicate_folders` | 疑似重复文件夹 | 同名且内部文件清单（仅文件名+大小+子目录结构 MD5，未核对文件内容）一致的文件夹 | 高危待确认 | 否（无全选 + 至少留 1 份） | 移入回收站 |
| `organize` | 整理移动 | 未命中垃圾且非 `.lnk`/`.url`/`.exe` 的顶层已知类型散落文件、放错分类文件夹文件（未知扩展名不进整理） | 整理 | 是 | 移至 `待整理_YYYY-MM-DD/<家>/` |
| — | 便携/绿色软件（跳过保护） | 位于独立软件子文件夹且同目录有配套文件（`.dll`/配置/数据等）或非空资源子目录的 `.exe`（含同目录下卸载器） | 不入清单 | — | 跳过，不清理也不整理 |

---

## 运行要求

- **操作系统**：Windows（回收站功能依赖 Windows 原生 `shell32.SHFileOperationW`）
- **Python 版本**：Python 3.10 及以上（需包含标准库 `tkinter`，官方 Windows Python 安装包默认自带）
- **第三方依赖**：无（纯标准库实现，无需 `pip install`）

---

## 使用方法

在项目根目录下运行以下命令（不带 `--roots` 时默认扫描当前用户的 `Desktop` 和 `Downloads`）：

```bash
# 1. 只扫描（不弹窗、不删除、不移动任何文件）
python src/cleaner.py scan
python src/cleaner.py scan --roots D:\SomeFolder --report scan_report.json

# 2. 演练模式（打印默认计划，不弹窗、不写日志、不动文件）
python src/cleaner.py clean --dry-run

# 3. 正式清理与整理（弹出确认窗口，点“确认执行”才动手）
python src/cleaner.py clean
python src/cleaner.py clean --roots D:\SomeFolder

# 4. 撤销整理（按操作日志把整理移动的文件移回原位；默认取 logs/ 最新日志）
python src/cleaner.py undo --dry-run
python src/cleaner.py undo

# 5. 软件卸载残留定点探针（100% 只读：目录 / 注册表 / 隐藏应用包 / 后台 / DLL 占用）
python src/cleaner.py remnant adspower
python src/cleaner.py remnant baidu --report baidu_remnant.json
python src/cleaner.py remnant baidu --exact          # 关闭别名扩展，仅匹配关键词本身
python src/cleaner.py remnant adspower --gui         # 打开只读可视化报告窗口（可导出 JSON）
```

> 说明：`undo` 负责把整理移动的文件还原到原路径；已移入 Windows 回收站的文件可在系统桌面“回收站”中右键还原。`remnant` 为纯只读排查命令：自动拒绝过短关键词（英文 < 3 字符、中文 < 2 字符）及系统/代理核心关键词，绝不拼接用户输入到 PowerShell，也不遍历 `HKLM\SOFTWARE\Classes\CLSID` 全树。

### 运行本地测试

全部测试用例均在临时目录与内存 mock 中运行，不会接触用户真实文件、注册表或系统回收站：

```bash
python tests/test_scan.py
python tests/test_actions.py
python tests/test_remnant.py
python tests/test_triage.py
```

---

## 规则外置说明（`rules.json`）

项目的判定参数与源码分离，集中在根目录的 [rules.json](rules.json) 中：已有分类内增删扩展名、关键词或白名单直接改 JSON 即可；如需新增判定逻辑或新的分类机制，仍需修改 Python 程序。

- `categories`：配置五类垃圾及 `uncertain_exe` 的判定参数（扩展名、安装/卸载关键词、乱码标记、`downloads/下载` 与 `desktop/桌面` 目录名、便携软件配套扩展名 `companion_extensions` 与资源子目录名 `companion_dir_names`、空文件豁免名单等）。
- `homes`：按扩展名划分 7 个整理去向（`图片`、`文档`、`安装包`、`压缩包`、`视频`、`音频`、`代码脚本`；注意 `.exe` 不在其中）。
- `organize`：控制整理目录命名模板、忽略整理扩展名（`.lnk`、`.url`、`.exe`）及顶层散落收集策略。
- `whitelist`：控制扫描跳过的系统目录、代码缓存目录、聊天软件目录及关键系统文件名。
- `remnant_scan`：控制软件卸载残留探针的最小关键词长度、受保护系统/代理关键词、常见软件别名表（如 `baidu` 自动扩展 `yunshell`/`yunguanjia` 等）、非系统盘跳过子目录与目录大小统计上限。

---

## 项目结构

```text
scavenger/
├── LICENSE             # MIT 开源协议
├── README.md           # 项目说明文档
├── CHANGELOG.md        # 版本更新记录
├── rules.json          # 外置分类、整理、白名单与残留探针规则
├── .gitignore          # Git 忽略配置
├── assets/
│   ├── scavenger-icon.png  # 高清透明 PNG 图标（1024×1024）
│   └── scavenger.ico       # Windows 多分辨率 ICO 图标
├── src/
│   ├── cleaner.py      # 命令行入口（scan / clean / undo / remnant）与扫描逻辑
│   ├── triage.py       # 三灯决策分级、Top5 去重榜与神秘大目录归属推断（只读）
│   ├── remnant_scan.py # 软件卸载残留定点探针（只读：目录/注册表/应用包/后台/DLL 占用）
│   ├── actions.py      # 计划构建、护栏校验、Windows 回收站、安全移动与 undo
│   └── confirm_ui.py   # tkinter 三灯决策确认弹窗、高危二次确认与残留只读报告窗口
└── tests/
    ├── test_scan.py    # 扫描分类、便携软件与系统文件保护测试
    ├── test_actions.py # 优先级、重复组护栏、防覆盖移动与 undo 测试
    ├── test_remnant.py # 残留探针关键词校验、文件系统/注册表 mock、解析与只读 CLI 测试
    └── test_triage.py  # 三灯分级、Top5 去重、denied 遗漏提示与神秘目录归属测试
```

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
