"""Scavenger 确认弹窗（基于 Python 自带 tkinter，零第三方依赖）。

三灯决策视图：
  1. 🟢 绿灯·可放心清：纯临时/缓存类，给出「约」预估释放空间与需关闭进程提示，默认勾选，移入回收站。
  2. 🟡 黄灯·需你判断：疑似重复文件夹、乱码、空项、整理移动、无配套安装包、神秘大目录，
     默认全部不勾选，无“本页全选”按钮，删项只进回收站（绝不直接删），整理项可 undo；
     重复文件夹每组强制至少保留 1 份，勾选高危项执行前强制二次确认。
  3. 🔴 红灯·别手删：不确定程序、便携软件目录、带配套文件的安装包，
     只读展示「为什么不建议手删」与正规处置步骤，不提供勾选或删除按钮。
"""

from __future__ import annotations

import ctypes
import os
import json
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from actions import HIGH_RISK_CATEGORIES, VERSION, validate_duplicate_selection
from triage import LIGHT_ICONS, LIGHT_LABELS, build_triage_from_plan

CHECKED = "☑"
UNCHECKED = "☐"

CAT_LABELS = {
    "temp_files": "疑似临时文件",
    "empty_items": "空文件/空文件夹",
    "installer_leftovers": "安装包残留",
    "organize": "整理移动",
    "garbled_files": "疑似文件名乱码（高危）",
    "duplicate_folders": "疑似重复文件夹（高危）",
    "uncertain_exe": "不确定程序（红灯）",
    "portable_app_dir": "便携软件目录（红灯）",
    "mystery_dir": "神秘大目录（黄灯）",
}


def _enable_dpi_awareness() -> None:
    if os.name == "nt":
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass


def _fmt_size(size: int) -> str:
    if size <= 0:
        return "-"
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / 1024 / 1024:.2f} MB"


def confirm_plan_dialog(
    plan: list[dict],
    dup_groups: dict[str, list[str]],
    roots: list[str],
    scan_result: dict | None = None,
) -> list[dict] | None:
    """弹出三灯决策确认窗口，返回用户最终确认勾选的列表；点取消/关窗返回 None。"""
    _enable_dpi_awareness()

    root_win = tk.Tk()
    root_win.title(f"Scavenger v{VERSION} — 三灯决策确认清单")
    root_win.geometry("1120x740")
    root_win.minsize(900, 560)

    style = ttk.Style(root_win)
    try:
        style.theme_use("vista" if os.name == "nt" else "clam")
    except tk.TclError:
        pass

    result_holder: dict[str, list[dict] | None] = {"selected": None}

    if scan_result and scan_result.get("triage"):
        triage_data = scan_result["triage"]
        denied_list = scan_result.get("denied", [])
    else:
        triage_data = build_triage_from_plan(plan)
        denied_list = []

    green_items = list(triage_data.get("green", []))
    yellow_items = list(triage_data.get("yellow", []))
    red_items = list(triage_data.get("red", []))
    green_summary = triage_data.get("green_summary", {})
    top5_items = list(triage_data.get("top5", []))

    # 统一管理可勾选条目的状态（仅绿灯与黄灯；红灯绝不入 state）
    state: dict[str, dict] = {}
    summary_var = tk.StringVar()

    # 顶部标题与安全提示
    header = ttk.Frame(root_win, padding=(14, 10, 14, 4))
    header.pack(fill=tk.X)
    ttk.Label(
        header,
        text=f"Scavenger v{VERSION} — 三灯决策确认清单",
        font=("Microsoft YaHei UI", 13, "bold"),
    ).pack(anchor=tk.W)
    ttk.Label(
        header,
        text=(
            f"扫描范围：{', '.join(roots)}   |   "
            "删除一律移入 Windows 回收站（可还原），绝不永久删除；黄灯默认不勾，红灯不提供删除按钮。"
        ),
        foreground="#444444",
    ).pack(anchor=tk.W, pady=(2, 0))

    # Top5 大户榜（逻辑大小去重，非预计释放空间）
    top5_frame = ttk.LabelFrame(
        root_win,
        text="Top5 占用大户（按路径去重后的逻辑大小，非预计释放空间）",
        padding=(8, 4),
    )
    top5_frame.pack(fill=tk.X, padx=12, pady=(4, 2))
    if top5_items:
        top5_tree = ttk.Treeview(
            top5_frame,
            columns=("rank", "name", "size", "light", "path"),
            show="headings",
            height=min(5, len(top5_items)),
            selectmode="none",
        )
        for cid, heading, width, anchor in [
            ("rank", "#", 34, "center"),
            ("name", "名称", 220, "w"),
            ("size", "逻辑大小", 95, "e"),
            ("light", "所属灯", 135, "center"),
            ("path", "路径", 560, "w"),
        ]:
            top5_tree.heading(cid, text=heading)
            top5_tree.column(cid, width=width, anchor=anchor, stretch=(cid == "path"))
        for idx, entry in enumerate(top5_items, 1):
            icon = LIGHT_ICONS.get(entry["light"], "")
            label = entry.get("light_label") or LIGHT_LABELS.get(entry["light"], entry["light"])
            top5_tree.insert(
                "",
                tk.END,
                values=(
                    idx,
                    entry["name"],
                    _fmt_size(int(entry.get("size", 0))),
                    f"{icon} {label}",
                    entry["path"],
                ),
            )
        top5_tree.pack(fill=tk.X)
    else:
        ttk.Label(top5_frame, text="暂无占用大于 0 字节的候选项。", foreground="#666666").pack(anchor=tk.W)

    # 遗漏目录提示（denied 非空时必须显式展示）
    if denied_list:
        denied_preview = "；".join(d["path"] for d in denied_list[:4])
        if len(denied_list) > 4:
            denied_preview += f" …… 等共 {len(denied_list)} 项"
        tk.Label(
            root_win,
            text=f"⚠ 以下目录没读全，可能遗漏（共 {len(denied_list)} 项）：{denied_preview}",
            fg="#b00020",
            anchor="w",
            justify="left",
            wraplength=1080,
            font=("Microsoft YaHei UI", 9, "bold"),
        ).pack(fill=tk.X, padx=14, pady=(2, 2))

    notebook = ttk.Notebook(root_win)
    notebook.pack(fill=tk.BOTH, expand=True, padx=12, pady=6)

    def update_summary() -> None:
        del_n = 0
        del_bytes = 0
        move_n = 0
        risk_n = 0
        for rec in state.values():
            if not rec["checked"]:
                continue
            item = rec["item"]
            if item.get("action") == "move":
                move_n += 1
            elif item.get("action") == "recycle":
                del_n += 1
                del_bytes += int(item.get("size", 0))
            if item.get("category") in HIGH_RISK_CATEGORIES or item.get("category") == "mystery_dir":
                risk_n += 1
        risk_txt = f"  |  ⚠ 含需重点确认项 {risk_n} 项" if risk_n else ""
        summary_var.set(
            f"已勾选：移入回收站 {del_n} 项（约 {del_bytes / 1024 / 1024:.2f} MB）  |  整理移动 {move_n} 项{risk_txt}"
        )

    def set_row_checked(iid: str, checked: bool) -> None:
        rec = state[iid]
        rec["checked"] = checked
        tree: ttk.Treeview = rec["tree"]
        vals = list(tree.item(iid, "values"))
        vals[0] = CHECKED if checked else UNCHECKED
        tree.item(iid, values=vals)

    def make_checkable_tab(
        title: str,
        items: list[dict],
        columns: list[tuple[str, str, int, str]],
        row_builder,
        default_checked_fn,
        banner_text: str | None = None,
        banner_fg: str = "#333333",
        buttons: list[tuple[str, callable]] | None = None,
    ) -> ttk.Treeview:
        frame = ttk.Frame(notebook, padding=8)
        notebook.add(frame, text=f"{title} ({len(items)})")

        if banner_text:
            tk.Label(
                frame,
                text=banner_text,
                fg=banner_fg,
                anchor="w",
                justify="left",
                wraplength=1060,
                font=("Microsoft YaHei UI", 9, "bold" if banner_fg != "#333333" else "normal"),
            ).pack(fill=tk.X, pady=(0, 6))

        tree_wrap = ttk.Frame(frame)
        tree_wrap.pack(fill=tk.BOTH, expand=True)

        col_ids = [c[0] for c in columns]
        tree = ttk.Treeview(tree_wrap, columns=col_ids, show="headings", selectmode="browse")
        for cid, heading, width, anchor in columns:
            tree.heading(cid, text=heading)
            tree.column(cid, width=width, anchor=anchor, stretch=(cid in ("path", "detail")))

        ybar = ttk.Scrollbar(tree_wrap, orient=tk.VERTICAL, command=tree.yview)
        xbar = ttk.Scrollbar(tree_wrap, orient=tk.HORIZONTAL, command=tree.xview)
        tree.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
        tree.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        tree_wrap.rowconfigure(0, weight=1)
        tree_wrap.columnconfigure(0, weight=1)

        tab_iids: list[str] = []
        for idx, item in enumerate(items):
            iid = f"{title}_{idx}"
            checked = bool(default_checked_fn(item))
            vals = row_builder(item, checked)
            tree.insert("", tk.END, iid=iid, values=vals)
            state[iid] = {"item": item, "checked": checked, "tree": tree}
            tab_iids.append(iid)

        def on_click(event) -> None:
            row_id = tree.identify_row(event.y)
            if row_id and row_id in state:
                set_row_checked(row_id, not state[row_id]["checked"])
                update_summary()

        def on_space(event) -> None:
            sel = tree.selection()
            if sel and sel[0] in state:
                set_row_checked(sel[0], not state[sel[0]]["checked"])
                update_summary()

        tree.bind("<Button-1>", on_click)
        tree.bind("<space>", on_space)

        if buttons:
            btn_bar = ttk.Frame(frame)
            btn_bar.pack(fill=tk.X, pady=(6, 0))
            ttk.Label(btn_bar, text="提示：点击任意行或按空格键切换勾选", foreground="#666666").pack(
                side=tk.LEFT
            )
            for label, fn in buttons:
                ttk.Button(
                    btn_bar,
                    text=label,
                    command=lambda f=fn, ids=tab_iids: (f(ids), update_summary()),
                ).pack(side=tk.RIGHT, padx=(6, 0))

        return tree

    # 标签页 1：绿灯·可放心清
    proc_hints = green_summary.get("close_processes", [])
    proc_banner = f"｜清理前建议先关闭：{', '.join(proc_hints)}" if proc_hints else ""
    green_banner = (
        f"🟢 绿灯（可再生纯临时/缓存类）：预计释放 {green_summary.get('estimated_reclaim_text', '约 0 B')}"
        f"{proc_banner}。默认已勾选，执行时移入 Windows 回收站。"
    )

    def green_detail(item: dict) -> str:
        txt = item.get("reason", "")
        procs = item.get("close_processes") or []
        if procs:
            txt += f" [先关: {', '.join(procs)}]"
        return txt

    make_checkable_tab(
        "🟢 绿灯·可放心清",
        green_items,
        columns=[
            ("chk", "选", 42, "center"),
            ("cat", "类别", 115, "w"),
            ("size", "大小", 85, "e"),
            ("path", "文件路径", 460, "w"),
            ("detail", "原因 / 关闭进程提示", 340, "w"),
        ],
        row_builder=lambda item, chk: (
            CHECKED if chk else UNCHECKED,
            CAT_LABELS.get(item["category"], item["category"]),
            _fmt_size(int(item.get("size", 0))),
            item["path"],
            green_detail(item),
        ),
        default_checked_fn=lambda item: bool(item.get("default_selected", True)),
        banner_text=green_banner,
        banner_fg="#1b5e20",
        buttons=[
            ("全部取消", lambda ids: [set_row_checked(i, False) for i in ids]),
            ("本页全选", lambda ids: [set_row_checked(i, True) for i in ids]),
        ],
    )

    # 标签页 2：黄灯·需你判断（硬规则：默认全不勾，无全选按钮，删项只进回收站绝不直接删）
    def yellow_detail(item: dict) -> str:
        if item["category"] == "duplicate_folders":
            gid = item.get("group_id", "")
            gsz = item.get("group_size", 0)
            mtime = item.get("mtime", "")
            return f"[{gid} 共{gsz}份，至少留1份] 仅文件名+大小清单相同，未核对文件内容 | 修改时间 {mtime}"
        if item["category"] == "organize":
            return f"→ {item.get('dest_path') or item.get('proposed_dest', '')}"
        return item.get("reason", "")

    def yellow_action_label(item: dict) -> str:
        return "整理移动(可undo)" if item.get("action") == "move" else "移入回收站"

    make_checkable_tab(
        "🟡 黄灯·需你判断",
        yellow_items,
        columns=[
            ("chk", "选", 42, "center"),
            ("cat", "类别", 135, "w"),
            ("action", "动作", 110, "center"),
            ("size", "大小", 85, "e"),
            ("path", "路径", 390, "w"),
            ("detail", "判断依据 / 分组 / 目标去向", 300, "w"),
        ],
        row_builder=lambda item, chk: (
            CHECKED if chk else UNCHECKED,
            CAT_LABELS.get(item["category"], item["category"]),
            yellow_action_label(item),
            _fmt_size(int(item.get("size", 0))),
            item["path"],
            yellow_detail(item),
        ),
        default_checked_fn=lambda item: False,  # 硬规则：黄灯永远默认不勾选
        banner_text=(
            "🟡 黄灯（默认全不勾选，无全选按钮）：含疑似重复文件夹、乱码、空项、整理移动、无配套安装包与神秘大目录。"
            "删项只准移入 Windows 回收站，绝不直接删；重复文件夹每组强制至少留 1 份，勾选高危项执行前强制二次确认。"
        ),
        banner_fg="#8d6e00",
        buttons=[
            ("全部取消", lambda ids: [set_row_checked(i, False) for i in ids]),
        ],
    )

    # 标签页 3：红灯·别手删（只读展示，不提供勾选或删除按钮）
    red_frame = ttk.Frame(notebook, padding=8)
    notebook.add(red_frame, text=f"🔴 红灯·别手删 ({len(red_items)})")
    tk.Label(
        red_frame,
        text=(
            "⛔ 严禁手删：以下为不确定程序（uncertain_exe）、便携软件目录或带配套文件的安装包。"
            "本页仅展示原因与正规卸载/处置步骤，不提供勾选或删除按钮（双击任意行查看完整指引）。"
        ),
        fg="#b00020",
        anchor="w",
        justify="left",
        wraplength=1060,
        font=("Microsoft YaHei UI", 9, "bold"),
    ).pack(fill=tk.X, pady=(0, 6))

    red_wrap = ttk.Frame(red_frame)
    red_wrap.pack(fill=tk.BOTH, expand=True)
    red_cols = [
        ("cat", "类别", 140, "w"),
        ("size", "逻辑大小", 85, "e"),
        ("path", "路径", 330, "w"),
        ("why", "为什么不建议手删", 260, "w"),
        ("steps", "正规处置步骤", 260, "w"),
    ]
    red_tree = ttk.Treeview(
        red_wrap, columns=[c[0] for c in red_cols], show="headings", selectmode="browse"
    )
    for cid, heading, width, anchor in red_cols:
        red_tree.heading(cid, text=heading)
        red_tree.column(cid, width=width, anchor=anchor, stretch=(cid in ("path", "why", "steps")))
    red_ybar = ttk.Scrollbar(red_wrap, orient=tk.VERTICAL, command=red_tree.yview)
    red_xbar = ttk.Scrollbar(red_wrap, orient=tk.HORIZONTAL, command=red_tree.xview)
    red_tree.configure(yscrollcommand=red_ybar.set, xscrollcommand=red_xbar.set)
    red_tree.grid(row=0, column=0, sticky="nsew")
    red_ybar.grid(row=0, column=1, sticky="ns")
    red_xbar.grid(row=1, column=0, sticky="ew")
    red_wrap.rowconfigure(0, weight=1)
    red_wrap.columnconfigure(0, weight=1)

    red_by_iid: dict[str, dict] = {}
    for idx, item in enumerate(red_items):
        iid = f"red_{idx}"
        steps_txt = "；".join(item.get("recommended_steps", []))
        red_tree.insert(
            "",
            tk.END,
            iid=iid,
            values=(
                CAT_LABELS.get(item["category"], item["category"]),
                _fmt_size(int(item.get("size", 0))),
                item["path"],
                item.get("why_not_delete", ""),
                steps_txt,
            ),
        )
        red_by_iid[iid] = item

    def on_red_double_click(event) -> None:
        row_id = red_tree.identify_row(event.y)
        item = red_by_iid.get(row_id)
        if not item:
            return
        steps_lines = "\n".join(item.get("recommended_steps", []))
        messagebox.showinfo(
            "红灯项正规处置指引（只读）",
            f"路径：{item['path']}\n"
            f"类别：{CAT_LABELS.get(item['category'], item['category'])}\n"
            f"逻辑大小：{_fmt_size(int(item.get('size', 0)))}\n\n"
            f"为什么不建议手删：\n{item.get('why_not_delete', '')}\n\n"
            f"正规处置步骤：\n{steps_lines}",
            parent=root_win,
        )

    red_tree.bind("<Double-1>", on_red_double_click)
    ttk.Label(
        red_frame,
        text="提示：红灯项无删除动作；如需排查软件全量残留，请使用命令行只读探针：python src/cleaner.py remnant <软件名>",
        foreground="#666666",
    ).pack(anchor=tk.W, pady=(6, 0))

    # 底部状态栏与确认/取消按钮
    footer = ttk.Frame(root_win, padding=(14, 8, 14, 12))
    footer.pack(fill=tk.X)
    ttk.Label(footer, textvariable=summary_var, font=("Microsoft YaHei UI", 10, "bold")).pack(
        side=tk.LEFT
    )

    def on_cancel() -> None:
        result_holder["selected"] = None
        root_win.destroy()

    def on_confirm() -> None:
        # 双重保险：绝不允许任何红灯或 action=="none" 项进入执行列表
        selected = [
            rec["item"]
            for rec in state.values()
            if rec["checked"]
            and rec["item"].get("light") != "red"
            and rec["item"].get("action") in ("recycle", "move")
        ]
        if not selected:
            messagebox.showinfo("未勾选任何项", "当前没有勾选任何项目，不会改动任何文件。", parent=root_win)
            return

        # 硬护栏：重复文件夹每组至少留 1 份
        violations = validate_duplicate_selection(selected, dup_groups)
        if violations:
            messagebox.showerror(
                "安全拦截：不能删光同一组重复文件夹",
                "\n".join(violations),
                parent=root_win,
            )
            return

        # 高危项强制二次确认（乱码、重复文件夹、神秘大目录）
        high_risk_sel = [
            x
            for x in selected
            if x.get("category") in HIGH_RISK_CATEGORIES or x.get("category") == "mystery_dir"
        ]
        if high_risk_sel:
            preview = "\n".join(f"• {x['path']}" for x in high_risk_sel[:8])
            if len(high_risk_sel) > 8:
                preview += f"\n…… 等共 {len(high_risk_sel)} 项"
            ok = messagebox.askyesno(
                "高危操作二次确认",
                f"你勾选了 {len(high_risk_sel)} 个高危/黄灯重点项（乱码、疑似重复文件夹或神秘大目录），"
                f"确定要把它们移入回收站吗？\n\n"
                f"{preview}\n\n（仍会移入回收站，不会永久删除）",
                icon="warning",
                parent=root_win,
            )
            if not ok:
                return

        result_holder["selected"] = selected
        root_win.destroy()

    ttk.Button(footer, text="确认执行", command=on_confirm).pack(side=tk.RIGHT, padx=(8, 0))
    ttk.Button(footer, text="取消（不动任何文件）", command=on_cancel).pack(side=tk.RIGHT)

    root_win.protocol("WM_DELETE_WINDOW", on_cancel)
    update_summary()
    root_win.mainloop()
    return result_holder["selected"]


def show_result_dialog(report: dict) -> None:
    """执行结束后弹出结果汇总框。"""
    _enable_dpi_awareness()
    win = tk.Tk()
    win.withdraw()
    s = report["summary"]
    lines = [
        f"移入回收站：{s.get('deleted', 0)} 项",
        f"整理移动：{s.get('moved', 0)} 项",
        f"跳过：{s.get('skipped', 0)} 项",
        f"失败：{s.get('failed', 0)} 项",
    ]
    if report.get("log_path"):
        lines.append(f"\n操作日志已保存到：\n{report['log_path']}")
        lines.append("（整理移动的文件可用 undo 命令按此日志一键还原；删除项可在 Windows 回收站还原）")
    messagebox.showinfo(f"Scavenger v{VERSION} — 执行完成", "\n".join(lines), parent=win)
    win.destroy()


_REMNANT_CAT_LABELS = {
    "filesystem": "文件与目录",
    "registry": "注册表",
    "appx": "隐藏应用包",
    "process": "运行进程",
    "service": "系统服务",
    "task": "计划任务",
    "locked_file": "文件占用",
}


def show_remnant_report_dialog(result: dict) -> None:
    """弹出只读软件卸载残留报告窗口（不支持删除/修改，仅展示与导出 JSON）。"""
    _enable_dpi_awareness()

    win = tk.Tk()
    win.title(f"Scavenger v{VERSION} — 软件残留扫描报告（只读）")
    win.geometry("1100x680")
    win.minsize(860, 520)

    style = ttk.Style(win)
    try:
        style.theme_use("vista" if os.name == "nt" else "clam")
    except tk.TclError:
        pass

    s = result.get("summary", {})
    terms_txt = ", ".join(result.get("terms", []))
    total_mb = s.get("total_bytes", 0) / 1024 / 1024

    header = ttk.Frame(win, padding=(14, 10, 14, 6))
    header.pack(fill=tk.X)
    ttk.Label(
        header,
        text=f"Scavenger v{VERSION} — 软件卸载残留扫描报告：{result.get('keyword', '')}",
        font=("Microsoft YaHei UI", 13, "bold"),
    ).pack(anchor=tk.W)
    ttk.Label(
        header,
        text=(
            f"搜索词：{terms_txt}  |  耗时：{result.get('elapsed_sec', 0):.2f}s  |  "
            f"共 {s.get('total_findings', 0)} 项  |  逻辑大小：{total_mb:.2f} MB  |  "
            f"需管理员：{s.get('admin_count', 0)} 项  |  占用：{s.get('locked_count', 0)} 项"
        ),
        foreground="#333333",
    ).pack(anchor=tk.W, pady=(2, 0))
    ttk.Label(
        header,
        text="只读扫描报告：未删除或修改任何文件、注册表或进程",
        foreground="#1b5e20",
        font=("Microsoft YaHei UI", 9, "bold"),
    ).pack(anchor=tk.W, pady=(2, 0))

    warnings = result.get("warnings") or []
    if warnings:
        tk.Label(
            header,
            text="\n".join(f"⚠ {w}" for w in warnings),
            fg="#b00020",
            anchor="w",
            justify="left",
            wraplength=1040,
            font=("Microsoft YaHei UI", 9),
        ).pack(fill=tk.X, pady=(4, 0))

    notebook = ttk.Notebook(win)
    notebook.pack(fill=tk.BOTH, expand=True, padx=12, pady=6)

    findings = result.get("findings", [])

    def _status_text(item: dict) -> str:
        tags: list[str] = []
        if item.get("requires_admin"):
            tags.append("需管理员")
        locks = item.get("locked_by") or []
        if locks or item.get("category") == "locked_file":
            tags.append("被进程占用")
        return " | ".join(tags) if tags else "只读"

    def _add_report_tab(title: str, items: list[dict]) -> None:
        frame = ttk.Frame(notebook, padding=8)
        notebook.add(frame, text=f"{title} ({len(items)})")

        columns = [
            ("cat", "类别", 105, "w"),
            ("status", "状态 / 权限", 130, "center"),
            ("size", "大小", 85, "e"),
            ("path", "路径 / 键位", 420, "w"),
            ("detail", "说明 / 占用进程", 330, "w"),
        ]
        tree = ttk.Treeview(frame, columns=[c[0] for c in columns], show="headings", selectmode="browse")
        for cid, heading, width, anchor in columns:
            tree.heading(cid, text=heading)
            tree.column(cid, width=width, anchor=anchor, stretch=(cid in ("path", "detail")))

        ybar = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=tree.yview)
        xbar = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=tree.xview)
        tree.configure(yscrollcommand=ybar.set, xscrollcommand=xbar.set)
        tree.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

        for item in items:
            detail = item.get("detail", "")
            locks = item.get("locked_by") or []
            if locks and item.get("category") != "locked_file":
                lock_txt = ", ".join(f"{lk['name']}(PID {lk['pid']})" for lk in locks)
                detail = f"[被占用: {lock_txt}] {detail}"
            tree.insert(
                "",
                tk.END,
                values=(
                    _REMNANT_CAT_LABELS.get(item.get("category", ""), item.get("category", "")),
                    _status_text(item),
                    _fmt_size(int(item.get("size", 0))),
                    item.get("path", ""),
                    detail,
                ),
            )

    _add_report_tab("全部残留", findings)
    _add_report_tab("文件与目录", [f for f in findings if f.get("category") == "filesystem"])
    _add_report_tab("注册表", [f for f in findings if f.get("category") == "registry"])
    _add_report_tab(
        "应用包与后台",
        [f for f in findings if f.get("category") in ("appx", "process", "service", "task")],
    )
    _add_report_tab(
        "占用诊断",
        [f for f in findings if f.get("category") == "locked_file" or (f.get("locked_by") or [])],
    )

    footer = ttk.Frame(win, padding=(14, 8, 14, 12))
    footer.pack(fill=tk.X)
    ttk.Label(
        footer,
        text="提示：本窗口仅用于排查与核对，不会执行删除或修改。",
        foreground="#666666",
    ).pack(side=tk.LEFT)

    def on_export() -> None:
        default_name = f"remnant_{result.get('keyword', 'report')}.json"
        dest = filedialog.asksaveasfilename(
            title="导出残留扫描 JSON 报告",
            defaultextension=".json",
            initialfile=default_name,
            filetypes=[("JSON 文件", "*.json"), ("所有文件", "*.*")],
            parent=win,
        )
        if not dest:
            return
        try:
            with open(dest, "w", encoding="utf-8") as fh:
                json.dump(result, fh, ensure_ascii=False, indent=2)
            messagebox.showinfo("导出成功", f"报告已保存到：\n{dest}", parent=win)
        except OSError as exc:
            messagebox.showerror("导出失败", str(exc), parent=win)

    ttk.Button(footer, text="关闭", command=win.destroy).pack(side=tk.RIGHT, padx=(8, 0))
    ttk.Button(footer, text="导出 JSON 报告...", command=on_export).pack(side=tk.RIGHT)

    win.mainloop()
