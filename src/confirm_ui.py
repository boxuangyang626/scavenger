"""Scavenger 确认弹窗（基于 Python 自带 tkinter，零第三方依赖）。

三标签页：
  1. 清理（进回收站）：临时文件、空文件/空文件夹默认勾；安装包残留默认不勾。
  2. 整理（移动）：默认勾，明确显示“原路径 → 目标路径”。
  3. 高危待确认：乱码文件/文件夹、重复文件夹、不确定程序，默认全部不勾；无“全选”按钮；
     重复文件夹每组强制至少保留 1 份；勾选高危项执行前强制二次确认。
"""

from __future__ import annotations

import ctypes
import os
import json
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from actions import HIGH_RISK_CATEGORIES, VERSION, validate_duplicate_selection

CHECKED = "☑"
UNCHECKED = "☐"

CAT_LABELS = {
    "temp_files": "疑似临时文件",
    "empty_items": "空文件/空文件夹",
    "installer_leftovers": "安装包残留",
    "organize": "整理移动",
    "garbled_files": "疑似文件名乱码（高危）",
    "duplicate_folders": "疑似重复文件夹（高危）",
    "uncertain_exe": "不确定程序（高危）",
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
) -> list[dict] | None:
    """弹出确认清单窗口，返回用户最终确认勾选的列表；点取消/关窗返回 None。"""
    _enable_dpi_awareness()

    root_win = tk.Tk()
    root_win.title(f"Scavenger v{VERSION} — 清理与整理确认")
    root_win.geometry("1080x680")
    root_win.minsize(860, 520)

    style = ttk.Style(root_win)
    try:
        style.theme_use("vista" if os.name == "nt" else "clam")
    except tk.TclError:
        pass

    result_holder: dict[str, list[dict] | None] = {"selected": None}

    # 按标签页拆分条目
    clean_items = [
        i for i in plan if i["category"] in ("temp_files", "empty_items", "installer_leftovers")
    ]
    clean_items.sort(
        key=lambda x: (
            {"temp_files": 0, "empty_items": 1, "installer_leftovers": 2}[x["category"]],
            -x.get("size", 0),
        )
    )
    organize_items = [i for i in plan if i["category"] == "organize"]
    high_risk_items = [i for i in plan if i["category"] in HIGH_RISK_CATEGORIES]
    high_risk_items.sort(
        key=lambda x: (
            {"garbled_files": 0, "duplicate_folders": 1, "uncertain_exe": 2}.get(
                x["category"], 9
            ),
            x.get("group_id", ""),
            x["path"],
        )
    )

    # 统一管理每条的勾选状态：iid -> (item_dict, bool, treeview)
    state: dict[str, dict] = {}
    summary_var = tk.StringVar()

    # 顶部标题与安全提示
    header = ttk.Frame(root_win, padding=(14, 10, 14, 6))
    header.pack(fill=tk.X)
    ttk.Label(
        header,
        text=f"Scavenger v{VERSION} — 动手前确认清单",
        font=("Microsoft YaHei UI", 13, "bold"),
    ).pack(anchor=tk.W)
    ttk.Label(
        header,
        text=f"扫描范围：{', '.join(roots)}   |   删除一律移入 Windows 回收站（可还原），绝不永久删除。",
        foreground="#444444",
    ).pack(anchor=tk.W, pady=(2, 0))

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
            if item["action"] == "move":
                move_n += 1
            else:
                del_n += 1
                del_bytes += item.get("size", 0)
            if item.get("high_risk"):
                risk_n += 1
        risk_txt = f"  |  ⚠ 含高危项 {risk_n} 项" if risk_n else ""
        summary_var.set(
            f"已勾选：移入回收站 {del_n} 项（{del_bytes / 1024 / 1024:.2f} MB）  |  整理移动 {move_n} 项{risk_txt}"
        )

    def set_row_checked(iid: str, checked: bool) -> None:
        rec = state[iid]
        rec["checked"] = checked
        tree: ttk.Treeview = rec["tree"]
        vals = list(tree.item(iid, "values"))
        vals[0] = CHECKED if checked else UNCHECKED
        tree.item(iid, values=vals)

    def make_tab(
        title: str,
        items: list[dict],
        columns: list[tuple[str, str, int, str]],
        row_builder,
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
            checked = bool(item.get("default_selected", False))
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
                ttk.Button(btn_bar, text=label, command=lambda f=fn, ids=tab_iids: (f(ids), update_summary())).pack(
                    side=tk.RIGHT, padx=(6, 0)
                )

        return tree

    # 标签页 1：清理（进回收站）
    make_tab(
        "清理（进回收站）",
        clean_items,
        columns=[
            ("chk", "选", 42, "center"),
            ("cat", "类别", 115, "w"),
            ("size", "大小", 85, "e"),
            ("path", "文件路径", 460, "w"),
            ("detail", "原因 / 提示", 310, "w"),
        ],
        row_builder=lambda item, chk: (
            CHECKED if chk else UNCHECKED,
            CAT_LABELS.get(item["category"], item["category"]),
            _fmt_size(item.get("size", 0)),
            item["path"],
            item.get("reason", ""),
        ),
        banner_text="默认已勾选“疑似临时文件”和“空文件/空文件夹”；“安装包残留”默认不勾选，请确认软件已装好后再勾。",
        buttons=[
            ("全部取消", lambda ids: [set_row_checked(i, False) for i in ids]),
            (
                "仅选临时/空项",
                lambda ids: [
                    set_row_checked(i, state[i]["item"]["category"] in ("temp_files", "empty_items"))
                    for i in ids
                ],
            ),
            ("本页全选", lambda ids: [set_row_checked(i, True) for i in ids]),
        ],
    )

    # 标签页 2：整理（移动）
    make_tab(
        "整理（移动）",
        organize_items,
        columns=[
            ("chk", "选", 42, "center"),
            ("size", "大小", 85, "e"),
            ("path", "原路径", 420, "w"),
            ("detail", "建议去向（不覆盖同名文件，支持 undo 撤销）", 460, "w"),
        ],
        row_builder=lambda item, chk: (
            CHECKED if chk else UNCHECKED,
            _fmt_size(item.get("size", 0)),
            item["path"],
            f"→ {item.get('dest_path') or item.get('proposed_dest', '')}",
        ),
        banner_text="把散落顶层或放错分类文件夹的文件集中收到 待整理_日期/<家>/，移动后可用 undo 命令一键还原。",
        buttons=[
            ("全部取消", lambda ids: [set_row_checked(i, False) for i in ids]),
            ("本页全选", lambda ids: [set_row_checked(i, True) for i in ids]),
        ],
    )

    # 标签页 3：高危待确认（乱码 & 重复文件夹）
    def high_risk_detail(item: dict) -> str:
        if item["category"] == "duplicate_folders":
            gid = item.get("group_id", "")
            gsz = item.get("group_size", 0)
            mtime = item.get("mtime", "")
            return f"[{gid} 共{gsz}份，至少留1份] 仅文件名+大小清单相同，未核对文件内容 | 修改时间 {mtime}"
        return item.get("reason", "")

    make_tab(
        "高危待确认",
        high_risk_items,
        columns=[
            ("chk", "选", 42, "center"),
            ("cat", "类别", 140, "w"),
            ("size", "大小", 80, "e"),
            ("path", "路径", 440, "w"),
            ("detail", "风险提示 / 分组信息", 310, "w"),
        ],
        row_builder=lambda item, chk: (
            CHECKED if chk else UNCHECKED,
            CAT_LABELS.get(item["category"], item["category"]),
            _fmt_size(item.get("size", 0)),
            item["path"],
            high_risk_detail(item),
        ),
        banner_text=(
            "⚠ 高危区域（默认全不勾选）：乱码文件可能是重要文档编码坏了；不确定程序可能是单文件绿色软件或孤立卸载器；"
            "重复文件夹每组强制至少保留 1 份，勾选此页项目将在执行前触发二次确认。"
        ),
        banner_fg="#b00020",
        buttons=[
            ("全部取消", lambda ids: [set_row_checked(i, False) for i in ids]),
        ],
    )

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
        selected = [rec["item"] for rec in state.values() if rec["checked"]]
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

        # 高危项强制二次确认
        high_risk_sel = [x for x in selected if x.get("high_risk")]
        if high_risk_sel:
            preview = "\n".join(f"• {x['path']}" for x in high_risk_sel[:8])
            if len(high_risk_sel) > 8:
                preview += f"\n…… 等共 {len(high_risk_sel)} 项"
            ok = messagebox.askyesno(
                "高危操作二次确认",
                f"你勾选了 {len(high_risk_sel)} 个高危项目（乱码、不确定程序或重复文件夹），确定要把它们移入回收站吗？\n\n"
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
