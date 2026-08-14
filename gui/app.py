"""
Persistence Hunter - GUI Application (Tkinter + Segoe UI)
Resolution: 680x680 px
"""

import sys
import os
import json
import threading
import tkinter as tk
from tkinter import messagebox, filedialog
from typing import List

# Enable High-DPI awareness on Windows
try:
    import ctypes
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    try:
        ctypes.windll.user32.SetProcessDPIAware()
    except Exception:
        pass

from core.models import PersistenceEntry, RiskLevel, Category
from core.hunter_engine import HunterEngine

PALETTE = {
    "bg_main": "#0D1117",
    "bg_card": "#161B22",
    "bg_card_hover": "#21262D",
    "bg_input": "#0D1117",
    "border": "#30363D",
    "text_main": "#F0F6FC",
    "text_muted": "#8B949E",
    "text_cyan": "#58A6FF",
    "accent_blue": "#1F6FEB",
    "accent_green": "#238636",
    "risk_high": "#F85149",
    "risk_suspicious": "#D29922",
    "risk_clean": "#2EA043",
    "risk_dead": "#6E7681"
}

FONT_TITLE = ("Segoe UI", 12, "bold")
FONT_SUBTITLE = ("Segoe UI", 9)
FONT_SECTION = ("Segoe UI", 10, "bold")
FONT_BODY = ("Segoe UI", 9)
FONT_BOLD = ("Segoe UI", 9, "bold")
FONT_SMALL = ("Segoe UI", 8)
FONT_CODE = ("Consolas", 8)

class PersistenceHunterGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        
        self.title("Persistence Hunter • Windows Security Triage")
        self.geometry("680x680")
        self.minsize(680, 680)
        self.configure(bg=PALETTE["bg_main"])
        self.center_window(680, 680)
        
        self.engine = HunterEngine()
        self.all_entries: List[PersistenceEntry] = []
        self.filtered_entries: List[PersistenceEntry] = []
        self.active_filter = "ALL"
        self.is_scanning = False
        
        self._build_ui()
        self.after(200, self.start_scan)

    def center_window(self, width: int, height: int):
        screen_w = self.winfo_screenwidth()
        screen_h = self.winfo_screenheight()
        x = max(0, (screen_w - width) // 2)
        y = max(0, (screen_h - height) // 2)
        self.geometry(f"{width}x{height}+{x}+{y}")

    def _build_ui(self):
        # 1. Header
        self.header_frame = tk.Frame(self, bg=PALETTE["bg_main"], padx=18, pady=12)
        self.header_frame.pack(fill=tk.X)
        
        title_row = tk.Frame(self.header_frame, bg=PALETTE["bg_main"])
        title_row.pack(fill=tk.X)
        
        tk.Label(
            title_row, 
            text="PERSISTENCE HUNTER", 
            font=FONT_TITLE, 
            fg=PALETTE["text_main"], 
            bg=PALETTE["bg_main"]
        ).pack(side=tk.LEFT)
        
        self.status_badge = tk.Label(
            title_row,
            text="READY",
            font=FONT_SMALL,
            fg=PALETTE["risk_clean"],
            bg=PALETTE["bg_card"],
            padx=8,
            pady=2,
            relief=tk.FLAT
        )
        self.status_badge.pack(side=tk.RIGHT)
        
        tk.Label(
            self.header_frame,
            text="Automated Windows Persistence Mechanism Triage (MITRE ATT&CK)",
            font=FONT_SUBTITLE,
            fg=PALETTE["text_muted"],
            bg=PALETTE["bg_main"]
        ).pack(anchor="w", pady=(2, 0))

        # 2. Metric Counters
        self.stats_frame = tk.Frame(self, bg=PALETTE["bg_main"], padx=18, pady=4)
        self.stats_frame.pack(fill=tk.X)
        
        self.badge_total = self._create_stat_badge(self.stats_frame, "TOTAL", "0", PALETTE["text_cyan"])
        self.badge_high = self._create_stat_badge(self.stats_frame, "HIGH", "0", PALETTE["risk_high"])
        self.badge_susp = self._create_stat_badge(self.stats_frame, "SUSPICIOUS", "0", PALETTE["risk_suspicious"])
        self.badge_clean = self._create_stat_badge(self.stats_frame, "CLEAN", "0", PALETTE["risk_clean"])
        self.badge_dead = self._create_stat_badge(self.stats_frame, "DEAD", "0", PALETTE["risk_dead"])

        # 3. Control & Search Bar
        ctrl_frame = tk.Frame(self, bg=PALETTE["bg_main"], padx=18, pady=8)
        ctrl_frame.pack(fill=tk.X)
        
        search_wrap = tk.Frame(ctrl_frame, bg=PALETTE["bg_card"], highlightbackground=PALETTE["border"], highlightthickness=1)
        search_wrap.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10), ipady=3)
        
        tk.Label(search_wrap, text=" Search: ", fg=PALETTE["text_muted"], bg=PALETTE["bg_card"], font=FONT_BODY).pack(side=tk.LEFT)
        
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *args: self.apply_filter())
        
        self.search_entry = tk.Entry(
            search_wrap, 
            textvariable=self.search_var, 
            bg=PALETTE["bg_card"], 
            fg=PALETTE["text_main"],
            insertbackground=PALETTE["text_main"],
            font=FONT_BODY,
            relief=tk.FLAT,
            bd=0
        )
        self.search_entry.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4)

        self.btn_scan = tk.Button(
            ctrl_frame,
            text="SCAN NOW",
            font=FONT_BOLD,
            bg=PALETTE["accent_blue"],
            fg=PALETTE["text_main"],
            activebackground="#388BFD",
            activeforeground="#FFFFFF",
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2",
            command=self.start_scan
        )
        self.btn_scan.pack(side=tk.RIGHT)

        self.btn_export = tk.Button(
            ctrl_frame,
            text="EXPORT JSON",
            font=FONT_BODY,
            bg=PALETTE["bg_card"],
            fg=PALETTE["text_main"],
            activebackground=PALETTE["bg_card_hover"],
            activeforeground="#FFFFFF",
            relief=tk.FLAT,
            padx=10,
            pady=4,
            cursor="hand2",
            highlightbackground=PALETTE["border"],
            highlightthickness=1,
            command=self.export_json
        )
        self.btn_export.pack(side=tk.RIGHT, padx=(0, 6))

        # 4. Filter Tabs
        tab_frame = tk.Frame(self, bg=PALETTE["bg_main"], padx=18, pady=4)
        tab_frame.pack(fill=tk.X)
        
        self.tab_buttons = {}
        tabs = [
            ("ALL", "All"),
            ("THREATS", "Threats Only"),
            ("REGISTRY", "Registry"),
            ("STARTUP", "Startup"),
            ("TASKS", "Tasks"),
            ("SERVICES", "Services")
        ]
        
        for tab_id, label in tabs:
            btn = tk.Button(
                tab_frame,
                text=label,
                font=FONT_SMALL,
                bg=PALETTE["accent_blue"] if tab_id == "ALL" else PALETTE["bg_card"],
                fg=PALETTE["text_main"],
                relief=tk.FLAT,
                padx=8,
                pady=3,
                cursor="hand2",
                command=lambda tid=tab_id: self.set_filter(tid)
            )
            btn.pack(side=tk.LEFT, padx=(0, 5))
            self.tab_buttons[tab_id] = btn

        # 5. Scrollable Container
        list_container = tk.Frame(self, bg=PALETTE["bg_main"], padx=18, pady=6)
        list_container.pack(fill=tk.BOTH, expand=True)

        self.canvas = tk.Canvas(list_container, bg=PALETTE["bg_main"], highlightthickness=0, bd=0)
        self.scrollbar = tk.Scrollbar(list_container, orient=tk.VERTICAL, command=self.canvas.yview)
        
        self.scroll_frame = tk.Frame(self.canvas, bg=PALETTE["bg_main"])
        self.scroll_frame.bind(
            "<Configure>",
            lambda e: self.canvas.configure(scrollregion=self.canvas.bbox("all"))
        )
        
        self.canvas_window = self.canvas.create_window((0, 0), window=self.scroll_frame, anchor="nw")
        self.canvas.configure(xscrollcommand=None, yscrollcommand=self.scrollbar.set)
        
        self.canvas.bind('<Configure>', self._on_canvas_configure)
        self.bind_mousewheel(self.canvas)
        self.bind_mousewheel(self.scroll_frame)

        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        self.scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # 6. Footer
        footer_frame = tk.Frame(self, bg=PALETTE["bg_card"], padx=18, pady=6)
        footer_frame.pack(fill=tk.X, side=tk.BOTTOM)
        
        self.lbl_status = tk.Label(
            footer_frame,
            text="Ready to scan...",
            font=FONT_SMALL,
            fg=PALETTE["text_muted"],
            bg=PALETTE["bg_card"]
        )
        self.lbl_status.pack(side=tk.LEFT)

        tk.Label(
            footer_frame,
            text="100% Read-Only • Zero External Dependencies",
            font=FONT_SMALL,
            fg=PALETTE["text_cyan"],
            bg=PALETTE["bg_card"]
        ).pack(side=tk.RIGHT)

    def _create_stat_badge(self, parent, title: str, initial_val: str, color: str):
        wrap = tk.Frame(parent, bg=PALETTE["bg_card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=8, pady=4)
        wrap.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        
        tk.Label(wrap, text=title, font=FONT_SMALL, fg=PALETTE["text_muted"], bg=PALETTE["bg_card"]).pack(anchor="w")
        val_lbl = tk.Label(wrap, text=initial_val, font=FONT_SECTION, fg=color, bg=PALETTE["bg_card"])
        val_lbl.pack(anchor="w")
        return val_lbl

    def _on_canvas_configure(self, event):
        self.canvas.itemconfig(self.canvas_window, width=event.width)

    def bind_mousewheel(self, widget):
        widget.bind_all("<MouseWheel>", lambda e: self.canvas.yview_scroll(int(-1 * (e.delta / 120)), "units"))

    def set_filter(self, tab_id: str):
        self.active_filter = tab_id
        for tid, btn in self.tab_buttons.items():
            if tid == tab_id:
                btn.configure(bg=PALETTE["accent_blue"], fg="#FFFFFF")
            else:
                btn.configure(bg=PALETTE["bg_card"], fg=PALETTE["text_main"])
        self.apply_filter()

    def start_scan(self):
        if self.is_scanning:
            return
            
        self.is_scanning = True
        self.btn_scan.configure(state=tk.DISABLED, text="SCANNING...")
        self.status_badge.configure(text="SCANNING", fg=PALETTE["risk_suspicious"])
        
        for widget in self.scroll_frame.winfo_children():
            widget.destroy()
            
        loading_lbl = tk.Label(
            self.scroll_frame, 
            text="Analyzing system persistence locations...\nPlease wait...", 
            font=FONT_SUBTITLE, 
            fg=PALETTE["text_muted"], 
            bg=PALETTE["bg_main"],
            pady=40
        )
        loading_lbl.pack(fill=tk.BOTH, expand=True)

        def worker():
            def progress(msg, pct):
                self.after(0, lambda: self.lbl_status.configure(text=f"[{pct}%] {msg}"))
                
            entries = self.engine.run_full_scan(progress_callback=progress)
            stats = self.engine.get_statistics()
            self.after(0, lambda: self._on_scan_completed(entries, stats))
            
        threading.Thread(target=worker, daemon=True).start()

    def _on_scan_completed(self, entries: List[PersistenceEntry], stats: dict):
        self.is_scanning = False
        self.btn_scan.configure(state=tk.NORMAL, text="SCAN NOW")
        self.all_entries = entries
        
        self.badge_total.configure(text=str(stats["total"]))
        self.badge_high.configure(text=str(stats["high"]))
        self.badge_susp.configure(text=str(stats["suspicious"]))
        self.badge_clean.configure(text=str(stats["clean"]))
        self.badge_dead.configure(text=str(stats["dead"]))
        
        if stats["high"] > 0:
            self.status_badge.configure(text=f"{stats['high']} THREAT(S)", fg=PALETTE["risk_high"])
        elif stats["suspicious"] > 0:
            self.status_badge.configure(text=f"{stats['suspicious']} SUSPICIOUS", fg=PALETTE["risk_suspicious"])
        else:
            self.status_badge.configure(text="CLEAN", fg=PALETTE["risk_clean"])
            
        self.lbl_status.configure(text=f"Scan complete. {len(entries)} items analyzed.")
        self.apply_filter()

    def apply_filter(self):
        query = self.search_var.get().lower().strip()
        filtered = []
        
        for e in self.all_entries:
            if self.active_filter == "THREATS" and e.risk_level not in [RiskLevel.HIGH, RiskLevel.SUSPICIOUS]:
                continue
            elif self.active_filter == "REGISTRY" and e.category not in [Category.REGISTRY_RUN, Category.WINLOGON]:
                continue
            elif self.active_filter == "STARTUP" and e.category != Category.STARTUP:
                continue
            elif self.active_filter == "TASKS" and e.category != Category.SCHEDULED_TASK:
                continue
            elif self.active_filter == "SERVICES" and e.category != Category.SERVICE:
                continue
                
            if query:
                search_target = f"{e.name} {e.raw_command} {e.source_location} {e.mitre_id}".lower()
                if query not in search_target:
                    continue
                    
            filtered.append(e)
            
        self.filtered_entries = filtered
        self._render_cards()

    def _render_cards(self):
        for widget in self.scroll_frame.winfo_children():
            widget.destroy()
            
        if not self.filtered_entries:
            no_data_lbl = tk.Label(
                self.scroll_frame,
                text="No persistence entries matching the selected criteria.",
                font=FONT_SUBTITLE,
                fg=PALETTE["text_muted"],
                bg=PALETTE["bg_main"],
                pady=30
            )
            no_data_lbl.pack(fill=tk.BOTH, expand=True)
            return

        for entry in self.filtered_entries:
            self._create_entry_card(self.scroll_frame, entry)

    def _create_entry_card(self, parent, entry: PersistenceEntry):
        card = tk.Frame(
            parent, 
            bg=PALETTE["bg_card"], 
            highlightbackground=PALETTE["border"], 
            highlightthickness=1, 
            padx=10, 
            pady=8,
            cursor="hand2"
        )
        card.pack(fill=tk.X, pady=(0, 6))
        card.bind("<Button-1>", lambda e, item=entry: self.show_details_modal(item))
        
        top_row = tk.Frame(card, bg=PALETTE["bg_card"])
        top_row.pack(fill=tk.X)
        top_row.bind("<Button-1>", lambda e, item=entry: self.show_details_modal(item))
        
        name_lbl = tk.Label(
            top_row, 
            text=entry.name[:45] + ("..." if len(entry.name) > 45 else ""), 
            font=FONT_BOLD, 
            fg=PALETTE["text_main"], 
            bg=PALETTE["bg_card"]
        )
        name_lbl.pack(side=tk.LEFT)
        name_lbl.bind("<Button-1>", lambda e, item=entry: self.show_details_modal(item))

        risk_tag = tk.Label(
            top_row,
            text=f" {entry.risk_level.label} ",
            font=FONT_SMALL,
            fg=entry.risk_level.color,
            bg=PALETTE["bg_main"],
            padx=4,
            pady=1
        )
        risk_tag.pack(side=tk.RIGHT)
        risk_tag.bind("<Button-1>", lambda e, item=entry: self.show_details_modal(item))

        meta_row = tk.Frame(card, bg=PALETTE["bg_card"])
        meta_row.pack(fill=tk.X, pady=(2, 2))
        meta_row.bind("<Button-1>", lambda e, item=entry: self.show_details_modal(item))
        
        cat_lbl = tk.Label(
            meta_row,
            text=f"[{entry.category.value}] [{entry.mitre_id}] • {entry.source_location[:40]}",
            font=FONT_SMALL,
            fg=PALETTE["text_cyan"],
            bg=PALETTE["bg_card"]
        )
        cat_lbl.pack(side=tk.LEFT)
        cat_lbl.bind("<Button-1>", lambda e, item=entry: self.show_details_modal(item))

        cmd_preview = entry.raw_command.replace("\n", " ").strip()
        if len(cmd_preview) > 80:
            cmd_preview = cmd_preview[:80] + "..."
            
        cmd_lbl = tk.Label(
            card,
            text=cmd_preview,
            font=FONT_CODE,
            fg=PALETTE["text_muted"],
            bg=PALETTE["bg_card"],
            anchor="w"
        )
        cmd_lbl.pack(fill=tk.X)
        cmd_lbl.bind("<Button-1>", lambda e, item=entry: self.show_details_modal(item))

    def show_details_modal(self, entry: PersistenceEntry):
        modal = tk.Toplevel(self)
        modal.title(f"Details • {entry.name}")
        modal.geometry("580x520")
        modal.configure(bg=PALETTE["bg_main"])
        modal.transient(self)
        modal.grab_set()
        
        modal.update_idletasks()
        x = self.winfo_x() + (self.winfo_width() - 580) // 2
        y = self.winfo_y() + (self.winfo_height() - 520) // 2
        modal.geometry(f"580x520+{max(0, x)}+{max(0, y)}")

        pad_frame = tk.Frame(modal, bg=PALETTE["bg_main"], padx=18, pady=16)
        pad_frame.pack(fill=tk.BOTH, expand=True)

        head = tk.Frame(pad_frame, bg=PALETTE["bg_main"])
        head.pack(fill=tk.X, pady=(0, 10))
        
        tk.Label(head, text=entry.name, font=FONT_TITLE, fg=PALETTE["text_main"], bg=PALETTE["bg_main"]).pack(anchor="w")
        
        risk_box = tk.Frame(head, bg=PALETTE["bg_card"], highlightbackground=entry.risk_level.color, highlightthickness=1, padx=8, pady=4)
        risk_box.pack(anchor="w", pady=(4, 0))
        tk.Label(risk_box, text=f"SEVERITY: {entry.risk_level.label}", font=FONT_BOLD, fg=entry.risk_level.color, bg=PALETTE["bg_card"]).pack()

        def add_info_row(label, val, fg=PALETTE["text_main"], is_code=False):
            row = tk.Frame(pad_frame, bg=PALETTE["bg_main"])
            row.pack(fill=tk.X, pady=3)
            tk.Label(row, text=label, font=FONT_BOLD, fg=PALETTE["text_muted"], bg=PALETTE["bg_main"], width=18, anchor="w").pack(side=tk.LEFT)
            lbl = tk.Label(row, text=val, font=FONT_CODE if is_code else FONT_BODY, fg=fg, bg=PALETTE["bg_main"], wraplength=380, justify="left", anchor="w")
            lbl.pack(side=tk.LEFT, fill=tk.X, expand=True)

        add_info_row("Category:", entry.category.value)
        add_info_row("MITRE ATT&CK ID:", entry.mitre_id, fg=PALETTE["text_cyan"])
        add_info_row("Source Location:", entry.source_location)
        add_info_row("Resolved Path:", entry.resolved_path or "N/A", is_code=True)
        
        exists_str = "File exists on disk" if entry.file_exists else "File not found (Dead Entry)"
        exists_fg = PALETTE["risk_clean"] if entry.file_exists else PALETTE["risk_dead"]
        add_info_row("File Existence:", exists_str, fg=exists_fg)

        tk.Label(pad_frame, text="Heuristic Analysis Reasons:", font=FONT_SECTION, fg=PALETTE["text_main"], bg=PALETTE["bg_main"]).pack(anchor="w", pady=(10, 4))
        
        reason_frame = tk.Frame(pad_frame, bg=PALETTE["bg_card"], highlightbackground=PALETTE["border"], highlightthickness=1, padx=10, pady=6)
        reason_frame.pack(fill=tk.X)
        for r in entry.risk_reasons:
            tk.Label(reason_frame, text=f"• {r}", font=FONT_BODY, fg=PALETTE["text_main"], bg=PALETTE["bg_card"], anchor="w", justify="left").pack(fill=tk.X, pady=1)

        tk.Label(pad_frame, text="Raw Command / Registry Value:", font=FONT_SECTION, fg=PALETTE["text_main"], bg=PALETTE["bg_main"]).pack(anchor="w", pady=(10, 4))
        
        cmd_text = tk.Text(pad_frame, height=3, bg=PALETTE["bg_card"], fg=PALETTE["text_cyan"], font=FONT_CODE, bd=0, padx=8, pady=6, relief=tk.FLAT)
        cmd_text.insert(tk.END, entry.raw_command)
        cmd_text.configure(state=tk.DISABLED)
        cmd_text.pack(fill=tk.X)

        btn_bar = tk.Frame(pad_frame, bg=PALETTE["bg_main"])
        btn_bar.pack(fill=tk.X, pady=(14, 0))

        def copy_cmd():
            self.clipboard_clear()
            self.clipboard_append(entry.raw_command)
            messagebox.showinfo("Copied", "Command line copied to clipboard.", parent=modal)

        tk.Button(btn_bar, text="Copy Command", font=FONT_BODY, bg=PALETTE["bg_card"], fg=PALETTE["text_main"], relief=tk.FLAT, padx=10, pady=4, cursor="hand2", command=copy_cmd).pack(side=tk.LEFT)
        tk.Button(btn_bar, text="Close", font=FONT_BODY, bg=PALETTE["accent_blue"], fg="#FFFFFF", relief=tk.FLAT, padx=12, pady=4, cursor="hand2", command=modal.destroy).pack(side=tk.RIGHT)

    def export_json(self):
        if not self.all_entries:
            messagebox.showwarning("Warning", "No scan results available to export.")
            return
            
        file_path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON Files", "*.json"), ("All Files", "*.*")],
            initialfile="persistence_scan_report.json"
        )
        
        if file_path:
            report_data = {
                "scan_summary": self.engine.get_statistics(),
                "entries": [e.to_dict() for e in self.all_entries]
            }
            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(report_data, f, ensure_ascii=False, indent=2)
            messagebox.showinfo("Success", f"Report exported successfully:\n{file_path}")

def run_app():
    app = PersistenceHunterGUI()
    app.mainloop()

if __name__ == "__main__":
    run_app()
