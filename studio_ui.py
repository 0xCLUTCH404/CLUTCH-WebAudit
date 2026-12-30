"""CLUTCH Studio native analysis workspace. No network or third-party UI runtime."""
import json
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from studio_common import export_report

BG, PANEL, SURFACE, LINE = "#09090b", "#17171b", "#222228", "#38383e"
RED, WHITE, MUTED, GREEN = "#e51b32", "#f6f6f8", "#aaaab4", "#46c58d"
PAGE = 100


class Studio:
    def __init__(self, root, project, logo, operations, legacy_factory=None):
        self.root, self.project, self.operations = root, project, operations
        self.legacy_factory = legacy_factory
        self.report = None
        self.filtered = []
        self.page, self.busy = 0, False
        self.events = queue.Queue()
        self.selected = None
        self.variables = {}
        self.files = {}
        self.sort_column, self.sort_reverse = None, False
        root.title(project)
        root.geometry("1360x850")
        root.minsize(910, 680)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)
        self.logo = tk.PhotoImage(data=logo)
        root.iconphoto(True, self.logo)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=WHITE, font=("Segoe UI", 10))
        style.configure("TButton", background=SURFACE, foreground=WHITE, borderwidth=0, padding=(12, 8))
        style.map("TButton", background=[("active", "#393942"), ("disabled", PANEL)], foreground=[("disabled", MUTED)])
        style.configure("Action.TButton", background=RED, foreground=WHITE, font=("Segoe UI", 10, "bold"))
        style.map("Action.TButton", background=[("active", "#ae1730"), ("disabled", "#47242b")])
        style.configure("TEntry", fieldbackground=SURFACE, foreground=WHITE, insertcolor=WHITE, padding=6)
        style.configure("TCombobox", fieldbackground=SURFACE, foreground=WHITE, padding=6)
        style.map("TCombobox", fieldbackground=[("readonly", SURFACE)], foreground=[("readonly", WHITE)])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=WHITE, rowheight=27, borderwidth=0)
        style.configure("Treeview.Heading", background=SURFACE, foreground=WHITE, relief="flat", font=("Segoe UI", 9, "bold"))
        style.map("Treeview", background=[("selected", "#84273a")], foreground=[("selected", WHITE)])
        style.configure("Horizontal.TProgressbar", background=RED, troughcolor=SURFACE)
        shell = tk.Frame(root, bg=BG)
        shell.pack(fill="both", expand=True)
        side = tk.Frame(shell, bg=PANEL, width=225)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        brand = tk.Frame(side, bg=PANEL)
        brand.pack(fill="x", padx=15, pady=(17, 26))
        tk.Label(brand, image=self.logo, bg=PANEL).pack(side="left")
        labels = tk.Frame(brand, bg=PANEL)
        labels.pack(side="left", padx=7)
        tk.Label(labels, text="CLUTCH", fg=WHITE, bg=PANEL, font=("Segoe UI", 17, "bold")).pack(anchor="w")
        tk.Label(labels, text=project.removeprefix("CLUTCH-").upper(), fg="#ff5a6c", bg=PANEL, font=("Segoe UI", 9, "bold")).pack(anchor="w")
        tk.Label(side, text="WORKSPACE", bg=PANEL, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=18, pady=(0, 7))
        self.nav = []
        for i, operation in enumerate(operations):
            b = tk.Button(side, text=operation.name, anchor="w", bg=PANEL, fg=WHITE, activebackground=SURFACE,
                          activeforeground=WHITE, bd=0, padx=17, pady=11, font=("Segoe UI", 10),
                          command=lambda oi=i: self.select(oi))
            b.pack(fill="x", padx=8, pady=2)
            self.nav.append(b)
        tk.Label(side, text="Local workspace\nNo automatic upload", justify="left", bg=PANEL, fg=MUTED, font=("Segoe UI", 9)).pack(side="bottom", anchor="w", padx=18, pady=16)
        if legacy_factory:
            tk.Button(side, text="Classic tools ↗", anchor="w", bg=PANEL, fg=MUTED, activebackground=SURFACE,
                      activeforeground=WHITE, bd=0, padx=18, pady=10, command=self.legacy).pack(side="bottom", fill="x")
        main = tk.Frame(shell, bg=BG, padx=23, pady=17)
        main.pack(fill="both", expand=True)
        top = tk.Frame(main, bg=BG)
        top.pack(fill="x")
        self.heading = tk.Label(top, text="", bg=BG, fg=WHITE, font=("Segoe UI", 21, "bold"), anchor="w")
        self.heading.pack(side="left", fill="x", expand=True)
        self.state = tk.Label(top, text="Ready", bg=BG, fg=GREEN, font=("Segoe UI", 10))
        self.state.pack(side="right")
        self.description = tk.Label(main, text="", bg=BG, fg=MUTED, anchor="w", justify="left", wraplength=850, font=("Segoe UI", 10))
        self.description.pack(fill="x", pady=(1, 10))
        self.form = ttk.Frame(main)
        self.form.pack(fill="x")
        self.form.columnconfigure(1, weight=1)
        self.controls = ttk.Frame(main)
        self.controls.pack(fill="x", pady=(8, 8))
        self.run_button = ttk.Button(self.controls, text="Run analysis", style="Action.TButton", command=self.run)
        self.run_button.pack(side="left")
        self.json_button = ttk.Button(self.controls, text="Export JSON", command=lambda: self.export("json"), state="disabled")
        self.json_button.pack(side="left", padx=(10, 4))
        self.csv_button = ttk.Button(self.controls, text="Export CSV", command=lambda: self.export("csv"), state="disabled")
        self.csv_button.pack(side="left")
        self.html_button = ttk.Button(self.controls, text="Print report (HTML)", command=lambda: self.export("html"), state="disabled")
        self.html_button.pack(side="left", padx=(4, 0))
        self.progress = ttk.Progressbar(self.controls, mode="indeterminate", length=130)
        self.progress.pack(side="right")
        self.metrics = tk.Frame(main, bg=BG)
        self.metrics.pack(fill="x", pady=(0, 8))
        table_controls = tk.Frame(main, bg=BG)
        table_controls.pack(fill="x", pady=(2, 5))
        tk.Label(table_controls, text="RESULTS", bg=BG, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(side="left")
        self.query = tk.StringVar()
        ttk.Entry(table_controls, textvariable=self.query, width=28).pack(side="right")
        tk.Label(table_controls, text="Filter results  ", bg=BG, fg=MUTED).pack(side="right")
        self.query.trace_add("write", lambda *_: self.apply_filter())
        split = ttk.Panedwindow(main, orient="horizontal")
        split.pack(fill="both", expand=True)
        left = ttk.Frame(split)
        right = ttk.Frame(split)
        split.add(left, weight=4)
        split.add(right, weight=2)
        self.table = ttk.Treeview(left, show="headings", selectmode="browse")
        sy = ttk.Scrollbar(left, orient="vertical", command=self.table.yview)
        sx = ttk.Scrollbar(left, orient="horizontal", command=self.table.xview)
        self.table.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
        self.table.grid(row=0, column=0, sticky="nsew")
        sy.grid(row=0, column=1, sticky="ns")
        sx.grid(row=1, column=0, sticky="ew")
        left.rowconfigure(0, weight=1)
        left.columnconfigure(0, weight=1)
        self.table.bind("<<TreeviewSelect>>", self.detail)
        self.table.tag_configure("alt", background="#1c1c21")
        paging = ttk.Frame(left)
        paging.grid(row=2, column=0, sticky="ew", pady=(5, 0))
        ttk.Button(paging, text="Previous", command=lambda: self.next_page(-1)).pack(side="left")
        self.page_label = ttk.Label(paging, text="0 results")
        self.page_label.pack(side="left", padx=9)
        ttk.Button(paging, text="Next", command=lambda: self.next_page(1)).pack(side="left")
        tk.Label(right, text="ANALYSIS / EVIDENCE", bg=BG, fg=MUTED, font=("Segoe UI", 9, "bold")).pack(anchor="w", padx=8, pady=(0, 4))
        self.canvas = tk.Canvas(right, bg=PANEL, height=155, highlightthickness=0)
        self.canvas.pack(fill="x", padx=8)
        self.canvas.bind("<Configure>", lambda _: self.draw_chart())
        self.detail_text = tk.Text(right, bg=PANEL, fg=WHITE, wrap="word", font=("Consolas", 10),
                                   relief="flat", padx=12, pady=10, state="disabled", height=7)
        self.detail_text.pack(fill="both", expand=True, padx=8, pady=(8, 0))
        self.select(0)
        root.after(100, self.poll)

    def legacy(self):
        child = tk.Toplevel(self.root)
        self.legacy_factory(child)

    def select(self, index):
        if self.busy:
            return
        self.selected = self.operations[index]
        for i, b in enumerate(self.nav):
            b.configure(bg=SURFACE if i == index else PANEL, fg="#ff6576" if i == index else WHITE)
        self.heading.configure(text=self.selected.name)
        self.description.configure(text=self.selected.description)
        for widget in self.form.winfo_children():
            widget.destroy()
        self.variables, self.files = {}, {}
        for row, field in enumerate(self.selected.fields):
            var = tk.StringVar(value=field.default)
            self.variables[field.key] = var
            ttk.Label(self.form, text=field.label).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=2)
            if field.kind == "choice":
                entry = ttk.Combobox(self.form, values=field.choices, textvariable=var, state="readonly")
            else:
                entry = ttk.Entry(self.form, textvariable=var, show="•" if field.kind == "secret" else "", state="readonly" if field.kind == "files" else "normal")
            entry.grid(row=row, column=1, sticky="ew", pady=2)
            if field.kind in ("file", "files", "directory", "save"):
                ttk.Button(self.form, text="Browse", command=lambda f=field, v=var: self.browse(f, v)).grid(row=row, column=2, padx=(8, 0), pady=2)
        self.clear_report()
        self.state.configure(text="Ready", fg=GREEN)

    def browse(self, f, var):
        if f.kind == "files":
            paths = filedialog.askopenfilenames(parent=self.root)
            if paths:
                self.files[f.key] = list(paths)
                var.set(f"{len(paths)} selected")
        else:
            found = (filedialog.askdirectory(parent=self.root) if f.kind == "directory" else
                     filedialog.asksaveasfilename(parent=self.root) if f.kind == "save" else
                     filedialog.askopenfilename(parent=self.root))
            if found:
                var.set(found)

    def clear_report(self):
        self.report, self.filtered = None, []
        self.sort_column, self.sort_reverse = None, False
        self.page = 0
        self.query.set("")
        for widget in self.metrics.winfo_children():
            widget.destroy()
        self.table.delete(*self.table.get_children())
        self.table.configure(columns=())
        self.page_label.configure(text="0 results")
        self.json_button.configure(state="disabled")
        self.csv_button.configure(state="disabled")
        self.html_button.configure(state="disabled")
        self.draw_chart()
        self.set_detail("Run an operation to see evidence and analysis.")

    def run(self):
        if self.busy:
            return
        values = {}
        for field in self.selected.fields:
            v = self.files.get(field.key, []) if field.kind == "files" else self.variables[field.key].get()
            if not field.optional and not v:
                messagebox.showwarning(self.project, "Required: " + field.label, parent=self.root)
                return
            values[field.key] = v
        for field in self.selected.fields:
            if field.kind == "secret":
                self.variables[field.key].set("")
        self.clear_report()
        self.busy = True
        self.state.configure(text="Running…", fg=WHITE)
        self.run_button.configure(state="disabled")
        self.progress.start(12)
        operation = self.selected
        def worker():
            try:
                self.events.put((True, operation.run(values)))
            except Exception as exc:
                self.events.put((False, str(exc) if isinstance(exc, (ValueError, OSError)) else "Analysis failed: " + type(exc).__name__))
            finally:
                values.clear()
        threading.Thread(target=worker, daemon=True).start()

    def poll(self):
        try:
            ok, value = self.events.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy = False
            self.progress.stop()
            self.run_button.configure(state="normal")
            if ok:
                self.state.configure(text="Completed", fg=GREEN)
                self.show_report(value)
            else:
                self.state.configure(text="Failed", fg="#ff6576")
                self.set_detail(value)
        self.root.after(100, self.poll)

    def show_report(self, report):
        self.report = report
        for widget in self.metrics.winfo_children():
            widget.destroy()
        for label, value in list(report.metrics.items())[:5]:
            card = tk.Frame(self.metrics, bg=PANEL, padx=12, pady=7, highlightthickness=1, highlightbackground=LINE)
            card.pack(side="left", fill="both", expand=True, padx=(0, 6))
            tk.Label(card, text=label, fg=MUTED, bg=PANEL, font=("Segoe UI", 9)).pack(anchor="w")
            tk.Label(card, text=str(value), fg=WHITE, bg=PANEL, font=("Segoe UI", 16, "bold")).pack(anchor="w")
        self.table.configure(columns=report.columns)
        for c in report.columns:
            self.table.heading(c, text=c.replace("_", " ").title(), command=lambda key=c: self.sort(key))
            self.table.column(c, width=135, minwidth=75, stretch=True)
        self.json_button.configure(state="normal")
        self.csv_button.configure(state="normal")
        self.html_button.configure(state="normal")
        self.apply_filter()
        self.draw_chart()
        self.set_detail("\n".join(report.notes) or report.title)

    def sort(self, key):
        self.sort_reverse = not self.sort_reverse if self.sort_column == key else False
        self.sort_column = key
        self.apply_filter()

    def apply_filter(self):
        if not self.report:
            return
        needle = self.query.get().casefold()
        self.filtered = [row for row in self.report.rows if not needle or any(needle in str(v).casefold() for v in row.values())]
        if self.sort_column:
            def key(row):
                val = row.get(self.sort_column, "")
                return (0, val) if isinstance(val, (int, float)) else (1, str(val).casefold())
            self.filtered.sort(key=key, reverse=self.sort_reverse)
        self.page = 0
        self.render_page()

    def next_page(self, delta):
        if not self.report:
            return
        self.page = max(0, min((max(1, len(self.filtered))-1)//PAGE, self.page + delta))
        self.render_page()

    def render_page(self):
        self.table.delete(*self.table.get_children())
        start = self.page * PAGE
        for idx, row in enumerate(self.filtered[start:start+PAGE], start):
            vals = tuple(str(row.get(c, "")).replace("\n", " ")[:300] for c in self.report.columns)
            self.table.insert("", "end", iid=str(idx), values=vals, tags=("alt",) if idx % 2 else ())
        self.page_label.configure(text=f"{start+1 if self.filtered else 0}–{min(start+PAGE,len(self.filtered))} / {len(self.filtered):,}")

    def detail(self, _):
        selected = self.table.selection()
        if selected and self.report:
            row = self.filtered[int(selected[0])]
            self.set_detail(json.dumps(row, ensure_ascii=False, indent=2) + "\n\n" + "\n".join(self.report.notes))

    def set_detail(self, text):
        self.detail_text.configure(state="normal")
        self.detail_text.delete("1.0", "end")
        self.detail_text.insert("1.0", text)
        self.detail_text.configure(state="disabled")

    def draw_chart(self):
        c = self.canvas
        c.delete("all")
        width = max(c.winfo_width(), 180)
        height = max(c.winfo_height(), 135)
        if not self.report:
            c.create_text(width/2, height/2, text="No analysis yet", fill=MUTED, font=("Segoe UI", 10))
            return
        if self.report.edges:
            # Render a bounded preview, actual edges remain in the full report.
            edges = self.report.edges[:12]
            nodes = list(dict.fromkeys([n for a,b,_ in edges for n in (a,b)]))[:12]
            import math
            points = {n: (width/2 + (width/2-35)*math.cos(i*2*math.pi/len(nodes)), height/2 + (height/2-21)*math.sin(i*2*math.pi/len(nodes))) for i,n in enumerate(nodes)}
            for a,b,_ in edges:
                if a in points and b in points:
                    c.create_line(*points[a], *points[b], fill="#80414e", width=1.5)
            for n,(x,y) in points.items():
                c.create_oval(x-5,y-5,x+5,y+5,fill=RED,outline="")
                c.create_text(x,y+12,text=n[:14],fill=WHITE,font=("Segoe UI", 7))
        elif self.report.chart:
            chart = list(self.report.chart.items())[:6]
            maxval = max(1, *(v for _, v in chart))
            for i,(label,n) in enumerate(chart):
                y=12+i*23
                c.create_text(8,y+7,text=str(label)[:15],anchor="w",fill=MUTED,font=("Segoe UI", 8))
                start = min(95, width*.38)
                c.create_rectangle(start,y,start+(width-start-38)*n/maxval,y+14,fill=RED,outline="")
                c.create_text(width-6,y+7,text=str(n),anchor="e",fill=WHITE,font=("Segoe UI", 8))
        else:
            c.create_text(width/2,height/2,text="Select a row for details",fill=MUTED,font=("Segoe UI",10))

    def export(self, kind):
        if not self.report:
            return
        target = filedialog.asksaveasfilename(parent=self.root, defaultextension="."+kind, filetypes=[(kind.upper(), "*."+kind)])
        if target:
            try:
                export_report(target, self.report, kind)
                self.state.configure(text="Exported", fg=GREEN)
            except (OSError, ValueError) as exc:
                messagebox.showerror(self.project, str(exc), parent=self.root)

    def close(self):
        if self.busy:
            messagebox.showinfo(self.project, "Wait for the current operation to finish", parent=self.root)
        else:
            self.root.destroy()
