"""CLUTCH desktop UI. The existing CLI remains the single execution engine."""
import contextlib
import io
import queue
import sys
import threading
import tkinter as tk

CLUTCH_BRAND_DATA = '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'
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

import main as engine

CONFIG = ["HTTP header inspection","Inspect one authorized HTTP response. Redirects are not followed.",[["url","Authorized URL","text","http://127.0.0.1:8000/",True],["timeout","Timeout (seconds)","text","10",True],["cookies","Cookie attributes (no values)","bool",True],["findings","Header findings","bool",True],["status","HTTP status","bool",True]],[],[]]
TITLE, DESCRIPTION, FIELDS, FIXED, SPECIAL_CODES = CONFIG
PROJECT = "CLUTCH-WebAudit"
BG, PANEL, RED, WHITE, MUTED = "#09090b", "#18181b", "#ee0113", "#ffffff", "#b4b4bf"
ENGINE_LOCK = threading.Lock()


def arguments(values):
    args = list(FIXED)
    for index, field in enumerate(FIELDS):
        key, label, kind, _, *extra = field
        value = values[key]
        if kind == "bool":
            if value:
                args.append("--" + key)
            continue
        if not value:
            if extra and extra[0] is True:
                raise ValueError(label + " is required.")
            continue
        if kind in ("file", "dir"):
            path = Path(value).expanduser().absolute()
            if not (path.is_file() if kind == "file" else path.is_dir()):
                raise ValueError(label + " does not exist.")
            value = str(path)
        if index == 0:
            if value.startswith("-"):
                raise ValueError(label + " must not start with a dash.")
            args.insert(0, value)
        else:
            args.append("--" + key + "=" + value)
    return args


def execute(args):
    """Call the CLI in-process; no shell, and always restore process globals."""
    out, err = io.StringIO(), io.StringIO()
    with ENGINE_LOCK:
        previous = sys.argv
        try:
            sys.argv = [PROJECT, *args]
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code = engine.main() or 0
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else 1
        finally:
            sys.argv = previous
    return code, out.getvalue(), err.getvalue()


class Desktop:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.result = ""
        self.busy = False
        root.title(PROJECT)
        self.brand_image = tk.PhotoImage(data=CLUTCH_BRAND_DATA)
        root.iconphoto(True, self.brand_image)
        root.geometry("1000x790")
        root.minsize(760, 680)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("Panel.TFrame", background=PANEL)
        style.configure("TLabel", background=BG, foreground=WHITE, font=("Segoe UI", 10))
        style.configure("Panel.TLabel", background=PANEL, foreground=WHITE)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED)
        style.configure("TCheckbutton", background=PANEL, foreground=WHITE)
        style.map("TCheckbutton", background=[("active", PANEL)], foreground=[("disabled", MUTED)])
        style.configure("TEntry", fieldbackground="#27272a", foreground=WHITE, insertcolor=WHITE, padding=6)
        style.configure("TCombobox", fieldbackground="#27272a", foreground=WHITE, padding=6)
        style.map("TCombobox", fieldbackground=[("readonly", "#27272a")], foreground=[("readonly", WHITE)])
        style.configure("TButton", background="#303036", foreground=WHITE, borderwidth=0, padding=(12, 8))
        style.map("TButton", background=[("active", "#44444d")])
        style.configure("Run.TButton", background=RED, foreground=WHITE, font=("Segoe UI", 11, "bold"))
        style.map("Run.TButton", background=[("disabled", "#4a2026"), ("active", "#ba0012")])
        style.configure("Horizontal.TProgressbar", background=RED, troughcolor=PANEL)
        body = ttk.Frame(root, padding=24)
        body.pack(fill="both", expand=True)
        banner = tk.Frame(body, bg=BG)
        banner.pack(fill="x")
        tk.Label(banner, image=self.brand_image, bg=BG).pack(side="left", padx=(0, 10))
        tk.Label(banner, text="CLUTCH", fg=WHITE, bg=BG, font=("Segoe UI", 25, "bold")).pack(side="left")
        tk.Label(banner, text=" // " + PROJECT.removeprefix("CLUTCH-").upper(), fg=RED, bg=BG,
                 font=("Segoe UI", 25, "bold")).pack(side="left")
        tk.Frame(body, bg=RED, height=3).pack(fill="x", pady=(8, 12))
        ttk.Label(body, text=TITLE, font=("Segoe UI", 16, "bold")).pack(anchor="w")
        ttk.Label(body, text=DESCRIPTION, style="Muted.TLabel", wraplength=680).pack(anchor="w", pady=(2, 14))
        form = ttk.Frame(body, style="Panel.TFrame", padding=15)
        form.pack(fill="x")
        form.columnconfigure(1, weight=1)
        self.variables = {}
        for row, field in enumerate(FIELDS):
            key, label, kind, default, *extra = field
            var = tk.BooleanVar(value=default) if kind == "bool" else tk.StringVar(value=default)
            self.variables[key] = var
            if kind == "bool":
                ttk.Checkbutton(form, text=label, variable=var).grid(row=row, column=1, sticky="w", pady=3)
                continue
            ttk.Label(form, text=label, style="Panel.TLabel").grid(row=row, column=0, sticky="w", padx=(0, 15), pady=3)
            if kind == "choice":
                widget = ttk.Combobox(form, textvariable=var, values=extra[0], state="readonly")
            else:
                widget = ttk.Entry(form, textvariable=var)
            widget.grid(row=row, column=1, sticky="ew", pady=3)
            if kind in ("file", "dir"):
                ttk.Button(form, text="Browse", command=lambda v=var, k=kind: self.browse(v, k)).grid(
                    row=row, column=2, padx=(8, 0), pady=3)
        controls = ttk.Frame(body)
        controls.pack(fill="x", pady=12)
        self.run_button = ttk.Button(controls, text="RUN ANALYSIS", style="Run.TButton", command=self.start)
        self.run_button.pack(side="left")
        self.copy_button = ttk.Button(controls, text="Copy", command=self.copy, state="disabled")
        self.copy_button.pack(side="left", padx=8)
        self.export_button = ttk.Button(controls, text="Export result", command=self.export, state="disabled")
        self.export_button.pack(side="left")
        self.status = tk.StringVar(value="Ready")
        ttk.Label(controls, textvariable=self.status, style="Muted.TLabel").pack(side="right")
        self.progress = ttk.Progressbar(body, mode="indeterminate")
        self.progress.pack(fill="x")
        ttk.Label(body, text="RESULT / OUTPUT", font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(10, 4))
        output = ttk.Frame(body)
        output.pack(fill="both", expand=True)
        self.output = tk.Text(output, bg=PANEL, fg=WHITE, insertbackground=WHITE, selectbackground="#9e2330",
                              font=("Consolas", 11), wrap="word", relief="flat", padx=12, pady=12, state="disabled", height=7)
        bar = ttk.Scrollbar(output, command=self.output.yview)
        self.output.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        self.output.pack(side="left", fill="both", expand=True)
        root.after(100, self.poll)

    def browse(self, var, kind):
        chosen = filedialog.askdirectory() if kind == "dir" else filedialog.askopenfilename()
        if chosen:
            var.set(chosen)

    def start(self):
        if self.busy:
            return
        try:
            args = arguments({key: var.get() for key, var in self.variables.items()})
        except (ValueError, OSError) as exc:
            messagebox.showerror(PROJECT, str(exc))
            return
        self.busy = True
        self.run_button.configure(state="disabled")
        self.copy_button.configure(state="disabled")
        self.export_button.configure(state="disabled")
        self.result = ""
        self.show("")
        self.status.set("Running...")
        self.progress.start(12)
        threading.Thread(target=self.worker, args=(args,), daemon=True).start()

    def worker(self, args):
        try:
            self.events.put(execute(args))
        except Exception as exc:
            self.events.put((1, "", str(exc)))

    def poll(self):
        try:
            code, output, error = self.events.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy = False
            self.progress.stop()
            self.run_button.configure(state="normal")
            self.result = output
            self.show(output + ("\n" + error if error else ""))
            self.status.set("Completed" if code == 0 else
                            "Review result" if code in SPECIAL_CODES and output else "Failed")
            if output:
                self.copy_button.configure(state="normal")
                self.export_button.configure(state="normal")
        self.root.after(100, self.poll)

    def show(self, text):
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.insert("1.0", text)
        self.output.configure(state="disabled")

    def copy(self):
        self.root.clipboard_clear()
        self.root.clipboard_append(self.result)

    def export(self):
        import json
        try:
            json.loads(self.result)
            suffix = ".json"
        except ValueError:
            suffix = ".txt"
        destination = filedialog.asksaveasfilename(defaultextension=suffix, filetypes=[("Report", "*" + suffix)])
        if destination:
            try:
                Path(destination).write_text(self.result, encoding="utf-8")
            except OSError as exc:
                messagebox.showerror(PROJECT, str(exc))

    def close(self):
        if self.busy:
            messagebox.showinfo(PROJECT, "Wait until the current operation finishes.")
        else:
            self.root.destroy()


if __name__ == "__main__":
    if "--reference-catalog" in sys.argv:
        from seclists_catalog import gui
        gui()
        raise SystemExit(0)
    from studio_core import operations
    from studio_ui import Studio
    window = tk.Tk()
    if "--classic" in sys.argv:
        Desktop(window)
    else:
        Studio(window, PROJECT, CLUTCH_BRAND_DATA, operations(), Desktop)
    window.mainloop()
