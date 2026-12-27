"""CLUTCH desktop UI. The existing CLI remains the single execution engine."""
import contextlib
import io
import queue
import sys
import threading
import tkinter as tk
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
    window = tk.Tk()
    Desktop(window)
    window.mainloop()
