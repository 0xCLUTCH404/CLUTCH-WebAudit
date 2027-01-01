"""Offline reference-library catalog. Never executes, displays or sends list contents."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

VERSION = "1.0.0"
UPSTREAM = "https://github.com/danielmiessler/SecLists"
MAX_FILES = 2000
MAX_BYTES = 256 * 1024 * 1024
MAX_FILE = 32 * 1024 * 1024
MAX_ENTRIES = 10000
EXTENSIONS = {".txt", ".lst", ".csv", ".json", ".md"}
REPARSE = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)


def unsafe(info):
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & REPARSE
    )


def detect_root():
    """Suggest a local installation; never search disks or download files."""
    for candidate in (os.environ.get("SECLISTS_PATH"), "/usr/share/seclists"):
        if candidate:
            path = Path(candidate).expanduser()
            try:
                info = path.lstat()
                if not unsafe(info) and stat.S_ISDIR(info.st_mode):
                    return path
            except OSError:
                continue
    return None


def fingerprint(path, info, budget):
    if not stat.S_ISREG(info.st_mode) or unsafe(info):
        raise ValueError("not a regular file")
    if info.st_size > min(MAX_FILE, budget):
        raise ValueError("byte limit")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or (
            opened.st_dev, opened.st_ino, opened.st_size, opened.st_mtime_ns
        ) != (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns):
            raise ValueError("file changed before reading")
        digest = hashlib.sha256()
        size = 0
        while chunk := stream.read(65536):
            size += len(chunk)
            if size > min(MAX_FILE, budget):
                raise ValueError("byte limit")
            digest.update(chunk)
        after = os.fstat(stream.fileno())
        if size != opened.st_size or after.st_mtime_ns != opened.st_mtime_ns or after.st_size != size:
            raise ValueError("file changed while reading")
        return digest.hexdigest(), size


def catalog(root, query="", category=""):
    """Read only explicitly selected local reference files into a metadata manifest."""
    root = Path(root).expanduser()
    info = root.lstat()
    if unsafe(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("select a regular directory, not a link")
    root = root.resolve(strict=True)
    records, skipped, seen = [], 0, {}
    remaining, visited, truncated = MAX_BYTES, 0, False
    pending = [root]
    while pending and not truncated:
        directory = pending.pop()
        try:
            if unsafe(directory.lstat()) or not directory.resolve().is_relative_to(root):
                skipped += 1
                continue
            with os.scandir(directory) as entries:
                children = []
                for entry in entries:
                    visited += 1
                    if visited > MAX_ENTRIES:
                        truncated = True
                        break
                    if not entry.name.startswith("."):
                        children.append(Path(entry.path))
            for path in sorted(children, key=lambda p: p.name.casefold()):
                if len(records) >= MAX_FILES or remaining <= 0:
                    truncated = True
                    break
                try:
                    info = path.lstat()
                    if unsafe(info):
                        skipped += 1
                        continue
                    if stat.S_ISDIR(info.st_mode):
                        pending.append(path)
                        continue
                    rel = path.relative_to(root)
                    group = rel.parts[0] if len(rel.parts) > 1 else "(root)"
                    name = rel.as_posix()
                    if path.suffix.casefold() not in EXTENSIONS:
                        continue
                    if query.casefold() not in name.casefold() or (
                        category and category.casefold() != group.casefold()
                    ):
                        continue
                    digest, size = fingerprint(path, info, remaining)
                    remaining -= size
                    duplicate = seen.setdefault(digest, name)
                    records.append({"path": name, "category": group, "bytes": size,
                                    "sha256": digest, "duplicate_of": None if duplicate == name else duplicate})
                except (OSError, ValueError):
                    skipped += 1
        except OSError:
            skipped += 1
    return {"schema": "clutch.reference-catalog.v1", "version": VERSION,
            "upstream_reference": UPSTREAM, "provenance_verified": False,
            "filters": {"query": query, "category": category},
            "files": sorted(records, key=lambda item: item["path"]),
            "skipped": skipped, "truncated": truncated,
            "bytes_hashed": MAX_BYTES - remaining}


def compare(current, baseline):
    if (baseline.get("schema") != current["schema"]
            or baseline.get("filters") != current["filters"]):
        raise ValueError("baseline schema or filters differ")
    if baseline.get("truncated") or current["truncated"] or baseline.get("skipped") or current["skipped"]:
        raise ValueError("cannot compare incomplete catalogs")
    old_items = baseline.get("files")
    if not isinstance(old_items, list) or len(old_items) > MAX_FILES:
        raise ValueError("invalid baseline")
    old = {}
    for item in old_items:
        if not isinstance(item, dict):
            raise ValueError("invalid baseline record")
        path, digest = item.get("path"), item.get("sha256")
        if (not isinstance(path, str) or not isinstance(digest, str)
                or len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest)
                or path in old):
            raise ValueError("invalid or duplicate baseline record")
        old[path] = digest
    new = {item["path"]: item["sha256"] for item in current["files"]}
    return {"added": sorted(new.keys() - old.keys()),
            "missing": sorted(old.keys() - new.keys()),
            "changed": sorted(p for p in old.keys() & new.keys() if old[p] != new[p]),
            "unchanged": sum(old[p] == new[p] for p in old.keys() & new.keys())}


def read_baseline(path):
    with open(path, "rb") as handle:
        raw = handle.read(8 * 1024 * 1024 + 1)
    if len(raw) > 8 * 1024 * 1024:
        raise ValueError("baseline too large")
    result = json.loads(raw)
    if not isinstance(result, dict):
        raise ValueError("baseline must be a JSON object")
    return result


def gui():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from concurrent.futures import ThreadPoolExecutor

    app = tk.Tk()
    app.title("CLUTCH | Reference catalog")
    app.geometry("1000x600")
    app.configure(bg="#16161a")
    app.option_add("*Font", "{Segoe UI} 10")
    style = ttk.Style(app)
    style.theme_use("clam")
    style.configure(".", background="#16161a", foreground="#ffffff", fieldbackground="#25252b")
    style.configure("TButton", background="#a81932", foreground="#ffffff")
    style.configure("Treeview", background="#25252b", foreground="#ffffff", fieldbackground="#25252b")
    style.map("Treeview", background=[("selected", "#a81932")])
    root = tk.StringVar(value=str(detect_root() or ""))
    query, group = tk.StringVar(), tk.StringVar()
    status = tk.StringVar(value="Select an authorized local reference folder.")
    frame = ttk.Frame(app, padding=12)
    frame.pack(fill="both", expand=True)
    controls = ttk.Frame(frame)
    controls.pack(fill="x")
    ttk.Label(controls, text="Local directory").pack(side="left")
    ttk.Entry(controls, textvariable=root).pack(side="left", fill="x", expand=True, padx=8)
    def browse():
        value = filedialog.askdirectory()
        if value:
            root.set(value)
    ttk.Button(controls, text="Browse", command=browse).pack(side="left")
    filters = ttk.Frame(frame)
    filters.pack(fill="x", pady=8)
    ttk.Label(filters, text="Path filter").pack(side="left")
    ttk.Entry(filters, textvariable=query).pack(side="left", padx=8)
    ttk.Label(filters, text="Category").pack(side="left")
    ttk.Entry(filters, textvariable=group).pack(side="left", padx=8)
    tree = ttk.Treeview(frame, columns=("path", "bytes", "sha256", "duplicate"), show="headings")
    for col, width in (("path", 320), ("bytes", 85), ("sha256", 360), ("duplicate", 170)):
        tree.heading(col, text=col)
        tree.column(col, width=width)
    scrollbar = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
    tree.configure(yscrollcommand=scrollbar.set)
    scrollbar.pack(side="right", fill="y")
    tree.pack(fill="both", expand=True)
    ttk.Label(frame, textvariable=status, wraplength=850).pack(fill="x", pady=8)
    result = None
    executor = ThreadPoolExecutor(max_workers=1)
    def finish(future):
        nonlocal result
        if not future.done():
            app.after(100, finish, future)
            return
        scan.configure(state="normal")
        try:
            result = future.result()
        except (OSError, ValueError) as exc:
            status.set(str(exc))
            return
        for item in result["files"]:
            tree.insert("", "end", values=(item["path"], item["bytes"], item["sha256"], item["duplicate_of"] or ""))
        status.set(f"{len(result['files'])} files | skipped {result['skipped']} | truncated {result['truncated']} | provenance unverified")
        export.configure(state="normal")
    def start():
        nonlocal result
        if not root.get().strip():
            status.set("Select a directory first.")
            return
        result = None
        tree.delete(*tree.get_children())
        scan.configure(state="disabled")
        export.configure(state="disabled")
        status.set("Hashing local files...")
        future = executor.submit(catalog, root.get(), query.get(), group.get())
        app.after(100, finish, future)
    def save():
        if result is None:
            return
        filename = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if filename:
            try:
                with open(filename, "x", encoding="utf-8") as handle:
                    json.dump(result, handle, indent=2, ensure_ascii=True)
            except OSError as exc:
                messagebox.showerror("Export failed", str(exc))
    scan = ttk.Button(filters, text="Catalog", command=start)
    scan.pack(side="left", padx=4)
    export = ttk.Button(filters, text="Export metadata", command=save, state="disabled")
    export.pack(side="left", padx=4)
    app.protocol("WM_DELETE_WINDOW", app.destroy)
    try:
        app.mainloop()
    finally:
        executor.shutdown(wait=False, cancel_futures=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", help="local reference directory")
    parser.add_argument("--query", default="", help="filter relative paths")
    parser.add_argument("--category", default="", help="filter top-level folder")
    parser.add_argument("--baseline", type=Path, help="compare a prior metadata manifest")
    parser.add_argument("--gui", action="store_true", help="open local catalog window")
    args = parser.parse_args(argv)
    if args.gui:
        gui()
        return 0
    root = args.root or detect_root()
    if root is None:
        parser.error("select a directory or set SECLISTS_PATH")
    try:
        result = catalog(root, args.query, args.category)
        if args.baseline:
            result["comparison"] = compare(result, read_baseline(args.baseline))
        print(json.dumps(result, indent=2, ensure_ascii=True))
    except (OSError, ValueError) as exc:
        print(f"Catalog error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
