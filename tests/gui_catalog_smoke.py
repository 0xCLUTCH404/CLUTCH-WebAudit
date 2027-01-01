"""Windows graphical regression smoke for the offline reference library."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import tkinter as tk
from tkinter import filedialog, ttk
from unittest.mock import patch

sys.path.insert(0, "src")
import seclists_catalog

def widgets(parent):
    for child in parent.winfo_children():
        yield child
        yield from widgets(child)

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp) / "reference"
    root.mkdir()
    content = b"fictional catalog fixture"
    (root / "a.txt").write_bytes(content)
    (root / "b.txt").write_bytes(content)
    destination = Path(temp) / "manifest.json"
    real_tk = tk.Tk
    outcomes = []

    def make_window(*args, **kwargs):
        app = real_tk(*args, **kwargs)
        def fail(exc_type, exc, trace):
            outcomes.append(f'{exc_type.__name__}: {exc}')
            app.destroy()
        app.report_callback_exception = fail

        def begin():
            assert app.title() == "CLUTCH | Reference catalog"
            assert app.winfo_ismapped()
            controls = list(widgets(app))
            buttons = {w.cget("text"): w for w in controls if isinstance(w, ttk.Button)}
            tree, = [w for w in controls if isinstance(w, ttk.Treeview)]
            assert set(("Browse", "Catalog", "Export metadata")) <= set(buttons)
            assert buttons["Export metadata"].instate(["disabled"])
            buttons["Catalog"].invoke()

            def poll():
                if buttons["Export metadata"].instate(["disabled"]):
                    app.after(100, poll)
                    return
                rows = [tree.item(i, "values") for i in tree.get_children()]
                assert len(rows) == 2, rows
                assert all(row[2] == hashlib.sha256(content).hexdigest() for row in rows)
                assert rows[1][3] == "a.txt", rows
                with patch.object(filedialog, "asksaveasfilename", return_value=str(destination)):
                    buttons["Export metadata"].invoke()
                manifest = json.loads(destination.read_text(encoding="utf-8"))
                assert len(manifest["files"]) == 2
                assert not manifest["provenance_verified"]
                assert all(item["sha256"] == hashlib.sha256(content).hexdigest() for item in manifest["files"])
                outcomes.append("success")
                app.destroy()
            app.after(100, poll)

        def timeout():
            outcomes.append("catalog GUI timed out")
            app.destroy()

        app.after(200, begin)
        app.after(12000, timeout)
        return app

    with patch.dict(os.environ, {"SECLISTS_PATH": str(root)}), patch.object(tk, "Tk", side_effect=make_window):
        seclists_catalog.gui()
    assert outcomes == ["success"], outcomes
    print("Source catalog GUI: responsive, catalog rows, duplicate and JSON export verified")
