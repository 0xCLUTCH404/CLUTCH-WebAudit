"""Native workspace interaction smoke test; requires a display."""
import tkinter as tk
import unittest
import desktop
from studio_common import Report
from studio_core import operations
from studio_ui import Studio

class StudioUITests(unittest.TestCase):
    def test_workspace_navigation_and_table(self):
        try:
            root = tk.Tk()
        except tk.TclError as exc:
            self.skipTest(f"No usable Tk display: {exc}")
        try:
            root.withdraw()
            ops = operations(getattr(desktop, "execute", None))
            app = Studio(root, desktop.PROJECT, desktop.CLUTCH_BRAND_DATA, ops)
            for i, operation in enumerate(ops):
                app.select(i)
                self.assertEqual(app.heading.cget("text"), operation.name)
                self.assertEqual(set(app.variables), {f.key for f in operation.fields})
            report = Report("Synthetic", ("name", "n"), [{"name": f"item {i}", "n": i} for i in range(125)], {"Rows": 125}, {"Synthetic": 125})
            app.show_report(report)
            root.update()
            self.assertEqual(len(app.table.get_children()), 100)
            app.next_page(1)
            self.assertEqual(len(app.table.get_children()), 25)
            app.query.set("item 124")
            self.assertEqual(len(app.table.get_children()), 1)
            self.assertTrue(app.json_button.instate(["!disabled"]))
            self.assertTrue(app.html_button.instate(["!disabled"]))
        finally:
            root.destroy()
