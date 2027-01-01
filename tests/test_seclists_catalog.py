import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from src import seclists_catalog as catalog


class ReferenceCatalogTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "sample").mkdir()
        (self.root / "sample" / "a.txt").write_text("fictional fixture", encoding="utf-8")
        (self.root / "sample" / "b.txt").write_text("fictional fixture", encoding="utf-8")

    def test_hash_and_duplicate(self):
        result = catalog.catalog(self.root)
        self.assertEqual(len(result["files"]), 2)
        self.assertEqual(result["files"][0]["sha256"], result["files"][1]["sha256"])
        self.assertEqual(result["files"][1]["duplicate_of"], "sample/a.txt")
        self.assertFalse(result["provenance_verified"])
        self.assertNotIn("fictional fixture", json.dumps(result))

    def test_filter(self):
        self.assertEqual(len(catalog.catalog(self.root, "b.txt", "sample")["files"]), 1)
        self.assertEqual(catalog.catalog(self.root, category="other")["files"], [])

    def test_baseline_changes(self):
        baseline = catalog.catalog(self.root)
        (self.root / "sample" / "a.txt").write_text("new fixture", encoding="utf-8")
        comparison = catalog.compare(catalog.catalog(self.root), baseline)
        self.assertEqual(comparison["changed"], ["sample/a.txt"])
        self.assertEqual(comparison["unchanged"], 1)

    def test_bounds_and_incomplete_baseline(self):
        with patch.object(catalog, "MAX_FILE", 1):
            partial = catalog.catalog(self.root)
        self.assertEqual(partial["skipped"], 2)
        with self.assertRaises(ValueError):
            catalog.compare(partial, partial)

    def test_no_hidden_or_executables(self):
        (self.root / ".private.txt").write_text("not cataloged", encoding="utf-8")
        (self.root / "sample.exe").write_text("not cataloged", encoding="utf-8")
        self.assertEqual(len(catalog.catalog(self.root)["files"]), 2)

    def test_symlinks(self):
        try:
            (self.root / "link.txt").symlink_to(self.root / "sample" / "a.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlinks are unavailable")
        result = catalog.catalog(self.root)
        self.assertEqual(result["skipped"], 1)
        self.assertEqual(len(result["files"]), 2)

    def test_entry_limit(self):
        with patch.object(catalog, "MAX_ENTRIES", 1):
            result = catalog.catalog(self.root)
        self.assertTrue(result["truncated"])

    def test_malformed_baseline(self):
        baseline = catalog.catalog(self.root)
        baseline["files"] = [{"path": "x", "sha256": "bad"}]
        with self.assertRaises(ValueError):
            catalog.compare(catalog.catalog(self.root), baseline)


if __name__ == "__main__":
    unittest.main()
