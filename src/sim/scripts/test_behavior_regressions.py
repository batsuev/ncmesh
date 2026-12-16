"""Exercise the regression list without building binaries or starting containers."""

from pathlib import Path
import tempfile
import unittest

from behavior_regressions import select_cases


class RegressionListTests(unittest.TestCase):
    def select(self, rows, selection="all"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "regressions.txt"
            path.write_text(rows, encoding="utf-8")
            return select_cases(path, selection)

    def test_new_group_and_followup(self):
        rows = """# Issue group binary test
            1 first ncmesh tests::original
            101 new-group meshgo-tests TestNew
            101 new-group ncmesh tests::followup
        """
        all_cases = self.select(rows)
        self.assertEqual(list(all_cases), [("first", "1"), ("new-group", "101")])
        selected = self.select(rows, "101,new-group")
        self.assertEqual(selected, {("new-group", "101"): [
            ("meshgo-tests", "TestNew"), ("ncmesh", "tests::followup"),
        ]})

    def test_reject_invalid_lists_before_filtering(self):
        first = "1 first ncmesh tests::original\n"
        for row in [first, "1 other ncmesh tests::a", "2 first ncmesh tests::b",
                    "2 all ncmesh tests::c", "2 other unknown test", "2 other ncmesh"]:
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.select(first + row, "first")

    def test_reject_empty_or_unknown_selection(self):
        with self.assertRaises(ValueError):
            self.select("# no tests")
        with self.assertRaises(ValueError):
            self.select("1 first ncmesh tests::original", "first,missing")
