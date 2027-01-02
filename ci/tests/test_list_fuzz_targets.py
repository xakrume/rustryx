"""Tests for ci/list-fuzz-targets.py."""

import importlib.util
import io
import pathlib
import tempfile
import unittest
from contextlib import redirect_stdout

CI = pathlib.Path(__file__).resolve().parent.parent
ROOT = CI.parent
_spec = importlib.util.spec_from_file_location("list_fuzz_targets", CI / "list-fuzz-targets.py")
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def write_target(root: pathlib.Path, crate: str, name: str) -> None:
    path = root / "crates" / crate / "fuzz" / "fuzz_targets" / f"{name}.rs"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("fn main() {}\n", encoding="utf-8")


class ListFuzzTargets(unittest.TestCase):
    def test_committed_crates_expose_the_known_targets(self):
        found = {(fuzz_dir, target) for fuzz_dir, target in mod.list_targets(ROOT)}
        expected = {
            ("crates/rustryx-format-maven/fuzz", "checksum_file"),
            ("crates/rustryx-format-maven/fuzz", "layout_parse"),
            ("crates/rustryx-format-maven/fuzz", "merge"),
            ("crates/rustryx-format-maven/fuzz", "metadata_parse"),
            ("crates/rustryx-format-maven/fuzz", "version_order"),
            ("crates/rustryx-format-pub/fuzz", "gzip_tar"),
            ("crates/rustryx-format-pub/fuzz", "listing"),
            ("crates/rustryx-format-pub/fuzz", "pubspec"),
            ("crates/rustryx-format-raw/fuzz", "accept_header"),
            ("crates/rustryx-format-raw/fuzz", "path_normalizer"),
        }
        self.assertTrue(expected.issubset(found), found)

    def test_a_new_crate_target_is_listed_without_a_hand_kept_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_target(root, "rustryx-format-new", "fresh_parser")
            self.assertEqual(
                mod.list_targets(root),
                [("crates/rustryx-format-new/fuzz", "fresh_parser")],
            )

    def test_must_not_list_a_root_fuzz_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rogue = root / "fuzz" / "fuzz_targets" / "root_only.rs"
            rogue.parent.mkdir(parents=True)
            rogue.write_text("fn main() {}\n", encoding="utf-8")
            write_target(root, "rustryx-format-raw", "accept_header")
            self.assertEqual(
                mod.list_targets(root),
                [("crates/rustryx-format-raw/fuzz", "accept_header")],
            )

    def test_must_not_list_a_non_rust_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            write_target(root, "rustryx-format-raw", "accept_header")
            junk = root / "crates" / "rustryx-format-raw" / "fuzz" / "fuzz_targets" / "README.md"
            junk.write_text("not a target\n", encoding="utf-8")
            self.assertEqual(
                mod.list_targets(root),
                [("crates/rustryx-format-raw/fuzz", "accept_header")],
            )

    def test_cli_prints_tab_separated_lines(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            self.assertEqual(mod.main(["list-fuzz-targets.py", str(ROOT)]), 0)
        lines = [line for line in buf.getvalue().splitlines() if line]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            fuzz_dir, target = line.split("\t")
            self.assertTrue(fuzz_dir.startswith("crates/"))
            self.assertTrue(target)


if __name__ == "__main__":
    unittest.main()
