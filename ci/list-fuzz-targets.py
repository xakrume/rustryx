#!/usr/bin/env python3
"""List cargo-fuzz targets that live in crate directories.

The nightly GitLab job builds its run list from this output, so a new
`crates/<crate>/fuzz/fuzz_targets/<target>.rs` is picked up without editing CI.
A root `fuzz/fuzz_targets` is ignored: the targets of this repository sit next
to the crates that own the parsers.

Each line is `<fuzz-dir>\\t<target>`, fuzz-dir relative to the repository root.

Usage: list-fuzz-targets.py [ROOT]
"""

from __future__ import annotations

import pathlib
import sys


def list_targets(root: pathlib.Path) -> list[tuple[str, str]]:
    crates = root / "crates"
    found: list[tuple[str, str]] = []
    if not crates.is_dir():
        return found
    for targets_dir in sorted(crates.glob("*/fuzz/fuzz_targets")):
        if not targets_dir.is_dir():
            continue
        fuzz_dir = targets_dir.parent.relative_to(root).as_posix()
        for path in sorted(targets_dir.glob("*.rs")):
            if path.is_file():
                found.append((fuzz_dir, path.stem))
    return found


def main(argv: list[str]) -> int:
    root = pathlib.Path(argv[1] if len(argv) > 1 else ".").resolve()
    for fuzz_dir, target in list_targets(root):
        print(f"{fuzz_dir}\t{target}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
