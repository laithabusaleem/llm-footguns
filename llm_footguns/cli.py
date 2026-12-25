"""Command line: llm-footguns [path] [--json] [--fail-on high|medium]."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from . import __version__
from .rules import Finding, check

SKIP = {".git", "node_modules", ".venv", "venv", "dist", "build", ".next", "__pycache__", "vendor", "coverage"}
TESTS = {"tests", "test", "__tests__", "fixtures"}
TYPES = (".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".env", ".json", ".yaml", ".yml", ".toml")
MAX_BYTES = 1_000_000


def scan(root: Path, include_tests: bool = False) -> list[Finding]:
    """Read files under root. Nothing in the project is imported or executed."""
    skip = SKIP if include_tests else SKIP | TESTS
    if root.is_file():
        files = [root]
    else:
        files = []
        for folder, dirs, names in os.walk(root):  # followlinks=False: stay inside the project
            dirs[:] = sorted(d for d in dirs if d not in skip)
            files += [Path(folder, n) for n in sorted(names)]
    findings: list[Finding] = []
    for file in files:
        if not (file.name.endswith(TYPES) or file.name.startswith(".env")):
            continue
        if file.is_symlink() or file.stat().st_size > MAX_BYTES:
            continue
        text = file.read_text(encoding="utf-8", errors="ignore")
        shown = file.name if root.is_file() else file.relative_to(root).as_posix()
        findings += check(shown, text)
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="llm-footguns", description="Scan an AI app for common security mistakes.")
    parser.add_argument("path", nargs="?", default=".", type=Path)
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--fail-on", choices=["high", "medium"], default="high")
    parser.add_argument("--include-tests", action="store_true")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    if not args.path.exists():
        parser.error(f"no such path: {args.path}")

    findings = scan(args.path, args.include_tests)
    if args.json:
        rows = [{"rule": f.rule, "severity": f.severity, "path": f.path, "line": f.line, "message": f.message} for f in findings]
        print(json.dumps(rows, indent=2))
    else:
        for f in findings:
            # File names come from the scanned project: never let them drive the terminal.
            safe = "".join(c if c.isprintable() else "?" for c in f.path)
            print(f"{safe}:{f.line}  {f.rule} {f.severity}  {f.message}")
        print(f"{len(findings)} finding(s)")
    threshold = {"high"} if args.fail_on == "high" else {"high", "medium"}
    return 1 if any(f.severity in threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
