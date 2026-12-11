#!/usr/bin/env python3
"""
Check cross-repository UI component and verification script parity across DTN Postmaster.

Features:
- Zero external dependencies (Python 3 stdlib only).
- Forbids re-introducing deleted duplicate UI files (replaced by `@dtnpm/*` Vite aliases).
- Enforces byte-for-byte parity on shared verification scripts across sibling repositories.
- Detects unregistered duplicate UI filenames across `dtnpm-web-core`, `dtnpm-mod-*`, and
  `template-dtnpm-mod`.
- Supports `--staged-only` for fast git `pre-commit` execution; skips gracefully when
  sibling repositories are absent (e.g. standalone single-repo CI).
"""

from __future__ import annotations

import argparse
import difflib
import subprocess
import sys
from pathlib import Path

FORBIDDEN_DUPLICATE_PATHS: list[str] = [
    "dtnpm-web-core/ui/src/components/ChatView.tsx",
    "dtnpm-web-core/ui/src/components/FilesView.tsx",
    "dtnpm-web-core/ui/src/components/SenmlView.tsx",
    "dtnpm-web-core/ui/src/components/RegoRoutingView.tsx",
    "dtnpm-mod-chat/ui/src/SecurityBadge.tsx",
    "dtnpm-mod-chat/ui/src/utils/markdown.ts",
    "dtnpm-mod-files/ui/src/SecurityBadge.tsx",
    "dtnpm-mod-files/ui/src/utils/markdown.ts",
    "dtnpm-mod-rego-routing/ui/src/RegoRoutingTab.tsx",
    "template-dtnpm-mod/ui/src/SecurityBadge.tsx",
    "template-dtnpm-mod/ui/src/utils/markdown.ts",
]

SHARED_SCRIPTS: list[str] = [
    "scripts/check-parity.py",
    "scripts/check-adr-invariants.py",
]


def find_workspace_root(explicit: str | None) -> Path | None:
    """Locate the parent directory containing sibling DTN Postmaster repositories."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).resolve())
    cwd = Path.cwd().resolve()
    candidates.extend([cwd, cwd.parent, Path(__file__).resolve().parents[2]])

    for cand in candidates:
        has_web_core = (cand / "dtnpm-web-core").is_dir()
        has_sibling = (cand / "dtnpm").is_dir() or any(
            p.is_dir() for p in cand.glob("dtnpm-mod-*")
        )
        if has_web_core and has_sibling:
            return cand
    return None


def get_staged_repo_files(cwd: Path) -> tuple[str, set[str]] | None:
    """Return (repo_name, set of staged repo-relative paths), or None if git fails."""
    try:
        top_res = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=cwd,
            capture_output=True,
            text=True,
            check=True,
        )
        repo_root = Path(top_res.stdout.strip()).resolve()
        diff_res = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=True,
        )
        files = {line.strip() for line in diff_res.stdout.splitlines() if line.strip()}
        return repo_root.name, files
    except (subprocess.CalledProcessError, FileNotFoundError, OSError) as exc:
        print(
            f"[WARN] Unable to determine staged git files ({exc}); running full parity check.",
            file=sys.stderr,
        )
        return None


def print_diff_preview(a_path: Path, b_path: Path, a_text: str, b_text: str) -> None:
    diff = list(
        difflib.unified_diff(
            a_text.splitlines(keepends=True),
            b_text.splitlines(keepends=True),
            fromfile=str(a_path),
            tofile=str(b_path),
            n=2,
        )
    )
    for line in diff[:25]:
        sys.stderr.write(f"    {line}")
    if len(diff) > 25:
        sys.stderr.write(f"    ... ({len(diff) - 25} more diff lines)\n")


def check_forbidden_duplicates(ws: Path, staged_full: set[str] | None) -> bool:
    ok = True
    for rel in FORBIDDEN_DUPLICATE_PATHS:
        if staged_full is not None and rel not in staged_full:
            continue
        if (ws / rel).exists():
            print(
                f"[FAIL] Forbidden duplicate UI file '{rel}' exists; use `@dtnpm/*` Vite alias instead.",
                file=sys.stderr,
            )
            ok = False
    return ok


def check_shared_scripts(ws: Path, staged_full: set[str] | None) -> bool:
    ok = True
    canonical_repo = ws / "dtnpm"
    if not canonical_repo.is_dir():
        return True

    for script_rel in SHARED_SCRIPTS:
        canon_file = canonical_repo / script_rel
        if not canon_file.exists():
            continue
        canon_bytes = canon_file.read_bytes()

        for entry in sorted(ws.iterdir()):
            if not entry.is_dir() or entry.name == "dtnpm":
                continue
            target = entry / script_rel
            if not target.exists():
                continue
            if staged_full is not None:
                canon_key = f"dtnpm/{script_rel}"
                target_key = f"{entry.name}/{script_rel}"
                if canon_key not in staged_full and target_key not in staged_full:
                    continue
            if target.read_bytes() != canon_bytes:
                print(
                    f"[FAIL] Script drift: dtnpm/{script_rel} != {entry.name}/{script_rel}",
                    file=sys.stderr,
                )
                print_diff_preview(
                    Path(f"dtnpm/{script_rel}"),
                    Path(f"{entry.name}/{script_rel}"),
                    canon_bytes.decode("utf-8", errors="replace"),
                    target.read_text(encoding="utf-8", errors="replace"),
                )
                ok = False
    return ok


def check_unregistered_duplicates(ws: Path, staged_full: set[str] | None) -> bool:
    by_basename: dict[str, list[str]] = {}
    search_roots = [
        ws / "dtnpm-web-core" / "ui" / "src",
        ws / "template-dtnpm-mod" / "ui" / "src",
    ]
    search_roots.extend(sorted(p / "ui" / "src" for p in ws.glob("dtnpm-mod-*") if p.is_dir()))

    for root in search_roots:
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if not path.is_file() or path.suffix not in {".ts", ".tsx"}:
                continue
            if path.name == "index.tsx":
                continue
            rel = path.relative_to(ws).as_posix()
            by_basename.setdefault(path.name, []).append(rel)

    ok = True
    for basename, paths in sorted(by_basename.items()):
        if len(paths) <= 1:
            continue
        if staged_full is not None and not any(p in staged_full for p in paths):
            continue
        repos = {p.split("/", 1)[0] for p in paths}
        if len(repos) <= 1:
            continue
        print(
            f"[FAIL] Unregistered duplicate UI filename '{basename}' across repos: {', '.join(paths)}",
            file=sys.stderr,
        )
        ok = False
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check cross-repo UI and verification script parity."
    )
    parser.add_argument(
        "workspace_root",
        nargs="?",
        default=None,
        help="Workspace directory containing sibling DTN Postmaster repositories.",
    )
    parser.add_argument(
        "--staged-only",
        action="store_true",
        help="Only check parity pairs touched by staged git files in the current repo.",
    )
    args = parser.parse_args()

    ws = find_workspace_root(args.workspace_root)
    if ws is None:
        print("[SKIP] Sibling repositories not found; skipping cross-repo parity check.")
        return 0

    staged_full: set[str] | None = None
    if args.staged_only:
        staged_info = get_staged_repo_files(Path.cwd().resolve())
        if staged_info is not None:
            repo_name, staged_rel = staged_info
            if not staged_rel:
                return 0
            staged_full = {f"{repo_name}/{p}" for p in staged_rel}

    all_ok = True

    if not check_forbidden_duplicates(ws, staged_full):
        all_ok = False

    if not check_shared_scripts(ws, staged_full):
        all_ok = False

    if not check_unregistered_duplicates(ws, staged_full):
        all_ok = False

    if not all_ok:
        return 1

    print("Cross-repo parity check passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
