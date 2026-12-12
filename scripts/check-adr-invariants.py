#!/usr/bin/env python3
"""
Check deterministic ADR invariants and anti-regression rules across DTN Postmaster repos.

Features:
- Zero external dependencies (Python 3 stdlib only).
- Enforces ADR 16: no production `spawn_expiration_reaper(` calls and no `auto-purge` UI copy.
- Enforces ADR 0006: no Unicode emojis in `ui/src/**/*.tsx` (use `<Icon />` from `@dtnpm/web-core-ui/components/Icon`).
- Forbids `#[allow(deprecated)]` / `#[allow(warnings)]` / `#[expect(...)]` in production Rust,
  handling block/line comments and mid-file `#[cfg(test)]` items accurately.
- Enforces `common::RunningHamServer` in integration tests (forbids direct `server.run()`).
- Verifies `adr/README.md` indexes every `adr/NNNN-*.md` file without duplicate ADR numbers.
- Verifies `ui/dist/index.html` asset integrity (no missing or orphaned bundles), and when
  `--staged-only` is set, restricts each check to matching staged files only and ensures
  `ui/dist/index.html` and its assets are staged with `ui/src/`.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

ADR_FILE_RE = re.compile(r"^(\d{4})-[A-Za-z0-9._-]+\.md$")
ASSET_REF_RE = re.compile(r"""(?:src|href)=["']/?(assets/[^"']+)["']""")
FORBIDDEN_ALLOW_RE = re.compile(
    r"#!?\s*\[\s*(?:allow|expect)\s*\([^)]*\b(?:deprecated|warnings)\b[^)]*\)\s*\]"
)
REAPER_CALL_RE = re.compile(r"\bspawn_expiration_reaper\s*\(")
DIRECT_SERVER_RUN_RE = re.compile(r"\b\w*(?:server|srv)\w*\.run\s*\(")
CFG_TEST_RE = re.compile(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]")
UI_EMOJI_RE = re.compile(
    r"[\U0001F300-\U0001FAFF\U00002600-\U000027BF\U00002300-\U000023FF\U00002B00-\U00002BFF\uFE0F]"
)


def strip_rust_comments(text: str) -> str:
    """Strip `//` and nested `/* ... */` comments while preserving newlines and strings."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    block_depth = 0

    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "*":
                block_depth += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_depth -= 1
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                i += 1
            continue

        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue

        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            block_depth = 1
            i += 2
        else:
            out.append(ch)
            i += 1

    return "".join(out)


def mask_cfg_test_items(clean_text: str) -> str:
    """Blank out `#[cfg(test)]` items/blocks while preserving newlines and line numbers."""
    chars = list(clean_text)
    n = len(chars)
    pos = 0

    while True:
        m = CFG_TEST_RE.search(clean_text, pos)
        if not m:
            break

        i = m.start()
        brace_depth = 0
        seen_brace = False

        while i < n:
            c = chars[i]
            if c == "{":
                brace_depth += 1
                seen_brace = True
            elif c == "}":
                if brace_depth > 0:
                    brace_depth -= 1
                    if seen_brace and brace_depth == 0:
                        chars[i] = " "
                        i += 1
                        break
            elif c == ";" and not seen_brace:
                chars[i] = " "
                i += 1
                break
            if c != "\n":
                chars[i] = " "
            i += 1

        pos = max(i, m.end())

    return "".join(chars)


def line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def check_rust_invariants(repo: Path, staged: set[str] | None = None) -> list[str]:
    errors: list[str] = []
    src_dir = repo / "src"
    if not src_dir.is_dir():
        return errors

    for rs_file in sorted(src_dir.rglob("*.rs")):
        rel = rs_file.relative_to(repo).as_posix()
        if staged is not None and rel not in staged:
            continue
        raw_text = rs_file.read_text(encoding="utf-8")
        prod_text = mask_cfg_test_items(strip_rust_comments(raw_text))

        for line_no, line in enumerate(prod_text.splitlines(), start=1):
            stripped = line.strip()
            if REAPER_CALL_RE.search(line) and not stripped.startswith(
                "pub fn spawn_expiration_reaper"
            ):
                errors.append(
                    f"{repo.name}/{rel}:{line_no}: forbidden call to deprecated "
                    "`spawn_expiration_reaper(` in production code (violates ADR 16)"
                )

        for m in FORBIDDEN_ALLOW_RE.finditer(prod_text):
            line_no = line_number_at(prod_text, m.start())
            attr = " ".join(m.group(0).split())
            errors.append(
                f"{repo.name}/{rel}:{line_no}: forbidden `{attr}` in production code "
                "(must not suppress ADR deprecation or compiler warnings)"
            )
    return errors


def check_integration_test_invariants(repo: Path, staged: set[str] | None = None) -> list[str]:
    errors: list[str] = []
    tests_dir = repo / "tests"
    if not tests_dir.is_dir():
        return errors

    for rs_file in sorted(tests_dir.rglob("*.rs")):
        rel = rs_file.relative_to(repo).as_posix()
        if rel == "tests/common/mod.rs":
            continue
        if staged is not None and rel not in staged:
            continue
        clean_text = strip_rust_comments(rs_file.read_text(encoding="utf-8"))
        for line_no, line in enumerate(clean_text.splitlines(), start=1):
            if DIRECT_SERVER_RUN_RE.search(line):
                errors.append(
                    f"{repo.name}/{rel}:{line_no}: direct server `.run()` in integration test; "
                    "use common::RunningHamServer::spawn(server) + .shutdown().await"
                )
    return errors


def check_ui_copy_invariants(repo: Path, staged: set[str] | None = None) -> list[str]:
    errors: list[str] = []
    ui_src = repo / "ui" / "src"
    if not ui_src.is_dir():
        return errors

    for ui_file in sorted(ui_src.rglob("*")):
        if not ui_file.is_file() or ui_file.suffix not in {".ts", ".tsx"}:
            continue
        rel = ui_file.relative_to(repo).as_posix()
        if staged is not None and rel not in staged:
            continue
        text = ui_file.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            if "auto-purge" in line.lower():
                errors.append(
                    f"{repo.name}/{rel}:{line_no}: stale `auto-purge` UI copy violates ADR 16"
                )
    return errors


def check_ui_emoji_invariants(repo: Path, staged: set[str] | None = None) -> list[str]:
    errors: list[str] = []
    ui_src = repo / "ui" / "src"
    if not ui_src.is_dir():
        return errors

    for tsx_file in sorted(ui_src.rglob("*.tsx")):
        if not tsx_file.is_file():
            continue
        rel = tsx_file.relative_to(repo).as_posix()
        if staged is not None and rel not in staged:
            continue
        text = tsx_file.read_text(encoding="utf-8")
        for line_no, line in enumerate(text.splitlines(), start=1):
            m = UI_EMOJI_RE.search(line)
            if m:
                glyph = m.group(0)
                errors.append(
                    f"{repo.name}/{rel}:{line_no}: forbidden UI emoji '{glyph}' in TSX "
                    '(violates ADR 0006; use <Icon name="..." /> from '
                    "@dtnpm/web-core-ui/components/Icon)"
                )
    return errors


def check_adr_registry(repo: Path) -> list[str]:
    errors: list[str] = []
    adr_dir = repo / "adr"
    readme = adr_dir / "README.md"
    if not adr_dir.is_dir() or not readme.is_file():
        return errors

    readme_text = readme.read_text(encoding="utf-8")
    seen_numbers: dict[str, str] = {}

    for entry in sorted(adr_dir.iterdir()):
        if not entry.is_file():
            continue
        m = ADR_FILE_RE.match(entry.name)
        if not m:
            continue
        num = m.group(1)
        if num in seen_numbers:
            errors.append(
                f"{repo.name}/adr/: duplicate ADR number {num}: "
                f"{seen_numbers[num]} and {entry.name}"
            )
        seen_numbers[num] = entry.name

        if entry.name not in readme_text:
            errors.append(
                f"{repo.name}/adr/README.md: missing index entry for {entry.name}"
            )
    return errors


def get_staged_files(repo: Path) -> set[str] | None:
    try:
        res = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
            cwd=repo,
            capture_output=True,
            text=True,
            check=True,
        )
        return {line.strip() for line in res.stdout.splitlines() if line.strip()}
    except (subprocess.CalledProcessError, FileNotFoundError, OSError) as exc:
        print(
            f"[WARN] Unable to inspect staged files in {repo.name} ({exc}).",
            file=sys.stderr,
        )
        return None


def is_git_tracked(repo: Path, rel_path: str) -> bool:
    try:
        res = subprocess.run(
            ["git", "ls-files", "--error-unmatch", rel_path],
            cwd=repo,
            capture_output=True,
            text=True,
            check=False,
        )
        return res.returncode == 0
    except (FileNotFoundError, OSError):
        return False


def check_ui_dist(repo: Path, staged_only: bool, staged: set[str] | None = None) -> list[str]:
    errors: list[str] = []
    dist_dir = repo / "ui" / "dist"
    index_html = dist_dir / "index.html"
    if not index_html.is_file():
        return errors

    if staged is not None:
        has_ui_src = any(p.startswith("ui/src/") for p in staged)
        has_ui_dist = any(p.startswith("ui/dist/") for p in staged)
        if not has_ui_src and not has_ui_dist:
            return errors

    html = index_html.read_text(encoding="utf-8")
    referenced = set(ASSET_REF_RE.findall(html))
    if not referenced:
        errors.append(
            f"{repo.name}/ui/dist/index.html: contains no referenced /assets/* bundles"
        )
        return errors

    for asset_rel in sorted(referenced):
        if not (dist_dir / asset_rel).is_file():
            errors.append(
                f"{repo.name}/ui/dist/index.html: referenced asset '{asset_rel}' is missing"
            )

    assets_dir = dist_dir / "assets"
    if assets_dir.is_dir():
        for asset in sorted(assets_dir.iterdir()):
            if not asset.is_file() or asset.suffix not in {".js", ".css"}:
                continue
            rel = f"assets/{asset.name}"
            if rel not in referenced:
                errors.append(
                    f"{repo.name}/ui/dist/{rel}: orphaned bundle not referenced by index.html"
                )

    if staged_only:
        staged_files = staged if staged is not None else get_staged_files(repo)
        if staged_files is not None:
            has_ui_src = any(p.startswith("ui/src/") for p in staged_files)
            if has_ui_src and "ui/dist/index.html" not in staged_files:
                errors.append(
                    f"{repo.name}: staged changes in ui/src/ without rebuilt ui/dist/index.html "
                    "(run `cd ui && pnpm build`)"
                )
            if "ui/dist/index.html" in staged_files:
                for asset_rel in sorted(referenced):
                    repo_asset = f"ui/dist/{asset_rel}"
                    if repo_asset not in staged_files and not is_git_tracked(repo, repo_asset):
                        errors.append(
                            f"{repo.name}: ui/dist/index.html is staged but referenced '{repo_asset}' "
                            "is neither staged nor tracked in git"
                        )
    return errors


def check_repo(
    repo: Path, staged_only: bool
) -> tuple[list[str], list[str], list[str]]:
    errors: list[str] = []
    ran: list[str] = []
    skipped: list[str] = []
    staged = get_staged_files(repo) if staged_only else None

    if staged is None:
        errors.extend(check_rust_invariants(repo, None))
        errors.extend(check_integration_test_invariants(repo, None))
        errors.extend(check_ui_copy_invariants(repo, None))
        errors.extend(check_ui_emoji_invariants(repo, None))
        errors.extend(check_adr_registry(repo))
        errors.extend(check_ui_dist(repo, staged_only, None))
        return errors, ["rust", "tests", "ui-copy", "ui-emoji", "adr", "ui-dist"], []

    checks = [
        ("rust", any(p.startswith("src/") and p.endswith(".rs") for p in staged), lambda: check_rust_invariants(repo, staged)),
        ("tests", any(p.startswith("tests/") and p.endswith(".rs") and p != "tests/common/mod.rs" for p in staged), lambda: check_integration_test_invariants(repo, staged)),
        ("ui-copy", any(p.startswith("ui/src/") and p.endswith((".ts", ".tsx")) for p in staged), lambda: check_ui_copy_invariants(repo, staged)),
        ("ui-emoji", any(p.startswith("ui/src/") and p.endswith(".tsx") for p in staged), lambda: check_ui_emoji_invariants(repo, staged)),
        ("adr", any(p.startswith("adr/") for p in staged), lambda: check_adr_registry(repo)),
        ("ui-dist", any(p.startswith(("ui/src/", "ui/dist/")) for p in staged), lambda: check_ui_dist(repo, staged_only, staged)),
    ]
    for label, should_run, fn in checks:
        if should_run:
            ran.append(label)
            errors.extend(fn())
        else:
            skipped.append(label)

    return errors, ran, skipped


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Check deterministic ADR invariants and anti-regression rules."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Repository root directories to check (default: current directory).",
    )
    parser.add_argument(
        "--staged-only",
        action="store_true",
        help="Enable staged-file freshness checks (ui/src -> ui/dist).",
    )
    args = parser.parse_args()

    all_errors: list[str] = []
    all_ran: set[str] = set()
    all_skipped: set[str] = set()
    checked = 0
    for raw_path in args.paths:
        repo = Path(raw_path).resolve()
        if not repo.is_dir():
            all_errors.append(f"{raw_path}: directory does not exist")
            continue
        checked += 1
        repo_errors, ran, skipped = check_repo(repo, args.staged_only)
        all_errors.extend(repo_errors)
        all_ran.update(ran)
        all_skipped.update(skipped)

    if checked == 0 and not all_errors:
        all_errors.append("no valid repository directories were checked")

    if all_errors:
        for err in all_errors:
            print(f"[FAIL] {err}", file=sys.stderr)
        return 1

    if args.staged_only:
        ran_str = ", ".join(sorted(all_ran)) if all_ran else "none"
        skip_only = sorted(all_skipped - all_ran)
        skip_str = ", ".join(skip_only) if skip_only else "none"
        print(
            f"ADR & anti-regression invariants passed "
            f"({checked} repo(s) checked; ran: {ran_str}; skipped: {skip_str})."
        )
    else:
        print(f"ADR & anti-regression invariants passed ({checked} repo(s) checked).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
