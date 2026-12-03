#!/usr/bin/env python3
"""Deterministic documentation quality and trilingual parity linter."""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LANGS = ("en", "zh-CN", "ja")
ALLOWED_ROOT_MD = {"README.md", "README.zh-CN.md", "README.ja.md", "AGENTS.md"}
VALID_MODES = {"reference", "how-to", "explanation", "tutorial"}
MAX_LINES = 450

SLOP_WORDS = re.compile(
    r"\b(delve|tapestry|robust|seamless|seamlessly|leverage|utilize|utilizes|utilizing|"
    r"comprehensive|cutting-edge|empower|holistic|simply|easily)\b",
    re.IGNORECASE,
)
JOURNAL_PATTERN = re.compile(
    r"(^#{1,6}\s+20\d{2}-\d{2}|in this pr\b|previously we\b|\bTODO:|\bTBD\b|\bWIP\b)",
    re.IGNORECASE,
)
MODE_PATTERN = re.compile(r"<!--\s*mode:\s*([a-z-]+)\s*-->")
HEADING_PATTERN = re.compile(r"^(#{1,6})\s+\S")
LINK_PATTERN = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
CJK_PATTERN = re.compile(r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff]")


def strip_fenced_code(lines: list[str]) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    in_fence = False
    for idx, line in enumerate(lines, start=1):
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append((idx, line))
    return out


def parse_doc(path: pathlib.Path) -> tuple[str | None, list[int], list[str]]:
    errors: list[str] = []
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    rel = path.relative_to(ROOT).as_posix()

    if len(lines) > MAX_LINES:
        errors.append(f"{rel}: exceeds {MAX_LINES} lines ({len(lines)})")

    mode_match = MODE_PATTERN.search("\n".join(lines[:5]))
    mode = mode_match.group(1) if mode_match else None
    if mode not in VALID_MODES:
        errors.append(f"{rel}: missing valid Diataxis mode header (<!-- mode: reference|how-to|explanation -->)")

    prose_lines = strip_fenced_code(lines)
    headings: list[int] = []
    h1_count = 0
    prev_level = 0

    for lineno, line in prose_lines:
        m = HEADING_PATTERN.match(line)
        if m:
            level = len(m.group(1))
            headings.append(level)
            if level == 1:
                h1_count += 1
            if prev_level > 0 and level > prev_level + 1:
                errors.append(f"{rel}:{lineno}: skipped heading level H{prev_level} -> H{level}")
            prev_level = level

        if JOURNAL_PATTERN.search(line):
            errors.append(f"{rel}:{lineno}: contains journal/WIP marker: {line.strip()}")

        for link_match in LINK_PATTERN.finditer(line):
            target = link_match.group(1).strip()
            if target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_path = target.split("#", 1)[0]
            if not target_path:
                continue
            resolved = (path.parent / target_path).resolve()
            if not resolved.exists():
                errors.append(f"{rel}:{lineno}: broken relative link '{target}'")

    if h1_count != 1:
        errors.append(f"{rel}: expected exactly 1 H1 heading, found {h1_count}")

    is_english = rel in {"README.md", "AGENTS.md"} or rel.startswith("docs/en/")
    if is_english:
        for lineno, line in prose_lines:
            # Allow language switcher line in README.md.
            if rel == "README.md" and "README.zh-CN.md" in line and "README.ja.md" in line:
                continue
            if CJK_PATTERN.search(line):
                errors.append(f"{rel}:{lineno}: unexpected non-English CJK text in English spec")
            slop = SLOP_WORDS.search(line)
            if slop:
                errors.append(f"{rel}:{lineno}: avoid filler/buzzword '{slop.group(0)}'")

    return mode, headings, errors


def main() -> int:
    errors: list[str] = []

    # 1. Check root markdown files.
    root_mds = {p.name for p in ROOT.glob("*.md")}
    extra_root = sorted(root_mds - ALLOWED_ROOT_MD)
    missing_root = sorted(ALLOWED_ROOT_MD - root_mds)
    if extra_root:
        errors.append(f"unexpected root markdown files (move to docs/ or local RED): {', '.join(extra_root)}")
    if missing_root:
        errors.append(f"missing required root markdown files: {', '.join(missing_root)}")

    readme_meta: dict[str, tuple[str | None, list[int]]] = {}
    for name in sorted(ALLOWED_ROOT_MD & root_mds):
        mode, headings, errs = parse_doc(ROOT / name)
        errors.extend(errs)
        if name.startswith("README"):
            readme_meta[name] = (mode, headings)

    if len(readme_meta) == 3:
        base_mode, base_headings = readme_meta["README.md"]
        for name in ("README.zh-CN.md", "README.ja.md"):
            m, h = readme_meta[name]
            if m != base_mode:
                errors.append(f"{name}: mode '{m}' does not match README.md '{base_mode}'")
            if h != base_headings:
                errors.append(f"{name}: heading structure {h} does not match README.md {base_headings}")

    # 2. Check docs/{en,zh-CN,ja} 1:1 parity.
    docs_dir = ROOT / "docs"
    if not docs_dir.is_dir():
        errors.append("missing docs/ directory")
    else:
        for child in docs_dir.iterdir():
            if child.is_file() and child.suffix == ".md":
                errors.append(f"docs/{child.name}: move tracked specs under docs/en, docs/zh-CN, and docs/ja")

        lang_files: dict[str, set[str]] = {}
        for lang in LANGS:
            ldir = docs_dir / lang
            if not ldir.is_dir():
                errors.append(f"missing docs/{lang}/ directory")
                lang_files[lang] = set()
            else:
                lang_files[lang] = {p.name for p in ldir.glob("*.md")}

        canonical = lang_files["en"]
        if not canonical:
            errors.append("docs/en/ has no markdown specs")

        for lang in ("zh-CN", "ja"):
            missing = sorted(canonical - lang_files[lang])
            extra = sorted(lang_files[lang] - canonical)
            if missing:
                errors.append(f"docs/{lang}/ missing translations for: {', '.join(missing)}")
            if extra:
                errors.append(f"docs/{lang}/ has orphan files not in docs/en/: {', '.join(extra)}")

        for slug in sorted(canonical):
            modes: dict[str, str | None] = {}
            trees: dict[str, list[int]] = {}
            for lang in LANGS:
                p = docs_dir / lang / slug
                if not p.exists():
                    continue
                mode, headings, errs = parse_doc(p)
                errors.extend(errs)
                modes[lang] = mode
                trees[lang] = headings
            if "en" in modes:
                for lang in ("zh-CN", "ja"):
                    if lang in modes and modes[lang] != modes["en"]:
                        errors.append(f"docs/{lang}/{slug}: mode '{modes[lang]}' != docs/en/{slug} '{modes['en']}'")
                    if lang in trees and trees[lang] != trees["en"]:
                        errors.append(f"docs/{lang}/{slug}: heading levels {trees[lang]} != docs/en/{slug} {trees['en']}")

    if errors:
        print("check-docs FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(f"check-docs PASSED ({len(ALLOWED_ROOT_MD)} root docs + {len(canonical)} x 3 trilingual specs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
