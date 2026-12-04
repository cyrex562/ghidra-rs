#!/usr/bin/env python3
"""Diff the DONE classes of PORT_MANIFEST.tsv against the Java source of the stock Ghidra release.

`orig_src` is a pre-release snapshot of Ghidra; the release the goldens come from ships its Java as
`*-src.zip` files under `<dist>/Ghidra/**/lib/`. Behaviour that differs between the two (analyzer
default enablement, option defaults, bug fixes) changes what stock analysis produces, so the port
follows the release.

Usage:
    python scripts/release_java_diff.py --dist tools/ghidra-dist/ghidra_12.2_PUBLIC
        [--root orig_src] [--manifest PORT_MANIFEST.tsv] [--out RELEASE_JAVA_DIFF.tsv]
        [--keep DIR]        # keep the extracted release source in DIR instead of a temp dir

The release zips are extracted into a temporary directory (removed afterwards unless --keep is
given). The output has one row per DONE manifest class whose release copy differs, sorted by
descending size of the difference:

    java_path <TAB> diff_lines <TAB> package [<TAB> status] [<TAB> sync]

`sync` appears when `RELEASE_JAVA_SYNC.tsv` (hand-kept, `java_path<TAB>state<TAB>note`) exists.

`diff_lines` is the number of added plus removed lines of `diff -w -B --strip-trailing-cr`
(whitespace and blank lines ignored). `-1` means the release has no file of that name (moved, renamed or dev-only).
"""
import argparse
import difflib
import os
import re
import shutil
import sys
import tempfile
import zipfile

JAVA_SEG = re.compile(r"/java/(.*)$")


def package_relative(java_path):
    """Path of an orig_src file relative to its source root (what the release zips use)."""
    m = JAVA_SEG.search(java_path)
    return m.group(1) if m else None


def module_hint(java_path):
    """`Features/Base` style hint: the directory two levels under orig_src, lower-cased last part."""
    parts = java_path.split("/")
    return parts[2].lower() if len(parts) > 3 else ""


def extract_release(dist, dest):
    """Extract every *-src.zip under dist; returns {relative path: [(zip stem, extracted file)]}."""
    index = {}
    zips = []
    for dirpath, _dirs, files in os.walk(os.path.join(dist, "Ghidra")):
        for f in files:
            if f.endswith("-src.zip"):
                zips.append(os.path.join(dirpath, f))
    for z in sorted(zips):
        stem = os.path.basename(z)[: -len("-src.zip")].lower()
        target = os.path.join(dest, stem)
        with zipfile.ZipFile(z) as zf:
            zf.extractall(target)
            for name in zf.namelist():
                if name.endswith(".java"):
                    index.setdefault(name, []).append((stem, os.path.join(target, name)))
    return index, len(zips)


def read_lines(path):
    """Lines with whitespace runs collapsed and blank lines dropped (`diff -w -B`): the release
    reformatted many files without changing them."""
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
        lines = (" ".join(ln.split()) for ln in f.read().split("\n"))
        return [ln for ln in lines if ln]


def snake(name):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name).lower()


def rust_files(root):
    names = set()
    for dirpath, _dirs, files in os.walk(root):
        names.update(f[:-3] for f in files if f.endswith(".rs"))
    return names


def diff_count(a, b):
    n = 0
    for line in difflib.unified_diff(a, b, lineterm="", n=0):
        if (line.startswith("+") and not line.startswith("+++")) or (
            line.startswith("-") and not line.startswith("---")
        ):
            n += 1
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dist", required=True)
    ap.add_argument("--root", default="orig_src")
    ap.add_argument("--manifest", default="PORT_MANIFEST.tsv")
    ap.add_argument("--out", default="RELEASE_JAVA_DIFF.tsv")
    ap.add_argument("--keep")
    ap.add_argument(
        "--rust-src",
        help="also include TODO rows whose snake_case class name is a .rs file under this directory "
        "(the manifest lags the crate); the output then gains a fourth `status` column",
    )
    ap.add_argument(
        "--sync",
        default="RELEASE_JAVA_SYNC.tsv",
        help="optional hand-kept file `java_path<TAB>state<TAB>note` (state: ported, refactor, "
        "not-ported, left); when it exists the output gains a trailing `sync` column (`state: note`)",
    )
    args = ap.parse_args()
    sync = {}
    if os.path.isfile(args.sync):
        for line in open(args.sync, encoding="utf-8"):
            c = line.rstrip("\n").split("\t")
            if len(c) >= 2 and not line.startswith("#"):
                sync[c[0]] = c[1] + (": " + c[2] if len(c) > 2 and c[2] else "")

    tmp = args.keep or tempfile.mkdtemp(prefix="ghidra_release_src_")
    os.makedirs(tmp, exist_ok=True)
    try:
        index, nzips = extract_release(args.dist, tmp)
        print(f"extracted {nzips} zips, {len(index)} release java files", file=sys.stderr)
        rows = []
        done = 0
        have_rust = rust_files(args.rust_src) if args.rust_src else None
        for line in open(args.manifest, encoding="utf-8"):
            cols = line.rstrip("\n").split("\t")
            if len(cols) < 3:
                continue
            if cols[1] != "DONE":
                if have_rust is None or snake(os.path.basename(cols[0])[:-5]) not in have_rust:
                    continue
            done += 1
            path, pkg = cols[0], cols[2]
            rel = package_relative(path)
            if rel is None or not os.path.isfile(path):
                continue
            cands = index.get(rel)
            if not cands:
                rows.append((path, -1, pkg, cols[1]))
                continue
            hint = module_hint(path)
            cand = next((c for c in cands if c[0] == hint), cands[0])
            n = diff_count(read_lines(path), read_lines(cand[1]))
            if n:
                rows.append((path, n, pkg, cols[1]))
        rows.sort(key=lambda r: (-r[1], r[0]))
        with open(args.out, "w", encoding="utf-8", newline="\n") as out:
            out.write(
                "java_path\tdiff_lines\tpackage"
                + ("\tstatus" if have_rust is not None else "")
                + ("\tsync" if sync else "")
                + "\n"
            )
            for r in rows:
                extra = f"\t{r[3]}" if have_rust is not None else ""
                if sync:
                    extra += "\t" + sync.get(r[0], "unreviewed")
                out.write(f"{r[0]}\t{r[1]}\t{r[2]}{extra}\n")
        print(f"{done} rows checked, {len(rows)} differ or are missing -> {args.out}", file=sys.stderr)
    finally:
        if not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
