#!/usr/bin/env python3
"""Audit PORT_MANIFEST.tsv against the Rust crate: find the rows whose status disagrees with the code.

The manifest lags the code in one direction (a TODO row whose class has a Rust file) and can be
wrong in the other (a DONE row whose Rust is a seam placeholder or has `unimplemented!()` bodies).
This script finds the candidates and the facts a reviewer needs; the verdict (does the Rust cover
the Java class's behaviour?) stays a judgment, recorded by hand in MANIFEST_AUDIT.tsv.

Usage:
    python scripts/manifest_audit.py --release-src DIR [--manifest PORT_MANIFEST.tsv]
        [--rust-src ghidra-rs/src] [--out audit_candidates.tsv]

`--release-src` is a directory holding the extracted `*-src.zip` files of the Ghidra release the
port follows (see `scripts/release_java_diff.py --keep`); the Java side of every comparison is the
release source, not `orig_src`.

TODO rows, one output row each (classes with no Rust file named after them are skipped):

    java_path  class  rust_path  doc_names  java_pub  covered  missing  tests  gap  seam

* `rust_path`: the Rust file named after the class (snake_case), preferring the one under the
  directory the package maps to (`scripts/port_layout.tsv`); `doc_names` is the Java class its doc
  comment says it ports (`match`, `MISMATCH:<fqn>` or `nodoc`): a same-named Rust file that ports
  another class is a name collision, not a port.
* `java_pub` / `covered` / `missing`: the non-private methods Java declares at class depth, and how
  many of them have a Rust `fn` of the same snake_case name (or a prefix of it, for overloads).
* `tests`: `#[test]` functions in the Rust file and the directory next to it.
* `gap`: the first line of the Rust docs that says something is not ported.
* `seam`: how many `seam_stubs.rs` declare a type of this name.

DONE rows are checked for a Rust definition that only a `seam_stubs.rs` provides, and for
`unimplemented!()` / `todo!()` in the file's non-test code (printed to stderr).
"""
import argparse
import collections
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import portlib  # noqa: E402

KEYWORDS = {"if", "for", "while", "switch", "catch", "synchronized", "return", "new", "super", "this",
            "else", "try", "throw", "assert", "do", "case"}
GAP = re.compile(r"not ported|not yet ported|partial port|Differences from Java|Divergences|"
                 r"Deviations|Departures|omitted|not modelled|unported|not applied|not reproduced", re.I)
TYPE_DEF = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:struct|enum|trait|type|union)\s+(\w+)", re.M)


def snake(name):
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name).lower()


def strip_java(src):
    src = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    src = re.sub(r"//[^\n]*", "", src)
    return re.sub(r'"(?:\\.|[^"\\])*"', '""', src)


def java_methods(path):
    """Non-private method names declared at class depth 1 of a Java file."""
    pub = set()
    depth = 0
    for line in strip_java(open(path, encoding="utf-8", errors="replace").read()).split("\n"):
        before = depth
        depth += line.count("{") - line.count("}")
        if before != 1:
            continue
        m = re.match(r"\s*((?:public|protected|private|static|final|abstract|synchronized|native|default)\s+)*"
                     r"(?:<[^>]+>\s+)?([\w<>\[\],.?]+(?:\s*<[^>]*>)?\s+)?(\w+)\s*\(", line)
        if m and m.group(3) not in KEYWORDS and not re.match(r"\s*(return|new|throw|else)\b", line):
            if "private" not in line.split("(")[0]:
                pub.add(m.group(3))
    return pub


def release_index(release_src):
    index = collections.defaultdict(list)
    for stem in os.listdir(release_src):
        base = os.path.join(release_src, stem)
        for dirpath, _dirs, files in os.walk(base):
            for f in files:
                if f.endswith(".java"):
                    rel = os.path.relpath(os.path.join(dirpath, f), base).replace(os.sep, "/")
                    index[rel].append(os.path.join(dirpath, f))
    return index


def rust_tree(root):
    by_stem = collections.defaultdict(list)
    seam_text = []
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            if f.endswith(".rs"):
                path = os.path.join(dirpath, f).replace(os.sep, "/")
                by_stem[f[:-3]].append(path)
                if f == "seam_stubs.rs":
                    seam_text.append(open(path, encoding="utf-8", errors="replace").read())
    return by_stem, "\n".join(seam_text)


def rust_files_of(path):
    files = [path]
    if os.path.isdir(path[:-3]):
        for dirpath, _dirs, names in os.walk(path[:-3]):
            files += [os.path.join(dirpath, n).replace(os.sep, "/") for n in names if n.endswith(".rs")]
    return files


def expected_rust_path(java_path, cls, root):
    pkg = portlib.package_of(java_path)
    module = portlib.module_for(pkg)
    if module is None:
        return None
    prefix = next(p for p, _m in portlib.LAYOUT if pkg == p or pkg.startswith(p + "."))
    parts = [x.lower() for x in pkg[len(prefix):].lstrip(".").split(".") if x]
    return "/".join([root, module.rstrip("/")] + parts + [snake(cls) + ".rs"])


def doc_names(path, cls, fqn):
    head = "".join(open(path, encoding="utf-8", errors="replace").readlines()[:40])
    names = set(re.findall(r"`((?:[a-zA-Z_]\w*\.)+" + re.escape(cls) + r")`", head))
    if not names:
        return "nodoc"
    if any(n == fqn or fqn.endswith(n) for n in names):
        return "match"
    return "MISMATCH:" + ",".join(sorted(names))


def first_gap(files):
    for f in files:
        if "test" in os.path.basename(f):
            continue
        lines = [x.strip() for x in open(f, encoding="utf-8", errors="replace")]
        for i, s in enumerate(lines):
            if (s.startswith("//!") or s.startswith("///")) and GAP.search(s) and "unimplemented!" not in s:
                text = s.lstrip("/!").strip()
                # a heading ("# Not ported") is followed by what is not
                if text.startswith("#") and i + 1 < len(lines) and lines[i + 1].startswith("//"):
                    text = lines[i + 1].lstrip("/!").strip() or text
                return text[:160]
    return ""


def audit_todo(rows, index, by_stem, seam_text, root, out):
    out.write("java_path\tclass\trust_path\tdoc_names\tjava_pub\tcovered\tmissing\ttests\tgap\tseam\n")
    for path, status, _pkg in rows:
        if status != "TODO":
            continue
        cls = os.path.basename(path)[:-5]
        candidates = by_stem.get(snake(cls), [])
        if not candidates:
            continue
        expected = expected_rust_path(path, cls, root)
        rust = expected if expected in candidates else candidates[0]
        m = re.search(r"/java/(.*)\.java$", path)
        fqn = m.group(1).replace("/", ".") if m else cls
        release = (index.get(m.group(1) + ".java") or [path])[0] if m else path
        files = rust_files_of(rust)
        names = set()
        text = ""
        for f in files:
            text += open(f, encoding="utf-8", errors="replace").read()
        names = set(re.findall(r"\bfn\s+(\w+)", text))
        pub = java_methods(release) - {cls} if os.path.isfile(release) else set()

        def has(n):
            s = snake(n)
            return s in names or any(p + s in names for p in ("get_", "is_", "set_", "has_")) or any(
                f.startswith(s + "_") for f in names)

        missing = sorted(n for n in pub if not has(n))
        seam = len(re.findall(r"(?:struct|trait|enum|type)\s+" + re.escape(cls) + r"\b", seam_text))
        out.write("\t".join([path, cls, rust, doc_names(rust, cls, fqn), str(len(pub)),
                             str(len(pub) - len(missing)), ",".join(missing[:12]),
                             str(len(re.findall(r"#\[test\]", text))), first_gap(files), str(seam)]) + "\n")


def audit_done(rows, by_stem, root):
    definitions = collections.defaultdict(list)
    for stem_paths in by_stem.values():
        for path in stem_paths:
            text = open(path, encoding="utf-8", errors="replace").read()
            for m in TYPE_DEF.finditer(text):
                definitions[m.group(1)].append(path)
    for path, status, _pkg in rows:
        if status != "DONE":
            continue
        cls = os.path.basename(path)[:-5]
        defined = definitions.get(cls, [])
        if defined and all(p.endswith("seam_stubs.rs") for p in defined):
            print(f"DONE row {cls}: only a seam placeholder defines it ({defined[0]})", file=sys.stderr)
        for rust in by_stem.get(snake(cls), []):
            text = open(rust, encoding="utf-8", errors="replace").read()
            body = text.split("#[cfg(test)]")[0]
            count = len(re.findall(r"\b(?:unimplemented|todo)!\s*\(", body))
            if count:
                print(f"DONE row {cls}: {count} unimplemented!/todo! in non-test code of {rust}", file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--release-src", required=True)
    ap.add_argument("--manifest", default="PORT_MANIFEST.tsv")
    ap.add_argument("--rust-src", default="ghidra-rs/src")
    ap.add_argument("--out", default="audit_candidates.tsv")
    args = ap.parse_args()
    rows = [line.rstrip("\r\n").split("\t") for line in open(args.manifest, encoding="utf-8", newline="")]
    rows = [r for r in rows if len(r) >= 3]
    index = release_index(args.release_src)
    by_stem, seam_text = rust_tree(args.rust_src)
    with open(args.out, "w", encoding="utf-8", newline="\n") as out:
        audit_todo(rows, index, by_stem, seam_text, args.rust_src, out)
    audit_done(rows, by_stem, args.rust_src)
    print(f"candidates -> {args.out}", file=sys.stderr)


if __name__ == "__main__":
    main()
