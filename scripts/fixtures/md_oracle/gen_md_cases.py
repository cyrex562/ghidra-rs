#!/usr/bin/env python3
"""Extracts the MDMangBaseTest cases into a Rust data file.

Usage: gen_md_cases.py <MDMangBaseTest.java> <out.rs>
"""
import re
import sys

src = open(sys.argv[1], encoding="utf-8").read()
out_path = sys.argv[2]

# Strip the class-level commentary: we only need the @Test methods.
# Tokenise statements inside a method body with a tiny state machine.


def parse_java_string(s, i):
    """s[i] == '"'. Returns (value, next_index)."""
    assert s[i] == '"'
    i += 1
    buf = []
    while s[i] != '"':
        c = s[i]
        if c == "\\":
            n = s[i + 1]
            if n == "n":
                buf.append("\n")
            elif n == "t":
                buf.append("\t")
            elif n == "r":
                buf.append("\r")
            elif n == "0":
                buf.append("\0")
            elif n == "\\":
                buf.append("\\")
            elif n == '"':
                buf.append('"')
            elif n == "'":
                buf.append("'")
            elif n == "u":
                buf.append(chr(int(s[i + 2 : i + 6], 16)))
                i += 4
            else:
                raise ValueError("bad escape \\" + n)
            i += 2
        else:
            buf.append(c)
            i += 1
    return "".join(buf), i + 1


def split_statements(body):
    stmts = []
    cur = []
    i = 0
    n = len(body)
    while i < n:
        c = body[i]
        if c == '"':
            v, j = parse_java_string(body, i)
            cur.append(body[i:j])
            i = j
            continue
        if c == "/" and body[i : i + 2] == "//":
            while i < n and body[i] != "\n":
                i += 1
            continue
        if c == "/" and body[i : i + 2] == "/*":
            i = body.index("*/", i) + 2
            continue
        if c == ";":
            stmts.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(c)
        i += 1
    tail = "".join(cur).strip()
    if tail:
        stmts.append(tail)
    return [s for s in stmts if s]


def eval_expr(expr, env):
    expr = expr.strip()
    if expr == "null":
        return None
    mb = re.match(r'^new String\(new byte\[\] \{ ([^}]*) \}, "(UTF-8|UTF-16)"\)$', expr)
    if mb:
        bs = [int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", mb.group(1))]
        if mb.group(2) == "UTF-8":
            return bytes(bs).decode("utf-8", errors="replace")
        return bytes(bs).decode("utf-16-be", errors="replace")
    parts = []
    i = 0
    n = len(expr)
    while i < n:
        c = expr[i]
        if c in " \t\r\n+":
            i += 1
            continue
        if c == '"':
            v, i = parse_java_string(expr, i)
            parts.append(v)
            continue
        m = re.match(r"[A-Za-z_]\w*", expr[i:])
        if not m:
            raise ValueError("cannot evaluate: " + expr)
        name = m.group(0)
        if name not in env:
            raise ValueError("unknown var " + name)
        parts.append(env[name])
        i += len(name)
    if any(p is None for p in parts):
        return None
    return "".join(parts)


test_re = re.compile(
    r"((?:\t@[A-Za-z]+(?:\([^)]*\))?\s*\n)*)\tpublic void (\w+)\(\)\s*throws Exception \{\n", re.M
)

cases = []
skipped = []
for m in test_re.finditer(src):
    annos = m.group(1)
    name = m.group(2)
    if "@Test" not in annos:
        continue
    # Find body end: first "\n\t}\n" after the match.
    start = m.end()
    end = src.index("\n\t}\n", start)
    body = src[start:end]
    stmts = split_statements(body)
    env = {}
    mode = None
    ok = True
    for st in stmts:
        chain = re.match(r"^(\w+)\s*=\s*(\w+)\s*=\s*(.*)$", st, re.S)
        if chain and chain.group(1) in ("mdTruth", "msTruth", "ghTruth", "ms2013Truth") and chain.group(2) in ("mdTruth", "msTruth", "ghTruth", "ms2013Truth"):
            v = eval_expr(chain.group(3), env)
            env[chain.group(2)] = v
            env[chain.group(1)] = v
            continue
        mm = re.match(r"^(\w+)\s*=\s*(.*)$", st, re.S)
        if mm and mm.group(1) in (
            "mangled",
            "msTruth",
            "mdTruth",
            "ghTruth",
            "ms2013Truth",
            "dbTruth",
            "llTruth",
        ):
            try:
                env[mm.group(1)] = eval_expr(mm.group(2), env)
            except ValueError as e:
                skipped.append((name, str(e)))
                ok = False
                break
            continue
        mm = re.match(r"^String (\w+)\s*=\s*(.*)$", st, re.S)
        if mm:
            try:
                env[mm.group(1)] = eval_expr(mm.group(2), env)
            except ValueError as e:
                env[mm.group(1)] = None
            continue
        if st == "demangleAndTest()":
            mode = "plain"
        elif st == "demangleAndTestFunction32Bit()":
            mode = "fn32"
        elif st == "demangleAndTest16Bit()":
            mode = "arch16"
        elif st == "return":
            mode = None
        else:
            skipped.append((name, "stmt: " + st[:80]))
            ok = False
            break
    if not ok:
        continue
    if mode is None:
        skipped.append((name, "no demangleAndTest call"))
        continue
    failing = "MDMangFailingTestCategory" in annos
    ignored = "@Ignore" in annos
    cases.append(
        dict(
            name=name,
            mangled=env.get("mangled"),
            md=env.get("mdTruth"),
            ms=env.get("msTruth"),
            gh=env.get("ghTruth"),
            ms2013=env.get("ms2013Truth"),
            mode=mode,
            failing=failing or ignored,
        )
    )


def rs_str(s):
    if s is None:
        return "None"
    out = ['Some("']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif o < 0x20 or o == 0x7F:
            out.append("\\u{%x}" % o)
        else:
            out.append(ch)
    out.append('")')
    return "".join(out)


def tsv_esc(s):
    return "".join("\\\\" if c == "\\" else (c if 0x20 <= ord(c) <= 0x7E else "\\u%04x" % ord(c)) for c in s)


def tsv_unesc(s):
    out = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            if s[i + 1] == "u":
                out.append(chr(int(s[i + 2 : i + 6], 16)))
                i += 6
            else:
                out.append("\\")
                i += 2
        else:
            out.append(c)
            i += 1
    return "".join(out)


with open(out_path.replace(".rs", ".tsv"), "w", encoding="utf-8", newline="\n") as f:
    for c in cases:
        f.write(c["name"] + "\t" + c["mode"] + "\t" + tsv_esc(c["mangled"]) + "\n")

def fnv(t):
    h = 0xcbf29ce484222325
    for b in t.encode("utf-8"):
        h ^= b
        h = (h * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h


oracle = {}
if len(sys.argv) > 3:
    for line in open(sys.argv[3], encoding="utf-8").read().split("\n"):
        if not line:
            continue
        p = line.split("\t")
        oracle[p[0]] = [tsv_unesc(x) for x in p[1:10]]

with open(out_path, "w", encoding="utf-8", newline="\n") as f:
    f.write("//! Generated by `gen_md_cases.py` from `MDMangBaseTest.java`; do not edit by hand.\n")
    f.write("//!\n//! One entry per `@Test` method: the mangled symbol plus the four \"truths\" the Java\n")
    f.write("//! test configurations choose between.\n\n")
    f.write("use super::{Case, Mode};\n\n")
    f.write("pub(super) const CASES: &[Case] = &[\n")
    for c in cases:
        f.write("    Case {\n")
        f.write('        name: "%s",\n' % c["name"])
        f.write("        mangled: %s,\n" % rs_str(c["mangled"]).replace("Some(", "", 1)[:-1])
        f.write("        md: %s,\n" % rs_str(c["md"]))
        f.write("        ms: %s,\n" % rs_str(c["ms"]))
        f.write("        gh: %s,\n" % rs_str(c["gh"]))
        f.write("        ms2013: %s,\n" % rs_str(c["ms2013"]))
        f.write("        mode: Mode::%s,\n" % {"plain": "Plain", "fn32": "Function32", "arch16": "Arch16"}[c["mode"]])
        f.write("        expected_failing: %s,\n" % ("true" if c["failing"] else "false"))
        if c["name"] in oracle:
            o = oracle[c["name"]]
            f.write("        java: [%s],\n" % ", ".join(rs_str(x).replace("Some(", "", 1)[:-1] for x in o[0:4]))
            f.write("        extra: [%s],\n" % ", ".join(rs_str(x).replace("Some(", "", 1)[:-1] for x in (o[4], o[6], o[7])))
            f.write("        parse_info_hash: 0x%016x,\n" % fnv(o[5]))
        else:
            f.write("        java: [\"\", \"\", \"\", \"\"],\n")
            f.write("        extra: [\"\", \"\", \"\"],\n")
            f.write("        parse_info_hash: 0,\n")
        f.write("    },\n")
    f.write("];\n")

print("cases:", len(cases), "skipped:", len(skipped))
for s in skipped[:40]:
    print("SKIP", s)
