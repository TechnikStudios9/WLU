#!/usr/bin/env python3
"""Author a WLU micropatch from two builds of the same file: the original binary and your modified copy.
usage: wlu-mkpatch.py --id WLU-2026-0001 --title "..." --os 8 --arch x64 --file '%SystemRoot%\\System32\\x.dll' \
                      original.bin patched.bin > WLU-2026-0001.wlp
The two files must be the same length (in-place byte edits only: no relocation, no size change).
Output carries sha256-before/after, so the engine only touches the exact original build.
Then sign it with tools/wlu-sign.py. os tokens: xp vista 7 8 8.1 10-1507 .. 11-24h2 (WLU), 95 98 98se me nt4 2000 (WLU2)."""
import sys, argparse, hashlib
ap = argparse.ArgumentParser(usage=__doc__)
for a in ("id", "title", "os", "arch", "file"): ap.add_argument("--" + a, required=True)
ap.add_argument("orig"); ap.add_argument("patched"); a = ap.parse_args()
o, n = open(a.orig, "rb").read(), open(a.patched, "rb").read()
if len(o) != len(n): sys.exit("error: files differ in length (%d vs %d); WLU patches are same-size byte edits" % (len(o), len(n)))
if o == n: sys.exit("error: files are identical")
runs, i = [], 0
while i < len(o):
    if o[i] != n[i]:
        j = i
        while j < len(o) and (o[j] != n[j] or (j + 1 < len(o) and o[j + 1] != n[j + 1] and j - i < 14)): j += 1
        runs.append((i, j)); i = j
    else: i += 1
if len(runs) > 16: sys.exit("error: %d edit runs; the engine allows 16" % len(runs))
hx = lambda b: " ".join("%02x" % x for x in b)
out = ["patch " + a.id, "title " + a.title, "os " + a.os, "arch " + a.arch, "file " + a.file,
       "sha256-before " + hashlib.sha256(o).hexdigest(), "sha256-after " + hashlib.sha256(n).hexdigest()]
for s, e in runs: out.append("edit %x %s -> %s" % (s, hx(o[s:e]), hx(n[s:e])))
out.append("end"); print("\n".join(out))
