#!/usr/bin/env python3
"""Chapter 5 lab: inventory the HOOK() tables in a source tree. Read-only.

Usage: python3 hook_inventory.py <path-to-source-tree>
Counts HOOK("name", ...) entries per file and splits them into
system-call entry points and other kernel functions.
"""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
pat = re.compile(r'HOOK\("([A-Za-z0-9_.]+)"')
syscall = re.compile(r'^__(x64|ia32)_(compat_)?sys_')
if not sorted(root.glob("modules/*.c")):
    sys.exit(f"no modules/*.c under {root.resolve()}: pass the path to a Singularity source tree "
             "(https://github.com/MatheuZSecurity/Singularity, commit 3a28882)")

total = sys_n = 0
rows = []
for path in sorted(root.glob("modules/*.c")):
    names = pat.findall(path.read_text(errors="replace"))
    if not names:
        continue
    s = sum(1 for n in names if syscall.match(n))
    rows.append((len(names), path.name, s))
    total += len(names)
    sys_n += s

for n, name, s in sorted(rows, reverse=True):
    print(f"{n:4} {name:24} ({s} system call)")
print(f"{total:4} entries in {len(rows)} files: {sys_n} system call, {total - sys_n} other")
