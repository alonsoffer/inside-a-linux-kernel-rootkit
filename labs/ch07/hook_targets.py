#!/usr/bin/env python3
"""Chapter 7 lab: which of a rootkit's hook targets exist on this kernel? Read-only.

Usage: python3 hook_targets.py <path-to-source-tree>
Reads the HOOK("name", ...) entries from modules/*.c and the symbol
names from /proc/kallsyms (names are visible to ordinary users).
"""
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
pat = re.compile(r'HOOK\("([A-Za-z0-9_.]+)"')
if not sorted(root.glob("modules/*.c")):
    sys.exit(f"no modules/*.c under {root.resolve()}: pass the path to a Singularity source tree "
             "(https://github.com/MatheuZSecurity/Singularity, commit 3a28882)")
targets = set()
for path in root.glob("modules/*.c"):
    targets.update(pat.findall(path.read_text(errors="replace")))

kernel = set()
with open("/proc/kallsyms") as f:
    for line in f:
        parts = line.split()
        if len(parts) == 3:              # core kernel only, not modules
            kernel.add(parts[2])

kinds = {"64-bit system call": r"^__x64_sys_", "32-bit system call": r"^__ia32_(compat_)?sys_"}
for label, rx in kinds.items():
    n = sum(1 for t in targets if re.match(rx, t))
    print(f"{n:4} {label} targets")
print(f"{len(targets):4} distinct targets in all")
missing = sorted(targets - kernel)
print(f"{len(missing):4} not present on this kernel: {', '.join(missing) or 'none'}")
