#!/usr/bin/env python3
"""Chapter 4 lab: which kernel symbols are exported? Read-only.

Reads /proc/kallsyms once. A symbol exported with EXPORT_SYMBOL or
EXPORT_SYMBOL_GPL has a companion entry named __ksymtab_<name>.
"""
import sys

names = sys.argv[1:] or ["commit_creds", "kallsyms_lookup_name",
                         "register_kprobe", "set_memory_rw", "text_poke"]
present, exported = set(), set()
with open("/proc/kallsyms") as f:
    for line in f:
        parts = line.split()
        if len(parts) != 3:
            continue          # skip module symbols, which carry a [module] field
        sym = parts[2]
        present.add(sym)
        if sym.startswith("__ksymtab_"):
            exported.add(sym[len("__ksymtab_"):])

print(f"{len(exported)} exported core-kernel symbols")
for n in names:
    state = "exported" if n in exported else ("not exported" if n in present else "absent")
    print(f"{n:32} {state}")
