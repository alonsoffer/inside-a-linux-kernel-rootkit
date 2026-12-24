#!/usr/bin/env python3
"""Chapter 6 lab: compare the kernel's views of loaded modules. Read-only.

As an ordinary user it compares /proc/modules, /sys/module and
/proc/kallsyms. As root it also matches every module allocation in
/proc/vmallocinfo to a module, using the section addresses in sysfs.
"""
import glob
import os
import re

def proc_modules():
    with open("/proc/modules") as f:
        return {line.split()[0] for line in f}

def sysfs_modules():
    # Only loadable modules have an initstate file (Chapter 2).
    return {p.split("/")[3] for p in glob.glob("/sys/module/*/initstate")}

def kallsyms_modules():
    names = set()
    with open("/proc/kallsyms") as f:
        for line in f:
            if line.endswith("]\n"):
                names.add(line.rsplit("[", 1)[1][:-2])
    return names

def module_regions():
    regions = []
    with open("/proc/vmallocinfo") as f:
        for line in f:
            m = re.match(r"0x([0-9a-f]+)-0x([0-9a-f]+)\s+(\d+)\s+(\S+)", line)
            # The caller is the function that called module_alloc; on some
            # kernels module_memory_alloc is inlined into load_module.
            if m and m.group(4).split("+")[0] in ("module_memory_alloc", "load_module"):
                regions.append((int(m.group(1), 16), int(m.group(2), 16)))
    return regions

def section_addresses():
    addrs = {}
    for d in glob.glob("/sys/module/*/sections"):
        name = d.split("/")[3]
        for sec in os.listdir(d):          # section names start with a dot
          p = os.path.join(d, sec)
          try:
            with open(p) as f:
                addrs.setdefault(name, []).append(int(f.read(), 16))
          except (OSError, ValueError):
            pass
    return addrs

views = {"/proc/modules": proc_modules(), "/sys/module": sysfs_modules(),
         "/proc/kallsyms": kallsyms_modules()}
# /proc/kallsyms also tags BPF programs and ftrace trampolines with
# pseudo-module names; they are not loadable modules.
pseudo = {n for n in views["/proc/kallsyms"] if n == "bpf" or n.startswith("__builtin__")}
views["/proc/kallsyms"] -= pseudo
union = set().union(*views.values())
for label, names in views.items():
    print(f"{label:15} {len(names):3} modules, missing: {sorted(union - names) or 'none'}")
print(f"pseudo-modules in /proc/kallsyms: {sorted(pseudo)}")

if os.geteuid() == 0:
    regions = module_regions()
    secs = section_addresses()
    orphans = [r for r in regions
               if not any(r[0] <= a < r[1] for al in secs.values() for a in al)]
    print(f"vmallocinfo     {len(regions):3} module regions, not owned by any module: {len(orphans)}")
    for start, end in orphans:
        print(f"  0x{start:x}-0x{end:x}")
