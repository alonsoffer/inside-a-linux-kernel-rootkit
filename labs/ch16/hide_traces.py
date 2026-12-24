#!/usr/bin/env python3
"""Chapter 16 lab: look for module memory that no visible module owns.

Read-only. Run as root (vmallocinfo and real kallsyms addresses need it).
It compares three views:
  1. /proc/modules         - the module list (lsmod reads this)
  2. /sys/module/*/initstate - the sysfs view of loaded modules
  3. /proc/vmallocinfo     - every vmalloc region, including module memory
and asks whether each module memory region contains at least one symbol
that /proc/kallsyms attributes to a module, or one section start
that /sys/module/<name>/sections reports. Last, it lists kallsyms
lines that carry no [module] tag but point into the module area,
counts ftrace's placeholder names, and prints the taint mask.
"""
import os
import re
import sys

def read(path):
    with open(path, "r", errors="replace") as f:
        return f.read()

def module_list():
    names = []
    for line in read("/proc/modules").splitlines():
        names.append(line.split()[0])
    return names

def sysfs_modules():
    found = []
    for name in sorted(os.listdir("/sys/module")):
        if os.path.exists(os.path.join("/sys/module", name, "initstate")):
            found.append(name)
    return found

def section_addresses():
    """Return a sorted list of (address, module) from /sys/module/*/sections."""
    out = []
    for name in os.listdir("/sys/module"):
        sec = os.path.join("/sys/module", name, "sections")
        if not os.path.isdir(sec):
            continue
        for entry in os.listdir(sec):
            try:
                addr = int(read(os.path.join(sec, entry)).strip(), 16)
            except (OSError, ValueError):
                continue
            if addr:
                out.append((addr, name))
    out.sort()
    return out

def module_symbols():
    """Return a sorted list of (address, module) for module symbols."""
    out = []
    for line in read("/proc/kallsyms").splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[3].startswith("["):
            addr = int(parts[0], 16)
            if addr:
                out.append((addr, parts[3].strip("[]")))
    out.sort()
    return out

REGION = re.compile(r"^0x([0-9a-f]+)-0x([0-9a-f]+)\s+(\d+)\s+(\S+)")

def module_regions(caller_words):
    regions = []
    for line in read("/proc/vmallocinfo").splitlines():
        m = REGION.match(line)
        if not m:
            continue
        caller = m.group(4).split("+")[0]
        if caller in caller_words:
            regions.append((int(m.group(1), 16), int(m.group(2), 16),
                            int(m.group(3)), caller))
    return regions

def owners(start, end, symbols):
    import bisect
    i = bisect.bisect_left(symbols, (start, ""))
    names = set()
    while i < len(symbols) and symbols[i][0] < end:
        names.add(symbols[i][1])
        i += 1
    return names

def main():
    if os.geteuid() != 0:
        print("run as root: addresses are hidden from other users")
        return 1
    listed = module_list()
    in_sysfs = sysfs_modules()
    print(f"/proc/modules lists {len(listed)} modules")
    print(f"/sys/module has {len(in_sysfs)} loaded modules (initstate present)")
    only_sysfs = sorted(set(in_sysfs) - set(listed))
    only_list = sorted(set(listed) - set(in_sysfs))
    print(f"  in sysfs but not in the list: {only_sysfs or 'none'}")
    print(f"  in the list but not in sysfs: {only_list or 'none'}")

    symbols = module_symbols() + section_addresses()
    symbols.sort()
    regions = module_regions({"load_module", "module_alloc",
                              "module_memory_alloc", "execmem_alloc"})
    print(f"module memory regions in vmallocinfo: {len(regions)}")
    orphans = []
    unlisted = []
    for start, end, size, caller in regions:
        names = owners(start, end, symbols)
        if not names:
            orphans.append((start, end, size, caller))
        elif not names & set(listed):
            unlisted.append((start, end, size, sorted(names)))
    print(f"  regions with no module symbol or section inside: {len(orphans)}")
    for start, end, size, caller in orphans:
        print(f"    0x{start:x}-0x{end:x} {size:>8} {caller}")
    print(f"  regions whose symbols belong to an unlisted module: {len(unlisted)}")
    for start, end, size, names in unlisted:
        print(f"    0x{start:x}-0x{end:x} {size:>8} {names}")

    # A kallsyms line with no [module] tag is a core-kernel symbol. Core
    # symbols live in the kernel image, below the module area, so a tagless
    # line whose address falls inside the module area deserves a look.
    if regions:
        low = min(r[0] for r in regions)
        stray = []
        for line in read("/proc/kallsyms").splitlines():
            parts = line.split()
            if len(parts) == 3 and int(parts[0], 16) >= low:
                stray.append(line)
        print(f"kallsyms lines without a module tag at or above 0x{low:x}: "
              f"{len(stray)}")
        for line in stray[:20]:
            print(f"    {line}")

    # ftrace prints a placeholder name for a traceable address that no
    # symbol table can name. Weak functions produce some on every kernel;
    # code in a module that has left the tree produces more.
    for base in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        aff = os.path.join(base, "available_filter_functions")
        if os.path.exists(aff):
            lines = read(aff).splitlines()
            bad = [l for l in lines if l.startswith("__ftrace_invalid_address__")]
            print(f"available_filter_functions: {len(lines)} lines, "
                  f"{len(bad)} placeholder names")
            break
    else:
        print("available_filter_functions: tracefs not found")

    taint = int(read("/proc/sys/kernel/tainted").strip())
    print(f"taint mask: {taint} (W, a warning was printed: "
          f"{'yes' if taint & 512 else 'no'}; "
          f"O, out-of-tree module: {'yes' if taint & 4096 else 'no'})")
    return 0

if __name__ == "__main__":
    sys.exit(main())
