#!/usr/bin/env python3
"""Compare four views of ftrace's patching state. Read-only; run as root.

1. enabled_functions   - functions with an attached ftrace_ops now
2. touched_functions   - functions that ever had one since boot (M = ever IP-modified)
3. trampolines         - per-ops trampolines in /proc/kallsyms and /proc/vmallocinfo
4. kprobes list        - kprobes, tagged [FTRACE] when built on ftrace
"""
import re

T = "/sys/kernel/tracing"


def lines(path):
    try:
        with open(path) as f:
            return [l.rstrip("\n") for l in f if l.strip()]
    except OSError as e:
        print(f"cannot read {path}: {e.strerror}")
        return []


enabled = lines(f"{T}/enabled_functions")
touched = lines(f"{T}/touched_functions")
ipmod_now = [l for l in enabled if re.search(r"\) R I", l)]
ipmod_ever = [l for l in touched if " M " in l]
bare = [l for l in enabled if re.search(r"tramp: 0x[0-9a-f]+ \(0x", l)]

ksym_tramps = [l for l in lines("/proc/kallsyms") if l.endswith("[__builtin__ftrace]")]
vm_tramps = [l for l in lines("/proc/vmallocinfo")
             if "arch_ftrace_update_trampoline" in l or "create_trampoline" in l]
kprobes = lines("/sys/kernel/debug/kprobes/list")
ftrace_kprobes = [l for l in kprobes if "[FTRACE]" in l]

print(f"enabled_functions        {len(enabled):5d}   IP-modifying now   {len(ipmod_now)}")
print(f"touched_functions        {len(touched):5d}   IP-modified ever   {len(ipmod_ever)}")
print(f"handlers shown as bare addresses   {len(bare)}")
print(f"ftrace trampolines: kallsyms {len(ksym_tramps)}, vmallocinfo {len(vm_tramps)}")
print(f"kprobes {len(kprobes)}, of them on ftrace {len(ftrace_kprobes)}")

problems = []
if len(ksym_tramps) != len(vm_tramps):
    problems.append("trampoline counts differ between kallsyms and vmallocinfo")
if len(touched) < len(enabled):
    problems.append("fewer touched than enabled functions (touched should include enabled)")
if bare:
    problems.append("an ftrace handler has no symbol name (module hidden from kallsyms?)")
if ipmod_ever and not ipmod_now:
    problems.append("functions were IP-modified earlier and are not now (a hook was removed)")
for p in problems:
    print("CHECK:", p)
if not problems:
    print("views agree")
