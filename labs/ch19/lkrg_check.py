#!/usr/bin/env python3
"""Chapter 19 lab: is LKRG configured the way you think, and is it hooked?

Read-only. Run as root.
1. Report whether an LKRG module is listed and whether its sysctls exist.
   If they do, compare the six controls Singularity zeroes with the values
   in any /etc/sysctl.d file that sets them.
2. Read enabled_functions with read(2) and with preadv2(2) and report lines
   on the kernel and LKRG functions that lkrg_bypass.c hooks.
3. Report whether the four kernel functions it hooks can be traced here.
"""
import glob
import os
import sys

CONTROLS = ["pint_validate", "pint_enforce", "pcfi_validate",
            "pcfi_enforce", "umh_validate", "umh_enforce"]
KERNEL_TARGETS = ["vprintk_emit", "send_sig_info",
                  "call_usermodehelper_exec", "call_usermodehelper_exec_async"]
LKRG_TARGETS = ["p_ed_enforce_validation", "p_ed_enforce_validation_paranoid",
                "p_ed_validate_current", "p_ed_validate_off_flag_wrap",
                "p_ed_enforce_pcfi"]

def read(path):
    with open(path, errors="replace") as f:
        return f.read()

def read_preadv2(path):
    fd = os.open(path, os.O_RDONLY)
    out, off = [], 0
    try:
        while True:
            buf = bytearray(65536)
            n = os.preadv(fd, [buf], off, 0)
            if n <= 0:
                break
            out.append(bytes(buf[:n]))
            off += n
    finally:
        os.close(fd)
    return b"".join(out).decode(errors="replace")

def configured_values():
    want = {}
    for path in sorted(glob.glob("/etc/sysctl.d/*.conf")) + ["/etc/sysctl.conf"]:
        try:
            for line in read(path).splitlines():
                line = line.split("#")[0].strip()
                if line.startswith("lkrg.") and "=" in line:
                    k, v = [x.strip() for x in line.split("=", 1)]
                    want[k[5:]] = (v, path)
        except OSError:
            pass
    return want

def main():
    if os.geteuid() != 0:
        print("run as root")
        return 1
    mods = [l.split()[0] for l in read("/proc/modules").splitlines()
            if "lkrg" in l.split()[0]]
    print(f"LKRG in /proc/modules: {mods or 'no'}")
    if os.path.isdir("/proc/sys/lkrg"):
        want = configured_values()
        for c in CONTROLS:
            path = f"/proc/sys/lkrg/{c}"
            now = read(path).strip() if os.path.exists(path) else "missing"
            cfg = want.get(c)
            note = ""
            if cfg and cfg[0] != now:
                note = f"  <-- configured {cfg[0]} in {cfg[1]}"
            print(f"  lkrg.{c} = {now}{note}")
    else:
        print("/proc/sys/lkrg: not present")

    base = "/sys/kernel/tracing"
    ef = os.path.join(base, "enabled_functions")
    targets = KERNEL_TARGETS + LKRG_TARGETS
    a = read(ef).splitlines()
    b = read_preadv2(ef).splitlines()
    print(f"enabled_functions: {len(a)} lines with read(), {len(b)} with preadv2()")
    hits = [l for l in b if l.split() and l.split()[0] in targets]
    print(f"  lines on lkrg_bypass.c targets (preadv2 copy): {len(hits)}")
    for l in hits:
        print(f"    {l}")

    traceable = set(l.split()[0] for l in read(os.path.join(base, "available_filter_functions")).splitlines())
    for t in KERNEL_TARGETS:
        print(f"  {t}: {'traceable' if t in traceable else 'not traceable'}")
    return 0

if __name__ == "__main__":
    sys.exit(main())
