#!/usr/bin/env python3
"""Chapter 23 lab: report the settings that decide whether a module like
Singularity can load, and how much of it would work or show. Read-only.

Run as root for the complete report (some files are root-only). It reads
sysctls, module parameters, the lockdown state and, if available, the
kernel configuration from /proc/config.gz or /boot/config-$(uname -r).
"""
import gzip
import os


def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError as e:
        return f"unavailable ({e.strerror})"


def config():
    rel = os.uname().release
    for path in ("/proc/config.gz", f"/boot/config-{rel}"):
        try:
            opener = gzip.open if path.endswith(".gz") else open
            with opener(path, "rt") as f:
                out = {}
                for line in f:
                    line = line.strip()
                    if line.startswith("CONFIG_") and "=" in line:
                        k, v = line.split("=", 1)
                        out[k] = v
                    elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
                        out[line[2:-11]] = "n"
                return path, out
        except OSError:
            continue
    return None, {}


SECTIONS = [
    ("Can a module load at all?", [
        ("sysctl kernel.modules_disabled", "/proc/sys/kernel/modules_disabled", "1 = no more modules until reboot"),
        ("module.sig_enforce", "/sys/module/module/parameters/sig_enforce", "Y = unsigned modules refused"),
        ("lockdown", "/sys/kernel/security/lockdown", "[integrity] or [confidentiality] = unsigned modules refused"),
    ]),
    ("What would a loaded module find?", [
        ("sysctl kernel.kptr_restrict", "/proc/sys/kernel/kptr_restrict", "affects readers of addresses, not modules"),
        ("sysctl kernel.ftrace_enabled", "/proc/sys/kernel/ftrace_enabled", "0 stops function tracing callbacks"),
        ("sysctl kernel.unprivileged_bpf_disabled", "/proc/sys/kernel/unprivileged_bpf_disabled", "1 = locked off, 2 = off but changeable"),
        ("sysctl kernel.io_uring_disabled", "/proc/sys/kernel/io_uring_disabled", "2 = io_uring off for everyone (6.6 and later)"),
        ("sysctl kernel.sysrq", "/proc/sys/kernel/sysrq", "bitmask of allowed SysRq functions"),
    ]),
    ("What would readers be allowed to see?", [
        ("sysctl kernel.dmesg_restrict", "/proc/sys/kernel/dmesg_restrict", "1 = kernel log for privileged readers only"),
        ("sysctl kernel.perf_event_paranoid", "/proc/sys/kernel/perf_event_paranoid", "higher = fewer unprivileged perf users"),
    ]),
]

CONFIGS = [
    "CONFIG_MODULES", "CONFIG_MODULE_SIG", "CONFIG_MODULE_SIG_FORCE", "CONFIG_MODULE_SIG_ALL",
    "CONFIG_SECURITY_LOCKDOWN_LSM", "CONFIG_SECURITY_LOCKDOWN_LSM_EARLY",
    "CONFIG_LOCK_DOWN_KERNEL_FORCE_NONE", "CONFIG_LOCK_DOWN_KERNEL_FORCE_INTEGRITY",
    "CONFIG_LOCK_DOWN_KERNEL_FORCE_CONFIDENTIALITY",
    "CONFIG_KPROBES", "CONFIG_FTRACE", "CONFIG_DYNAMIC_FTRACE", "CONFIG_FUNCTION_TRACER",
    "CONFIG_KALLSYMS_ALL", "CONFIG_STATIC_USERMODEHELPER", "CONFIG_RANDSTRUCT_NONE",
    "CONFIG_SECURITY_SELINUX", "CONFIG_SECURITY_SELINUX_DEVELOP",
    "CONFIG_STRICT_KERNEL_RWX", "CONFIG_STRICT_MODULE_RWX", "CONFIG_X86_KERNEL_IBT",
    "CONFIG_IO_URING", "CONFIG_BPF_LSM",
]


def main():
    print(f"kernel {os.uname().release}")
    for title, rows in SECTIONS:
        print(title)
        for name, path, meaning in rows:
            print(f"  {name:<40} {read(path):<28} {meaning}")
    print("usermode helper capability limits")
    for f in ("bset", "inheritable"):
        print(f"  kernel.usermodehelper.{f:<23} {read('/proc/sys/kernel/usermodehelper/' + f)}")
    path, cfg = config()
    print(f"kernel configuration ({path or 'not available'})")
    for k in CONFIGS:
        print(f"  {k:<46} {cfg.get(k, 'absent')}")


if __name__ == "__main__":
    main()
