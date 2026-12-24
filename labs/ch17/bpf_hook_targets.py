#!/usr/bin/env python3
"""Chapter 17 lab: which BPF-path functions can be hooked here, and are any?

Read-only. Run as root (tracefs and real kallsyms addresses need it).
1. For each kernel function that Singularity's bpf_hook.c tries to hook,
   report whether the symbol exists and whether ftrace can trace it.
   A function ftrace cannot trace cannot be hooked this way.
2. Read enabled_functions and touched_functions with read(2) and with
   preadv2(2), and count ftrace trampolines in /proc/kallsyms; then report
   any enabled_functions line (as read with preadv2) that names one of the
   target functions or any other function starting with bpf_ or perf_.
3. Summarise the BPF programs the kernel lists in /proc/kallsyms and the
   BPF settings that change what a sensor can rely on.
"""
import gzip
import os
import sys

TARGETS = [
    "bpf_map_lookup_elem", "bpf_map_update_elem", "array_map_update_elem",
    "bpf_ringbuf_output", "bpf_ringbuf_reserve", "bpf_ringbuf_submit",
    "bpf_ringbuf_reserve_dynptr", "bpf_ringbuf_submit_dynptr",
    "perf_event_output", "perf_trace_run_bpf_submit", "bpf_iter_run_prog",
    "bpf_seq_write", "bpf_seq_printf", "__x64_sys_bpf", "__ia32_sys_bpf",
    "trace_call_bpf",
] + [f"bpf_trace_run{i}" for i in range(1, 13)] + ["___bpf_prog_run"]

def read(path):
    with open(path, "r", errors="replace") as f:
        return f.read()

def read_with_preadv2(path):
    """Read a whole file with preadv2(2) instead of read(2).

    On Linux with glibc, Python's os.preadv() issues the preadv2 system
    call. Singularity hooks read, pread64, readv and preadv, but not preadv2.
    """
    fd = os.open(path, os.O_RDONLY)
    chunks = []
    offset = 0
    try:
        while True:
            buf = bytearray(65536)
            n = os.preadv(fd, [buf], offset, 0)
            if n <= 0:
                break
            chunks.append(bytes(buf[:n]))
            offset += n
    finally:
        os.close(fd)
    return b"".join(chunks).decode(errors="replace")

def tracefs():
    for base in ("/sys/kernel/tracing", "/sys/kernel/debug/tracing"):
        if os.path.exists(os.path.join(base, "available_filter_functions")):
            return base
    return None

def main():
    if os.geteuid() != 0:
        print("run as root: tracefs and kallsyms addresses need it")
        return 1
    base = tracefs()
    if not base:
        print("tracefs not found")
        return 1

    names = set()
    bpf_progs = {}
    for line in read("/proc/kallsyms").splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        names.add(parts[2])
        if len(parts) == 4 and parts[3] == "[bpf]":
            short = parts[2]
            if short.startswith("bpf_prog_"):
                short = short.split("_", 3)[-1]
            bpf_progs[short] = bpf_progs.get(short, 0) + 1

    traceable = set()
    for line in read(os.path.join(base, "available_filter_functions")).splitlines():
        traceable.add(line.split()[0])

    ok = []
    print(f"{'function':30} {'symbol':>7} {'traceable':>10}")
    for t in TARGETS:
        s = "yes" if t in names else "no"
        tr = "yes" if t in traceable else "no"
        if tr == "yes":
            ok.append(t)
        print(f"{t:30} {s:>7} {tr:>10}")
    print(f"{len(ok)} of {len(TARGETS)} targets can be hooked with ftrace here")

    for name in ("enabled_functions", "touched_functions"):
        path = os.path.join(base, name)
        if os.path.exists(path):
            a = len(read(path).splitlines())
            b = len(read_with_preadv2(path).splitlines())
            print(f"{name}: {a} lines with read(), {b} with preadv2()")
    tramps = sum(1 for l in read("/proc/kallsyms").splitlines()
                 if l.endswith("ftrace_trampoline	[__builtin__ftrace]")
                 or l.split()[2:3] == ["ftrace_trampoline"])
    print(f"ftrace_trampoline symbols in /proc/kallsyms: {tramps}")

    enabled = read_with_preadv2(os.path.join(base, "enabled_functions")).splitlines()
    hits = []
    for line in enabled:
        fn = line.split()[0] if line.split() else ""
        if fn in TARGETS or fn.startswith("bpf_") or fn.startswith("perf_"):
            hits.append(line)
    print(f"enabled_functions: {len(enabled)} lines, "
          f"{len(hits)} on BPF or perf functions")
    for line in hits:
        print(f"    {line}")

    total = sum(bpf_progs.values())
    print(f"BPF program symbols in /proc/kallsyms: {total}")
    for name, n in sorted(bpf_progs.items(), key=lambda x: (-x[1], x[0])):
        print(f"    {n:3} {name}")

    for path in ("/proc/sys/net/core/bpf_jit_enable",
                 "/proc/sys/kernel/unprivileged_bpf_disabled",
                 "/proc/sys/kernel/bpf_stats_enabled"):
        try:
            print(f"{path}: {read(path).strip()}")
        except OSError:
            print(f"{path}: not present")
    try:
        with gzip.open("/proc/config.gz", "rt") as f:
            for line in f:
                if line.startswith(("CONFIG_BPF_JIT_ALWAYS_ON", "CONFIG_BPF_LSM",
                                    "CONFIG_FUNCTION_TRACER")):
                    print(line.strip())
    except OSError:
        print("/proc/config.gz: not present")
    return 0

if __name__ == "__main__":
    sys.exit(main())
