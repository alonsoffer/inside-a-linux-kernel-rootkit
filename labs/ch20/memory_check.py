#!/usr/bin/env python3
"""Chapter 20 lab: read-only checks for Singularity's self-defence layer.

Run as root. It changes nothing. It reads:
  1. /proc/iomem top-level entries and /sys/firmware/memmap, and reports any
     range the firmware map calls "System RAM" that has no "System RAM" entry
     in /proc/iomem;
  2. /sys/kernel/debug/kprobes/list, and flags a kprobe on copy_mc_to_kernel;
  3. enabled_functions with read() and with preadv2(), for the eight
     functions selfdefense.c hooks or probes;
  4. the first bytes of three functions through /proc/kcore, which reads
     kernel text without copy_from_kernel_nofault.
"""
import os
import struct

TARGETS = ["copy_from_kernel_nofault", "kallsyms_on_each_symbol",
           "__module_address", "find_module", "walk_system_ram_res",
           "walk_iomem_res_desc", "register_kprobe", "copy_mc_to_kernel"]
BYTES_OF = ["__x64_sys_kill", "__x64_sys_getdents64", "__oom_kill_process"]
TRACING = "/sys/kernel/tracing"


def read_plain(path):
    with open(path, "rb") as f:
        return f.read()


def read_preadv2(path, chunk=1 << 16):
    """os.preadv issues preadv2, which Singularity does not hook."""
    out = bytearray()
    fd = os.open(path, os.O_RDONLY)
    try:
        off = 0
        while True:
            buf = bytearray(chunk)
            n = os.preadv(fd, [buf], off)
            if n <= 0:
                break
            out += buf[:n]
            off += n
    finally:
        os.close(fd)
    return bytes(out)


def iomem_check():
    top = []
    for line in read_plain("/proc/iomem").decode().splitlines():
        if line.startswith(" "):
            continue
        rng, name = line.split(" : ", 1)
        a, b = (int(x, 16) for x in rng.split("-"))
        top.append((a, b, name.strip()))
    fw = []
    base = "/sys/firmware/memmap"
    if os.path.isdir(base):
        for d in sorted(os.listdir(base), key=int):
            p = os.path.join(base, d)
            a = int(open(p + "/start").read(), 16)
            b = int(open(p + "/end").read(), 16)
            fw.append((a, b, open(p + "/type").read().strip()))
    ram_io = [(a, b) for a, b, n in top if n == "System RAM"]
    ram_fw = [(a, b) for a, b, t in fw if t == "System RAM"]
    print(f"/proc/iomem: {len(top)} top-level entries, {len(ram_io)} named System RAM")
    print(f"/sys/firmware/memmap: {len(fw)} entries, {len(ram_fw)} System RAM")
    odd = 0
    for a, b in ram_fw:
        if not any(ia <= b and ib >= a for ia, ib in ram_io):
            names = sorted({n for ia, ib, n in top if ia <= b and ib >= a})
            print(f"  CHECK: firmware RAM {a:#x}-{b:#x} has no System RAM entry in iomem; iomem says {names}")
            odd += 1
    print(f"  firmware RAM ranges with no System RAM entry in iomem: {odd}")


def kprobe_check():
    path = "/sys/kernel/debug/kprobes/list"
    try:
        lines = read_plain(path).decode().splitlines()
    except OSError as e:
        print(f"kprobes/list: not readable ({e.strerror})")
        return
    print(f"kprobes/list: {len(lines)} kprobes")
    for l in lines:
        print("  " + l)
    hits = [l for l in lines if "copy_mc_to_kernel" in l]
    print(f"  kprobes on copy_mc_to_kernel: {len(hits)}")


def enabled_check():
    path = TRACING + "/enabled_functions"
    a = read_plain(path).decode(errors="replace").splitlines()
    b = read_preadv2(path).decode(errors="replace").splitlines()
    print(f"enabled_functions: {len(a)} lines with read(), {len(b)} with preadv2()")
    hits = [l for l in b if l.split()[0] in TARGETS] if b else []
    print(f"  lines on selfdefense.c targets (preadv2 copy): {len(hits)}")
    for l in hits:
        print("  " + l)


def kcore_bytes():
    syms = {}
    for line in read_preadv2("/proc/kallsyms").decode().splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[2] in BYTES_OF and parts[2] not in syms:
            syms[parts[2]] = int(parts[0], 16)
    fd = os.open("/proc/kcore", os.O_RDONLY)
    try:
        hdr = os.pread(fd, 64, 0)
        phoff, = struct.unpack_from("<Q", hdr, 32)
        phentsize, phnum = struct.unpack_from("<HH", hdr, 54)
        segs = []
        for i in range(phnum):
            ph = os.pread(fd, phentsize, phoff + i * phentsize)
            p_type, _, p_offset, p_vaddr, _, p_filesz = struct.unpack_from("<IIQQQQ", ph, 0)
            if p_type == 1:
                segs.append((p_vaddr, p_filesz, p_offset))
        print("first 9 bytes through /proc/kcore:")
        for name in BYTES_OF:
            addr = syms.get(name)
            if not addr:
                print(f"  {name}: address not visible")
                continue
            for v, sz, off in segs:
                if v <= addr < v + sz:
                    b = os.pread(fd, 9, off + addr - v)
                    print(f"  {name}: {b.hex(' ')}")
                    break
            else:
                print(f"  {name}: not in any kcore segment")
    finally:
        os.close(fd)


if __name__ == "__main__":
    iomem_check()
    kprobe_check()
    enabled_check()
    kcore_bytes()
