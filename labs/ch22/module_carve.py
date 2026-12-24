#!/usr/bin/env python3
"""Chapter 22 lab: find struct module in live memory two ways, through /proc/kcore.

Run as root. Read-only. It uses preadv2 (os.preadv) for every read, because
Singularity filters /proc/kallsyms, /proc/vmallocinfo and /proc/kcore on the
other pread paths (chapters 15 and 17).

  1. Walk the kernel's module list from the symbol `modules`, reading each
     struct module's name (layout at v6.4: state at 0, list at 8, name at 24).
  2. Carve: scan every module memory region named in /proc/vmallocinfo for
     8-byte-aligned places that look like a struct module: a state of 0-3,
     list pointers or Singularity's list values, a name, and, within the next
     200 bytes, the back-pointer mkobj.mod that holds the structure's own
     address. Singularity writes 0x22373717 (next) and 0x37373731 (prev) when
     it unlinks itself, and zeroes the name (hide_module.c lines 36-37, 52).
  3. Compare both with /proc/modules.
  4. Walk ftrace_ops_list (struct ftrace_ops: func at 0, next at 8, flags at
     16 at v6.4) and name each callback from /proc/kallsyms. A callback in
     module memory with no symbol is what chapter 9's hooks look like here.

On a live machine this reads memory that changes while it reads. It is a
teaching tool for what a memory analyst does with an image, not a replacement.
"""
import bisect
import os
import re
import struct

KERNEL_MIN = 0xffff800000000000
NAME_RE = re.compile(rb"[A-Za-z0-9_\-]{1,55}\x00")
SING_LIST = struct.pack("<QQ", 0x22373717, 0x37373731)


def preadv2_all(path, chunk=1 << 16):
    out, off = bytearray(), 0
    fd = os.open(path, os.O_RDONLY)
    try:
        while True:
            buf = bytearray(chunk)
            n = os.preadv(fd, [buf], off)
            if n <= 0:
                break
            out += buf[:n]
            off += n
    finally:
        os.close(fd)
    return out.decode(errors="replace")


class Kcore:
    def __init__(self):
        self.fd = os.open("/proc/kcore", os.O_RDONLY)
        hdr = self.pread(64, 0)
        phoff, = struct.unpack_from("<Q", hdr, 32)
        phentsize, phnum = struct.unpack_from("<HH", hdr, 54)
        self.segs = []
        for i in range(phnum):
            ph = self.pread(phentsize, phoff + i * phentsize)
            p_type, _, p_off, p_vaddr, _, p_filesz = struct.unpack_from("<IIQQQQ", ph, 0)
            if p_type == 1:
                self.segs.append((p_vaddr, p_filesz, p_off))

    def pread(self, n, off):
        buf = bytearray(n)
        got = os.preadv(self.fd, [buf], off)
        return bytes(buf[:got])

    def read(self, addr, n):
        for v, sz, off in self.segs:
            if v <= addr and addr + n <= v + sz:
                return self.pread(n, off + addr - v)
        return b""


def points_back(data, off, addr):
    """struct module_kobject.mod, after the name (and build ID, if configured)."""
    want = struct.pack("<Q", addr)
    for o in range(off + 80, min(off + 280, len(data) - 8), 8):
        if data[o:o + 8] == want:
            return True
    return False


def name_at(b):
    m = NAME_RE.match(b)
    return m.group()[:-1].decode() if m else None


def main():
    kc = Kcore()
    listed = {l.split()[0] for l in preadv2_all("/proc/modules").splitlines() if l}
    head = None
    for l in preadv2_all("/proc/kallsyms").splitlines():
        p = l.split()
        if len(p) == 3 and p[2] == "modules" and p[1] in "dDbB":
            head = int(p[0], 16)
            break
    print(f"/proc/modules: {len(listed)} modules")

    # 1. list walk
    walked = []
    if head:
        node, = struct.unpack("<Q", kc.read(head, 8))
        while node != head and len(walked) < 4096:
            mod = node - 8
            nm = name_at(kc.read(mod + 24, 56)) or "?"
            walked.append((mod, nm))
            node, = struct.unpack("<Q", kc.read(node, 8))
    print(f"list walk from 'modules': {len(walked)} entries; "
          f"names not in /proc/modules: {sorted({n for _, n in walked} - listed) or 'none'}")

    # 2. carve
    regions = []
    for l in preadv2_all("/proc/vmallocinfo").splitlines():
        if "load_module" in l or "module_alloc" in l or "execmem_alloc" in l:
            a, b = (int(x, 16) for x in l.split()[0].split("-"))
            regions.append((a, b))
    total = sum(b - a for a, b in regions)
    carved, singularity_like, self_linked = {}, [], []
    walked_addrs = {m for m, _ in walked}
    for a, b in regions:
        data = kc.read(a, b - a)
        for m in re.finditer(re.escape(SING_LIST), data):
            off = m.start() - 8
            if off >= 0 and off % 8 == 0:
                st, = struct.unpack_from("<I", data, off)
                blank = data[off + 24:off + 80] == bytes(56)
                singularity_like.append((hex(a + off), st, blank, points_back(data, off, a + off)))
        for off in range(0, len(data) - 80, 8):
            state, = struct.unpack_from("<I", data, off)
            if state > 3:
                continue
            nxt, prv = struct.unpack_from("<QQ", data, off + 8)
            if nxt < KERNEL_MIN or prv < KERNEL_MIN:
                continue
            nm = name_at(data[off + 24:off + 80])
            if not nm:
                continue
            addr = a + off
            if not points_back(data, off, addr):
                continue
            if nxt == prv == addr + 8:
                self_linked.append((addr, nm))
                continue
            back = kc.read(nxt + 8, 8)
            if back and struct.unpack("<Q", back)[0] == addr + 8:
                carved[addr] = nm
    print(f"module memory scanned: {len(regions)} regions, {total // 1024} KiB")
    print(f"carved struct module (consistent list links): {len(carved)}")
    print(f"  carved but not on the list walk: "
          f"{sorted(n for m, n in carved.items() if m not in walked_addrs) or 'none'}")
    print(f"  on the list walk but not carved: "
          f"{sorted(n for m, n in walked if m not in carved) or 'none'}")
    print(f"unlinked-looking (list points to itself, named): {len(self_linked)} {self_linked[:4]}")
    print(f"Singularity list values (0x22373717/0x37373731): {len(singularity_like)} "
          f"{singularity_like[:4]}  (address, state, name blank, points back)")

    # 4. ftrace_ops_list
    syms, sym_addr = [], {}
    for l in preadv2_all("/proc/kallsyms").splitlines():
        p = l.split()
        if len(p) >= 3:
            syms.append((int(p[0], 16), p[2] + (" " + p[3] if len(p) > 3 else "")))
            sym_addr.setdefault(p[2], int(p[0], 16))
    syms.sort()
    keys = [a for a, _ in syms]

    def name(addr):
        i = bisect.bisect_right(keys, addr) - 1
        if i < 0 or addr - keys[i] > 0x10000:
            return "no symbol"
        return f"{syms[i][1]}+{addr - keys[i]:#x}"

    lst, end = sym_addr.get("ftrace_ops_list"), sym_addr.get("ftrace_list_end")
    if lst and end:
        ops, = struct.unpack("<Q", kc.read(lst, 8))
        seen = 0
        print("ftrace_ops_list:")
        while ops and ops != end and seen < 1024:
            func, nxt, flags = struct.unpack("<QQQ", kc.read(ops, 24))
            bits = [n for b, n in ((0, "ENABLED"), (2, "SAVE_REGS"), (12, "IPMODIFY")) if flags >> b & 1]
            print(f"  ops {name(ops)}: func {name(func)} flags {flags:#x} {'|'.join(bits)}")
            ops, seen = nxt, seen + 1
        print(f"  {seen} ops registered")


if __name__ == "__main__":
    main()
