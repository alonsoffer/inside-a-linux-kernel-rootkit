#!/usr/bin/env python3
"""Read /proc/kallsyms three ways and count keyword lines in each.

On a clean kernel the three reads return the same text. A read filter that
treats the system calls differently shows up as a difference between them.
Read-only; any user (names are visible to all, addresses only to root).
"""
import os

PATH = "/proc/kallsyms"
WORDS = ["hook", "taint", "constprop", "kallsyms_lookup_name",
         "tcp4_seq_show", "tpacket_rcv"]


def by_read(fd, off):
    return os.read(fd, 65536)


def by_pread(fd, off):
    return os.pread(fd, 65536, off)


def by_preadv(fd, off):
    buf = bytearray(65536)
    n = os.preadv(fd, [buf], off)
    return bytes(buf[:n])


def slurp(reader):
    fd, off, out = os.open(PATH, os.O_RDONLY), 0, []
    while True:
        b = reader(fd, off)
        if not b:
            break
        out.append(b)
        off += len(b)
    os.close(fd)
    return b"".join(out).decode(errors="replace").splitlines()


views = {name: slurp(fn) for name, fn in
         (("read", by_read), ("pread64", by_pread), ("preadv", by_preadv))}
print(f"{'':22}" + "".join(f"{n:>10}" for n in views))
print(f"{'lines':22}" + "".join(f"{len(v):>10}" for v in views.values()))
for w in WORDS:
    print(f"{w:22}" + "".join(f"{sum(w in l for l in v):>10}" for v in views.values()))
same = len({tuple(v) for v in views.values()}) == 1
print("all three reads identical:", same)
