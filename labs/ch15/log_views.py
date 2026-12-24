#!/usr/bin/env python3
"""Compare views of the kernel log and the taint mask. Read-only, except for
a canary file written to and removed from a private temporary directory.
Run as root for the /dev/kmsg and log-file checks."""
import mmap
import os
import tempfile

TAINT = "PFSRMBUDAWCIOELKXTN"  # bit 0 = P ... bit 18 = N, as in kernel/panic.c

# 1. Taint: global mask against the flags of loaded modules.
mask = int(open("/proc/sys/kernel/tainted").read())
letters = "".join(TAINT[i] for i in range(len(TAINT)) if mask >> i & 1)
print(f"tainted = {mask} ({letters or 'none'})")
for mod in sorted(os.listdir("/sys/module")):
    try:
        t = open(f"/sys/module/{mod}/taint").read().strip()
    except OSError:
        continue
    missing = [c for c in t if c in TAINT and not mask >> TAINT.index(c) & 1]
    if t:
        print(f"  module {mod}: taint {t}" + (f"  MISSING from mask: {''.join(missing)}" if missing else ""))

# 2. /dev/kmsg: sequence numbers must be consecutive unless the reader fell behind.
try:
    fd = os.open("/dev/kmsg", os.O_RDONLY | os.O_NONBLOCK)
    seqs, epipe = [], 0
    while True:
        try:
            rec = os.read(fd, 8192)
        except BlockingIOError:
            break
        except BrokenPipeError:
            epipe += 1
            continue
        seqs.append(int(rec.split(b";", 1)[0].split(b",")[1]))
    os.close(fd)
    gaps = sum(1 for a, b in zip(seqs, seqs[1:]) if b != a + 1)
    print(f"/dev/kmsg: {len(seqs)} records, seq {seqs[0]}..{seqs[-1]}, gaps {gaps}, EPIPE {epipe}")
except PermissionError:
    print("/dev/kmsg: permission denied (run as root)")


def by_read(path, chunk):
    out, fd = b"", os.open(path, os.O_RDONLY)
    while True:
        b = os.read(fd, chunk)
        if not b:
            break
        out += b
    os.close(fd)
    return out


def by_mmap(path):
    with open(path, "rb") as f:
        if os.fstat(f.fileno()).st_size == 0:
            return b""
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            return m[:]


# 3. A canary file whose name is on the filter list.
d = tempfile.mkdtemp()
path = os.path.join(d, "debug")
with open(path, "w") as f:
    f.write("line one\nwebhook configured\nfoo.constprop.0\nline four\nlast line, no newline")
a, b = by_read(path, 7), by_mmap(path)
print(f"canary 'debug': size {os.path.getsize(path)}, read {len(a)}, mmap {len(b)}, same {a == b}")
os.unlink(path)
os.rmdir(d)

# 4. Real log files, if readable.
for p in ("/var/log/kern.log", "/var/log/syslog"):
    try:
        a, b = by_read(p, 65536), by_mmap(p)
    except OSError as e:
        print(f"{p}: {e.strerror}")
        continue
    print(f"{p}: size {os.path.getsize(p)}, read {len(a)}, mmap {len(b)}, same {a == b}")
