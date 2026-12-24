#!/usr/bin/env python3
"""Chapter 21 lab: a read-only triage built from the checks of chapters 6-20.

It changes nothing on the machine and sends no signals. Run it twice: once as
an ordinary user (the first part) and once as root (both parts). Each line
ends in "ok" when the result is what a clean machine shows, or "LOOK" when it
is worth a closer look. A LOOK is a lead, not a verdict: each check names the
chapter that explains its innocent causes.
"""
import errno
import os
import re
import resource
import subprocess

results = []


def report(name, ok, detail, chapter):
    results.append(ok)
    print(f"  [{'ok' if ok else 'LOOK':>4}] {name}: {detail}  (ch{chapter})")


def read_plain(path):
    with open(path, "rb") as f:
        return f.read()


def read_pread64(path, chunk=1 << 16):
    out, off = bytearray(), 0
    fd = os.open(path, os.O_RDONLY)
    try:
        while True:
            b = os.pread(fd, chunk, off)
            if not b:
                break
            out += b
            off += len(b)
    finally:
        os.close(fd)
    return bytes(out)


def read_preadv2(path, chunk=1 << 16):
    """os.preadv issues preadv2, which Singularity does not hook (ch17)."""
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
    return bytes(out)


def lines(b):
    return b.decode(errors="replace").splitlines()


# ---------------------------------------------------------------- part 1
def unprivileged():
    print("Part 1: checks any user can run")

    # ch10: an impossible PID must give ESRCH; a hiding hook may answer ENOENT.
    try:
        os.getpgid(4194304 + 4000000)
        report("getpgid on an impossible PID", False, "succeeded", 10)
    except OSError as e:
        name = errno.errorcode.get(e.errno, str(e.errno))
        report("getpgid on an impossible PID", name == "ESRCH", name, 10)

    # ch10: IDs that prlimit64 can see but /proc does not list.
    def tids():
        t = set()
        for p in (n for n in os.listdir("/proc") if n.isdigit()):
            try:
                t.update(int(x) for x in os.listdir(f"/proc/{p}/task") if x.isdigit())
            except OSError:
                pass
        return t

    listed = tids()
    top = max(listed) + 2000

    def exists(pid):
        try:
            resource.prlimit(pid, resource.RLIMIT_NOFILE)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True

    extra = [p for p in range(1, top) if p not in listed and exists(p)]
    if extra:
        now = tids()
        extra = [p for p in extra if p not in now and exists(p)]
    report(f"IDs 1..{top - 1} seen by prlimit64 but not listed", not extra,
           f"{len(extra)} {extra[:8]}", 10)

    # ch12: a line with a filtered word written to a pipe must come back.
    out = subprocess.run("printf 'a\\nsingularity canary\\nb\\n' | cat", shell=True,
                         capture_output=True, text=True).stdout
    n = len(out.splitlines())
    report("pipe canary lines returned", n == 3, f"{n} of 3", 12)

    # ch13: the sl column of /proc/net/tcp has no holes on a clean machine.
    gaps = []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            rows = [l.split() for l in lines(read_plain(path))[1:] if l.strip()]
        except OSError:
            continue
        nums = {int(r[0].rstrip(":")) for r in rows}
        if nums:
            gaps += [f"{os.path.basename(path)}:{i}" for i in range(max(nums) + 1) if i not in nums]
    report("holes in the sl column of /proc/net/tcp*", not gaps, f"{len(gaps)} {gaps[:6]}", 13)


# ---------------------------------------------------------------- part 2
def privileged():
    print("Part 2: checks that need root")
    tr = "/sys/kernel/tracing"

    # ch9, ch15, ch17: three readers of the same stable files must agree.
    for path in (tr + "/enabled_functions", tr + "/touched_functions", "/proc/kallsyms"):
        try:
            a = len(lines(read_plain(path)))
            b = len(lines(read_pread64(path)))
            c = len(lines(read_preadv2(path)))
        except OSError as e:
            report(f"readers agree on {path}", True, f"not readable ({e.strerror})", 17)
            continue
        report(f"readers agree on {path}", a == b == c,
               f"read {a}, pread64 {b}, preadv2 {c}", 17)

    ef = lines(read_preadv2(tr + "/enabled_functions"))

    # ch4, ch9: a handler printed as a bare address belongs to no named code.
    bare = [l.split()[0] for l in ef if re.search(r"tramp: 0x[0-9a-f]+ \(0x[0-9a-f]+", l)]
    report("enabled_functions handlers with no name (preadv2)", not bare,
           f"{len(bare)} {bare[:6]}", 9)

    # ch9: ftrace trampolines counted two ways.
    vm = lines(read_preadv2("/proc/vmallocinfo"))
    ks = lines(read_preadv2("/proc/kallsyms"))
    t_vm = sum("arch_ftrace_update_trampoline" in l for l in vm)
    t_ks = sum("[__builtin__ftrace]" in l for l in ks)
    report("ftrace trampolines, vmallocinfo vs kallsyms", t_vm == t_ks and t_vm < 20,
           f"{t_vm} vs {t_ks}", 9)

    # ch16: kallsyms lines with no module tag at module-area addresses.
    regions = [int(l.split("-")[0], 16) for l in vm
               if "load_module" in l or "module_alloc" in l or "execmem_alloc" in l]
    if regions:
        low = min(regions)
        stray = [l for l in ks if len(l.split()) == 3 and int(l.split()[0], 16) >= low]
        report(f"untagged kallsyms lines at or above {low:#x}", not stray,
               f"{len(stray)} {[l.split()[2] for l in stray[:4]]}", 16)

    # ch20: kprobes on functions that acquisition hiding would use.
    try:
        kp = lines(read_plain("/sys/kernel/debug/kprobes/list"))
        odd = [l for l in kp if "copy_mc_to_kernel" in l]
        report("kprobes (copy_mc_to_kernel flagged)", not odd,
               f"{len(kp)} listed: {[l.split()[2] for l in kp if len(l.split()) > 2][:4]}", 20)
    except OSError as e:
        report("kprobes", True, f"not readable ({e.strerror})", 20)

    # ch20: every firmware RAM range keeps a System RAM entry in /proc/iomem.
    top = []
    for l in lines(read_plain("/proc/iomem")):
        if not l.startswith(" ") and " : " in l:
            r, name = l.split(" : ", 1)
            a, b = (int(x, 16) for x in r.split("-"))
            top.append((a, b, name.strip()))
    ram = [(a, b) for a, b, n in top if n == "System RAM"]
    lost = []
    base = "/sys/firmware/memmap"
    if os.path.isdir(base):
        for d in os.listdir(base):
            p = os.path.join(base, d)
            if open(p + "/type").read().strip() != "System RAM":
                continue
            a, b = int(open(p + "/start").read(), 16), int(open(p + "/end").read(), 16)
            if not any(x <= b and y >= a for x, y in ram):
                lost.append(f"{a:#x}-{b:#x}")
    report("firmware RAM ranges missing from /proc/iomem", not lost, f"{len(lost)} {lost}", 20)

    # ch15: /dev/kmsg sequence numbers are consecutive.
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
    report("gaps in /dev/kmsg sequence numbers", gaps == 0,
           f"{gaps} in {len(seqs)} records (EPIPE {epipe})", 15)

    # ch15: the taint mask, decoded. Clean distribution kernels are often 0.
    letters = "PFSRMBUDAWCIOELKXTN"
    t = int(read_plain("/proc/sys/kernel/tainted"))
    flags = "".join(c for i, c in enumerate(letters) if t >> i & 1) or "-"
    report("kernel taint", not (t & (1 << 9)), f"{t} ({flags}); W is the flag to explain", 15)


if __name__ == "__main__":
    unprivileged()
    if os.geteuid() == 0:
        privileged()
    else:
        print("Part 2 skipped: run as root for the rest")
    print(f"{results.count(True)} ok, {results.count(False)} to look at")
