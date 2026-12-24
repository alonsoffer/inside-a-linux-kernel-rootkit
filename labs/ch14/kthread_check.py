#!/usr/bin/env python3
"""Find user processes that present themselves as kernel threads, and
processes whose standard streams are sockets.

A kernel thread has no user memory: its /proc/<pid>/cmdline is empty, its
/proc/<pid>/exe link cannot be read, and its status has no VmSize line.
ps shows such threads as [name]. A process whose command line is written
in brackets but which has user memory is pretending. Read-only; run as
root to read the exe links of every process.
"""
import os

def read(path, mode="r"):
    try:
        with open(path, mode) as f:
            return f.read()
    except OSError:
        return None

flagged = 0
checked = 0
for pid in sorted(filter(str.isdigit, os.listdir("/proc")), key=int):
    raw = read(f"/proc/{pid}/cmdline", "rb")
    if raw is None:
        continue
    checked += 1
    args = raw.split(b"\0")[0].decode(errors="replace")
    status = read(f"/proc/{pid}/status") or ""
    has_mm = "VmSize:" in status
    try:
        exe = os.readlink(f"/proc/{pid}/exe")
    except OSError:
        exe = None
    looks_kernel = args.startswith("[") and args.rstrip().endswith("]")
    if looks_kernel and (has_mm or exe):
        flagged += 1
        comm = (read(f"/proc/{pid}/comm") or "?").strip()
        ppid = next((l.split()[1] for l in status.splitlines()
                     if l.startswith("PPid:")), "?")
        print(f"pid {pid}: cmdline {args!r}, comm {comm!r}, "
              f"ppid {ppid}, exe {exe}, user memory {has_mm}")

print(f"checked {checked} processes, {flagged} pretend to be kernel threads")

# Second check: processes whose standard input is a socket. Services started
# by systemd commonly have sockets on fds 1 and 2 (their output goes to the
# journal), so those alone are counted but not listed.
SHELLS = {"bash", "sh", "dash", "zsh", "ksh", "fish", "busybox"}
out_only = in_sock = 0
for pid in sorted(filter(str.isdigit, os.listdir("/proc")), key=int):
    socks = []
    for fd in ("0", "1", "2"):
        try:
            if os.readlink(f"/proc/{pid}/fd/{fd}").startswith("socket:"):
                socks.append(fd)
        except OSError:
            pass
    if "0" in socks:
        in_sock += 1
        comm = (read(f"/proc/{pid}/comm") or "?").strip()
        mark = "  <-- shell" if comm in SHELLS else ""
        print(f"pid {pid}: comm {comm!r}, sockets on fd {','.join(socks)}{mark}")
    elif socks:
        out_only += 1
print(f"{in_sock} processes read standard input from a socket; "
      f"{out_only} more write output or errors to one")
