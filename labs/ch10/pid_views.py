#!/usr/bin/env python3
"""Cross-check the process views a PID-hiding rootkit has to keep consistent.

Read-only, no signals sent, runs as an ordinary user.
  1. /proc listing (getdents) against the link count of /proc (stat)
  2. thread totals: sum of Threads: in /proc/*/status against sysinfo().procs
  3. parents: every listed process's PPid should be listed too
  4. an unhooked oracle: prlimit64 on every ID up to the highest listed + 2000
  5. error codes: getpgid on a PID that cannot exist should fail with ESRCH
"""
import ctypes, errno, os, resource


def listed_pids():
    return {int(n) for n in os.listdir("/proc") if n.isdigit()}


def listed_tids(pids):
    tids = set()
    for p in pids:
        try:
            tids.update(int(t) for t in os.listdir(f"/proc/{p}/task") if t.isdigit())
        except OSError:
            pass
    return tids


def status(pid):
    out = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                out[k] = v.strip()
    except OSError:
        pass
    return out


def prlimit_exists(pid):
    try:
        resource.prlimit(pid, resource.RLIMIT_NOFILE)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


class SysInfo(ctypes.Structure):
    _fields_ = [("uptime", ctypes.c_long), ("loads", ctypes.c_ulong * 3),
                ("totalram", ctypes.c_ulong), ("freeram", ctypes.c_ulong),
                ("sharedram", ctypes.c_ulong), ("bufferram", ctypes.c_ulong),
                ("totalswap", ctypes.c_ulong), ("freeswap", ctypes.c_ulong),
                ("procs", ctypes.c_ushort), ("pad", ctypes.c_ushort),
                ("totalhigh", ctypes.c_ulong), ("freehigh", ctypes.c_ulong),
                ("mem_unit", ctypes.c_uint), ("_f", ctypes.c_char * 8)]


pids = listed_pids()
nondigit_dirs = sum(1 for n in os.listdir("/proc")
                    if not n.isdigit() and os.path.isdir(f"/proc/{n}")
                    and not os.path.islink(f"/proc/{n}"))
nlink = os.stat("/proc").st_nlink
print(f"listed processes {len(pids)}; /proc nlink {nlink}; "
      f"nlink - listed = {nlink - len(pids)}; non-PID dirs + 2 = {nondigit_dirs + 2}")

threads, orphans = 0, []
for p in sorted(pids):
    st = status(p)
    threads += int(st.get("Threads", "0") or 0)
    ppid = int(st.get("PPid", "0") or 0)
    if ppid and ppid not in pids and p in listed_pids():
        orphans.append((p, ppid))
si = SysInfo()
ctypes.CDLL(None, use_errno=True).sysinfo(ctypes.byref(si))
with open("/proc/loadavg") as f:
    kernel_threads = int(f.read().split()[3].split("/")[1])
print(f"threads in /proc {threads}; sysinfo procs {si.procs}; /proc/loadavg total {kernel_threads}")
if kernel_threads > threads + 20:
    print("NOTE: kernel-wide counts far exceed what /proc lists; this shell is probably in a"
          " child PID namespace, and steps 1 and 2 only mean something in the initial one")
print(f"processes whose parent is not listed: {len(orphans)} {orphans[:5]}")

tids = listed_tids(pids)
top = max(pids) + 2000
extra = [p for p in range(1, top) if p not in tids and prlimit_exists(p)]
extra = [p for p in extra if prlimit_exists(p) and p not in listed_tids(listed_pids())]
print(f"IDs 1..{top - 1}: listed (processes and threads) {len(tids)}, "
      f"present to prlimit64 but not listed {len(extra)} {extra[:10]}")

try:
    os.getpgid(top + 4000000)
    print("getpgid on an impossible PID: succeeded (unexpected)")
except OSError as e:
    print(f"getpgid on an impossible PID: {errno.errorcode[e.errno]}")
