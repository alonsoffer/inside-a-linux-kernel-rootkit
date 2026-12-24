#!/usr/bin/env python3
"""Compare independent views of TCP sockets in this network namespace.

Read-only. Run as any user; some rows need root to see other users' sockets
in ss output, but the /proc counters are readable by everyone.
"""
import subprocess

ESTAB, CLOSE_WAIT, TIME_WAIT = "01", "08", "06"


def rows(path):
    try:
        with open(path) as f:
            lines = f.read().splitlines()[1:]
    except FileNotFoundError:
        return []
    return [l.split() for l in lines if l.strip()]


def sl_gaps(table):
    nums = [int(r[0].rstrip(":")) for r in table]
    return [n for n in range(len(nums) and max(nums) + 1) if n not in set(nums)]


def snmp_value(proto, field):
    with open("/proc/net/snmp") as f:
        lines = [l.split() for l in f if l.startswith(proto + ":")]
    head, vals = lines[0], lines[1]
    return int(vals[head.index(field)])


def sockstat(proto, field):
    for path in ("/proc/net/sockstat", "/proc/net/sockstat6"):
        with open(path) as f:
            for l in f:
                p = l.split()
                if p[0] == proto + ":":
                    return int(p[p.index(field) + 1])
    return None


t4, t6 = rows("/proc/net/tcp"), rows("/proc/net/tcp6")
states = [r[3] for r in t4 + t6]
estab_rows = states.count(ESTAB)
cw_rows = states.count(CLOSE_WAIT)
nontw4 = sum(r[3] != TIME_WAIT for r in t4)

print("rows in /proc/net/tcp, tcp6:", len(t4), len(t6))
print("sl gaps in tcp, tcp6:", sl_gaps(t4), sl_gaps(t6))
print("ESTABLISHED rows:", estab_rows, " CLOSE_WAIT rows:", cw_rows,
      " snmp CurrEstab:", snmp_value("Tcp", "CurrEstab"))
print("non-TIME_WAIT tcp4 rows:", nontw4,
      " sockstat TCP inuse:", sockstat("TCP", "inuse"))
print("TIME_WAIT rows:", states.count(TIME_WAIT),
      " sockstat TCP tw:", sockstat("TCP", "tw"))

try:
    out = subprocess.run(["ss", "-tanH"], capture_output=True, text=True).stdout
    print("ss -tan lines:", len(out.splitlines()), " /proc rows:", len(t4) + len(t6))
except FileNotFoundError:
    print("ss not installed")

u = rows("/proc/net/unix")
odd = [r[6] for r in u if int(r[6]) & 0xFFFF == 0x911F]
print("unix sockets:", len(u), " with inode & 0xFFFF == 37151:", len(odd))
