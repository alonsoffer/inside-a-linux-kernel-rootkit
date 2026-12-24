#!/usr/bin/env python3
"""Look for identity combinations that legitimate privilege changes do not produce.

Read-only, sends nothing, runs as any user (more detail as root).
For every listed process it reads /proc/<pid>/status and /proc/<pid>/loginuid and reports:
  A. effective UID 0 with an empty effective capability set
  B. UID 0 with a login UID that is set and not 0 (sudo and su also do this; check the parent)
  C. real, effective, saved and filesystem UIDs that are all 0 while the parent is not root
"""
import os

UNSET = 4294967295


def fields(pid):
    out = {}
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                k, _, v = line.partition(":")
                out[k] = v.split()
        with open(f"/proc/{pid}/loginuid") as f:
            out["loginuid"] = [f.read().strip()]
    except OSError:
        return None
    return out


procs = {}
for name in os.listdir("/proc"):
    if name.isdigit():
        f = fields(int(name))
        if f and "Uid" in f:
            procs[int(name)] = f

a, b, c = [], [], []
for pid, f in sorted(procs.items()):
    uids = [int(x) for x in f["Uid"]]
    eff = int(f["CapEff"][0], 16)
    login = int(f["loginuid"][0])
    ppid = int(f["PPid"][0])
    parent = procs.get(ppid)
    pname = parent["Name"][0] if parent else "?"
    row = (pid, f["Name"][0], "uids=" + ",".join(map(str, uids)), f"CapEff={eff:x}",
           f"loginuid={login if login != UNSET else 'unset'}", f"parent={ppid}:{pname}")
    if uids[1] == 0 and eff == 0:
        a.append(row)
    if uids[0] == 0 and login not in (0, UNSET):
        b.append(row)
    if all(u == 0 for u in uids) and parent and int(parent["Uid"][1]) != 0:
        c.append(row)

print(f"{len(procs)} processes read")
for label, rows in (("A root without capabilities", a), ("B root with a user's login UID", b),
                    ("C root under a non-root parent", c)):
    print(f"{label}: {len(rows)}")
    for r in rows[:10]:
        print("   ", *r)
