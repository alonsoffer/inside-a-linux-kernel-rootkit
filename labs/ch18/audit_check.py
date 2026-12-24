#!/usr/bin/env python3
"""Chapter 18 lab: where audit records go here, and is a log complete?

Read-only.
  audit_check.py            report the audit netlink sockets on this machine
  audit_check.py LOGFILE    also check an auditd log file for events with
                            missing records, serial gaps and hex proctitles

Part 1 needs root to see every socket. Part 2 reads only the file given.
"""
import re
import sys
from collections import defaultdict

AUDIT_NLGRP_READLOG = 1          # include/uapi/linux/audit.h
NETLINK_AUDIT = 9
SYSCALL_EXECVE = "59"            # x86-64 numbers
SYSCALL_KILLS = {"62": "kill", "200": "tkill", "234": "tgkill"}

def netlink_report():
    try:
        lines = open("/proc/net/netlink").read().splitlines()
    except OSError as e:
        print(f"/proc/net/netlink: {e}")
        return
    rows = [l.split() for l in lines[1:]]
    audit = [r for r in rows if len(r) >= 4 and r[1] == str(NETLINK_AUDIT)]
    print(f"NETLINK_AUDIT sockets: {len(audit)}")
    listeners = 0
    for r in audit:
        portid, groups = r[2], int(r[3], 16)
        role = "kernel side" if portid == "0" else f"portid {portid}"
        sub = bool(groups & AUDIT_NLGRP_READLOG)
        listeners += sub
        print(f"    {role:14} groups={r[3]} multicast readlog={'yes' if sub else 'no'}")
    print(f"multicast listeners (receive records before the unicast send): {listeners}")

EVENT = re.compile(r"msg=audit\((\d+\.\d+):(\d+)\)")
FIELD = re.compile(r'(\w+)=("[^"]*"|\S+)')

def parse(path):
    events = defaultdict(list)
    for line in open(path, errors="replace"):
        if not line.startswith("type="):
            continue
        m = EVENT.search(line)
        if not m:
            continue
        rtype = line.split()[0][5:]
        fields = dict(FIELD.findall(line))
        events[int(m.group(2))].append((rtype, fields, line.rstrip()))
    return events

def decode_proctitle(value):
    if value.startswith('"'):
        return value.strip('"')
    try:
        return bytes.fromhex(value).replace(b"\0", b" ").decode(errors="replace")
    except ValueError:
        return value

def log_report(path):
    events = parse(path)
    if not events:
        print(f"{path}: no audit records found")
        return
    serials = sorted(events)
    missing = [s for s in range(serials[0], serials[-1] + 1) if s not in events]
    print(f"{path}: {len(events)} events, serials {serials[0]} to {serials[-1]}, "
          f"{len(missing)} missing: {missing[:20]}")
    problems = 0
    for serial in serials:
        recs = events[serial]
        types = [r[0] for r in recs]
        sysc = next((r[1] for r in recs if r[0] == "SYSCALL"), None)
        title = next((decode_proctitle(r[1].get("proctitle", ""))
                      for r in recs if r[0] == "PROCTITLE"), None)
        if not sysc:
            continue
        nr = sysc.get("syscall")
        note = None
        if nr == SYSCALL_EXECVE and sysc.get("success") == "yes" and "EXECVE" not in types:
            note = "execve without an EXECVE record"
        if (nr in SYSCALL_KILLS and sysc.get("success") == "yes"
                and not sysc.get("a0", "0").startswith("f")
                and "OBJ_PID" not in types):
            target = sysc.get("a0", "?")
            try:
                target = f"{int(target, 16)} (a0={target})"
            except ValueError:
                pass
            note = f"{SYSCALL_KILLS[nr]} without an OBJ_PID record, target {target}"
        if note:
            problems += 1
            print(f"  serial {serial}: {note}; records {types}")
            if title is not None:
                print(f"      proctitle decodes to: {title}")
    print(f"events with a missing record: {problems}")

def main():
    netlink_report()
    if len(sys.argv) > 1:
        log_report(sys.argv[1])
    return 0

if __name__ == "__main__":
    sys.exit(main())
