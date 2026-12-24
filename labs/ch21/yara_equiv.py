#!/usr/bin/env python3
"""Chapter 21: apply the conditions of singularity_triage.yar without YARA.

Read-only. Usage: python3 yara_equiv.py DIR [DIR ...]
Walks each directory for uncompressed *.ko files and reports, per rule, how
many files match and how many behavioural strings the closest file had.
It re-implements the rule file's strings and conditions; it is not YARA.
"""
import os
import re
import sys

ID = [b"MatheuZSecurity", b"Rootkit Researchers", b"obliviate", b"zer0t",
      b"matheuz", b"ByteKick"]
BEH = [b"tainted_mask", b"mod_tree_remove", b"selinux_state",
       b"p_ed_enforce_validation", b"p_ed_validate_current", b"p_ro",
       b"copy_mc_to_kernel", b"__tracepoint_sched_process_fork",
       b"tracepoint_probe_register", b"bpf_ringbuf_discard",
       b"bpf_map_get_curr_or_next", b"bpf_iter_run_prog", b"tcp4_seq_show",
       b"tpacket_rcv", b"icmp_rcv", b"audit_log_start", b"taskstats_user_cmd",
       b"print_task.isra.0", b"do_syslog", b"__x64_sys_getdents64",
       b"walk_system_ram_res"]
FULLWORD = {b"p_ro", b"icmp_rcv", b"do_syslog"}


def has(data, s):
    if s in FULLWORD:
        return re.search(rb"(?<![A-Za-z0-9])" + re.escape(s) + rb"(?![A-Za-z0-9])", data) is not None
    return s in data


def scan(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:4] != b"\x7fELF" or len(data) >= 8 << 20:
        return None
    ids = sum(has(data, s) for s in ID)
    beh = sum(has(data, s) for s in BEH)
    devtcp, kw, k59 = b"/dev/tcp/" in data, b"[kworker/0:1]" in data, b"kill -59" in data
    r1 = ids >= 2
    r2 = (devtcp and kw) or beh >= 8 or (k59 and beh >= 4)
    return r1, r2, beh


files = hits1 = hits2 = 0
best = (0, "")
for top in sys.argv[1:]:
    for root, _, names in os.walk(top):
        for n in names:
            if not n.endswith(".ko"):
                continue
            r = scan(os.path.join(root, n))
            if r is None:
                continue
            files += 1
            hits1 += r[0]
            hits2 += r[1]
            if r[2] > best[0]:
                best = (r[2], n)
print(f"module files scanned: {files}")
print(f"Singularity_LKM_Identity_Strings matches: {hits1}")
print(f"Singularity_LKM_Behavioural_Strings matches: {hits2}")
print(f"most behavioural strings in one file: {best[0]} of {len(BEH)} ({best[1]})")
