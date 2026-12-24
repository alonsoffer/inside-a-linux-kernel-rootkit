#!/usr/bin/env python3
"""Chapter 24 lab: run the book's read-only labs and keep a hashed baseline.

Run as root on a machine you believe is clean, then again later or on a
suspect machine of the same build, and compare the manifests.

  baseline.py [OUTPUT_DIR] [--src SINGULARITY_SOURCE_TREE]

It runs each lab below with the same Python, saves its output to
OUTPUT_DIR/<chapter>-<script>.txt, and writes OUTPUT_DIR/MANIFEST with one
SHA-256 line per output. It writes nothing else. The labs of chapters 12 and
15 are left out because they create and delete files of their own.

The labs of chapters 5 and 7 read the Singularity source (modules/*.c) as text.
Give its path with --src; without it, the script looks for the source around
the labs folder, and if there is none it skips those two labs and says so.
"""
import hashlib
import os
import pathlib
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve()
LABS = HERE.parents[1]

def find_src(argv):
    if "--src" in argv:
        i = argv.index("--src")
        src = pathlib.Path(argv[i + 1])
        del argv[i:i + 2]
        return src
    for cand in HERE.parents:      # the book may sit inside a Singularity checkout
        if list(cand.glob("modules/*.c")) and (cand / "main.c").exists():
            return cand
    return None


SRC = find_src(sys.argv)

RUNS = [
    ("ch04", "exported.py", []),
    ("ch05", "hook_inventory.py", [str(SRC)] if SRC else None),
    ("ch06", "module_views.py", []),
    ("ch07", "getdents_tail.py", ["/proc"]),
    ("ch07", "hook_targets.py", [str(SRC)] if SRC else None),
    ("ch08", "kallsyms_views.py", []),
    ("ch09", "ftrace_views.py", []),
    ("ch10", "pid_views.py", []),
    ("ch11", "cred_check.py", []),
    ("ch13", "net_views.py", []),
    ("ch14", "kthread_check.py", []),
    ("ch16", "hide_traces.py", []),
    ("ch17", "bpf_hook_targets.py", []),
    ("ch18", "audit_check.py", []),
    ("ch19", "lkrg_check.py", []),
    ("ch20", "memory_check.py", []),
    ("ch21", "triage.py", []),
    ("ch21", "yara_equiv.py", [f"/lib/modules/{os.uname().release}"]),
    ("ch22", "module_carve.py", []),
    ("ch23", "hardening_audit.py", []),
]


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else f"/tmp/ch24-baseline-{os.uname().release}")
    out.mkdir(parents=True, exist_ok=True)
    manifest = []
    print(f"{'lab':<28} {'exit':>4} {'lines':>6} {'seconds':>7}  sha256")
    for chap, script, args in RUNS:
        if args is None:
            print(f"{chap + '/' + script:<28} skipped: no Singularity source tree (use --src PATH)")
            continue
        path = LABS / chap / script
        t0 = time.time()
        p = subprocess.run([sys.executable, str(path)] + args, capture_output=True, text=True)
        dt = time.time() - t0
        text = p.stdout + (("\n--- stderr ---\n" + p.stderr) if p.stderr else "")
        name = f"{chap}-{script.rsplit('.', 1)[0]}.txt"
        (out / name).write_text(text)
        digest = hashlib.sha256(text.encode()).hexdigest()
        manifest.append(f"{digest}  {name}")
        print(f"{chap + '/' + script:<28} {p.returncode:>4} {len(text.splitlines()):>6} {dt:>7.1f}  {digest[:16]}")
    (out / "MANIFEST").write_text("\n".join(manifest) + "\n")
    print(f"{len(manifest)} labs; outputs and MANIFEST written to the output directory")


if __name__ == "__main__":
    main()
