#!/usr/bin/env python3
"""Chapter 1 lab: the difference between a process id and a thread id.

Read-only. Starts two short-lived threads, prints the ids each one sees, then reads the
Name, Tgid and Pid lines of every thread's /proc status file.
"""
import os
import threading
import time


def worker(tag):
    print(f"{tag}: pid={os.getpid()} tid={threading.get_native_id()}", flush=True)
    time.sleep(0.6)


def main():
    pid = os.getpid()
    print(f"main   : pid={pid} tid={threading.get_native_id()}", flush=True)
    threads = [threading.Thread(target=worker, args=(f"thread{i}",)) for i in (1, 2)]
    for t in threads:
        t.start()
    time.sleep(0.3)
    task_dir = f"/proc/{pid}/task"
    print("entries in", task_dir, "=", sorted(os.listdir(task_dir), key=int), flush=True)
    for tid in sorted(os.listdir(task_dir), key=int):
        with open(f"{task_dir}/{tid}/status") as f:
            keep = [line.strip() for line in f if line.split(":")[0] in ("Name", "Tgid", "Pid")]
        print(tid, "->", " | ".join(keep), flush=True)
    for t in threads:
        t.join()


if __name__ == "__main__":
    main()
