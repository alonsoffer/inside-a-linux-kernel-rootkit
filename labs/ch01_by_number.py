#!/usr/bin/env python3
"""Chapter 1 lab: call system calls by number, the way the C library does underneath.

Read-only. Numbers are for x86-64 (arch/x86/entry/syscalls/syscall_64.tbl):
39 = getpid, 186 = gettid, 80 = chdir.
"""
import ctypes
import os

libc = ctypes.CDLL(None, use_errno=True)
print("syscall(39)  =", libc.syscall(39), " os.getpid() =", os.getpid())
print("syscall(186) =", libc.syscall(186))
r = libc.syscall(80, b"/no/such/dir")
print("syscall(80, '/no/such/dir') returned", r, "and errno is", ctypes.get_errno())
