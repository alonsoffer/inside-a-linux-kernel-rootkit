#!/usr/bin/env python3
"""Chapter 1 lab: hand the kernel a bad pointer and watch how it answers.

Read-only. chdir (number 80 on x86-64) expects a pointer to a path string. We pass the address 1,
which no process can read, and the kernel answers EFAULT instead of crashing.
"""
import ctypes

libc = ctypes.CDLL(None, use_errno=True)
r = libc.syscall(80, ctypes.c_void_p(1))          # chdir(<address 1>)
print("syscall(80, address 1) returned", r, "and errno is", ctypes.get_errno())
