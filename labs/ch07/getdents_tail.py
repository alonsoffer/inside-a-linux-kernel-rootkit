#!/usr/bin/env python3
"""Chapter 7 lab: what does getdents64 leave after the bytes it returns? Read-only.

Fills a buffer with 0xAA, calls getdents64 directly, and reports how many
bytes after the returned length still hold 0xAA. A clean kernel writes
only the records it returns.
Usage: python3 getdents_tail.py [directory]
"""
import ctypes
import os
import sys

SYS_getdents64 = 217                      # x86-64 number (Chapter 7)
libc = ctypes.CDLL(None, use_errno=True)
path = sys.argv[1] if len(sys.argv) > 1 else "."
size = 32768

fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
buf = ctypes.create_string_buffer(b"\xaa" * size, size)
n = libc.syscall(SYS_getdents64, fd, buf, size)
os.close(fd)
if n < 0:
    sys.exit(f"getdents64 failed: errno {ctypes.get_errno()}")

data = buf.raw
tail = data[n:]
untouched = len(tail) - len(tail.lstrip(b"\xaa"))
print(f"returned {n} bytes; next {untouched} of {len(tail)} bytes still 0xaa")
