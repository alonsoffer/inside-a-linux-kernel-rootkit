#!/usr/bin/env python3
"""Test a name filter with canaries you create yourself.

Runs as any user. Everything happens inside a private temporary directory that is
removed at the end; nothing else on the system is read or changed.
For each word it creates a file and a directory whose names contain the word and asks
the kernel about them in ways a name filter treats differently.
"""
import errno, os, tempfile

WORDS = ["control", "jira", "singularity", "obliviate", "matheuz", "zer0t"]


def can(fn):
    try:
        fn()
        return "yes"
    except OSError as e:
        return errno.errorcode[e.errno]


def pipe_roundtrip(text):
    r, w = os.pipe()
    os.write(w, text.encode())
    os.close(w)
    data = os.read(r, 4096).decode()
    os.close(r)
    return data == text


with tempfile.TemporaryDirectory() as top:
    print(f"{'word':12} {'listed':7} {'stat':7} {'access':7} {'open':7} {'mkdir':7} nlink stat/fstat")
    for w in WORDS:
        d = os.path.join(top, w + "_case")
        os.mkdir(d)
        f = os.path.join(d, "canary_" + w)
        open(f, "w").close()
        os.mkdir(os.path.join(d, w))              # a subdirectory named exactly the word
        listed = "canary_" + w in os.listdir(d)
        st = can(lambda: os.stat(f))
        acc = "yes" if os.access(f, os.F_OK) else "no"
        op = can(lambda: os.close(os.open(f, os.O_RDONLY)))
        mk = can(lambda: os.mkdir(os.path.join(d, w)))  # should fail: it exists
        fd = os.open(d, os.O_RDONLY)
        n_stat, n_fstat = os.stat(d).st_nlink, os.fstat(fd).st_nlink
        os.close(fd)
        print(f"{w:12} {str(listed):7} {st:7} {acc:7} {op:7} {mk:7} {n_stat}/{n_fstat}")
    print("pipe keeps a line containing 'singularity':", pipe_roundtrip("x\nsingularity canary\ny\n"))
