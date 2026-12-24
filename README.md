# Inside a Linux Kernel Rootkit

**Written by Alon Soffer** · Version 2.0 · Analyst and defender edition

Every tool you use to look at a Linux machine asks the kernel. If the kernel lies, every tool is wrong in the same way. This book studies a kernel rootkit, [Singularity](https://github.com/MatheuZSecurity/Singularity), from the side of the people who have to find it. It reads the source file by file, uses each technique as a way into the part of Linux it abuses, and ends every chapter with what a defender can see, check and prevent.

**[Download the PDF](Inside_a_Linux_Kernel_Rootkit_v2.0.pdf)** (650 pages, 24 chapters in five parts, 39 figures, appendices, glossary and index).

## What's inside

| Part | Chapters |
|---|---|
| I. The Kernel Toolkit | 1 What the kernel does for you · 2 Your first kernel module · 3 The kernel structures a rootkit touches · 4 Symbols, memory protection and code patching |
| II. Foundations | 5 Anatomy of a kernel rootkit · 6 Kernel modules and visibility surfaces · 7 System calls on x86-64 · 8 Finding kernel symbols without exports · 9 Function hooking with ftrace |
| III. Singularity's Techniques | 10 Processes · 11 Credentials and the signal backdoor · 12 Files and directories · 13 Network activity · 14 ICMP triggers, user-mode helpers and SELinux · 15 Logs and the taint flag · 16 Hiding the module |
| IV. Defeating Security Tooling | 17 eBPF and telemetry suppression · 18 Audit · 19 LKRG · 20 Memory and self-defence |
| V. Detection, Forensics and Defence | 21 Detection · 22 Forensics · 23 Hardening · 24 Capstone |

Appendices: A hook matrix, B kernel structures, C indicators and a detection checklist, D kernel versions, E the labs, F answers to every exercise.

## What this book doesn't contain

The book explains what the Singularity source code does and how to detect it. It contains no instructions to build, configure, install, persist or trigger the rootkit, and none of its labs loads, builds or runs it. The only module the book loads is a harmless `hello` module in Chapter 2. This repository does not contain any rootkit code.

## The labs

The [`labs`](labs) folder holds the lab script for each chapter: Python 3 with only the standard library, plus the Chapter 2 module in C. All of them read kernel state and change nothing, except:

- `ch02/` builds a harmless module that you load yourself, on a test machine;
- `ch12/name_matrix.py` and `ch15/log_views.py` create and remove canary files in a private temporary directory.

Appendix E of the book lists every lab with what it needs. Run them on machines you're allowed to examine, preferably a disposable virtual machine.

## What you need

- **To read:** comfort with C, and Linux from the user's side (shell, processes, files, `/proc`, sockets).
- **To run the labs:** a Linux machine with a recent 6.x kernel, root access (`sudo`) for about half of them, and Python 3.
- **Chapters 1, 2, 7:** `strace`.
- **Chapter 2:** `gcc`, `make`, `kmod` and the headers for the running kernel (`linux-headers-$(uname -r)` on Ubuntu and Debian).
- **Chapters 5, 7, 24:** the Singularity source at commit `3a28882`, read as text only:

  ```shell
  git clone https://github.com/MatheuZSecurity/Singularity
  git -C Singularity checkout 3a28882
  python3 labs/ch05/hook_inventory.py Singularity
  python3 labs/ch07/hook_targets.py Singularity
  sudo python3 labs/ch24/baseline.py --src Singularity
  ```

- **Chapter 21 (optional):** YARA, to use `ch21/singularity_triage.yar` directly; `ch21/yara_equiv.py` applies the same conditions without it.

The book's file and line references are to Singularity commit `3a28882` and to Linux tag v6.4. Output in the book was captured on Ubuntu 24.04 under WSL2, kernel 6.6; on other kernels, counts and addresses will differ.

## License

- The book (the PDF) is licensed under [Creative Commons Attribution-NonCommercial-ShareAlike 4.0](https://creativecommons.org/licenses/by-nc-sa/4.0/). See [LICENSE](LICENSE).
- The lab scripts are licensed under the MIT License. See [labs/LICENSE](labs/LICENSE).

Singularity is the work of its upstream authors and is not part of this repository. The analysis, lab scripts and figures in this book are independent.
