# 软件与系统安全 · 实验 2A

本仓库是《软件与系统安全》实验 2A 的源码与实验记录。实验内容是 Linux 程序的栈溢出与 ROP（Return-Oriented Programming）利用：在 NX、ASLR 等防护开启的条件下，通过覆盖返回地址劫持控制流，取得 shell。

## 完成题目

| 类别 | 题目 | 目录 |
| --- | --- | --- |
| 课堂案例（6 道） | ret2text、ret2shellcode、ret2syscall、ret2libc1、ret2libc2、ret2libc3 | `labs/classroom/` |
| 中级题（2 道） | ret2csu、ret2reg | `labs/medium/` |
| 高级题（1 道） | SROP | `labs/advanced/srop/` |

课堂案例对应讲义《实验 2 讲解 2026》第 17～71 页，中级题和高级题取自 CTF-wiki 的 medium-rop 与 advanced-rop。每道题都在本机实际运行过 exploit，运行输出与截图随题保存。

## 实验环境

- WSL 2 + Ubuntu 22.04.5 LTS，glibc 2.35，pwntools 4.15.1，gdb 12.1；ASLR 保持系统默认（`randomize_va_space=2`）。
- ret2shellcode 的经典样本在 VMware Workstation 的 Ubuntu 16.04.7 i386 虚拟机（内核 `4.15.0-45-generic`）中复现。该样本依赖 16.04 内核的 `READ_IMPLIES_EXEC`：32 位 ELF 的 `GNU_STACK` 为 `RWE` 时，可读页（包括 `.bss`）一并获得执行权限；22.04 上 `.bss` 是 `rw-p`，`ret` 到 `buf2` 会 `SIGSEGV`。
- 版本、安装与复核记录见 [docs/environment.md](docs/environment.md)。

## 目录结构

```text
labs/
├─ classroom/                     课堂案例
│  ├─ ret2text/
│  ├─ ret2shellcode-Ubuntu16.04/  经典样本（16.04 实测）
│  ├─ ret2shellcode/              22.04 下 mprotect 修改页权限的版本
│  ├─ ret2syscall/
│  ├─ ret2libc1/
│  ├─ ret2libc2/
│  └─ ret2libc3/
├─ medium/                        中级题
│  ├─ ret2csu/
│  └─ ret2reg/
└─ advanced/                      高级题
   └─ srop/
```

每题目录包含题目二进制（自建题附源码）、`exploit.py`、`notes.md` 和 `screenshots/`。`notes.md` 记录样本来源与 SHA-256、`checksec` 结果、漏洞位置、偏移推导、payload 构造、实测输出和结论；`screenshots/` 保存运行时的 `checksec`、gdb 寄存器与栈、`/proc/<pid>/maps`、拿到 shell 等画面。

仓库只保存源码、样本、利用脚本和实验笔记；实验报告和演示视频不在此仓库中，按 2A 的提交要求另行提交。
