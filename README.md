# 软件与系统安全 · 实验 2A

本仓库用于整理《软件与系统安全》实验 2A 的个人源码和实验笔记。实验关注 Linux 程序的栈、虚拟内存和二进制防护机制。每项记录会注明材料来源、实验环境、实际观察和结论。

| 目录 | 内容 |
| --- | --- |
| [docs/environment.md](docs/environment.md) | 实际使用的 Windows、WSL 与 Ubuntu 16.04 虚拟机环境 |
| [labs/classroom](labs/classroom/) | 选取讲义全部六个课堂案例 |
| [labs/medium](labs/medium/) | 中级题：ret2csu、ret2reg |
| [labs/advanced](labs/advanced/) | 高级题：SROP（只做这一题） |

## 课堂案例

| 题目 | 讲义页码 | 记录重点 |
| --- | --- | --- |
| [ret2text](labs/classroom/ret2text/notes.md) | 17～25 | 输入边界与控制流完整性 |
| [ret2shellcode（16.04 经典版）](labs/classroom/ret2shellcode-Ubuntu16.04/notes.md) | 26～30 | 老内核可执行 `.bss`，`ret` 到 `buf2` |
| [ret2syscall](labs/classroom/ret2syscall/notes.md) | 31～38 | 系统调用与进程权限 |
| [ret2libc1](labs/classroom/ret2libc1/notes.md) | 39～48 | 共享库与调用约定 |
| [ret2libc2](labs/classroom/ret2libc2/notes.md) | 49～58 | 输入函数与可写数据 |
| [ret2libc3](labs/classroom/ret2libc3/notes.md) | 59～71 | 动态链接与地址随机化 |

旧的 22.04 mprotect 自建版保留在 [labs/classroom/ret2shellcode](labs/classroom/ret2shellcode/notes.md) 作对照，不作为本题主记录。

## 实验记录

每道题以题名建目录。笔记写清要回答的问题、材料来源、相关防护设置和观察结果，并说明哪一项证据支持结论。源文件和笔记一起保留提交历史，方便从报告追溯到对应版本。
