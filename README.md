# 软件与系统安全 · 实验 2A

本仓库用于整理《软件与系统安全》实验 2A 的个人源码和实验笔记。实验关注 Linux 程序的栈、虚拟内存和二进制防护机制。每项记录会注明材料来源、实验环境、实际观察和结论。

| 目录 | 内容 |
| --- | --- |
| [docs/environment.md](docs/environment.md) | 实际使用的 Windows 和 WSL 环境、架构与软件包版本 |
| [labs/classroom](labs/classroom/) | 选取讲义全部六个课堂案例 |
| [labs/intermediate](labs/intermediate/) | 个人计划选两道中级题，具体题目待定 |
| [labs/advanced](labs/advanced/) | 个人计划选一道高级题，具体题目待定 |

## 课堂案例

| 题目 | 讲义页码 | 记录重点 |
| --- | --- | --- |
| [ret2text](labs/classroom/ret2text/notes.md) | 17～25 | 输入边界与控制流完整性 |
| [ret2shellcode](labs/classroom/ret2shellcode/notes.md) | 26～30 | 内存页的读、写、执行权限 |
| [ret2syscall](labs/classroom/ret2syscall/notes.md) | 31～38 | 系统调用与进程权限 |
| [ret2libc1](labs/classroom/ret2libc1/notes.md) | 39～48 | 共享库与调用约定 |
| [ret2libc2](labs/classroom/ret2libc2/notes.md) | 49～58 | 输入函数与可写数据 |
| [ret2libc3](labs/classroom/ret2libc3/notes.md) | 59～71 | 动态链接与地址随机化 |

## 实验记录

每道题以题名建目录。笔记写清要回答的问题、材料来源、相关防护设置和观察结果，并说明哪一项证据支持结论。源文件和笔记一起保留提交历史，方便从报告追溯到对应版本。
