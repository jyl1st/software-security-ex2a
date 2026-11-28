# 实验 2A 环境记录

采集日期为 2026 年 11 月 27 日（北京时间），当晚复核并补充了 i386 运行库、pwntools、gdb 与 NX 相关实测；11 月 28 日补充了 Ubuntu 16.04 虚拟机下的 ret2shellcode 实测。本次使用的 WSL 发行版注册名为 `Ubuntu-22.04`。在 PowerShell 中可用 `wsl -d Ubuntu-22.04` 进入同一发行版。另有 Ubuntu 16.04 虚拟机用于 ret2shellcode，见下文。

## 宿主与 WSL

| 项目 | 实测值 |
| --- | --- |
| Windows 版本及架构 | 26H2，build 26300.10075，x64（注册表 `ProductName` 仍写作 Windows 10 Home China） |
| PowerShell | 5.1.26100.10068（本工具会话；系统里没有 `pwsh` 7） |
| Windows Git | 2.51.0.windows.2 |
| WSL | WSL 2 |
| 内核 | 5.15.167.4-microsoft-standard-WSL2 |
| Linux 发行版 | Ubuntu 22.04.5 LTS（Jammy Jellyfish） |
| Linux 架构 | x86_64（Debian 包架构 amd64），同时安装 i386 运行库 |
| C 运行库 | glibc 2.35（`libc6` 与 `libc6:i386` 均为 2.35-0ubuntu3.18） |

## Ubuntu 16.04 虚拟机（ret2shellcode）

经典 i386 ret2shellcode 需要 16.04 的 `READ_IMPLIES_EXEC`，WSL 2 共享宿主 5.15 内核，复现不了，所以单独用虚拟机。

| 项目 | 实测值 |
| --- | --- |
| 虚拟化 | VMware Workstation 17.0.0 build-20800274 |
| 客户机 | Ubuntu 16.04.7 LTS Desktop i386 |
| 内核 | `4.15.0-45-generic #48~16.04.1-Ubuntu SMP` |
| 共享目录 | Windows 的 `labs/` 挂到 `/mnt/hgfs/labs` |
| 工具 | `gdb`、`python3`（3.5）、`file`、`binutils`；未装 pwntools，exploit 用标准库 |

经典样本的 `GNU_STACK` 是 `RWE`，运行时 `.bss` 页 `0804a000-0804b000` 为 `rwxp`；同一二进制在 22.04/5.15 上 `.bss` 是 `rw-p`，`ret` 到 `0x0804a080` 会 `SIGSEGV`。

## Ubuntu 软件包

下表记录 dpkg 的软件包版本；可执行文件的实际版本以 `--version` 输出为准（例如 gcc 包版本是 4:11.2.0，实际编译器是 11.4.0）。

| 包名 | 包版本 | 用途 |
| --- | --- | --- |
| gcc | 4:11.2.0-1ubuntu1 | 编译样本（实际 `gcc --version` 为 11.4.0） |
| gcc-multilib | 4:11.2.0-1ubuntu1 | 编译 32 位样本（`-m32`） |
| gdb | 12.1-0ubuntu1~22.04.2 | 调试、寄存器与 `/proc/<pid>/maps` 观察 |
| binutils | 2.38-4ubuntu2.12 | `objdump` / `readelf` / `ld` |
| file | 1:5.41-3ubuntu0.1 | 识别 ELF |
| git | 1:2.34.1-1ubuntu1.18 | 提交（Windows 侧 `.git` 不可写，用 WSL 里的 git） |
| make | 4.3-4.1build1 | 可选 |
| python3 | 3.10.6-1~22.04.1 | 运行 exploit（实际 `python3 --version` 为 3.10.12） |
| python3-pip + pwntools | pwntools 4.15.1，装在 `~/.local` | `pwn`、`checksec`、`cyclic` |
| libc6:i386 | 2.35-0ubuntu3.18 | 32 位 ELF 需要的 `/lib/ld-linux.so.2` |
| libc6-dev-i386 | 2.35-0ubuntu3.18 | 32 位头文件与库 |

使用 pwntools 前先加 PATH：

```sh
export PATH="$HOME/.local/bin:$PATH"
```

`checksec`、`cyclic` 等命令是 `~/.local/bin` 下的脚本，不加 PATH 会找不到；`import pwn` 本身不受 PATH 影响。

## 实测行为

- **32 位样本可直接运行**：`libc6:i386` 提供 `/lib/ld-linux.so.2`，`./ret2text`、`upstream/ret2shellcode` 都能直接执行。
- **ASLR 默认开启**：`/proc/sys/kernel/randomize_va_space` 为 `2`。32 位进程的栈地址随机范围约 7 MB（采样 12 次，`[stack]` 起始在 `0xff7fa000`～`0xfff0e000` 之间）。ret2text 与 ret2shellcode 都没有修改这个设置。
- **NX 按 ELF 段权限生效**：`GNU_STACK` 为 `RWE` 的样本，运行时 `[stack]` 是 `rwxp`，但 `.bss`/数据段仍是 `rw-p`；向 `.bss` 跳转会 `SIGSEGV`。这就是经典 ret2shellcode（跳到 `buf2`）在本机失败、改用 `mprotect` 版样本的原因。
- **WSL 2 的所有发行版共享同一个内核**：再装 Ubuntu 18.04/16.04 的 WSL2 发行版，内核仍是 5.15，NX 行为不变；要复现老内核现象需要虚拟机里的旧内核。
- **Windows 侧文件操作限制**：`.git` 在 Windows 侧不可写，提交和推送用 WSL 里的 git；`screenshots/` 目录的删除、重命名在 Windows 侧也可能被拒绝，需要改用 WSL。

## 本机编译选项（ret2shellcode 自建样本）

```sh
gcc -m64 -g -fno-stack-protector -no-pie -z noexecstack \
    -o ret2shellcode ret2shellcode.c
```

## 复核命令

```sh
cat /etc/os-release
uname -srmo
getconf GNU_LIBC_VERSION
dpkg --print-architecture
gcc --version | head -1
gdb --version | head -1
python3 --version
python3 -c "import pwnlib; print(pwnlib.__version__)"
cat /proc/sys/kernel/randomize_va_space
dpkg-query -W -f='${Package} ${Version}\n' \
    git gcc gcc-multilib gdb python3 binutils file make libc6 libc6:i386 libc6-dev-i386
```
