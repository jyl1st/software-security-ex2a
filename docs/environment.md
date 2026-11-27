# 实验 2A 环境记录

采集日期为 2026 年 11 月 27 日（北京时间）。本次使用的 WSL 发行版注册名为 `Ubuntu-22.04`。在 PowerShell 中可用 `wsl -d Ubuntu-22.04` 进入同一发行版。

| 项目 | 实测值 |
| --- | --- |
| Windows 版本及架构 | 26H2，build 26300.10075，x64 |
| PowerShell | 7.6.9 |
| Windows Git | 2.51.0.windows.2 |
| Linux 发行版 | Ubuntu 22.04.5 LTS（Jammy Jellyfish） |
| WSL 与内核 | WSL 2，5.15.167.4-microsoft-standard-WSL2 |
| Linux 架构 | x86_64，Debian 包架构为 amd64 |
| C 运行库 | glibc 2.35 |

## Ubuntu 软件包

下表记录 dpkg 的软件包版本。GCC 和 Python 的默认包有各自的版本号，具体可执行文件的补丁版本应以实际调用时的输出为准。

| 包名 | 安装状态或包版本 |
| --- | --- |
| git | 1:2.34.1-1ubuntu1.18 |
| gcc | 4:11.2.0-1ubuntu1 |
| make | 4.3-4.1build1 |
| python3 | 3.10.6-1~22.04.1 |
| binutils | 2.38-4ubuntu2.12 |
| file | 1:5.41-3ubuntu0.1 |
| gdb | dpkg 显示未安装 |

可在实验所用的 Ubuntu 终端复查以下输出。

```sh
cat /etc/os-release
uname -srmo
getconf GNU_LIBC_VERSION
dpkg --print-architecture
dpkg-query -l git gcc make gdb python3 binutils file
```
