#!/bin/bash
# 在 Ubuntu 16.04 虚拟机里执行：
#   bash /mnt/hgfs/labs/classroom/ret2shellcode-Ubuntu16.04/requirements.sh
# 脚本会把本目录复制到 ~/ret2shellcode-lab，安装 gdb 等依赖，并检查样本。
set -u

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK="$HOME/ret2shellcode-lab"

echo "[1/4] 复制到 $WORK"
mkdir -p "$WORK"
cp -a "$HERE"/. "$WORK"/ 2>/dev/null || true
cd "$WORK" || exit 1

if [ ! -f ret2shellcode ]; then
    echo "缺少 ret2shellcode"
    echo "请先把经典样本放到：$HERE"
    exit 1
fi
chmod +x ret2shellcode

echo "[2/4] 检查依赖"
need=0
for c in gdb python3 file readelf; do
    if ! command -v "$c" >/dev/null 2>&1; then
        echo "  缺少 $c"
        need=1
    fi
done

if [ "$need" -eq 1 ]; then
    echo "  安装 gdb/python3/binutils ..."
    if ! sudo apt-get update; then
        echo "  apt update 失败，尝试切换到 old-releases.ubuntu.com ..."
        sudo cp /etc/apt/sources.list "/etc/apt/sources.list.bak.$(date +%s)"
        sudo sed -i -E 's|https?://[a-z0-9.]*ubuntu.com/ubuntu|http://old-releases.ubuntu.com/ubuntu|g' /etc/apt/sources.list
        sudo apt-get update
    fi
    sudo apt-get install -y gdb python3 file binutils
fi

echo "[3/4] 样本信息"
uname -a
file ret2shellcode
readelf -l ret2shellcode | grep -A1 GNU_STACK

echo "[4/4] 完成"
echo "下一步：python3 exploit.py"
