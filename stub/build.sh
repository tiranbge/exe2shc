#!/usr/bin/env sh
set -e
cd "$(dirname "$0")"

# 优先用仓库自带的 nasm（tools/nasm-2.16.03/nasm.exe，WSL/MSYS 下也可用），缺失才回退 PATH
NASM="../tools/nasm-2.16.03/nasm.exe"
if [ ! -x "$NASM" ]; then
    NASM="../tools/nasm-2.16.03/nasm"
fi
if [ ! -x "$NASM" ]; then
    if ! command -v nasm >/dev/null 2>&1; then
        echo "[错误] 未找到 nasm。请先安装 NASM（apt install nasm / brew install nasm）"
        exit 1
    fi
    NASM="nasm"
fi

echo "[*] 用 $NASM 汇编"

echo "[*] 编译 x64 加载桩..."
"$NASM" -f bin -o loader_x64.bin loader_x64.asm

echo "[*] 编译 x86 加载桩..."
"$NASM" -f bin -o loader_x86.bin loader_x86.asm

# 自解压桩由打包器现场汇编，这里只做语法自检
echo "[*] 自检 x64 自解压桩（RUN_CONTAINER / RUN_RAW）..."
"$NASM" -f bin -I ./ -o /dev/null -DRUN_CONTAINER dec_b64_lznt1.asm
"$NASM" -f bin -I ./ -o /dev/null -DRUN_RAW dec_b64_lznt1.asm

echo "[*] 自检 x86 自解压桩..."
"$NASM" -f bin -I ./ -o /dev/null dec_b64_lznt1_x86.asm

echo "[*] 完成：loader_x64.bin / loader_x86.bin（自解压桩已自检通过）"
