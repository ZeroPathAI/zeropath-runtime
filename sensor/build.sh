#!/bin/sh
set -eu
if [ "$#" -ne 1 ] || [ -z "$1" ]; then
    echo 'Usage: build.sh OUTPUT_FILE' >&2
    exit 2
fi
case $1 in
    /*) output=$1 ;;
    *) output=$PWD/$1 ;;
esac
cd "$(dirname "$0")"
source_dir=$PWD
cc=${CC:-cc}
clang=${CLANG:-clang}
case $("$cc" -dumpmachine) in
    x86_64-*) target_arch=x86 ;;
    aarch64-*) target_arch=arm64 ;;
    *)
        echo 'Build on x86_64 or aarch64 Linux.' >&2
        exit 2
        ;;
esac
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
for program in sensor guard; do
    "$clang" -target bpf "-D__TARGET_ARCH_$target_arch" "-I/usr/include/$("$cc" -dumpmachine)" -O2 -g -Wall -Werror \
        -c "$program.bpf.c" -o "$work/$program.bpf.o"
done
"$cc" -O2 -Wall -Wextra -Werror -static -s "-DSENSOR_BPF_OBJECT=\"$work/sensor.bpf.o\"" \
    "-DGUARD_BPF_OBJECT=\"$work/guard.bpf.o\"" -I"$source_dir" \
    sensor.c -lbpf -lelf -lz -lzstd -o "$work/zeropath-sensor"
install -m 0755 "$work/zeropath-sensor" "$output"
