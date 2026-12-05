#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# tools/shirudo-build/gen-stub.sh -- assemble the x86-64 replacement
# trampoline and write its bytes and patch offsets as a C header that
# shirudo-build bakes into a --replace-func upatch's read-only data.
#
#   gen-stub.sh <stub.S> <out.h>
#
# CLANG, OBJCOPY and READELF name the tools; they default to the clang
# shirudo-build runs and the llvm-* beside it, then the host's binutils.

set -eu

[ "$#" -eq 2 ] || { echo "usage: $0 <stub.S> <out.h>" >&2; exit 2; }
src=$1
out=$2

clang=${CLANG:-/usr/bin/clang}
clangdir=$(dirname "$clang")
objcopy=${OBJCOPY:-$(command -v "$clangdir/llvm-objcopy" || command -v llvm-objcopy || echo objcopy)}
readelf=${READELF:-$(command -v "$clangdir/llvm-readelf" || command -v llvm-readelf || echo readelf)}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"$clang" --target=x86_64-linux-gnu -c "$src" -o "$work/stub.o"
"$objcopy" -O binary --only-section=.text "$work/stub.o" "$work/stub.bin"

# The value of a global symbol, a file offset into the single .text section.
sym_off() {
	off=$("$readelf" -sW "$work/stub.o" |
		awk -v n="$1" '$8 == n { print $2; exit }')
	[ -n "$off" ] || { echo "$0: no symbol $1 in $src" >&2; exit 1; }
	printf '%d\n' "$((0x$off))"
}

begin=$(sym_off shirudo_replace_stub_begin)
end=$(sym_off shirudo_replace_stub_end)
movabs=$(sym_off shirudo_replace_stub_movabs)
[ "$begin" -eq 0 ] || { echo "$0: the stub does not start at .text" >&2; exit 1; }

len=$((end - begin))
dataptr_off=$((movabs + 2))

# The bytes as a space-separated list of decimal values.
bytes=$(od -An -v -tu1 "$work/stub.bin" | tr -s ' \n' ' ')
set -- $bytes
[ "$#" -eq "$len" ] || { echo "$0: text is $# bytes, symbols say $len" >&2; exit 1; }

byte_at() {
	i=0
	for b in $bytes; do
		[ "$i" -eq "$1" ] && { printf '%d\n' "$b"; return; }
		i=$((i + 1))
	done
}
[ "$(byte_at "$movabs")" -eq 73 ] && [ "$(byte_at "$((movabs + 1))")" -eq 187 ] ||
	{ echo "$0: no movabs \$imm64,%r11 at the data-page symbol" >&2; exit 1; }

tmp=$work/out.h
{
	echo '/* SPDX-License-Identifier: BSD-2-Clause */'
	echo '/* Copyright (c) 2026 Authors of shirudo */'
	echo '/*'
	echo " * Generated from $src by gen-stub.sh. Do not edit."
	echo ' */'
	echo
	echo '#ifndef SHIRUDO_BUILD_STUB_BYTES_H'
	echo '#define SHIRUDO_BUILD_STUB_BYTES_H'
	echo
	echo 'static const unsigned char shirudo_replace_stub[] = {'
	col=0
	for b in $bytes; do
		if [ "$col" -eq 0 ]; then
			printf '\t'
		else
			printf ' '
		fi
		printf '0x%02x,' "$b"
		col=$((col + 1))
		[ "$col" -lt 12 ] || { printf '\n'; col=0; }
	done
	[ "$col" -eq 0 ] || printf '\n'
	printf '};\n\n'
	echo "#define SHIRUDO_REPLACE_STUB_LEN $len"
	echo "#define SHIRUDO_REPLACE_STUB_DATAPTR_OFF $dataptr_off"
	echo
	echo '#endif /* SHIRUDO_BUILD_STUB_BYTES_H */'
} >"$tmp"

mv "$tmp" "$out"
