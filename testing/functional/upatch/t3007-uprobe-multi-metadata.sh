#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3007 -- uprobe, uretprobe, uprobe.multi and uretprobe.multi SEC
# metadata, sleepable forms included, resolves a function, a function and
# offset, a raw file offset or a standard libbpf glob to ELF file offsets
# and records the target's GNU build ID, read from the file --uprobe-file
# or --sysroot gives for the path where one does, or from the debug file
# of a stripped binary; --replace-lib ships a library with its DT_SONAME.

cd "$(dirname "$0")/../.."
. ./test-lib.sh

SHB=../tools/shirudo-build/shirudo-build
CHECK=helper/test-upatch-prog-metadata

command -v cc >/dev/null 2>&1 || test_skip_all "no C compiler"
command -v clang >/dev/null 2>&1 || test_skip_all "no clang"
command -v openssl >/dev/null 2>&1 || test_skip_all "no openssl"
[ -x "$SHB" ] || test_skip_all "shirudo-build not built (make shirudo-build)"
[ -x "$CHECK" ] || test_skip_all "metadata helper not built"
[ -e ../vendor/linux/vmlinux.h ] || test_skip_all "no vendor/linux/vmlinux.h (build the tree)"
[ -e ../vendor/libbpf/bpf/bpf_helpers.h ] || test_skip_all "no vendored bpf headers"

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

cat > "$WORK/target.c" <<'EOF'
__attribute__((noinline, used)) int fooFunc(int value) { return value + 1; }
__attribute__((noinline, used)) int barFunc(int value) { return value + 2; }
__attribute__((noinline, used)) int notTarget(int value) { return value + 3; }
int main(void) { return fooFunc(1) + barFunc(2) + notTarget(3); }
EOF

cc -O0 -g -Wl,--build-id=sha1 -o "$WORK/target" "$WORK/target.c" ||
	test_skip_all "could not build GNU-build-ID target ELF"

# shirudo signs with ML-DSA-87 only (needs OpenSSL >= 3.5 to mint it).
openssl req -x509 -newkey ML-DSA-87 -nodes -keyout "$WORK/k.pem" \
	-outform DER -out "$WORK/c.der" -days 1 -subj "/CN=t3006" \
	>/dev/null 2>&1 || test_skip_all "openssl ML-DSA keygen failed (needs OpenSSL >= 3.5)"

case "$SHB" in
/*) B="$SHB" ;;
*)  B="$(pwd)/$SHB" ;;
esac

write_probe() {
	pattern=$1
	sec=${2:-uprobe.multi/$WORK/target:$pattern}
	cat > "$WORK/probe.bpf.c" <<EOF
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("$sec")
int probe(struct pt_regs *ctx)
{
	return 0;
}
EOF
}

test_expect_success 'one * glob assigns the program to fooFunc and barFunc' '
	write_probe "*Func" &&
	( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/uprobe.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name uprobe-multi-test --key "$WORK/k.pem" \
		--cert "$WORK/c.der" ) >/dev/null 2>&1 &&
	"$CHECK" "$WORK/uprobe.upatch" uprobe-multi \
		"$WORK/target" "*Func" 2
'

test_expect_success 'a zero-match function glob is rejected at build time' '
	write_probe "doesNotExist*" &&
	! ( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/no-match.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name uprobe-no-match --key "$WORK/k.pem" \
		--cert "$WORK/c.der" ) >"$WORK/no-match.log" 2>&1 &&
	grep -q "matched no functions" "$WORK/no-match.log"
'

test_expect_success 'comma alternation is rejected with an actionable error' '
	write_probe "fooFunc,barFunc" &&
	! ( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/alternation.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name uprobe-alternation --key "$WORK/k.pem" \
		--cert "$WORK/c.der" ) >"$WORK/alternation.log" 2>&1 &&
	grep -q "alternation are unsupported" "$WORK/alternation.log"
'

test_expect_success 'a uretprobe.multi glob records the return kind' '
	write_probe "*Func" "uretprobe.multi/$WORK/target:*Func" &&
	( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/uretprobe.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name uretprobe-multi-test --key "$WORK/k.pem" \
		--cert "$WORK/c.der" ) >/dev/null 2>&1 &&
	"$CHECK" "$WORK/uretprobe.upatch" uretprobe-multi \
		"$WORK/target" "*Func" 2
'

refused() {
	write_probe "" "$1" &&
	! ( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/refused.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name uprobe-refused --key "$WORK/k.pem" \
		--cert "$WORK/c.der" ) >"$WORK/refused.log" 2>&1 &&
	grep -q "unsupported uprobe section" "$WORK/refused.log"
}

test_expect_success 'a uprobe without a binary is refused' '
	refused "uprobe"
'

# build_probe <name> <section>: build the probe into $WORK/<name>.upatch.
build_probe() {
	write_probe "" "$2" &&
	( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/$1.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name "$1" --key "$WORK/k.pem" \
		--cert "$WORK/c.der" ) >"$WORK/$1.log" 2>&1
}

# check_probe <name> <mode> <target> <entry offset> <file offset>
check_probe() {
	"$CHECK" "$WORK/$1.upatch" "$2" "$WORK/target" "$3" "$4" >"$WORK/$1.out" &&
	[ "$(head -n 1 "$WORK/$1.out")" = "$5" ]
}

test_expect_success 'a uprobe on a function records its one file offset' '
	build_probe uprobe-func "uprobe/$WORK/target:fooFunc" &&
	"$CHECK" "$WORK/uprobe-func.upatch" uprobe "$WORK/target" fooFunc 0 \
		>"$WORK/uprobe-func.out" &&
	base=$(head -n 1 "$WORK/uprobe-func.out") &&
	[ "$base" -gt 0 ] &&
	echo "$base" >"$WORK/base"
'

base=$(cat "$WORK/base" 2>/dev/null || echo 0)

test_expect_success 'a uprobe at function+offset adds the offset' '
	build_probe uprobe-off "uprobe/$WORK/target:fooFunc+4" &&
	check_probe uprobe-off uprobe fooFunc 4 $((base + 4))
'

test_expect_success 'a uprobe at a raw file offset records it as given' '
	raw=$(printf "0x%x" "$base") &&
	build_probe uprobe-raw "uprobe/$WORK/target:$raw" &&
	check_probe uprobe-raw uprobe "$raw" 0 "$base"
'

test_expect_success 'a uretprobe on a function records the return kind' '
	build_probe uretprobe-func "uretprobe/$WORK/target:fooFunc" &&
	check_probe uretprobe-func uretprobe fooFunc 0 "$base"
'

test_expect_success 'the sleepable uprobe.s and uretprobe.s take the same kinds' '
	build_probe uprobe-s "uprobe.s/$WORK/target:fooFunc" &&
	check_probe uprobe-s uprobe fooFunc 0 "$base" &&
	build_probe uretprobe-s "uretprobe.s/$WORK/target:fooFunc" &&
	check_probe uretprobe-s uretprobe fooFunc 0 "$base"
'

test_expect_success 'a uretprobe offset is refused' '
	! build_probe uretprobe-off "uretprobe/$WORK/target:fooFunc+4" &&
	grep -q "uretprobe offsets are unsupported" "$WORK/uretprobe-off.log"
'

test_expect_success 'a uprobe on a missing function is refused' '
	! build_probe uprobe-missing "uprobe/$WORK/target:noSuchFunc" &&
	grep -q "not found in" "$WORK/uprobe-missing.log"
'

test_expect_success 'a uprobe offset past the end of the file is refused' '
	! build_probe uprobe-past "uprobe/$WORK/target:0x10000000" &&
	grep -q "lies outside" "$WORK/uprobe-past.log"
'

test_expect_success 'a uprobe on a relative path is refused' '
	! build_probe uprobe-relative "uprobe/target:fooFunc" &&
	grep -q "invalid uprobe section" "$WORK/uprobe-relative.log"
'

test_expect_success 'a sleepable uprobe.multi.s glob records the entry kind' '
	write_probe "*Func" "uprobe.multi.s/$WORK/target:*Func" &&
	( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/uprobe-s.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name uprobe-multi-s-test --key "$WORK/k.pem" \
		--cert "$WORK/c.der" ) >/dev/null 2>&1 &&
	"$CHECK" "$WORK/uprobe-s.upatch" uprobe-multi \
		"$WORK/target" "*Func" 2
'

test_expect_success 'a sleepable uretprobe.multi.s glob records the return kind' '
	write_probe "*Func" "uretprobe.multi.s/$WORK/target:*Func" &&
	( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/uretprobe-s.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name uretprobe-multi-s-test --key "$WORK/k.pem" \
		--cert "$WORK/c.der" ) >/dev/null 2>&1 &&
	"$CHECK" "$WORK/uretprobe-s.upatch" uretprobe-multi \
		"$WORK/target" "*Func" 2
'

test_expect_success 'a sleepable uprobe.session.s is refused' '
	refused "uprobe.session.s/$WORK/target:*Func"
'

# The target as another build, with a build ID of its own, at a path the
# build host does not have.
OTHER_ID=5c1d00aa5c1d00aa5c1d00aa5c1d00aa
REMOTE=/opt/shirudo-t3007/target
cc -O0 -g -Wl,--build-id=0x$OTHER_ID -o "$WORK/other" "$WORK/target.c" ||
	test_skip_all "could not build a target with a given build ID"
mkdir -p "$WORK/root/opt/shirudo-t3007" "$WORK/root/lib"
cp "$WORK/other" "$WORK/root/lib/shirudo-t3007-other"
# Absolute, so it resolves only inside the sysroot.
ln -s /lib/shirudo-t3007-other "$WORK/root$REMOTE"

# build_with <name> <section> <option>...: build the probe with options.
build_with() {
	name=$1
	write_probe "" "$2" &&
	shift 2 &&
	( cd .. && "$B" "$WORK/probe.bpf.c" \
		-o "$WORK/$name.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name "$name" --key "$WORK/k.pem" \
		--cert "$WORK/c.der" "$@" ) >"$WORK/$name.log" 2>&1
}

# signs_other <name>: the upatch holds the other build's ID.
signs_other() {
	od -An -tx1 -v "$WORK/$1.upatch" | tr -d ' \n' | grep -q "$OTHER_ID"
}

test_expect_success '--uprobe-file reads its file for the path a uprobe names' '
	build_with mapped "uprobe/$REMOTE:fooFunc" \
		--uprobe-file "$REMOTE=$WORK/other" &&
	"$CHECK" "$WORK/mapped.upatch" uprobe "$REMOTE" fooFunc 0 >/dev/null &&
	signs_other mapped &&
	grep -q "reading $WORK/other" "$WORK/mapped.log"
'

test_expect_success '--sysroot resolves the path and its links inside the root' '
	build_with sysroot "uprobe/$REMOTE:fooFunc" --sysroot "$WORK/root" &&
	"$CHECK" "$WORK/sysroot.upatch" uprobe "$REMOTE" fooFunc 0 >/dev/null &&
	signs_other sysroot
'

test_expect_success '--sysroot serves a uprobe.multi glob' '
	build_with sysroot-multi "uprobe.multi/$REMOTE:*Func" \
		--sysroot "$WORK/root" &&
	"$CHECK" "$WORK/sysroot-multi.upatch" uprobe-multi "$REMOTE" "*Func" 2 &&
	signs_other sysroot-multi
'

test_expect_success '--uprobe-file takes precedence over --sysroot' '
	mkdir -p "$WORK/root2/opt/shirudo-t3007" &&
	cp "$WORK/target" "$WORK/root2$REMOTE" &&
	build_with both "uprobe/$REMOTE:fooFunc" --sysroot "$WORK/root2" \
		--uprobe-file "$REMOTE=$WORK/other" &&
	signs_other both
'

# The other build stripped, and its debug file where a distribution's
# debug package installs it, as for ld.so.
DEBUG=/usr/lib/debug/.build-id/5c/1d00aa5c1d00aa5c1d00aa5c1d00aa.debug
objcopy --only-keep-debug "$WORK/other" "$WORK/other.debug" &&
objcopy --strip-all "$WORK/other" "$WORK/other.stripped" ||
	test_skip_all "objcopy cannot split the debug file"
mkdir -p "$WORK/droot/opt/shirudo-t3007" "$WORK/droot${DEBUG%/*}"
cp "$WORK/other.stripped" "$WORK/droot$REMOTE"
cp "$WORK/other.debug" "$WORK/droot$DEBUG"

test_expect_success 'a stripped binary without its debug file has no function' '
	! build_with stripped "uprobe/$REMOTE:fooFunc" \
		--uprobe-file "$REMOTE=$WORK/other.stripped" &&
	grep -q "not found in $WORK/other.stripped" "$WORK/stripped.log"
'

test_expect_success 'the debug file of a stripped binary gives its offsets' '
	build_with debug "uprobe/$REMOTE:fooFunc" --sysroot "$WORK/droot" &&
	"$CHECK" "$WORK/debug.upatch" uprobe "$REMOTE" fooFunc 0 \
		>"$WORK/debug.off" &&
	"$CHECK" "$WORK/mapped.upatch" uprobe "$REMOTE" fooFunc 0 \
		>"$WORK/mapped.off" &&
	cmp -s "$WORK/debug.off" "$WORK/mapped.off" &&
	signs_other debug &&
	grep -q "symbols from $WORK/droot$DEBUG" "$WORK/debug.log"
'

test_expect_success '--sysroot serves the debug file of a uprobe.multi glob' '
	build_with debug-multi "uprobe.multi/$REMOTE:*Func" \
		--sysroot "$WORK/droot" &&
	"$CHECK" "$WORK/debug-multi.upatch" uprobe-multi "$REMOTE" "*Func" 2 &&
	signs_other debug-multi
'

test_expect_success 'a debug file of another build is refused' '
	mkdir -p "$WORK/sroot/opt/shirudo-t3007" "$WORK/sroot${DEBUG%/*}" &&
	cp "$WORK/other.stripped" "$WORK/sroot$REMOTE" &&
	objcopy --only-keep-debug "$WORK/target" "$WORK/sroot$DEBUG" &&
	! build_with debug-stale "uprobe/$REMOTE:fooFunc" --sysroot "$WORK/sroot" &&
	grep -q "is of another build" "$WORK/debug-stale.log"
'

test_expect_success 'a debug file given for the binary is refused' '
	! build_with debug-as-binary "uprobe/$REMOTE:fooFunc" \
		--uprobe-file "$REMOTE=$WORK/other.debug" &&
	grep -q "is a separate debug file" "$WORK/debug-as-binary.log"
'

# A probe that reads the rodata --replace-lib sets, declared as
# upatches/lib-replace declares it.
write_replace_lib() {
	cat > "$WORK/replace-lib.bpf.c" <<EOF
// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>

char _license[] SEC("license") = "Dual BSD/GPL";

const volatile char replace_lib_path[128];
const volatile char replace_lib_soname[64];

SEC("uprobe.multi.s/$WORK/target:fooFunc")
int replace_lib(struct pt_regs *ctx)
{
	return replace_lib_path[0] + replace_lib_soname[0];
}
EOF
}

# replace_lib_with <name> <option>...: build the probe with options.
replace_lib_with() {
	name=$1
	shift
	write_replace_lib &&
	( cd .. && "$B" "$WORK/replace-lib.bpf.c" \
		-o "$WORK/$name.upatch" --vmlinux vendor/linux/vmlinux.h \
		--name "$name" --key "$WORK/k.pem" \
		--cert "$WORK/c.der" "$@" ) >"$WORK/$name.log" 2>&1
}

printf 'int t3007_value(void) { return 1; }\n' >"$WORK/lib.c"
cc -O2 -fPIC -shared -Wl,-soname,libt3007.so.1 -o "$WORK/libt3007.so.1" \
	"$WORK/lib.c" &&
cc -O2 -fPIC -shared -o "$WORK/nosoname.so" "$WORK/lib.c" &&
cc -O2 -fPIC -shared -Wl,-soname,"$(printf "lib%060d.so" 0)" \
	-o "$WORK/longsoname.so" "$WORK/lib.c" ||
	test_skip_all "could not build a shared library"

# info_field <file.upatch> <key>: a key of its upatch info --json.
info_field() {
	../shirudo upatch info "$1" --json |
		python3 -c "import json, sys; print(json.load(sys.stdin)[\"$2\"])"
}

test_expect_success '--replace-lib ships the library byte for byte' '
	replace_lib_with relib --replace-lib "$WORK/libt3007.so.1" &&
	grep -aq "/run/shirudo-so/relib.so" "$WORK/relib.upatch" &&
	grep -aq "libt3007.so.1" "$WORK/relib.upatch" &&
	test "$(info_field "$WORK/relib.upatch" library_len)" = \
		"$(wc -c <"$WORK/libt3007.so.1")"
'

test_expect_success '--replace-lib requires no build of a libc' '
	test "$(info_field "$WORK/relib.upatch" required_build)" = None
'

test_expect_success '--replace-lib refuses a upatch name its program cannot hold' '
	long=$(printf "%0109d" 0) &&
	! replace_lib_with "$long" --replace-lib "$WORK/libt3007.so.1" &&
	grep -q "does not fit the 128 bytes" "$WORK/$long.log" &&
	test ! -e "$WORK/$long.upatch"
'

test_expect_success '--replace-lib refuses a library without DT_SONAME' '
	! replace_lib_with nosoname --replace-lib "$WORK/nosoname.so" &&
	grep -q "has no DT_SONAME" "$WORK/nosoname.log" &&
	test ! -e "$WORK/nosoname.upatch"
'

test_expect_success '--replace-lib refuses a DT_SONAME its program cannot hold' '
	! replace_lib_with longsoname --replace-lib "$WORK/longsoname.so" &&
	grep -q "does not fit the 64 bytes the program holds it in" "$WORK/longsoname.log" &&
	test ! -e "$WORK/longsoname.upatch"
'

test_expect_success '--replace-func takes three parts' '
	replace_lib_with parts --replace-func "$WORK/libt3007.so.1:t3007_value"
	test $? -eq 2 &&
	grep -q "takes <library.so>:<function>:<libc.so.6>" "$WORK/parts.log"
'

# replace_func_with <name> "<function>..." <option>...: build a probe with a
# program and a REPLACE_FUNC() for each function, on fooFunc and barFunc
# of the target in turn.
replace_func_with() {
	name=$1
	declared=$2
	shift 2
	{
		printf '%s\n' '// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause' \
			'#include "func_replace.h"' \
			'char _license[] SEC("license") = "Dual BSD/GPL";'
		probed=fooFunc
		for func in $declared; do
			printf 'REPLACE_FUNC(%s);\nSEC("uprobe.multi.s/%s:%s")\n' \
				"$func" "$WORK/target" "$probed"
			printf 'int replace_%s(struct pt_regs *ctx)\n{\n' "$func"
			printf '\treturn func_replace(ctx, %s);\n}\n' "$func"
			probed=barFunc
		done
	} >"$WORK/replace-func.bpf.c" &&
	( cd .. && "$B" "$WORK/replace-func.bpf.c" \
		-o "$WORK/$name.upatch" --vmlinux vendor/linux/vmlinux.h \
		--extra-cflags "-Ivendor/libbpf -Iupatches/func-replace" \
		--name "$name" --key "$WORK/k.pem" \
		--cert "$WORK/c.der" "$@" ) >"$WORK/$name.log" 2>&1
}

# A libc for the builder to read: a library with a build ID and a dlopen.
printf 'int t3007_one(void) { return 1; }\nint t3007_two(void) { return 2; }\n' \
	>"$WORK/funcs.c"
printf 'void *dlopen(const char *path, int flags) { return 0; }\n' >"$WORK/libc.c"
cc -O2 -fPIC -shared -o "$WORK/funcs.so" "$WORK/funcs.c" &&
cc -O2 -fPIC -shared -Wl,--build-id=sha1 -o "$WORK/libc.so.6" "$WORK/libc.c" &&
cp "$WORK/libc.so.6" "$WORK/libc-other.so.6" ||
	test_skip_all "could not build a shared library"
ONE="$WORK/funcs.so:t3007_one:$WORK/libc.so.6"
TWO="$WORK/funcs.so:t3007_two:$WORK/libc.so.6"

test_expect_success '--replace-func given twice ships one library for two functions' '
	replace_func_with refunc "t3007_one t3007_two" \
		--replace-func "$ONE" --replace-func "$TWO" &&
	test "$(info_field "$WORK/refunc.upatch" library_len)" = \
		"$(wc -c <"$WORK/funcs.so")" &&
	test "$(info_field "$WORK/refunc.upatch" required_build)" = "$WORK/libc.so.6"
'

test_expect_success '--replace-func with another library or libc is a usage error' '
	replace_func_with otherlib "t3007_one t3007_two" --replace-func "$ONE" \
		--replace-func "$WORK/libt3007.so.1:t3007_two:$WORK/libc.so.6"
	test $? -eq 2 &&
	grep -q "takes the same <library.so> and <libc.so.6> each time" "$WORK/otherlib.log" &&
	replace_func_with otherlibc "t3007_one t3007_two" --replace-func "$ONE" \
		--replace-func "$WORK/funcs.so:t3007_two:$WORK/libc-other.so.6"
	test $? -eq 2 &&
	grep -q "takes the same <library.so> and <libc.so.6> each time" "$WORK/otherlibc.log"
'

test_expect_success '--replace-func with a function given before is a usage error' '
	replace_func_with again "t3007_one t3007_two" \
		--replace-func "$ONE" --replace-func "$ONE"
	test $? -eq 2 &&
	grep -q "takes a <function> once" "$WORK/again.log"
'

test_expect_success '--replace-func refuses a function the program does not declare' '
	! replace_func_with undeclared "t3007_one" \
		--replace-func "$ONE" --replace-func "$TWO" &&
	grep -q "declares no REPLACE_FUNC(t3007_two)" "$WORK/undeclared.log" &&
	test ! -e "$WORK/undeclared.upatch"
'

test_expect_success '--replace-func refuses a declared function no option names' '
	! replace_func_with unnamed "t3007_one t3007_two" --replace-func "$ONE" &&
	grep -q "no --replace-func names t3007_two" "$WORK/unnamed.log" &&
	test ! -e "$WORK/unnamed.upatch"
'

test_expect_success '--replace-lib with --replace-func is a usage error' '
	replace_lib_with both --replace-lib "$WORK/libt3007.so.1" \
		--replace-func "$WORK/libt3007.so.1:t3007_value:$WORK/libt3007.so.1"
	test $? -eq 2 &&
	grep -q "do not go together" "$WORK/both.log"
'

test_expect_success '--replace-lib with --unload or a .jar is a usage error' '
	( cd .. && "$B" --unload relib --replace-lib "$WORK/libt3007.so.1" \
		-o "$WORK/un.upatch" ) >"$WORK/un.log" 2>&1
	test $? -eq 2 &&
	grep -q "go with a .bpf.c or .bpf.o input" "$WORK/un.log" &&
	( cd .. && "$B" "$WORK/agent.jar" --replace-lib "$WORK/libt3007.so.1" \
		-o "$WORK/jar.upatch" ) >"$WORK/jar.log" 2>&1
	test $? -eq 2 &&
	grep -q "go with a .bpf.c or .bpf.o input" "$WORK/jar.log"
'

test_expect_success '--replace-func with --unload or a .jar is a usage error' '
	func="$WORK/libt3007.so.1:t3007_value:$WORK/libt3007.so.1" &&
	( cd .. && "$B" --unload refunc --replace-func "$func" \
		-o "$WORK/funcun.upatch" ) >"$WORK/funcun.log" 2>&1
	test $? -eq 2 &&
	grep -q "go with a .bpf.c or .bpf.o input" "$WORK/funcun.log" &&
	( cd .. && "$B" "$WORK/agent.jar" --replace-func "$func" \
		-o "$WORK/funcjar.upatch" ) >"$WORK/funcjar.log" 2>&1
	test $? -eq 2 &&
	grep -q "go with a .bpf.c or .bpf.o input" "$WORK/funcjar.log"
'

test_expect_success '--bpf with --replace-lib or --replace-func is a usage error' '
	replace_lib_with bpflib --bpf --replace-lib "$WORK/libt3007.so.1"
	test $? -eq 2 &&
	grep -q "bpf takes a BPF input without" "$WORK/bpflib.log" &&
	test ! -e "$WORK/bpflib.upatch" &&
	replace_func_with bpffunc t3007_value --bpf \
		--replace-func "$WORK/libt3007.so.1:t3007_value:$WORK/libt3007.so.1"
	test $? -eq 2 &&
	grep -q "bpf takes a BPF input without" "$WORK/bpffunc.log" &&
	test ! -e "$WORK/bpffunc.upatch"
'

test_expect_success 'a path missing from the sysroot is refused' '
	! build_with sysroot-missing "uprobe/$WORK/target:fooFunc" \
		--sysroot "$WORK/root" &&
	grep -q "cannot open $WORK/root$WORK/target" "$WORK/sysroot-missing.log" &&
	test ! -e "$WORK/sysroot-missing.upatch"
'

test_expect_success 'a --uprobe-file no section reads is refused' '
	! build_with unused "uprobe/$REMOTE:fooFunc" \
		--uprobe-file "$REMOTE=$WORK/other" \
		--uprobe-file "/opt/shirudo-t3007/none=$WORK/other" &&
	grep -q "names no binary a uprobe section probes" "$WORK/unused.log" &&
	test ! -e "$WORK/unused.upatch"
'

# usage_error <name> <option>...: the build exits with status 2.
usage_error() {
	name=$1
	shift
	status=0
	build_with "$name" "uprobe/$REMOTE:fooFunc" "$@" || status=$?
	[ "$status" -eq 2 ]
}

test_expect_success 'a --uprobe-file without an absolute path or a file, or given twice for a path, is a usage error' '
	usage_error relative --uprobe-file "target=$WORK/other" &&
	usage_error no-file --uprobe-file "$REMOTE" &&
	usage_error twice --uprobe-file "$REMOTE=$WORK/other" \
		--uprobe-file "$REMOTE=$WORK/target"
'

test_expect_success 'bpm build reads the sysroot for each upatch' '
	mkdir -p "$WORK/pkg" &&
	ln -s "$(cd .. && pwd)/vendor" "$WORK/pkg/vendor" &&
	ln -s "$(cd .. && pwd)/bpf" "$WORK/pkg/bpf" &&
	write_probe "" "uprobe/$REMOTE:fooFunc" &&
	cp "$WORK/probe.bpf.c" "$WORK/pkg/probe.bpf.c" &&
	cat >"$WORK/pkg/Beefile" <<-TOML &&
	[package]
	name = "uprobe-source"
	description = "t3007"
	license = "BSD-2-Clause"

	[[upatches]]
	source = "probe.bpf.c"
	TOML
	mkdir -p "$WORK/keys" &&
	cp "$WORK/k.pem" "$WORK/keys/signing_key.pem" &&
	chmod 0600 "$WORK/keys/signing_key.pem" &&
	cp "$WORK/c.der" "$WORK/keys/cert.der" &&
	( cd "$WORK" && "$B" bpm build pkg --version 1.0.0 \
		--keys-dir "$WORK/keys" --sysroot root ) >"$WORK/bpm.log" 2>&1 &&
	tar -xOf "$WORK/uprobe-source-1.0.0.bee" \
		uprobe-source-1.0.0/upatches/probe.upatch >"$WORK/bpm.upatch" &&
	signs_other bpm
'

test_expect_success 'bpm build refuses a --uprobe-file no upatch reads' '
	! ( cd "$WORK" && "$B" bpm build pkg --version 1.0.1 \
		--keys-dir "$WORK/keys" --sysroot root \
		--uprobe-file "/opt/shirudo-t3007/none=$WORK/other" ) \
		>"$WORK/bpm-unused.log" 2>&1 &&
	grep -q "names no binary a uprobe section probes" "$WORK/bpm-unused.log" &&
	test ! -e "$WORK/uprobe-source-1.0.1.bee"
'

test_done
