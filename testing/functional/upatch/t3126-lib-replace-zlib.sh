#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3126 -- a uprobe upatch on the dynamic linker replaces the runtime
# image's libz.so.1 with the zlib it ships: python3 reports the shipped
# zlib's version and compresses with it, git and ssh run on it, and they
# load the distribution's again once the upatch is unloaded.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-lib-replace-zlib
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PIN="/run/shirudo/bpffs/upatches/$NAME/link_0"
LIBRARY="/run/shirudo-so/$NAME.so"
SHIPPED=1.3.1-shirudo-test
DIR=$(mktemp -d)
cleanup() {
	[ ! -e "$PIN" ] ||
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || :
	rm -rf "$DIR"
}
trap cleanup EXIT

for fixture in "$LOAD" "$UNLOAD"; do
	[ -s "$fixture" ] || test_skip_all "missing lib-replace-zlib fixture: $fixture"
done
for tool in python3 git ssh; do
	command -v "$tool" >/dev/null || test_skip_all "missing $tool"
done

# The version of the zlib python3 loaded and the file it is mapped from,
# after a round trip through its deflate and its gzip code.
zlib_of_python() {
	python3 -c '
import gzip, zlib
data = b"shirudo" * 4096
assert zlib.decompress(zlib.compress(data)) == data
assert gzip.decompress(gzip.compress(data)) == data
with open("/proc/self/maps") as maps:
    files = {line.split()[-1] for line in maps if "/" in line}
print(zlib.ZLIB_RUNTIME_VERSION,
      *sorted(f for f in files if "libz.so" in f or f.startswith("/run/shirudo-so/")))
'
}

# git writes and reads deflated objects with the zlib it loaded.
git_commit() {
	rm -rf "$DIR/repo" &&
	git init -q "$DIR/repo" &&
	echo shirudo >"$DIR/repo/file" &&
	git -C "$DIR/repo" add file &&
	git -C "$DIR/repo" -c user.name=t3126 -c user.email=t3126@example.com \
		commit -q -m t3126 &&
	git -C "$DIR/repo" fsck --strict >/dev/null &&
	[ "$(git -C "$DIR/repo" show HEAD:file)" = shirudo ]
}

test_expect_success 'python3 loads the zlib of the distribution before the load' '
	out="$(zlib_of_python)" &&
	echo "$out" >&2 &&
	case $out in
	"$SHIPPED "* | *"$LIBRARY"*) false ;;
	*/libz.so.1*) ;;
	*) false ;;
	esac
'

test_expect_success 'the load installs the library sealed' '
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	[ -e "$PIN" ] &&
	[ -s "$LIBRARY" ] &&
	! cp /dev/null "$LIBRARY" 2>/dev/null
'

test_expect_success 'python3 loads the shipped zlib and compresses with it' '
	out="$(zlib_of_python)" &&
	echo "$out" >&2 &&
	[ "$out" = "$SHIPPED $LIBRARY" ]
'

test_expect_success 'git and ssh run on the shipped zlib' '
	git_commit &&
	ssh -V 2>/dev/null
'

test_expect_success 'unload restores the zlib of the distribution and removes the library' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null &&
	[ ! -e "$PIN" ] &&
	[ ! -e "$LIBRARY" ] &&
	out="$(zlib_of_python)" &&
	echo "$out" >&2 &&
	case $out in
	"$SHIPPED "* | *"$LIBRARY"*) false ;;
	*/libz.so.1*) ;;
	*) false ;;
	esac &&
	git_commit
'

test_done
