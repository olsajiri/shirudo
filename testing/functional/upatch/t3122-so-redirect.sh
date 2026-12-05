#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3122 -- a uprobe upatch on the dynamic linker makes a process load the
# library it ships wherever the process asks for the library's DT_SONAME:
# as a DT_NEEDED entry, through dlopen() of the soname or of an absolute
# path, with LD_LIBRARY_PATH or LD_PRELOAD naming the original. Once the
# upatch is unloaded, processes load the original again.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-so-redirect
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
TARGET="$FIXTURES/$NAME-target"
ORIGINAL="$FIXTURES/libshirudo-test-redirect.so.1"
DIR=/tmp/$NAME
PIN="/run/shirudo/bpffs/upatches/$NAME/link"
LIBRARY_DIR="/run/shirudo-so/$NAME"
LIBRARY="$LIBRARY_DIR/so-redirect-replacement.so"
cleanup() {
	[ ! -e "$PIN" ] ||
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck >/dev/null 2>&1 || :
	rm -rf "$DIR"
}
trap cleanup EXIT

for fixture in "$LOAD" "$UNLOAD" "$TARGET" "$ORIGINAL"; do
	[ -s "$fixture" ] || test_skip_all "missing so-redirect fixture: $fixture"
done
mkdir -p "$DIR/other"
cp "$TARGET" "$ORIGINAL" "$DIR/"
cp "$ORIGINAL" "$DIR/other/"

# run [<env>...]: what the target prints, the library given by path.
run() {
	env "$@" "$DIR/$NAME-target" "$DIR/libshirudo-test-redirect.so.1"
}

test_expect_success 'the program loads the original before the load' '
	[ "$(run)" = "1 1 1 $DIR/libshirudo-test-redirect.so.1" ]
'

test_expect_success 'the load installs the library sealed' '
	"$SHIRUDO_BIN" upatch load "$LOAD" --no-precheck &&
	[ -e "$PIN" ] &&
	[ -s "$LIBRARY" ] &&
	! cp /dev/null "$LIBRARY" 2>/dev/null
'

test_expect_success 'DT_NEEDED, dlopen() by soname and by path load the library' '
	[ "$(run)" = "2 2 2 $LIBRARY" ]
'

test_expect_success 'LD_LIBRARY_PATH does not lead to the original' '
	[ "$(run LD_LIBRARY_PATH="$DIR/other")" = "2 2 2 $LIBRARY" ]
'

test_expect_success 'LD_PRELOAD of the original loads the library' '
	[ "$(run LD_PRELOAD="$DIR/other/libshirudo-test-redirect.so.1")" = \
		"2 2 2 $LIBRARY" ]
'

test_expect_success 'unload restores the original and removes the library' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck >/dev/null &&
	[ ! -e "$PIN" ] &&
	[ ! -e "$LIBRARY_DIR" ] &&
	[ "$(run)" = "1 1 1 $DIR/libshirudo-test-redirect.so.1" ]
'

test_done
