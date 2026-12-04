#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3121 -- a uprobe upatch replaces fooFunc of a running program with the
# function of the library it ships, on every thread, and the program runs
# its own fooFunc again once the upatch is unloaded.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-func-replace
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
TARGET="$FIXTURES/shirudo-test-func-replace-target"
RUNTIME=/tmp/shirudo-test-func-replace-target
PIN="/run/shirudo/bpffs/upatches/$NAME/link"
LIBRARY_DIR="/run/shirudo-so/$NAME"
LIBRARY="$LIBRARY_DIR/foo-replacement.so"
cleanup() {
	[ ! -e "$PIN" ] ||
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck >/dev/null 2>&1 || :
	rm -f "$RUNTIME"
}
trap cleanup EXIT

for fixture in "$LOAD" "$UNLOAD" "$TARGET"; do
	[ -s "$fixture" ] || test_skip_all "missing func-replace fixture: $fixture"
done
cp "$TARGET" "$RUNTIME"

test_expect_success 'the program runs its own fooFunc before the load' '
	[ "$("$RUNTIME" | tr "\n" " ")" = "2 2 3 " ]
'

test_expect_success 'the load installs the library sealed' '
	"$SHIRUDO_BIN" upatch load "$LOAD" --no-precheck &&
	[ -e "$PIN" ] &&
	[ -s "$LIBRARY" ] &&
	! cp /dev/null "$LIBRARY" 2>/dev/null
'

test_expect_success 'every thread runs the replacement' '
	[ "$("$RUNTIME" | tr "\n" " ")" = "101 101 102 " ]
'

test_expect_success 'unload restores fooFunc and removes the library' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" --no-precheck >/dev/null &&
	[ ! -e "$PIN" ] &&
	[ ! -e "$LIBRARY_DIR" ] &&
	[ "$("$RUNTIME" | tr "\n" " ")" = "2 2 3 " ]
'

test_done
