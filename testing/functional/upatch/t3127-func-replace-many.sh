#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3127 -- one upatch built with two --replace-func replaces fooFunc of a
# program and barFunc of the library it links with two functions of the
# one library it ships, on a thread that calls fooFunc first and on one
# that calls barFunc first, and both run their own again once the upatch
# is unloaded.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-func-replace-many
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
TARGET="$FIXTURES/$NAME-target"
LINKED="$FIXTURES/libshirudo-test-func-replace-many.so.1"
RUNTIME=/tmp/$NAME-target
RUNTIME_LINKED=/tmp/libshirudo-test-func-replace-many.so.1
PINS="/run/shirudo/bpffs/upatches/$NAME"
LIBRARY="/run/shirudo-so/$NAME.so"
cleanup() {
	[ ! -e "$PINS/link_0" ] ||
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || :
	rm -f "$RUNTIME" "$RUNTIME_LINKED"
}
trap cleanup EXIT

for fixture in "$LOAD" "$UNLOAD" "$TARGET" "$LINKED"; do
	[ -s "$fixture" ] || test_skip_all "missing func-replace-many fixture: $fixture"
done
cp "$TARGET" "$RUNTIME"
cp "$LINKED" "$RUNTIME_LINKED"

test_expect_success 'the program runs its own functions before the load' '
	[ "$("$RUNTIME" | tr "\n" " ")" = "2 3 3 2 3 4 " ]
'

test_expect_success 'the load attaches a program to each binary' '
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	[ -e "$PINS/link_0" ] &&
	[ -e "$PINS/link_1" ] &&
	[ -s "$LIBRARY" ]
'

test_expect_success 'every thread runs both replacements' '
	[ "$("$RUNTIME" | tr "\n" " ")" = "101 201 201 101 102 202 " ]
'

test_expect_success 'unload restores both functions and removes the library' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null &&
	[ ! -e "$PINS/link_0" ] &&
	[ ! -e "$LIBRARY" ] &&
	[ "$("$RUNTIME" | tr "\n" " ")" = "2 3 3 2 3 4 " ]
'

test_done
