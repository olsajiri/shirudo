#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3132 -- a uprobe upatch replaces fooFunc of a program that was already
# running before the load with the function of the library it ships, in
# one hit, on the main thread and on several at once, and the same process
# runs its own fooFunc again once the upatch is unloaded. A process that
# cannot load the library keeps its own fooFunc, and a target of another
# build is refused.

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
LIBRARY="/run/shirudo-so/$NAME.so"
ORIGINAL="2 2 2 2 2 3"
REPLACED="101 101 101 101 101 102"
WORK=$(mktemp -d)
server=
cleanup() {
	[ -z "$server" ] || kill "$server" 2>/dev/null || :
	[ ! -e "$PIN" ] ||
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || :
	rm -f "$RUNTIME" || :
	rm -rf "$WORK" || :
}
trap cleanup EXIT

for fixture in "$LOAD" "$UNLOAD" "$TARGET"; do
	[ -s "$fixture" ] || test_skip_all "missing func-replace fixture: $fixture"
done

# Ask the --serve process for round <n> and wait for its line, which must
# equal <result>.
server_round() {
	printf '\n' >&3 || return 1
	for _ in $(seq 100); do
		[ "$(wc -l <"$WORK/rounds")" -lt "$1" ] || break
		sleep 0.1
	done
	[ "$(sed -n "${1}p" "$WORK/rounds")" = "$2" ]
}

cp /bin/true "$RUNTIME"
test_expect_success 'a target of another build is refused' '
	cat=$("$SHIRUDO_BIN" upatch load "$LOAD" \
		--report=- 2>"$WORK/mismatch.err" | report_field category) &&
	[ "$cat" = binary_mismatch ] &&
	grep -Eq "uprobe target $RUNTIME has build ID [0-9a-f]+, the upatch was built for [0-9a-f]+\$" \
		"$WORK/mismatch.err" &&
	[ ! -e "$PIN" ] &&
	[ ! -e "$LIBRARY" ]
'
cp "$TARGET" "$RUNTIME"

# The process holding the read end of the pipe outlives the load and the
# unload; closing fd 3 ends its input.
mkfifo "$WORK/requests"
timeout 120 "$RUNTIME" --serve <"$WORK/requests" >"$WORK/rounds" &
server=$!
exec 3>"$WORK/requests"

test_expect_success 'a running program calls its own fooFunc before the load' '
	server_round 1 "$ORIGINAL" &&
	[ "$("$RUNTIME")" = "$ORIGINAL" ]
'

test_expect_success 'the load installs the library sealed' '
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	[ -e "$PIN" ] &&
	[ -s "$LIBRARY" ] &&
	! cp /dev/null "$LIBRARY" 2>/dev/null
'

test_expect_success 'the running program reaches the replacement on every thread' '
	server_round 2 "$REPLACED" &&
	server_round 3 "$REPLACED"
'

test_expect_success 'a program started after the load reaches the replacement' '
	[ "$("$RUNTIME")" = "$REPLACED" ]
'

test_expect_success 'a program that cannot load the library keeps its fooFunc' '
	out=$(unshare --mount --propagation private sh -c "
		mount -t tmpfs none /run/shirudo-so && exec \"\$1\"" sh "$RUNTIME") &&
	[ "$out" = "$ORIGINAL" ]
'

test_expect_success 'unload restores fooFunc in the same process and removes the library' '
	kill -0 "$server" &&
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null &&
	[ ! -e "$PIN" ] &&
	[ ! -e "$LIBRARY" ] &&
	server_round 4 "$ORIGINAL"
'

exec 3>&-
status=0
wait "$server" || status=$?
server=
test_expect_success 'the running program exits cleanly once its input ends' '
	[ "$status" = 0 ] &&
	[ "$(wc -l <"$WORK/rounds")" = 4 ]
'

test_done
