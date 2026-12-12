#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
#
# t3129 -- a uprobe upatch replaces OpenSSL_version of the runtime image's
# libcrypto with the function of the library it ships: ssh, openssl and
# python3 print the replacement's string, and libcrypto's own again once
# the upatch is unloaded.

cd "$(dirname "$0")/../.."
. ./integration-lib.sh
target_guard

FIXTURES=${SHIRUDO_TEST_FIXTURES_DIR:?target fixture directory is not set}
NAME=shirudo-test-func-replace-openssl
LOAD="$FIXTURES/$NAME.upatch"
UNLOAD="$FIXTURES/$NAME.unload.upatch"
PIN="/run/shirudo/bpffs/upatches/$NAME/link"
LIBRARY="/run/shirudo-so/$NAME.so"
REPLACED="shirudo-test replaced OpenSSL_version"
cleanup() {
	[ ! -e "$PIN" ] ||
		"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null 2>&1 || :
}
trap cleanup EXIT

for fixture in "$LOAD" "$UNLOAD"; do
	[ -s "$fixture" ] || test_skip_all "missing func-replace-openssl fixture: $fixture"
done
for tool in ssh openssl python3; do
	command -v "$tool" >/dev/null || test_skip_all "missing $tool"
done

# What each program prints of the version libcrypto reports.
ssh_version() { ssh -V 2>&1; }
openssl_version() { openssl version; }
python_version() { python3 -c 'import ssl; print(ssl.OPENSSL_VERSION)'; }

test_expect_success 'the programs print the version of libcrypto before the load' '
	for version in ssh_version openssl_version python_version; do
		out="$($version)" &&
		printf "%s\n" "$out" | grep -q "OpenSSL [0-9]" &&
		! printf "%s\n" "$out" | grep -q "$REPLACED" || {
			echo "$version: $out" >&2
			exit 1
		}
	done
'

test_expect_success 'the load installs the library sealed' '
	"$SHIRUDO_BIN" upatch load "$LOAD" &&
	[ -e "$PIN" ] &&
	[ -s "$LIBRARY" ] &&
	! cp /dev/null "$LIBRARY" 2>/dev/null
'

test_expect_success 'ssh, openssl and python3 run the replacement' '
	for version in ssh_version openssl_version python_version; do
		out="$($version)" &&
		printf "%s\n" "$out" | grep -q "$REPLACED" || {
			echo "$version: $out" >&2
			exit 1
		}
	done
'

test_expect_success 'unload restores OpenSSL_version and removes the library' '
	"$SHIRUDO_BIN" upatch unload "$UNLOAD" >/dev/null &&
	[ ! -e "$PIN" ] &&
	[ ! -e "$LIBRARY" ] &&
	for version in ssh_version openssl_version python_version; do
		out="$($version)" &&
		printf "%s\n" "$out" | grep -q "OpenSSL [0-9]" &&
		! printf "%s\n" "$out" | grep -q "$REPLACED" || {
			echo "$version: $out" >&2
			exit 1
		}
	done
'

test_done
