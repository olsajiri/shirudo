// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The OpenSSL_version a process runs once the func-replace-openssl
 * fixture is loaded. It names no version of its own for any type: a call
 * to libcrypto's function from here would hit the probe again.
 */

const char *OpenSSL_version(int type)
{
	return "shirudo-test replaced OpenSSL_version";
}
