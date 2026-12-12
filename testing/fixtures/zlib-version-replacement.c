// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The zlibVersion of the zlib the lib-replace-zlib fixture ships: the
 * distribution's zlib otherwise, so that a program shows which of the two
 * it loaded.
 */

const char *zlibVersion(void)
{
	return "1.3.1-shirudo-test";
}
