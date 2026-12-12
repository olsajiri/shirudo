// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The library lib-replace-target links, built once as the original and
 * once as the replacement the lib-replace upatch ships, which return
 * different values.
 */

int lib_replace_value(void)
{
	return LIB_REPLACE_VALUE;
}
