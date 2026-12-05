// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The library so-redirect-target links, built once as the original and
 * once as the replacement the so-redirect upatch ships, which return
 * different values.
 */

int so_redirect_value(void)
{
	return SO_REDIRECT_VALUE;
}
