// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <limits.h>
#include <string.h>

#include "unit.h"
#include "upatch_so.h"

static void library_whose_path_is_too_long_is_not_installed(void)
{
	char upatch[PATH_MAX];

	memset(upatch, 'a', sizeof(upatch) - 1);
	upatch[sizeof(upatch) - 1] = '\0';
	EXPECT_EQ(upatch_so_install(upatch, "libfix.so", "so", 2), -ENAMETOOLONG);
}

static const struct unit_case cases[] = {
	UNIT_CASE(library_whose_path_is_too_long_is_not_installed),
	{}
};

UNIT_SUITE(upatch_so, cases);
