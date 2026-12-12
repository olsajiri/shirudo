// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Built once as the library func-replace-many-target links, which holds
 * its barFunc, and once as the library the func-replace-many upatch
 * ships, with the fooFunc and the barFunc the program then runs.
 */

#ifdef FUNC_REPLACE_MANY_SHIPPED
int fooFunc(int value)
{
	return value + 100;
}

int barFunc(int value)
{
	return value + 200;
}
#else
int barFunc(int value)
{
	return value + 2;
}
#endif
