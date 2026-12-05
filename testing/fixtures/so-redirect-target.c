// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Prints what so_redirect_value() returns from the library the program
 * links, through dlopen() of the library's soname and through dlopen() of
 * the path argv[1] names, then the file the linked library came from, for
 * the so-redirect upatch.
 */

#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>

int so_redirect_value(void);

static int value_of(const char *name)
{
	int (*fn)(void);
	void *h;

	h = dlopen(name, RTLD_NOW);
	if (!h)
		return -1;
	fn = (int (*)(void))dlsym(h, "so_redirect_value");
	return fn ? fn() : -1;
}

int main(int argc, char **argv)
{
	Dl_info info = {};

	if (argc != 2)
		return 2;
	if (!dladdr((void *)so_redirect_value, &info) || !info.dli_fname)
		return 1;
	printf("%d %d %d %s\n", so_redirect_value(),
	       value_of("libshirudo-test-redirect.so.1"), value_of(argv[1]),
	       info.dli_fname);
	return 0;
}
