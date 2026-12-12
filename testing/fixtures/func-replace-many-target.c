// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Calls its own fooFunc and the barFunc of the library it links, for the
 * func-replace-many upatch: fooFunc first on the main thread, barFunc
 * first on a second thread, then both again on the main thread. Prints
 * each result.
 */

#include <pthread.h>
#include <stdio.h>

int barFunc(int value);

__attribute__((noinline, used)) int fooFunc(int value)
{
	return value + 1;
}

static void *call_on_thread(void *arg)
{
	printf("%d\n", barFunc(1));
	printf("%d\n", fooFunc(1));
	return NULL;
}

int main(void)
{
	pthread_t thread;

	printf("%d\n", fooFunc(1));
	printf("%d\n", barFunc(1));
	fflush(stdout);
	if (pthread_create(&thread, NULL, call_on_thread, NULL) ||
	    pthread_join(thread, NULL))
		return 1;
	printf("%d\n", fooFunc(2));
	printf("%d\n", barFunc(2));
	return 0;
}
