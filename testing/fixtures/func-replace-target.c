// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Calls fooFunc on the main thread, on a second thread and on the main
 * thread again, printing each result, for the func-replace upatch.
 */

#include <pthread.h>
#include <stdio.h>

__attribute__((noinline, used)) int fooFunc(int value)
{
	return value + 1;
}

static void *call_on_thread(void *arg)
{
	printf("%d\n", fooFunc(1));
	return NULL;
}

int main(void)
{
	pthread_t thread;

	printf("%d\n", fooFunc(1));
	fflush(stdout);
	if (pthread_create(&thread, NULL, call_on_thread, NULL) ||
	    pthread_join(thread, NULL))
		return 1;
	printf("%d\n", fooFunc(2));
	return 0;
}
