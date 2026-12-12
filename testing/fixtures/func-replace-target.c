// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Calls fooFunc on the main thread, on several threads at once and on the
 * main thread again, printing the results of one such round on one line,
 * for the func-replace upatch. With --serve it runs a round for each line
 * it reads, so one process sees the load and the unload.
 */

#include <pthread.h>
#include <stdio.h>
#include <string.h>

#define NR_THREADS	4

__attribute__((noinline, used)) int fooFunc(int value)
{
	return value + 1;
}

static void *call_on_thread(void *arg)
{
	int *result = arg;

	*result = fooFunc(1);
	return NULL;
}

static int run_round(void)
{
	int results[NR_THREADS];
	pthread_t threads[NR_THREADS];
	int first, last, i;

	first = fooFunc(1);
	for (i = 0; i < NR_THREADS; i++)
		if (pthread_create(&threads[i], NULL, call_on_thread, &results[i]))
			return 1;
	for (i = 0; i < NR_THREADS; i++)
		if (pthread_join(threads[i], NULL))
			return 1;
	last = fooFunc(2);

	printf("%d", first);
	for (i = 0; i < NR_THREADS; i++)
		printf(" %d", results[i]);
	printf(" %d\n", last);
	return fflush(stdout) == EOF;
}

static int serve(void)
{
	char line[16];

	while (fgets(line, sizeof(line), stdin))
		if (run_round())
			return 1;
	return 0;
}

int main(int argc, char **argv)
{
	if (argc == 1)
		return run_round();
	if (argc == 2 && !strcmp(argv[1], "--serve"))
		return serve();
	fprintf(stderr, "usage: %s [--serve]\n", argv[0]);
	return 2;
}
