/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Internal libbpf declarations used by shirudo.
 */

#ifndef SHIRUDO_LIBBPF_INTERNAL_H
#define SHIRUDO_LIBBPF_INTERNAL_H

#include <stdbool.h>
#include <stddef.h>

#include <libelf.h>

/* shirudo's local version of libbpf's libbpf_internal.h. */
struct elf_fd {
	Elf *elf;
	int fd;
};

int elf_open(const char *binary_path, struct elf_fd *elf_fd);
void elf_close(struct elf_fd *elf_fd);
int elf_resolve_pattern_offsets(const char *binary_path,
				const char *pattern,
				unsigned long **poffsets,
				size_t *pcnt);
long elf_find_func_offset(Elf *elf, const char *binary_path,
			  const char *name);
bool glob_match(const char *str, const char *pat);

#endif /* SHIRUDO_LIBBPF_INTERNAL_H */
