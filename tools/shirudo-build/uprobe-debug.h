/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A uprobe's function found in the separate debug file of a stripped
 * binary, as a distribution's debug package installs it.
 */

#ifndef SHIRUDO_BUILD_UPROBE_DEBUG_H
#define SHIRUDO_BUILD_UPROBE_DEBUG_H

#include <stdbool.h>

#include <shirudo/misc.h>

struct elf_target;
struct uprobe_source;

/*
 * 1 when the file at path is a separate debug file, whose sections hold
 * no code and whose section offsets need not be the binary's; 0 when it
 * is not, or -errno.
 */
int uprobe_file_is_debug(const char *path) __must_check;

/*
 * The file offsets in the binary at path of the functions pattern names,
 * a libbpf glob when glob is set, else one function to which offset is
 * added, taken from /usr/lib/debug/.build-id/<xx>/<rest>.debug for the
 * binary's build ID, read through src as a uprobe binary is: the debug
 * file's symbols give the addresses, the binary's PT_LOAD segments the
 * offsets. 0, -ENOENT when there is no debug file or no function matches,
 * -ESTALE for a debug file of another build, -ERANGE for an address
 * outside the binary's file, -EINVAL for a function named twice, or
 * -errno; free out with elf_target_free().
 */
int uprobe_debug_resolve(struct uprobe_source *src, const char *path,
			 const char *pattern, bool glob, __u64 offset,
			 struct elf_target *out) __must_check;

#endif /* SHIRUDO_BUILD_UPROBE_DEBUG_H */
