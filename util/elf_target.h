/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 */

#ifndef SHIRUDO_ELF_TARGET_H
#define SHIRUDO_ELF_TARGET_H

#include <shirudo/misc.h>
#include <shirudo/upatch.h>

struct elf_target {
	__u8		build_id[UPATCH_BUILD_ID_MAX];
	__u32		build_id_len;
	__u64		*offsets;
	__u32		nr_offsets;
	__u32		offsets_cap;
	/* The debug file the offsets came from, as messages name it, or NULL. */
	char		*debug_file;
};

/* Where a resolver reads the binary's separate debug file; with NULL it reads none. */
struct elf_target_opts {
	int		sysroot_fd;	/* the directory to read it in, -1 for the host's root */
	const char	*sysroot;	/* the name of that directory */
};

/**
 * elf_target_resolve() - file offsets of the functions a glob matches
 * @path: the binary
 * @pattern: libbpf glob of function names
 * @opts: where to read the binary's debug file, NULL to read none
 * @out: build ID and offsets, freed with elf_target_free()
 *
 * Functions the binary has no symbol for come from its separate debug
 * file, mapped to offsets through the binary's executable PT_LOAD segments.
 *
 * Return: 0, -ENOENT when no function matches or the binary has no build
 * ID, -ENOEXEC when @path is a debug file, -ESTALE when the debug file is
 * of another build, or -errno.
 */
int elf_target_resolve(const char *path, const char *pattern,
		       const struct elf_target_opts *opts, struct elf_target *out);

/**
 * elf_target_resolve_func() - file offset of one function, or a raw offset
 * @path: the binary
 * @func: the function, NULL for @offset alone
 * @offset: added to the function's offset
 * @opts: as in elf_target_resolve()
 * @out: build ID and the offset, freed with elf_target_free()
 *
 * Return: as elf_target_resolve(), -ENOTUNIQ when the debug file has @func
 * at more than one address, or -ERANGE for an offset outside the file.
 */
int elf_target_resolve_func(const char *path, const char *func, __u64 offset,
			    const struct elf_target_opts *opts, struct elf_target *out);

int elf_build_id_fd(int fd,
		    __u8 build_id[UPATCH_BUILD_ID_MAX],
		    __u32 *build_id_len);

/**
 * elf_func_vaddr() - address of an exported function in an ELF file
 * @path: the ELF file
 * @name: the function
 * @vaddr: its address, relative to where the file maps
 *
 * The dynamic symbols are searched first, then the static ones.
 *
 * Return: 0, -ENOENT when the file has no such function, -EINVAL when the
 * symbol is no function, as an IFUNC is not, or -errno.
 */
int elf_func_vaddr(const char *path, const char *name, __u64 *vaddr);

void elf_target_free(struct elf_target *target);

#endif /* SHIRUDO_ELF_TARGET_H */
