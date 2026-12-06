/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * What the builder bakes into a upatch that ships a shared library: the
 * library and what its uprobe needs to replace a function with the
 * library's or to have the dynamic linker load it in place of another.
 */

#ifndef SHIRUDO_BUILD_REPLACE_H
#define SHIRUDO_BUILD_REPLACE_H

#include <limits.h>

#include <shirudo/misc.h>
#include <shirudo/upatch.h>

struct bpf_object;
struct uprobe_source;

#define REPLACE_FUNCS_MAX	32

/* The values of --replace-func: one library, its functions and one libc. */
struct replace_func {
	char		lib_path[PATH_MAX];	/* the replacement library */
	const char	*libc_path;		/* the libc, on the target */
	char		funcs[REPLACE_FUNCS_MAX][UPATCH_ATTACH_TARGET_MAX];
	__u32		nr_funcs;
};

/**
 * replace_func_add() - add a value of --replace-func
 * @arg: <library.so>:<function>:<libc.so.6>
 * @spec: zeroed before the first value; gets the function, and from the
 *        first value the library and the libc, libc_path pointing into
 *        @arg
 *
 * The value is split at its first two colons.
 *
 * Return: 0, -EINVAL without three parts, -ENAMETOOLONG, -EXDEV for a
 * library or a libc other than the first value's, -EEXIST for a function
 * given before, or -E2BIG past REPLACE_FUNCS_MAX functions.
 */
int replace_func_add(const char *arg, struct replace_func *spec) __must_check;

/*
 * What a upatch that ships a library signs beyond its programs, both
 * xmalloc'd: the SLIB section and, where its uprobe enters a libc, the
 * UPBI section. replace_out_free() frees them.
 */
struct replace_out {
	void	*section;
	__u32	section_len;
	void	*binary_id;
	__u32	binary_id_len;
};

void replace_out_free(struct replace_out *out);

/**
 * replace_func_prepare() - sections and rodata of a --replace-func build
 * @obj: the object, not loaded yet, whose rodata is set
 * @name: name of the upatch
 * @spec: the values of --replace-func
 * @src: gives the file to read for @spec->libc_path
 * @out: zeroed by the caller; the SLIB section and the UPBI section for
 *       the libc, freed with replace_out_free()
 *
 * Each function's address goes to the rodata variable
 * replace_sym_off__<function>, and the object may hold no such variable
 * for a function @spec does not name.
 *
 * Return: 0, -ENOENT for a symbol or rodata variable missing, -EINVAL for
 * one of the wrong kind or size, an empty library or a variable for a
 * function @spec does not name, -ENAMETOOLONG for a name the rodata does
 * not hold, or -errno.
 */
int replace_func_prepare(struct bpf_object *obj, const char *name,
			 const struct replace_func *spec, struct uprobe_source *src,
			 struct replace_out *out) __must_check;

/**
 * replace_lib_prepare() - section and rodata of a --replace-lib build
 * @obj: the object, not loaded yet, whose rodata is set
 * @name: name of the upatch
 * @lib_path: the library
 * @out: zeroed by the caller; the SLIB section, freed with
 *       replace_out_free()
 *
 * The rodata gets where the target installs the library and the library's
 * DT_SONAME.
 *
 * Return: 0, -ENOENT for a library without DT_SONAME or a rodata variable
 * missing, -EINVAL or -ENAMETOOLONG for one of the wrong kind or size, or
 * -errno.
 */
int replace_lib_prepare(struct bpf_object *obj, const char *name, const char *lib_path,
			struct replace_out *out) __must_check;

#endif /* SHIRUDO_BUILD_REPLACE_H */
