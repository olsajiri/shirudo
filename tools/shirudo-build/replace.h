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

#include <shirudo/misc.h>

struct bpf_object;
struct uprobe_source;

/* Either so_path, sym and libc_path, or redirect_so alone. */
struct replace_spec {
	const char	*so_path;	/* the replacement library */
	const char	*sym;		/* the function in it */
	const char	*libc_path;	/* the libc of the target */
	const char	*redirect_so;	/* loaded for its DT_SONAME */
};

/*
 * What a upatch that ships a library signs beyond its programs, both
 * xmalloc'd: the SLIB section and, where its uprobe enters a libc, the
 * UPBI block that ends the attach metadata. replace_out_free() frees
 * them.
 */
struct replace_out {
	void	*section;
	__u32	section_len;
	void	*binary_ids;
	__u32	binary_ids_len;
};

void replace_out_free(struct replace_out *out);

/*
 * The SLIB section of spec and the UPBI block for its libc into *out,
 * which the caller zeroed, and the rodata the uprobe of the upatch named
 * name reads set in obj, which is not loaded yet, libc read from the
 * file src gives for spec->libc_path. The library is signed under its
 * file name. 0, -ENOENT for a symbol or rodata variable missing, -EINVAL
 * for one of the wrong kind or size or a file name a library may not
 * have, -ENAMETOOLONG for a path the rodata does not hold, or -errno.
 */
int replace_prepare(struct bpf_object *obj, const char *name,
		    const struct replace_spec *spec, struct uprobe_source *src,
		    struct replace_out *out) __must_check;

/*
 * The SLIB section of the library at so_path into *out, which the caller
 * zeroed, and the rodata the uprobe of the upatch named name reads set
 * in obj: where the target installs the library and the library's
 * DT_SONAME. 0, -ENOENT for a library without DT_SONAME or a rodata
 * variable missing, -EINVAL or -ENAMETOOLONG for one of the wrong kind
 * or size, or -errno.
 */
int redirect_prepare(struct bpf_object *obj, const char *name,
		     const char *so_path, struct replace_out *out) __must_check;

#endif /* SHIRUDO_BUILD_REPLACE_H */
