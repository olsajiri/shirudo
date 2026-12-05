// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * ELF symbol and GNU build-ID handling for uprobe upatches.
 */

#include <elf.h>
#include <endian.h>
#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <bpf/libbpf.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>

#include "elf_target.h"
#include "libbpf_internal.h"
#include "malloc.h"

static int u64_cmp(const void *a, const void *b)
{
	__u64 av = *(const __u64 *)a;
	__u64 bv = *(const __u64 *)b;

	return av > bv ? 1 : av < bv ? -1 : 0;
}

static int note_build_id(Elf_Data *data,
			 __u8 build_id[UPATCH_BUILD_ID_MAX],
			 __u32 *build_id_len)
{
	size_t off = 0;

	while (off < data->d_size) {
		GElf_Nhdr nhdr;
		size_t name_off, desc_off, next;
		const __u8 *p = data->d_buf;

		next = gelf_getnote(data, off, &nhdr, &name_off, &desc_off);
		if (!next)
			break;
		if (nhdr.n_type == NT_GNU_BUILD_ID &&
		    nhdr.n_namesz == sizeof("GNU") &&
		    name_off <= data->d_size && nhdr.n_namesz <= data->d_size - name_off &&
		    desc_off <= data->d_size && nhdr.n_descsz <= data->d_size - desc_off &&
		    !memcmp(p + name_off, "GNU", sizeof("GNU"))) {
			if (!nhdr.n_descsz ||
			    nhdr.n_descsz > UPATCH_BUILD_ID_MAX)
				return -E2BIG;
			memcpy(build_id, p + desc_off, nhdr.n_descsz);
			*build_id_len = nhdr.n_descsz;
			return 0;
		}
		if (next <= off)
			break;
		off = next;
	}
	return -ENOENT;
}

static int elf_build_id(Elf *elf,
			__u8 build_id[UPATCH_BUILD_ID_MAX],
			__u32 *build_id_len)
{
	Elf_Scn *scn = NULL;
	GElf_Ehdr ehdr;
	size_t i, phnum;

	while ((scn = elf_nextscn(elf, scn)) != NULL) {
		GElf_Shdr shdr;
		Elf_Data *data = NULL;

		if (!gelf_getshdr(scn, &shdr))
			return -EINVAL;
		if (shdr.sh_type != SHT_NOTE)
			continue;
		while ((data = elf_getdata(scn, data)) != NULL) {
			int err = note_build_id(data, build_id, build_id_len);

			if (!err || err != -ENOENT)
				return err;
		}
	}

	/* Section headers can be stripped; fall back to PT_NOTE segments. */
	if (!gelf_getehdr(elf, &ehdr) || elf_getphdrnum(elf, &phnum) != 0)
		return -EINVAL;
	for (i = 0; i < phnum; i++) {
		GElf_Phdr phdr;
		Elf_Data *data;
		int err;

		if (!gelf_getphdr(elf, (int)i, &phdr))
			return -EINVAL;
		if (phdr.p_type != PT_NOTE || !phdr.p_filesz)
			continue;
		data = elf_getdata_rawchunk(elf, phdr.p_offset, phdr.p_filesz,
					    ELF_T_NHDR);
		if (!data)
			return -EINVAL;
		err = note_build_id(data, build_id, build_id_len);
		if (!err || err != -ENOENT)
			return err;
	}
	return -ENOENT;
}

int elf_build_id_fd(int fd,
		    __u8 build_id[UPATCH_BUILD_ID_MAX],
		    __u32 *build_id_len)
{
	Elf *elf;
	int err;

	if (fd < 0 || !build_id || !build_id_len)
		return -EINVAL;
	*build_id_len = 0;
	if (elf_version(EV_CURRENT) == EV_NONE)
		return -EINVAL;
	/*
	 * Read, not mapped: a mapping of a binary that a loaded upatch
	 * probes takes the probe's breakpoints into shirudo's memory, and
	 * the seal takes the authority of a task whose memory a uprobe
	 * reached.
	 */
	elf = elf_begin(fd, ELF_C_READ, NULL);
	if (!elf)
		return -EINVAL;
	if (elf_kind(elf) != ELF_K_ELF)
		err = -EINVAL;
	else
		err = elf_build_id(elf, build_id, build_id_len);
	elf_end(elf);
	return err;
}

static int open_elf(const char *path, struct elf_fd *f)
{
	int ret = elf_open(path, f);

	/* libbpf reports a file libelf cannot read with a code of its own. */
	if (ret)
		return ret <= -__LIBBPF_ERRNO__START ? -EINVAL : ret;
	if (elf_kind(f->elf) == ELF_K_ELF)
		return 0;
	elf_close(f);
	return -EINVAL;
}

struct exported_func {
	const char	*name;
	__u64		vaddr;
};

static int take_exported_func(const GElf_Sym *sym, const char *name, void *ctx)
{
	__u32 bind = GELF_ST_BIND(sym->st_info);
	struct exported_func *func = ctx;

	if ((bind != STB_GLOBAL && bind != STB_WEAK) || strcmp(name, func->name))
		return 0;
	/* An IFUNC's address is its resolver's, not the function's. */
	if (GELF_ST_TYPE(sym->st_info) != STT_FUNC)
		return -EINVAL;
	func->vaddr = sym->st_value;
	return 1;
}

/* 0 to go on, a positive value to end the walk, or -errno. */
typedef int (*elf_sym_fn)(const GElf_Sym *sym, const char *name, void *ctx);

static int scn_each_sym(Elf *elf, Elf_Scn *scn, const GElf_Shdr *sh, elf_sym_fn fn, void *ctx)
{
	Elf_Data *data = elf_getdata(scn, NULL);
	size_t i, nr;

	if (!data || !sh->sh_entsize)
		return -EINVAL;
	nr = sh->sh_size / sh->sh_entsize;
	for (i = 0; i < nr; i++) {
		const char *name;
		GElf_Sym sym;
		int ret;

		if (!gelf_getsym(data, (int)i, &sym))
			return -EINVAL;
		if (sym.st_shndx == SHN_UNDEF || !sym.st_value)
			continue;
		name = elf_strptr(elf, sh->sh_link, sym.st_name);
		if (!name)
			continue;
		ret = fn(&sym, name, ctx);
		if (ret)
			return ret;
	}
	return 0;
}

/* Calls fn on each defined symbol of the symbol tables of sh_type. */
static int elf_each_sym(Elf *elf, __u32 sh_type, elf_sym_fn fn, void *ctx)
{
	Elf_Scn *scn = NULL;
	int ret = 0;

	while (!ret && (scn = elf_nextscn(elf, scn))) {
		GElf_Shdr sh;

		if (!gelf_getshdr(scn, &sh))
			return -EINVAL;
		if (sh.sh_type == sh_type)
			ret = scn_each_sym(elf, scn, &sh, fn, ctx);
	}
	return ret;
}

int elf_func_vaddr(const char *path, const char *name, __u64 *vaddr)
{
	static const __u32 types[] = { SHT_DYNSYM, SHT_SYMTAB };
	struct exported_func func = { .name = name };
	struct elf_fd elf;
	int ret;
	__u32 t;

	ret = open_elf(path, &elf);
	if (ret)
		return ret;
	for (t = 0; !ret && t < ARRAY_SIZE(types); t++)
		ret = elf_each_sym(elf.elf, types[t], take_exported_func, &func);
	elf_close(&elf);
	if (ret < 0)
		return ret;
	if (!ret)
		return -ENOENT;
	*vaddr = func.vaddr;
	return 0;
}

/* The resolved offsets are counted in a __u32. */
BUILD_BUG_ON(UPATCH_UPROBE_OFFSETS_MAX > UINT32_MAX);

int elf_target_resolve(const char *path, const char *pattern,
		       struct elf_target *out)
{
	Elf *elf = NULL;
	unsigned long *resolved_offsets = NULL;
	__u32 i, unique;
	size_t nr_resolved = 0;
	int fd, err;

	if (!path || path[0] != '/' || !pattern || !pattern[0] || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	if (elf_version(EV_CURRENT) == EV_NONE)
		return -EINVAL;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	elf = elf_begin(fd, ELF_C_READ_MMAP, NULL);
	if (!elf || elf_kind(elf) != ELF_K_ELF) {
		err = -EINVAL;
		goto out;
	}
	err = elf_build_id(elf, out->build_id, &out->build_id_len);
	if (err)
		goto out;

	/*
	 * libbpf owns the ELF symbol matching and virtual-address-to-file-offset
	 * conversion used by uprobe.multi. Keep only the build-ID extraction above
	 * in this shirudo-specific adapter.
	 */
	err = elf_resolve_pattern_offsets(path, pattern,
					  &resolved_offsets, &nr_resolved);
	if (err)
		goto out;
	if (nr_resolved == 0) {
		err = -ENOENT;
		goto out;
	}
	if (nr_resolved > UPATCH_UPROBE_OFFSETS_MAX) {
		err = -E2BIG;
		goto out;
	}
	out->offsets = xcalloc(nr_resolved, sizeof(*out->offsets));
	out->offsets_cap = (__u32)nr_resolved;
	if (!out->offsets) {
		err = -ENOMEM;
		goto out;
	}
	for (i = 0; i < nr_resolved; i++)
		out->offsets[i] = resolved_offsets[i];
	out->nr_offsets = (__u32)nr_resolved;
	libc_free(resolved_offsets);
	resolved_offsets = NULL;

	qsort(out->offsets, out->nr_offsets, sizeof(*out->offsets), u64_cmp);
	for (i = 1, unique = 1; i < out->nr_offsets; i++) {
		if (out->offsets[i] != out->offsets[unique - 1])
			out->offsets[unique++] = out->offsets[i];
	}
	out->nr_offsets = unique;
	err = 0;
out:
	if (elf)
		elf_end(elf);
	close(fd);
	libc_free(resolved_offsets);
	if (err)
		elf_target_free(out);
	return err;
}

int elf_target_resolve_func(const char *path, const char *func, __u64 offset,
			    struct elf_target *out)
{
	struct stat st;
	__u64 base = 0;
	long func_off;
	int fd, err;

	if (!path || path[0] != '/' || (func && !func[0]) || !out)
		return -EINVAL;
	memset(out, 0, sizeof(*out));
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	if (fstat(fd, &st) != 0) {
		err = -errno;
		close(fd);
		return err;
	}
	err = elf_build_id_fd(fd, out->build_id, &out->build_id_len);
	close(fd);
	if (err)
		return err;
	if (func) {
		func_off = elf_find_func_offset_from_file(path, func);
		if (func_off < 0)
			return (int)func_off;
		base = (__u64)func_off;
	}
	if (check_add_overflow(base, offset, &base) || base >= (__u64)st.st_size)
		return -ERANGE;
	out->offsets = xcalloc(1, sizeof(*out->offsets));
	if (!out->offsets)
		return -ENOMEM;
	out->offsets_cap = 1;
	out->offsets[0] = base;
	out->nr_offsets = 1;
	return 0;
}

void elf_target_free(struct elf_target *target)
{
	if (!target)
		return;
	xfree(target->offsets,
	      (size_t)target->offsets_cap * sizeof(*target->offsets));
	memset(target, 0, sizeof(*target));
}
