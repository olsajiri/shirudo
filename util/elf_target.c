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
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <bpf/libbpf.h>

#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>

#include "elf_target.h"
#include "hex.h"
#include "io.h"
#include "libbpf_internal.h"
#include "malloc.h"

#define DEBUG_BUILD_ID_DIR	"/usr/lib/debug/.build-id"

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

static __u32 sort_unique(__u64 *v, __u32 nr)
{
	__u32 i, unique;

	if (!nr)
		return 0;
	qsort(v, nr, sizeof(*v), u64_cmp);
	for (i = 1, unique = 1; i < nr; i++) {
		if (v[i] != v[unique - 1])
			v[unique++] = v[i];
	}
	return unique;
}

static int alloc_offsets(struct elf_target *out, size_t nr)
{
	if (nr > UPATCH_UPROBE_OFFSETS_MAX)
		return -E2BIG;
	out->offsets = xcalloc(nr, sizeof(*out->offsets));
	if (!out->offsets)
		return -ENOMEM;
	out->offsets_cap = (__u32)nr;
	return 0;
}

/*
 * A separate debug file has the binary's symbols and build ID, so libbpf
 * would resolve in it, with section offsets that are not the binary's.
 */
static int refuse_debug_file(Elf *elf)
{
	Elf_Scn *scn = NULL;

	while ((scn = elf_nextscn(elf, scn))) {
		GElf_Shdr sh;

		if (!gelf_getshdr(scn, &sh))
			return -EINVAL;
		if (sh.sh_type == SHT_NOBITS && (sh.sh_flags & SHF_EXECINSTR))
			return -ENOEXEC;
	}
	return 0;
}

/* The binary at path, open, and its build ID in out. */
static int open_binary(const char *path, struct elf_fd *bin, struct elf_target *out)
{
	int ret;

	memset(out, 0, sizeof(*out));
	ret = open_elf(path, bin);
	if (ret)
		return ret;
	ret = elf_build_id(bin->elf, out->build_id, &out->build_id_len);
	if (!ret)
		ret = refuse_debug_file(bin->elf);
	if (ret)
		elf_close(bin);
	return ret;
}

struct func_addrs {
	const char	*pattern;
	bool		glob;
	__u64		*addrs;		/* NULL to count only */
	__u32		nr;
};

static int take_func_addr(const GElf_Sym *sym, const char *name, void *ctx)
{
	struct func_addrs *funcs = ctx;

	if (GELF_ST_TYPE(sym->st_info) != STT_FUNC)
		return 0;
	if (funcs->glob ? !glob_match(name, funcs->pattern) : strcmp(name, funcs->pattern) != 0)
		return 0;
	if (funcs->nr == UPATCH_UPROBE_OFFSETS_MAX)
		return -E2BIG;
	if (funcs->addrs)
		funcs->addrs[funcs->nr] = sym->st_value;
	funcs->nr++;
	return 0;
}

static int same_build_id(Elf *elf, const struct elf_target *bin)
{
	__u8 id[UPATCH_BUILD_ID_MAX];
	__u32 len = 0;
	int ret;

	ret = elf_build_id(elf, id, &len);
	if (ret)
		return ret;
	return len == bin->build_id_len && !memcmp(id, bin->build_id, len) ? 0 : -ESTALE;
}

/* The addresses the debug file at syms has for pattern, into out->offsets. */
static int syms_addrs(const char *syms, const char *pattern, bool glob, struct elf_target *out)
{
	struct func_addrs funcs = { .pattern = pattern, .glob = glob };
	struct elf_fd dbg;
	int ret;

	ret = open_elf(syms, &dbg);
	if (ret)
		return ret;
	ret = same_build_id(dbg.elf, out);
	if (!ret)
		ret = elf_each_sym(dbg.elf, SHT_SYMTAB, take_func_addr, &funcs);
	if (!ret)
		ret = funcs.nr ? alloc_offsets(out, funcs.nr) : -ENOENT;
	if (!ret) {
		funcs.addrs = out->offsets;
		funcs.nr = 0;
		ret = elf_each_sym(dbg.elf, SHT_SYMTAB, take_func_addr, &funcs);
	}
	elf_close(&dbg);
	if (!ret)
		out->nr_offsets = sort_unique(out->offsets, funcs.nr);
	return ret;
}

/* The file offset of the code at vaddr, in an executable PT_LOAD. */
static int code_offset(Elf *elf, __u64 vaddr, __u64 *off)
{
	size_t i, phnum;

	if (elf_getphdrnum(elf, &phnum))
		return -EINVAL;
	for (i = 0; i < phnum; i++) {
		GElf_Phdr ph;

		if (!gelf_getphdr(elf, (int)i, &ph))
			return -EINVAL;
		if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X) ||
		    vaddr < ph.p_vaddr || vaddr - ph.p_vaddr >= ph.p_filesz)
			continue;
		*off = vaddr - ph.p_vaddr + ph.p_offset;
		return 0;
	}
	return -ERANGE;
}

/*
 * The offsets in bin of the functions the debug file at syms has for
 * pattern, a single one when it is no glob.
 */
static int syms_offsets(const struct elf_fd *bin, const char *syms, const char *pattern,
			bool glob, struct elf_target *out)
{
	__u32 i;
	int ret;

	ret = syms_addrs(syms, pattern, glob, out);
	if (ret)
		return ret;
	if (!glob && out->nr_offsets != 1)
		return -ENOTUNIQ;
	for (i = 0; i < out->nr_offsets; i++) {
		ret = code_offset(bin->elf, out->offsets[i], &out->offsets[i]);
		if (ret)
			return ret;
	}
	return 0;
}

/* Where a distribution's debug package installs the debug file of bin. */
static int debug_file_target(const struct elf_target *bin, char target[PATH_MAX])
{
	char hex[2 * UPATCH_BUILD_ID_MAX + 1];

	if (bin->build_id_len < 2 || bin->build_id_len > UPATCH_BUILD_ID_MAX)
		return -ENOENT;
	hex_encode(bin->build_id, bin->build_id_len, hex);
	if (strsprintf(target, PATH_MAX, "%s/%.2s/%s.debug", DEBUG_BUILD_ID_DIR, hex, hex + 2) < 0)
		return -ENAMETOOLONG;
	return 0;
}

/*
 * The path libelf reads target by and the name messages give it, xstrdup'd:
 * inside the sysroot of opts, held open on *fd, else on the host, *fd -1.
 */
static int open_debug_file(const struct elf_target_opts *opts, const char *target,
			   char path[PATH_MAX], char **shown, int *fd)
{
	char name[PATH_MAX];
	struct stat st;

	*fd = -1;
	if (opts->sysroot_fd < 0) {
		/* libbpf warns about a file it cannot open, and most binaries have none. */
		if (access(target, R_OK))
			return -errno;
		if (strscpy(path, target, PATH_MAX) < 0)
			return -ENAMETOOLONG;
		*shown = xstrdup(target);
		return *shown ? 0 : -ENOMEM;
	}
	if (strsprintf(name, sizeof(name), "%s%s", opts->sysroot, target) < 0)
		return -ENAMETOOLONG;
	*fd = open_in_root(opts->sysroot_fd, target, O_RDONLY);
	if (*fd < 0)
		return *fd;
	if (fstat(*fd, &st) || !S_ISREG(st.st_mode)) {
		close(*fd);
		return -EINVAL;
	}
	*shown = xstrdup(name);
	if (*shown && strsprintf(path, PATH_MAX, "/proc/self/fd/%d", *fd) >= 0)
		return 0;
	xstrfree(*shown);
	close(*fd);
	return -ENOMEM;
}

/*
 * The offsets in bin of the functions its separate debug file has for
 * pattern, and that file's name in out. -ENOENT without a debug file, or
 * without opts, which say where to read one.
 */
static int debug_offsets(const struct elf_fd *bin, const struct elf_target_opts *opts,
			 const char *pattern, bool glob, struct elf_target *out)
{
	char target[PATH_MAX], path[PATH_MAX];
	char *shown;
	int fd, ret;

	if (!opts)
		return -ENOENT;
	ret = debug_file_target(out, target);
	if (!ret)
		ret = open_debug_file(opts, target, path, &shown, &fd);
	if (ret)
		return ret;
	out->debug_file = shown;
	ret = syms_offsets(bin, path, pattern, glob, out);
	if (fd >= 0)
		close(fd);
	return ret;
}

/*
 * libbpf matches the symbols of uprobe.multi and turns each address into
 * a file offset.
 */
static int pattern_offsets(const char *path, const char *pattern, struct elf_target *out)
{
	unsigned long *resolved = NULL;
	size_t i, nr = 0;
	int ret;

	ret = elf_resolve_pattern_offsets(path, pattern, &resolved, &nr);
	if (ret)
		return ret;
	ret = nr ? alloc_offsets(out, nr) : -ENOENT;
	for (i = 0; !ret && i < nr; i++)
		out->offsets[i] = resolved[i];
	if (!ret)
		out->nr_offsets = (__u32)nr;
	libc_free(resolved);
	return ret;
}

int elf_target_resolve(const char *path, const char *pattern,
		       const struct elf_target_opts *opts, struct elf_target *out)
{
	struct elf_fd bin;
	int ret;

	if (!path || path[0] != '/' || !pattern || !pattern[0] || !out)
		return -EINVAL;
	ret = open_binary(path, &bin, out);
	if (ret)
		return ret;
	ret = pattern_offsets(path, pattern, out);
	if (ret == -ENOENT)
		ret = debug_offsets(&bin, opts, pattern, true, out);
	elf_close(&bin);
	if (ret) {
		elf_target_free(out);
		return ret;
	}
	out->nr_offsets = sort_unique(out->offsets, out->nr_offsets);
	return 0;
}

static int func_offset(const struct elf_fd *bin, const char *path, const char *func,
		       const struct elf_target_opts *opts, struct elf_target *out, __u64 *off)
{
	long found = elf_find_func_offset(bin->elf, path, func);
	int ret;

	if (found >= 0) {
		*off = (__u64)found;
		return 0;
	}
	if (found != -ENOENT)
		return (int)found;
	ret = debug_offsets(bin, opts, func, false, out);
	if (!ret)
		*off = out->offsets[0];
	return ret;
}

int elf_target_resolve_func(const char *path, const char *func, __u64 offset,
			    const struct elf_target_opts *opts, struct elf_target *out)
{
	struct elf_fd bin;
	struct stat st;
	__u64 base = 0;
	int ret;

	if (!path || path[0] != '/' || (func && !func[0]) || !out)
		return -EINVAL;
	ret = open_binary(path, &bin, out);
	if (ret)
		return ret;
	if (fstat(bin.fd, &st))
		ret = -errno;
	else if (func)
		ret = func_offset(&bin, path, func, opts, out, &base);
	elf_close(&bin);
	if (!ret && (check_add_overflow(base, offset, &base) || base >= (__u64)st.st_size))
		ret = -ERANGE;
	if (!ret && !out->offsets)
		ret = alloc_offsets(out, 1);
	if (ret) {
		elf_target_free(out);
		return ret;
	}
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
	xstrfree(target->debug_file);
	memset(target, 0, sizeof(*target));
}
