// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * A uprobe's function found in the separate debug file of a stripped
 * binary.
 */

#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <shirudo/misc.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "elf_target.h"
#include "hex.h"
#include "libbpf_internal.h"
#include "log.h"
#include "malloc.h"
#include "uprobe-debug.h"
#include "uprobe-source.h"

#define DEBUG_BUILD_ID_DIR	"/usr/lib/debug/.build-id"

struct elf_file {
	int	fd;
	Elf	*elf;
};

static void elf_file_close(struct elf_file *f)
{
	if (f->elf)
		elf_end(f->elf);
	if (f->fd >= 0)
		close(f->fd);
	f->elf = NULL;
	f->fd = -1;
}

static int elf_file_open(const char *path, struct elf_file *f)
{
	f->elf = NULL;
	f->fd = -1;
	if (elf_version(EV_CURRENT) == EV_NONE)
		return -EINVAL;
	f->fd = open(path, O_RDONLY | O_CLOEXEC);
	if (f->fd < 0)
		return -errno;
	f->elf = elf_begin(f->fd, ELF_C_READ, NULL);
	if (!f->elf || elf_kind(f->elf) != ELF_K_ELF) {
		elf_file_close(f);
		return -EINVAL;
	}
	return 0;
}

int uprobe_file_is_debug(const char *path)
{
	Elf_Scn *scn = NULL;
	struct elf_file f;
	int ret;

	ret = elf_file_open(path, &f);
	if (ret)
		return ret;
	while ((scn = elf_nextscn(f.elf, scn))) {
		GElf_Shdr sh;

		if (!gelf_getshdr(scn, &sh)) {
			ret = -EINVAL;
			break;
		}
		if (sh.sh_type == SHT_NOBITS && (sh.sh_flags & SHF_EXECINSTR)) {
			ret = 1;
			break;
		}
	}
	elf_file_close(&f);
	return ret;
}

static int debug_target(const struct elf_target *bin, char *buf, size_t cap)
{
	char hex[2 * UPATCH_BUILD_ID_MAX + 1];

	if (bin->build_id_len < 2)
		return -ENOENT;
	hex_encode(bin->build_id, bin->build_id_len, hex);
	if (strsprintf(buf, cap, "%s/%.2s/%s.debug", DEBUG_BUILD_ID_DIR, hex,
		       hex + 2) < 0)
		return -ENAMETOOLONG;
	return 0;
}

static bool func_matches(const GElf_Sym *sym, const char *name,
			 const char *pattern, bool glob)
{
	if (GELF_ST_TYPE(sym->st_info) != STT_FUNC ||
	    sym->st_shndx == SHN_UNDEF || !sym->st_value || !name)
		return false;
	return glob ? glob_match(name, pattern) : !strcmp(name, pattern);
}

/*
 * The addresses of the functions of the symbol table scn names, into
 * addrs when it is not NULL; their number into *nr either way.
 */
static int scn_func_addrs(Elf *elf, Elf_Scn *scn, const GElf_Shdr *sh,
			  const char *pattern, bool glob, __u64 *addrs,
			  __u32 *nr)
{
	Elf_Data *data = elf_getdata(scn, NULL);
	size_t i, syms;

	if (!data || !sh->sh_entsize)
		return -EINVAL;
	syms = sh->sh_size / sh->sh_entsize;
	for (i = 0; i < syms; i++) {
		const char *name;
		GElf_Sym sym;

		if (!gelf_getsym(data, (int)i, &sym))
			return -EINVAL;
		name = elf_strptr(elf, sh->sh_link, sym.st_name);
		if (!func_matches(&sym, name, pattern, glob))
			continue;
		if (*nr == UPATCH_UPROBE_OFFSETS_MAX)
			return -E2BIG;
		if (addrs)
			addrs[*nr] = sym.st_value;
		(*nr)++;
	}
	return 0;
}

static int func_addrs(Elf *elf, const char *pattern, bool glob,
		      __u64 *addrs, __u32 *nr)
{
	Elf_Scn *scn = NULL;
	int ret = 0;

	*nr = 0;
	while (!ret && (scn = elf_nextscn(elf, scn))) {
		GElf_Shdr sh;

		if (!gelf_getshdr(scn, &sh))
			return -EINVAL;
		if (sh.sh_type == SHT_SYMTAB)
			ret = scn_func_addrs(elf, scn, &sh, pattern, glob,
					     addrs, nr);
	}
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

static int u64_cmp(const void *a, const void *b)
{
	__u64 av = *(const __u64 *)a;
	__u64 bv = *(const __u64 *)b;

	return av > bv ? 1 : av < bv ? -1 : 0;
}

static __u32 sort_unique(__u64 *v, __u32 nr)
{
	__u32 i, unique;

	if (!nr)
		return 0;
	qsort(v, nr, sizeof(*v), u64_cmp);
	for (i = 1, unique = 1; i < nr; i++)
		if (v[i] != v[unique - 1])
			v[unique++] = v[i];
	return unique;
}

/* The addresses the debug file dbg gives for pattern, into out->offsets. */
static int debug_addrs(Elf *dbg, const char *pattern, bool glob,
		       struct elf_target *out)
{
	__u32 nr;
	int ret;

	ret = func_addrs(dbg, pattern, glob, NULL, &nr);
	if (ret)
		return ret;
	if (!nr)
		return -ENOENT;
	out->offsets = xcalloc(nr, sizeof(*out->offsets));
	if (!out->offsets)
		return -ENOMEM;
	out->offsets_cap = nr;
	ret = func_addrs(dbg, pattern, glob, out->offsets, &nr);
	if (ret)
		return ret;
	out->nr_offsets = sort_unique(out->offsets, nr);
	return 0;
}

/* Each address of out turned into the offset in the binary bin. */
static int to_offsets(const struct elf_file *bin, bool glob, __u64 offset,
		      struct elf_target *out)
{
	struct stat st;
	__u32 i;
	int ret;

	if (!glob && out->nr_offsets != 1)
		return -EINVAL;
	if (fstat(bin->fd, &st))
		return -errno;
	for (i = 0; i < out->nr_offsets; i++) {
		ret = code_offset(bin->elf, out->offsets[i], &out->offsets[i]);
		if (ret)
			return ret;
	}
	if (!glob && (offset >= (__u64)st.st_size ||
		      out->offsets[0] >= (__u64)st.st_size - offset))
		return -ERANGE;
	if (!glob)
		out->offsets[0] += offset;
	out->nr_offsets = sort_unique(out->offsets, out->nr_offsets);
	return 0;
}

static int open_debug(struct uprobe_source *src, const struct elf_target *bin,
		      struct elf_file *dbg)
{
	__u8 id[UPATCH_BUILD_ID_MAX];
	char target[PATH_MAX];
	struct uprobe_read rd;
	__u32 id_len = 0;
	int ret;

	ret = debug_target(bin, target, sizeof(target));
	if (ret)
		return ret;
	ret = uprobe_source_open(src, target, &rd);
	if (!ret)
		ret = elf_file_open(rd.path, dbg);
	uprobe_read_close(&rd);
	if (ret)
		return ret;
	ret = elf_build_id_fd(dbg->fd, id, &id_len);
	if (!ret && (id_len != bin->build_id_len ||
		     memcmp(id, bin->build_id, id_len)))
		ret = -ESTALE;
	if (ret) {
		elf_file_close(dbg);
		return ret;
	}
	pr_info("uprobe target: symbols from %s", rd.shown);
	return 0;
}

int uprobe_debug_resolve(struct uprobe_source *src, const char *path,
			 const char *pattern, bool glob, __u64 offset,
			 struct elf_target *out)
{
	struct elf_file bin, dbg;
	int ret;

	memset(out, 0, sizeof(*out));
	ret = elf_file_open(path, &bin);
	if (ret)
		return ret;
	ret = elf_build_id_fd(bin.fd, out->build_id, &out->build_id_len);
	if (!ret)
		ret = open_debug(src, out, &dbg);
	if (ret) {
		elf_file_close(&bin);
		return ret;
	}
	ret = debug_addrs(dbg.elf, pattern, glob, out);
	if (!ret)
		ret = to_offsets(&bin, glob, offset, out);
	elf_file_close(&dbg);
	elf_file_close(&bin);
	if (ret)
		elf_target_free(out);
	return ret;
}
