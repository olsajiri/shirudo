// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The SLIB section and the rodata of a upatch that ships a library: one
 * whose uprobe replaces a function with the library's, and one whose
 * uprobe on the dynamic linker loads the library in place of another.
 */

#include <errno.h>
#include <fcntl.h>
#include <gelf.h>
#include <libelf.h>
#include <limits.h>
#include <string.h>
#include <unistd.h>

#include <bpf/btf.h>
#include <bpf/libbpf.h>

#include <shirudo/byteorder.h>
#include <shirudo/misc.h>
#include <shirudo/overflow.h>
#include <shirudo/string.h>
#include <shirudo/upatch.h>

#include "elf_target.h"
#include "io.h"
#include "log.h"
#include "malloc.h"
#include "paths.h"
#include "replace.h"
#include "upatch.h"
#include "uprobe-source.h"

/*
 * The sizes of the rodata the uprobe reads; upatches/func-replace and
 * upatches/so-redirect declare the variables with the same names and
 * sizes.
 */
#define REPLACE_PATH_MAX	128u
#define REPLACE_NAME_MAX	64u

/* Of the replacement library and of libc, not their files. */
struct replace_addrs {
	__u64	sym;
	__u64	mmap;
	__u64	dlopen;
};

static int scn_func_vaddr(Elf *elf, Elf_Scn *scn, const GElf_Shdr *sh,
			  const char *name, __u64 *vaddr)
{
	Elf_Data *data = elf_getdata(scn, NULL);
	size_t i, nr;

	if (!data || !sh->sh_entsize)
		return -ENOENT;
	nr = sh->sh_size / sh->sh_entsize;
	for (i = 0; i < nr; i++) {
		const char *sym_name;
		GElf_Sym sym;

		if (!gelf_getsym(data, (int)i, &sym))
			return -EINVAL;
		if (sym.st_shndx == SHN_UNDEF || !sym.st_value ||
		    (GELF_ST_BIND(sym.st_info) != STB_GLOBAL &&
		     GELF_ST_BIND(sym.st_info) != STB_WEAK))
			continue;
		sym_name = elf_strptr(elf, sh->sh_link, sym.st_name);
		if (!sym_name || strcmp(sym_name, name))
			continue;
		/* An IFUNC's address is its resolver's, not the function's. */
		if (GELF_ST_TYPE(sym.st_info) != STT_FUNC)
			return -EINVAL;
		*vaddr = sym.st_value;
		return 0;
	}
	return -ENOENT;
}

/*
 * The address of the function name relative to where the file maps,
 * which is what the uprobe adds to the start of the file's first
 * mapping: the dynamic symbols first, then the static ones.
 */
static int elf_func_vaddr(const char *path, const char *name, __u64 *vaddr)
{
	static const __u32 types[] = { SHT_DYNSYM, SHT_SYMTAB };
	Elf *elf;
	int fd, ret = -ENOENT;
	__u32 t;

	if (elf_version(EV_CURRENT) == EV_NONE)
		return -EINVAL;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	elf = elf_begin(fd, ELF_C_READ_MMAP, NULL);
	if (!elf || elf_kind(elf) != ELF_K_ELF) {
		ret = -EINVAL;
		goto out;
	}
	for (t = 0; t < ARRAY_SIZE(types) && ret == -ENOENT; t++) {
		Elf_Scn *scn = NULL;

		while (ret == -ENOENT && (scn = elf_nextscn(elf, scn))) {
			GElf_Shdr sh;

			if (!gelf_getshdr(scn, &sh)) {
				ret = -EINVAL;
				break;
			}
			if (sh.sh_type == types[t])
				ret = scn_func_vaddr(elf, scn, &sh, name, vaddr);
		}
	}
out:
	if (elf)
		elf_end(elf);
	close(fd);
	return ret;
}

static int resolve_func(const char *path, const char *name, __u64 *vaddr)
{
	int ret = elf_func_vaddr(path, name, vaddr);

	if (ret)
		pr_err("cannot find function %s in %s: %s", name, path,
		       strerror(-ret));
	return ret;
}

static int resolve_addrs(const struct replace_spec *spec, const char *libc,
			 struct replace_addrs *addrs)
{
	int ret;

	ret = resolve_func(spec->so_path, spec->sym, &addrs->sym);
	if (!ret)
		ret = resolve_func(libc, "mmap", &addrs->mmap);
	if (!ret)
		ret = resolve_func(libc, "dlopen", &addrs->dlopen);
	return ret;
}

static struct bpf_map *rodata_map(struct bpf_object *obj)
{
	struct bpf_map *m;

	bpf_object__for_each_map(m, obj) {
		const char *name = bpf_map__name(m);
		size_t n = strlen(name);

		if (n >= 7 && !strcmp(name + n - 7, ".rodata"))
			return m;
	}
	return NULL;
}

/* The len bytes of the rodata variable var set to val. */
static int rodata_set(struct bpf_object *obj, const char *var,
		      const void *val, size_t len)
{
	const struct btf_var_secinfo *vsi;
	const struct btf_type *sec;
	struct bpf_map *map;
	struct btf *btf;
	size_t size = 0;
	__u32 i, vlen;
	__s32 sec_id;
	__u8 *data;

	btf = bpf_object__btf(obj);
	map = rodata_map(obj);
	if (!btf || !map)
		return -ENOENT;
	sec_id = btf__find_by_name_kind(btf, ".rodata", BTF_KIND_DATASEC);
	if (sec_id < 0)
		return -ENOENT;
	data = bpf_map__initial_value(map, &size);
	if (!data)
		return -ENOENT;
	sec = btf__type_by_id(btf, (__u32)sec_id);
	vsi = btf_var_secinfos(sec);
	vlen = btf_vlen(sec);
	for (i = 0; i < vlen; i++, vsi++) {
		const struct btf_type *t = btf__type_by_id(btf, vsi->type);
		const char *name = btf__name_by_offset(btf, t->name_off);

		if (!name || strcmp(name, var))
			continue;
		if (vsi->size != len || vsi->offset > size ||
		    len > size - vsi->offset)
			return -EINVAL;
		memcpy(data + vsi->offset, val, len);
		return 0;
	}
	return -ENOENT;
}

static int rodata_set_str(struct bpf_object *obj, const char *var,
			  const char *s, size_t cap)
{
	char buf[REPLACE_PATH_MAX] = {};

	if (cap > sizeof(buf) || strscpy(buf, s, cap) < 0)
		return -ENAMETOOLONG;
	return rodata_set(obj, var, buf, cap);
}

static const char *file_name(const char *path)
{
	const char *slash = strrchr(path, '/');

	return slash ? slash + 1 : path;
}

/*
 * The name the library at so_path is signed and installed under: its
 * file name, never its DT_SONAME, which may hold bytes a name may not.
 */
static const char *library_name(const char *so_path)
{
	const char *name = file_name(so_path);

	if (upatch_name_valid(name) && strlen(name) < UPATCH_SO_NAME_MAX)
		return name;
	pr_err("the file name of %s is not 1 to %u characters of [A-Za-z0-9._-], not starting with '.'",
	       so_path, UPATCH_SO_NAME_MAX - 1);
	return NULL;
}

/* Where the target installs the library lib of upatch, as the program holds it. */
static int installed_path(const char *upatch, const char *lib, char path[REPLACE_PATH_MAX])
{
	if (!upatch_so_path(path, REPLACE_PATH_MAX, upatch, lib))
		return 0;
	pr_err("%s/%s/%s does not fit the %u bytes the program holds the path of its library in",
	       UPATCH_SO_DIR, upatch, lib, REPLACE_PATH_MAX);
	return -ENAMETOOLONG;
}

static int bake_rodata(struct bpf_object *obj, const char *name, const char *lib,
		       const struct replace_spec *spec, const struct replace_addrs *addrs)
{
	__u64 sym = addrs->sym, mmap = addrs->mmap, dlopen = addrs->dlopen;
	char so_path[REPLACE_PATH_MAX];
	int ret;

	ret = installed_path(name, lib, so_path);
	if (ret)
		return ret;
	ret = rodata_set_str(obj, "replace_so_path", so_path,
			     REPLACE_PATH_MAX);
	if (!ret)
		ret = rodata_set_str(obj, "replace_so_name", lib,
				     REPLACE_NAME_MAX);
	if (!ret)
		ret = rodata_set_str(obj, "replace_libc_name",
				     file_name(spec->libc_path),
				     REPLACE_NAME_MAX);
	if (!ret)
		ret = rodata_set(obj, "replace_sym_off", &sym, sizeof(sym));
	if (!ret)
		ret = rodata_set(obj, "replace_mmap_off", &mmap, sizeof(mmap));
	if (!ret)
		ret = rodata_set(obj, "replace_dlopen_off", &dlopen,
				 sizeof(dlopen));
	if (ret)
		pr_err("cannot set the replacement rodata of %s: %s", name,
		       strerror(-ret));
	return ret;
}

static int libc_build_id(const char *path, __u8 id[UPATCH_BUILD_ID_MAX],
			 __u32 *id_len)
{
	int fd, ret;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	ret = elf_build_id_fd(fd, id, id_len);
	close(fd);
	if (ret)
		pr_err("cannot read the build ID of %s: %s", path,
		       strerror(-ret));
	return ret;
}

/*
 * The UPBI block that requires the libc at libc_path, a path on the
 * target, at the build of libc, the file read for it.
 */
static int compose_binary_ids(const char *libc_path, const char *libc, struct replace_out *out)
{
	struct upatch_binary_ids block = {
		.magic = cpu_to_le32(UPATCH_BINARY_ID_MAGIC),
		.version = cpu_to_le32(UPATCH_BINARY_ID_VERSION),
		.nr_ids = cpu_to_le32(1),
	};
	size_t path_len = strlen(libc_path);
	struct upatch_binary_id record;
	__u8 id[UPATCH_BUILD_ID_MAX];
	__u32 id_len = 0, len;
	__u8 *p;
	int ret;

	if (libc_path[0] != '/' || path_len >= UPATCH_UPROBE_PATH_MAX)
		return -EINVAL;
	ret = libc_build_id(libc, id, &id_len);
	if (ret)
		return ret;
	len = (__u32)(sizeof(block) + sizeof(record) + path_len + id_len);
	p = xmalloc(len);
	if (!p)
		return -ENOMEM;
	out->binary_ids = p;
	out->binary_ids_len = len;
	record.path_len = cpu_to_le32((__u32)path_len);
	record.build_id_len = cpu_to_le32(id_len);
	memcpy(p, &block, sizeof(block));
	p += sizeof(block);
	memcpy(p, &record, sizeof(record));
	p += sizeof(record);
	memcpy(p, libc_path, path_len);
	memcpy(p + path_len, id, id_len);
	return 0;
}

/* The SLIB section of one library, the file at so_path, under the name lib. */
static int compose_section(const char *so_path, const char *lib, struct replace_out *out)
{
	struct upatch_so_header h = { .count = cpu_to_le32(1) };
	size_t so_len = 0, name_len = strlen(lib);
	struct upatch_so_entry e;
	__u8 *so = NULL, *p;
	__u32 len;
	int ret;

	ret = read_file(so_path, UPATCH_FILE_MAX, &so, &so_len);
	if (ret) {
		pr_err("cannot read %s: %s", so_path, strerror(-ret));
		return ret;
	}
	if (!so_len ||
	    check_add_overflow((__u32)(sizeof(h) + sizeof(e) + name_len), (__u32)so_len, &len)) {
		ret = -EINVAL;
		goto out;
	}
	p = xmalloc(len);
	if (!p) {
		ret = -ENOMEM;
		goto out;
	}
	out->section = p;
	out->section_len = len;
	e.name_len = cpu_to_le32((__u32)name_len);
	e.len = cpu_to_le32((__u32)so_len);
	memcpy(p, &h, sizeof(h));
	p += sizeof(h);
	memcpy(p, &e, sizeof(e));
	p += sizeof(e);
	memcpy(p, lib, name_len);
	memcpy(p + name_len, so, so_len);
out:
	xfree(so, so_len + 1);
	return ret;
}

void replace_out_free(struct replace_out *out)
{
	xfree(out->section, out->section_len);
	xfree(out->binary_ids, out->binary_ids_len);
	*out = (struct replace_out){};
}

int replace_prepare(struct bpf_object *obj, const char *name,
		    const struct replace_spec *spec, struct uprobe_source *src,
		    struct replace_out *out)
{
	const char *lib = library_name(spec->so_path);
	struct replace_addrs addrs = {};
	struct uprobe_read libc;
	int ret;

	if (!lib)
		return -EINVAL;
	ret = uprobe_source_open(src, spec->libc_path, &libc);
	if (ret) {
		pr_err("cannot open the libc %s: %s", spec->libc_path,
		       strerror(-ret));
		return ret;
	}
	ret = resolve_addrs(spec, libc.path, &addrs);
	if (!ret)
		ret = bake_rodata(obj, name, lib, spec, &addrs);
	if (!ret)
		ret = compose_section(spec->so_path, lib, out);
	if (!ret)
		ret = compose_binary_ids(spec->libc_path, libc.path, out);
	uprobe_read_close(&libc);
	if (ret)
		replace_out_free(out);
	return ret;
}

static int dynamic_soname(Elf *elf, Elf_Scn *scn, const GElf_Shdr *sh,
			  char *buf, size_t cap)
{
	Elf_Data *data = elf_getdata(scn, NULL);
	size_t i, nr;

	if (!data || !sh->sh_entsize)
		return -ENOENT;
	nr = sh->sh_size / sh->sh_entsize;
	for (i = 0; i < nr; i++) {
		const char *soname;
		GElf_Dyn dyn;

		if (!gelf_getdyn(data, (int)i, &dyn))
			return -EINVAL;
		if (dyn.d_tag == DT_NULL)
			break;
		if (dyn.d_tag != DT_SONAME)
			continue;
		soname = elf_strptr(elf, sh->sh_link, dyn.d_un.d_val);
		if (!soname || !soname[0] || strchr(soname, '/'))
			return -EINVAL;
		return strscpy(buf, soname, cap) < 0 ? -ENAMETOOLONG : 0;
	}
	return -ENOENT;
}

/* The DT_SONAME of the library at path, which rtld matches names to. */
static int elf_soname(const char *path, char *buf, size_t cap)
{
	Elf_Scn *scn = NULL;
	int fd, ret = -ENOENT;
	Elf *elf;

	if (elf_version(EV_CURRENT) == EV_NONE)
		return -EINVAL;
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return -errno;
	elf = elf_begin(fd, ELF_C_READ_MMAP, NULL);
	if (!elf || elf_kind(elf) != ELF_K_ELF) {
		ret = -EINVAL;
		goto out;
	}
	while ((scn = elf_nextscn(elf, scn))) {
		GElf_Shdr sh;

		if (!gelf_getshdr(scn, &sh)) {
			ret = -EINVAL;
			break;
		}
		if (sh.sh_type == SHT_DYNAMIC) {
			ret = dynamic_soname(elf, scn, &sh, buf, cap);
			break;
		}
	}
out:
	if (elf)
		elf_end(elf);
	close(fd);
	return ret;
}

int redirect_prepare(struct bpf_object *obj, const char *name,
		     const char *so_path, struct replace_out *out)
{
	char path[REPLACE_PATH_MAX], soname[REPLACE_NAME_MAX];
	const char *lib = library_name(so_path);
	int ret;

	if (!lib)
		return -EINVAL;
	ret = elf_soname(so_path, soname, sizeof(soname));
	if (ret) {
		pr_err("cannot read the DT_SONAME of %s: %s", so_path,
		       ret == -ENOENT ? "the library has none" :
		       strerror(-ret));
		return ret;
	}
	ret = installed_path(name, lib, path);
	if (ret)
		return ret;
	ret = rodata_set_str(obj, "redirect_path", path, REPLACE_PATH_MAX);
	if (!ret)
		ret = rodata_set_str(obj, "redirect_soname", soname,
				     REPLACE_NAME_MAX);
	if (ret) {
		pr_err("cannot set the redirect rodata of %s: %s", name,
		       strerror(-ret));
		return ret;
	}
	return compose_section(so_path, lib, out);
}
