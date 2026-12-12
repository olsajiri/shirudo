/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Make the dynamic linker load the library the upatch ships wherever a
 * process asks for one by the library's DT_SONAME, from uprobes at the
 * entries of glibc's _dl_map_new_object() and _dl_new_object(), on x86-64.
 */

#ifndef LIB_REPLACE_H
#define LIB_REPLACE_H

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#define REPLACE_PATH_MAX	128
#define REPLACE_NAME_MAX	64
/* The longest name looked at; a longer one is left as it is. */
#define REPLACE_READ_MAX	256

#define REPLACE_PAGE_SIZE	4096

#define PROT_READ	0x1

/*
 * Set by shirudo build --replace-lib: where the target installs the
 * library, and the library's DT_SONAME.
 */
const volatile char replace_lib_path[REPLACE_PATH_MAX];
const volatile char replace_lib_soname[REPLACE_NAME_MAX];

enum replace_count {
	REPLACE_DONE,
	REPLACE_ERR_STORAGE,
	REPLACE_ERR_MMAP,
	REPLACE_ERR_WRITE,
	REPLACE_COUNT_MAX,
};

/*
 * The page that holds the path, one per process: rtld copies the name
 * before _dl_map_new_object() returns, so a later load can take the page
 * again.
 */
struct replace_page {
	__u64	exec_id;	/* task->self_exec_id the page is for */
	__u64	addr;
	__u64	asked;		/* the name the page stands in for, 0 for none */
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct replace_page);
} replace_pages SEC(".maps");

/* Loads given the library, and why others that matched were left alone. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, REPLACE_COUNT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} replace_counts SEC(".maps");

static __always_inline void replace_count(enum replace_count what)
{
	__u32 key = what;
	__u64 *count;

	count = bpf_map_lookup_elem(&replace_counts, &key);
	if (count)
		(*count)++;
}

/* Whether the last component of name is the DT_SONAME. */
static __always_inline bool is_soname(const char *name)
{
	int slash = bpf_strrchr(name, '/');
	__u32 off = slash < 0 ? 0 : slash + 1;

	/* The string fits name, and so does off; the mask tells the verifier. */
	barrier_var(off);
	off &= REPLACE_READ_MAX - 1;
	return !bpf_strcmp(name + off, (const char *)replace_lib_soname);
}

/*
 * The path is written through a read-only mapping, as bpf_copy_to_user()
 * writes the way ptrace() does, and written again on every load, so
 * that a process which changed the page still loads the library. Two
 * threads do not take the page at once: rtld holds dl_load_lock around
 * every _dl_map_new_object() but the ones before main(), which run on one
 * thread.
 */
static __always_inline struct replace_page *process_page(struct task_struct *task, __u64 flags)
{
	struct replace_page *pg;

	/*
	 * group_leader is an RCU pointer, which a sleepable program passes
	 * to bpf_task_storage_get() only inside an RCU section. The storage
	 * stays valid after it, where the kfuncs that sleep run.
	 */
	bpf_rcu_read_lock();
	pg = bpf_task_storage_get(&replace_pages, task->group_leader, NULL, flags);
	bpf_rcu_read_unlock();
	return pg;
}

static __always_inline __u64 path_page(struct task_struct *task, __u64 asked)
{
	struct replace_page *pg;
	__u64 exec_id, addr;

	pg = process_page(task, BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!pg) {
		replace_count(REPLACE_ERR_STORAGE);
		return 0;
	}
	exec_id = BPF_CORE_READ(task, self_exec_id);
	if (pg->addr && pg->exec_id == exec_id &&
	    !bpf_copy_to_user((void *)pg->addr, (const void *)replace_lib_path,
			      sizeof(replace_lib_path), 0)) {
		pg->asked = asked;
		return pg->addr;
	}
	addr = bpf_user_anon_mmap(REPLACE_PAGE_SIZE, PROT_READ);
	if ((long)addr < 0 || !addr) {
		replace_count(REPLACE_ERR_MMAP);
		return 0;
	}
	if (bpf_copy_to_user((void *)addr, (const void *)replace_lib_path,
			     sizeof(replace_lib_path), 0)) {
		bpf_user_munmap(addr, REPLACE_PAGE_SIZE);
		replace_count(REPLACE_ERR_WRITE);
		return 0;
	}
	pg->exec_id = exec_id;
	pg->addr = addr;
	pg->asked = asked;
	return addr;
}

/*
 * At the entry of _dl_map_new_object(loader, name, type, trace_mode,
 * mode, nsid): name, in rsi, is what the process asked for, before rtld
 * searches its paths. A name whose last component is the DT_SONAME is
 * replaced with the installed path, which rtld then opens as it is.
 */
static __always_inline int lib_replace(struct pt_regs *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	char name[REPLACE_READ_MAX];
	__u64 page;
	int len;

	len = bpf_copy_from_user_str(name, sizeof(name), (void *)ctx->si, 0);
	if (len <= 0 || len == sizeof(name))
		return 0;
	if (!is_soname(name))
		return 0;
	page = path_page(task, ctx->si);
	if (!page)
		return 0;
	ctx->si = page;
	replace_count(REPLACE_DONE);
	return 0;
}

/*
 * At the entry of _dl_new_object(realname, libname, type, loader, mode,
 * nsid), which _dl_map_new_object() calls for the file it opened with its
 * name as libname, in rsi: the name rtld knows the object by, beside the
 * path of its file. The check of the symbol versions a program requires
 * looks the library up by the name in the program's DT_VERNEED, so the
 * library is given the name the process asked for, not the page's path.
 */
static __always_inline int lib_replace_name(struct pt_regs *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct replace_page *pg;

	pg = process_page(task, 0);
	if (!pg || !pg->asked || ctx->si != pg->addr)
		return 0;
	if (pg->exec_id == BPF_CORE_READ(task, self_exec_id))
		ctx->si = pg->asked;
	pg->asked = 0;
	return 0;
}

#endif /* LIB_REPLACE_H */
