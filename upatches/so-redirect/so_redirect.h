/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Make the dynamic linker load the library the upatch ships wherever a
 * process asks for one by the library's DT_SONAME, from a uprobe at the
 * entry of glibc's _dl_map_new_object(), on x86-64.
 */

#ifndef SO_REDIRECT_H
#define SO_REDIRECT_H

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#define REDIRECT_PATH_MAX	128
#define REDIRECT_NAME_MAX	64
/* The longest name looked at; a longer one is left as it is. */
#define REDIRECT_READ_MAX	256

#define REDIRECT_PAGE_SIZE	4096

#define PROT_READ	0x1

/*
 * Set by shirudo build --redirect-so: where the target installs the
 * library, and the library's DT_SONAME.
 */
const volatile char redirect_path[REDIRECT_PATH_MAX];
const volatile char redirect_soname[REDIRECT_NAME_MAX];

enum redirect_count {
	REDIRECT_DONE,
	REDIRECT_ERR_STORAGE,
	REDIRECT_ERR_MMAP,
	REDIRECT_ERR_WRITE,
	REDIRECT_COUNT_MAX,
};

/*
 * The page that holds the path, one per process: rtld copies the name
 * before _dl_map_new_object() returns, so a later load can take the page
 * again.
 */
struct redirect_page {
	__u64	exec_id;	/* task->self_exec_id the page is for */
	__u64	addr;
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct redirect_page);
} redirect_pages SEC(".maps");

/* Loads redirected, and why others that matched were left alone. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, REDIRECT_COUNT_MAX);
	__type(key, __u32);
	__type(value, __u64);
} redirect_counts SEC(".maps");

static __always_inline void redirect_count(enum redirect_count what)
{
	__u32 key = what;
	__u64 *count;

	count = bpf_map_lookup_elem(&redirect_counts, &key);
	if (count)
		(*count)++;
}

/* The start of the last component of the len bytes of name, NUL included. */
static __always_inline __u32 base_off(const char *name, __u32 len)
{
	__u32 i, off = 0;

	for (i = 0; i < REDIRECT_READ_MAX && i < len; i++)
		if (name[i] == '/')
			off = i + 1;
	return off;
}

static __always_inline bool is_soname(const char *name, __u32 off)
{
	__u32 i;

	for (i = 0; i < REDIRECT_NAME_MAX; i++) {
		char c = name[(off + i) & (REDIRECT_READ_MAX - 1)];

		if (off + i >= REDIRECT_READ_MAX || c != redirect_soname[i])
			return false;
		if (!c)
			return true;
	}
	return false;
}

/*
 * The path is written through a read-only mapping, as bpf_copy_to_user()
 * writes the way ptrace() does, and written again on every load, so
 * that a process which changed the page still loads the library. Two
 * threads do not take the page at once: rtld holds dl_load_lock around
 * every _dl_map_new_object() but the ones before main(), which run on one
 * thread.
 */
static __always_inline __u64 path_page(struct task_struct *task)
{
	struct redirect_page *pg;
	__u64 exec_id, addr;

	/*
	 * group_leader is an RCU pointer, which a sleepable program passes
	 * to bpf_task_storage_get() only inside an RCU section. The storage
	 * stays valid after it, where the kfuncs that sleep run.
	 */
	bpf_rcu_read_lock();
	pg = bpf_task_storage_get(&redirect_pages, task->group_leader, NULL,
				  BPF_LOCAL_STORAGE_GET_F_CREATE);
	bpf_rcu_read_unlock();
	if (!pg) {
		redirect_count(REDIRECT_ERR_STORAGE);
		return 0;
	}
	exec_id = BPF_CORE_READ(task, self_exec_id);
	if (pg->addr && pg->exec_id == exec_id &&
	    !bpf_copy_to_user((void *)pg->addr, (const void *)redirect_path,
			      sizeof(redirect_path), 0))
		return pg->addr;
	addr = bpf_user_anon_mmap(REDIRECT_PAGE_SIZE, PROT_READ);
	if ((long)addr < 0 || !addr) {
		redirect_count(REDIRECT_ERR_MMAP);
		return 0;
	}
	if (bpf_copy_to_user((void *)addr, (const void *)redirect_path,
			     sizeof(redirect_path), 0)) {
		bpf_user_munmap(addr, REDIRECT_PAGE_SIZE);
		redirect_count(REDIRECT_ERR_WRITE);
		return 0;
	}
	pg->exec_id = exec_id;
	pg->addr = addr;
	return addr;
}

/*
 * At the entry of _dl_map_new_object(loader, name, type, trace_mode,
 * mode, nsid): name, in rsi, is what the process asked for, before rtld
 * searches its paths. A name whose last component is the DT_SONAME is
 * replaced with the installed path, which rtld then opens as it is.
 */
static __always_inline int so_redirect(struct pt_regs *ctx)
{
	struct task_struct *task = bpf_get_current_task_btf();
	char name[REDIRECT_READ_MAX];
	__u64 page;
	int len;

	len = bpf_copy_from_user_str(name, sizeof(name), (void *)ctx->si, 0);
	if (len <= 0 || len == sizeof(name))
		return 0;
	if (!is_soname(name, base_off(name, len)))
		return 0;
	page = path_page(task);
	if (!page)
		return 0;
	ctx->si = page;
	redirect_count(REDIRECT_DONE);
	return 0;
}

#endif /* SO_REDIRECT_H */
