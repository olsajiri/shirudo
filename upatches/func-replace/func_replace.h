/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */

/*
 * Redirect calls of a function to one in a shared library the upatch
 * ships, from a uprobe at its entry, on x86-64. The first call of a
 * replaced function on a thread writes a small trampoline into the
 * process and sends the thread there; the trampoline loads the library
 * with the process's own dlopen(), resolves the replacement and jumps to
 * it. One uprobe hit is enough, and later calls need none beyond the
 * first.
 *
 * A upatch replaces several functions with one program each, all with
 * functions of the one library:
 *
 *	REPLACE_FUNC(fooFunc);
 *
 *	SEC("uprobe.multi.s//usr/bin/app:fooFunc")
 *	int replace_foo(struct pt_regs *ctx)
 *	{
 *		return func_replace(ctx, fooFunc);
 *	}
 *
 * On the first hit for a function on a thread the program, in enter_func():
 *
 *	reads the three bytes after the probe to confirm the function
 *	starts with endbr64, finds libc for dlopen()'s address, maps a
 *	read-write data page and a read-execute code page, fills the data
 *	page with the library's path and what the trampoline needs, writes
 *	the trampoline (tools/shirudo-build/stub.S) into the code page with
 *	the data page's address patched in, and points the thread at the
 *	code page.
 *
 * The trampoline, not the program, calls dlopen(), so the thread reaches
 * the replacement in that one hit. It reports its outcome in the data
 * page: once it has resolved the replacement, every later hit for the
 * function on the thread points the thread at the code page again, and
 * the trampoline jumps straight to the resolved address.
 *
 * To run the original the trampoline cannot jump to it directly, since
 * the kernel maps the code page too far for a direct jump's reach, so it
 * jumps to the function's entry, which re-fires the uprobe. The program
 * then reads the outcome the trampoline left and runs the original
 * instruction out of line rather than send the thread to the code page
 * again. It does so when the trampoline's dlopen() failed, and for a call
 * made from a library constructor while dlopen() runs. A function whose
 * entry is not endbr64, a process without the named libc, a failed
 * mapping or a failed write leaves the function as it is the same way,
 * for this call and every later one, from the first hit. The reasons
 * resolutions fail are counted in replace_errors.
 *
 * bpf_user_anon_mmap(), bpf_copy_to_user() and bpf_copy_from_user() sleep,
 * so the program that calls func_replace() is a uprobe.multi.s, which
 * shirudo allows to map and write user memory only inside a signed
 * loader.
 */

#ifndef FUNC_REPLACE_H
#define FUNC_REPLACE_H

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>

#define REPLACE_PATH_MAX	128
#define REPLACE_NAME_MAX	64
#define REPLACE_STUB_MAX	256

#define REPLACE_PAGE_SIZE	4096

#define PROT_READ	0x1
#define PROT_WRITE	0x2
#define PROT_EXEC	0x4

/*
 * Set by shirudo build --replace-func: the library's installed path,
 * libc's file name, the offset of dlopen() in libc, the trampoline's
 * bytes and the offset the program patches in it -- the movabs immediate
 * that holds the data page's address.
 */
const volatile char replace_so_path[REPLACE_PATH_MAX];
const volatile __u64 replace_libc_name[REPLACE_NAME_MAX / 8];
const volatile __u64 replace_dlopen_off;
const volatile __u8 replace_stub[REPLACE_STUB_MAX];
const volatile __u32 replace_stub_dataptr_off;

/*
 * The address of the library's function fn from where the library loads,
 * set by the --replace-func that names fn. The build fails for a function
 * declared here that no option names, and for the reverse.
 */
#define REPLACE_FUNC(fn)	const volatile __u64 replace_sym_off__##fn

/* The body of the program on the function that fn replaces. */
#define func_replace(ctx, fn)	enter_func(ctx, replace_sym_off__##fn)

enum replace_stage {
	STAGE_FRESH,		/* no trampoline on this thread yet */
	STAGE_ACTIVE,		/* a trampoline is set; its outcome is not yet known */
	STAGE_RESOLVED,		/* the trampoline resolved; send every call to it */
	STAGE_GIVEUP,		/* run the original from now on */
};

enum replace_error {
	REPLACE_ERR_STORAGE,
	REPLACE_ERR_NO_LIBC,
	REPLACE_ERR_NO_ENDBR,
	REPLACE_ERR_MMAP,
	REPLACE_ERR_WRITE,
	REPLACE_ERR_MAX,
};

/* What a thread keeps for one replaced function, and after the first hit. */
struct replace_state {
	__u32	stage;		/* enum replace_stage */
	__u32	pad;
	__u64	exec_id;	/* task->self_exec_id the state is for */
	__u64	code_page;	/* the trampoline, once set */
	__u64	data_page;	/* the trampoline's data, for its outcome */
};

/*
 * The head of the data page the trampoline reads; the library's path
 * follows it at REPLACE_HEAD_LEN. The offsets match
 * tools/shirudo-build/stub.S; a change here changes the stub. The path
 * is written straight from the signed rodata, because a copy of a const
 * volatile array through the BPF stack reads as zero.
 */
struct replace_head {
	__u64	state;		/* 0 none, 1 resolving, 2 resolved, 3 failed */
	__u64	resolved_fn;	/* the replacement's address once resolved */
	__u64	dlopen;		/* the process's dlopen() */
	__u64	sym_off;	/* the replacement's offset in the library */
	__u64	entry;		/* the replaced function's entry, for the fallback */
};

enum replace_data_state {
	REPLACE_NONE,		/* the trampoline has not run yet */
	REPLACE_RESOLVING,	/* the trampoline is inside dlopen() */
	REPLACE_RESOLVED,	/* the trampoline resolved the replacement */
	REPLACE_FAILED,		/* dlopen() or the resolution failed */
};

#define REPLACE_HEAD_LEN	sizeof(struct replace_head)

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct replace_state);
} replace_states SEC(".maps");

/* Why resolutions failed, which then leave the function as it is. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, REPLACE_ERR_MAX);
	__type(key, __u32);
	__type(value, __u64);
} replace_errors SEC(".maps");

static __always_inline void replace_count(enum replace_error err)
{
	__u32 key = err;
	__u64 *count;

	count = bpf_map_lookup_elem(&replace_errors, &key);
	if (count)
		(*count)++;
}

static __always_inline bool name_is(const __u64 *name,
				    const volatile __u64 *want)
{
	int i;

	for (i = 0; i < REPLACE_NAME_MAX / 8; i++)
		if (name[i] != want[i])
			return false;
	return true;
}

/* The start of the lowest mapping of the file named want, 0 for none. */
static __always_inline __u64 library_base(struct task_struct *task,
					  const volatile __u64 *want)
{
	struct vm_area_struct *vma;

	bpf_for_each(task_vma, vma, task, 0) {
		__u64 name[REPLACE_NAME_MAX / 8] = {};
		const unsigned char *p;

		p = BPF_CORE_READ(vma, vm_file, f_path.dentry, d_name.name);
		if (!p || bpf_probe_read_kernel_str(name, sizeof(name), p) <= 0)
			continue;
		if (name_is(name, want))
			return vma->vm_start;
	}
	return 0;
}

/* Leave the function as it is, for this call and every later one. */
static __always_inline void give_up(struct replace_state *st,
				    enum replace_error err)
{
	st->stage = STAGE_GIVEUP;
	replace_count(err);
}

/* The probe's int3 sits on endbr64's first byte, so check the other three. */
static __always_inline bool entry_is_endbr(__u64 entry)
{
	__u8 tail[3];

	if (bpf_copy_from_user(tail, sizeof(tail), (const void *)(entry + 1)))
		return false;
	return tail[0] == 0x0f && tail[1] == 0x1e && tail[2] == 0xfa;
}

/*
 * Write the data page: the head from the stack, then the path straight
 * from the signed rodata, which a copy through the stack reads as zero.
 */
static __always_inline int write_data(__u64 page, __u64 libc, __u64 sym_off,
				      __u64 entry)
{
	struct replace_head head = {
		.dlopen = libc + replace_dlopen_off,
		.sym_off = sym_off,
		.entry = entry,
	};

	if (bpf_copy_to_user((void *)page, &head, sizeof(head), 0) ||
	    bpf_copy_to_user((void *)(page + REPLACE_HEAD_LEN),
			     (const void *)replace_so_path, REPLACE_PATH_MAX, 0))
		return -1;
	return 0;
}

/*
 * Write the trampoline to the code page, from the signed rodata straight
 * to user memory as lib-replace writes its path, then patch the data
 * page's address into its movabs.
 */
static __always_inline int write_stub(__u64 code, __u64 data_page)
{
	__u32 dptr = replace_stub_dataptr_off;

	if (dptr > REPLACE_STUB_MAX - 8)
		return -1;
	if (bpf_copy_to_user((void *)code, (const void *)replace_stub,
			     REPLACE_STUB_MAX, 0) ||
	    bpf_copy_to_user((void *)(code + dptr), &data_page, sizeof(data_page), 0))
		return -1;
	return 0;
}

static __always_inline void setup(struct pt_regs *ctx, struct task_struct *task,
				  struct replace_state *st, __u64 sym_off)
{
	__u64 entry = ctx->ip;
	__u64 libc, page, code;

	if (!entry_is_endbr(entry)) {
		give_up(st, REPLACE_ERR_NO_ENDBR);
		return;
	}
	libc = library_base(task, replace_libc_name);
	if (!libc) {
		give_up(st, REPLACE_ERR_NO_LIBC);
		return;
	}
	page = bpf_user_anon_mmap(REPLACE_PAGE_SIZE, PROT_READ | PROT_WRITE);
	if ((long)page < 0 || !page) {
		give_up(st, REPLACE_ERR_MMAP);
		return;
	}
	code = bpf_user_anon_mmap(REPLACE_PAGE_SIZE, PROT_READ | PROT_EXEC);
	if ((long)code < 0 || !code) {
		bpf_user_munmap(page, REPLACE_PAGE_SIZE);
		give_up(st, REPLACE_ERR_MMAP);
		return;
	}
	if (write_data(page, libc, sym_off, entry) ||
	    write_stub(code, page)) {
		bpf_user_munmap(page, REPLACE_PAGE_SIZE);
		bpf_user_munmap(code, REPLACE_PAGE_SIZE);
		give_up(st, REPLACE_ERR_WRITE);
		return;
	}
	st->code_page = code;
	st->data_page = page;
	st->stage = STAGE_ACTIVE;
	ctx->ip = code;
}

/*
 * The trampoline is set but its outcome is not yet known. It reports the
 * outcome in the data page's first word, and runs the original by jumping
 * back to the function's entry, which re-fires the uprobe and reaches
 * here. Read the word to decide:
 *
 *	failed		run the original from now on, so the fallback jump
 *			does not send the thread round again;
 *	resolved	send this and every later call to the trampoline;
 *	resolving	a reentrant call while dlopen() runs; run the
 *			original this once and keep waiting;
 *	none		the trampoline has not run; send the call to it.
 */
static __always_inline void active(struct pt_regs *ctx, struct replace_state *st)
{
	__u64 state = REPLACE_NONE;

	bpf_copy_from_user(&state, sizeof(state), (const void *)st->data_page);
	switch (state) {
	case REPLACE_FAILED:
		st->stage = STAGE_GIVEUP;
		break;
	case REPLACE_RESOLVED:
		st->stage = STAGE_RESOLVED;
		ctx->ip = st->code_page;
		break;
	case REPLACE_RESOLVING:
		break;
	default:
		ctx->ip = st->code_page;
		break;
	}
}

/* sym_off is the replacement's address from where the library loads. */
static __always_inline int enter_func(struct pt_regs *ctx, __u64 sym_off)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct replace_state *st;
	__u64 exec_id;

	st = bpf_task_storage_get(&replace_states, task, NULL,
				  BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!st) {
		replace_count(REPLACE_ERR_STORAGE);
		return 0;
	}
	/* An exec maps libc and the library anew, elsewhere. */
	exec_id = BPF_CORE_READ(task, self_exec_id);
	if (st->exec_id != exec_id) {
		st->stage = STAGE_FRESH;
		st->exec_id = exec_id;
		st->code_page = 0;
	}
	switch (st->stage) {
	case STAGE_RESOLVED:
		ctx->ip = st->code_page;
		break;
	case STAGE_ACTIVE:
		active(ctx, st);
		break;
	case STAGE_GIVEUP:
		break;
	case STAGE_FRESH:
		setup(ctx, task, st, sym_off);
		break;
	}
	return 0;
}

#endif /* FUNC_REPLACE_H */
