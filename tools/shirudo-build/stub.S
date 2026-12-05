/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The x86-64 userspace trampoline that a --replace-func upatch writes
 * into a traced process. A uprobe at a replaced function's entry sends
 * the thread's first call here; the stub loads the shipped library with
 * the process's own dlopen(), resolves the replacement and tail-jumps to
 * it, so one uprobe hit is enough. Later calls take the resolved address
 * from the per-thread data page without a hit beyond the first.
 *
 * The stub is entered exactly as the replaced function is: the original
 * integer argument registers hold the arguments, %rax the vector-register
 * count of a variadic call, %r10 a static chain, and the caller's return
 * address is on top of the stack with %rsp % 16 == 8. The replacement and
 * the original both receive that state untouched.
 *
 * %r11 points at the data page, a scratch register the System V ABI lets
 * the stub clobber. The builder patches only the movabs immediate, with
 * the page's address; everything else is position-independent.
 *
 * To run the original the stub jumps, through the data page, to the
 * function's own entry, the one address with an endbr64 an indirect jump
 * may land on, which re-fires the uprobe. The BPF program then reads the
 * state the stub left and runs the original instruction out of line
 * rather than send the thread here again. A direct jump would reach the
 * body past the endbr64 with no landing pad, but only within two
 * gigabytes, too near for a page the kernel maps far from the executable.
 *
 * Data page layout, filled by the BPF program before the first hit:
 *   0   state		0 none, 1 resolving, 2 resolved, 3 failed
 *   8   resolved_fn	the replacement's address once resolved
 *   16  dlopen		the process's dlopen()
 *   24  sym_off		the replacement's offset in the library
 *   32  entry		the replaced function's entry, for the fallback
 *   40  path		the library's installed path, NUL-terminated
 */

	.text
	.globl	shirudo_replace_stub_begin
	.globl	shirudo_replace_stub_end
	.globl	shirudo_replace_stub_movabs

shirudo_replace_stub_begin:
	endbr64
shirudo_replace_stub_movabs:
	movabs	$0xda7ada7ada7ada7a, %r11	/* data page; patched */
	cmpq	$2, (%r11)			/* resolved? */
	je	.Lfast
	cmpq	$0, (%r11)			/* first call on this thread? */
	jne	.Lfallback			/* resolving or failed: run original */
	movq	$1, (%r11)			/* resolving: block a nested call */
	pushq	%rdi
	pushq	%rsi
	pushq	%rdx
	pushq	%rcx
	pushq	%r8
	pushq	%r9
	pushq	%r10
	pushq	%rax
	pushq	%r11
	/*
	 * dlopen() stores vector registers on an aligned stack, so align
	 * it to 16 across the call whatever alignment the uprobe fired at.
	 * The frame keeps the caller's return address, above these saves,
	 * untouched.
	 */
	pushq	%rbp
	movq	%rsp, %rbp
	andq	$-16, %rsp
	leaq	40(%r11), %rdi			/* the library's path */
	movl	$2, %esi			/* RTLD_NOW */
	call	*16(%r11)			/* dlopen */
	movq	%rbp, %rsp
	popq	%rbp
	popq	%r11
	testq	%rax, %rax
	jz	.Lfail
	movq	(%rax), %rax			/* the handle's link_map l_addr */
	addq	24(%r11), %rax			/* + the symbol's offset */
	movq	%rax, 8(%r11)			/* cache the replacement */
	movq	$2, (%r11)			/* resolved, after the address */
	popq	%rax
	popq	%r10
	popq	%r9
	popq	%r8
	popq	%rcx
	popq	%rdx
	popq	%rsi
	popq	%rdi
	jmp	*8(%r11)			/* tail-jump to the replacement */
.Lfail:
	movq	$3, (%r11)			/* failed: run original from now on */
	popq	%rax
	popq	%r10
	popq	%r9
	popq	%r8
	popq	%rcx
	popq	%rdx
	popq	%rsi
	popq	%rdi
.Lfallback:
	/*
	 * Jump to the function's entry, past the data page, to re-fire the
	 * uprobe and let the BPF program run the original out of line. The
	 * entry's endbr64 is a valid landing pad for this indirect jump.
	 */
	jmp	*32(%r11)
.Lfast:
	jmp	*8(%r11)			/* tail-jump to the cached replacement */
shirudo_replace_stub_end:
