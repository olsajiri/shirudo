// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Replace fooFunc of the func-replace-many test target and barFunc of the
 * library it links with the two functions of the one library given to
 * shirudo build --replace-func.
 */

#include "func_replace.h"

char _license[] SEC("license") = "Dual BSD/GPL";

REPLACE_FUNC(fooFunc);
REPLACE_FUNC(barFunc);

SEC("uprobe.multi.s//tmp/shirudo-test-func-replace-many-target:fooFunc")
int replace_foo(struct pt_regs *ctx)
{
	return func_replace(ctx, fooFunc);
}

SEC("uprobe.multi.s//tmp/libshirudo-test-func-replace-many.so.1:barFunc")
int replace_bar(struct pt_regs *ctx)
{
	return func_replace(ctx, barFunc);
}
