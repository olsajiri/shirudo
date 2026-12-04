// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Replace fooFunc of the func-replace test target with the function the
 * library given to shirudo build --replace-func holds.
 */

#include "func_replace.h"

char _license[] SEC("license") = "Dual BSD/GPL";

REPLACE_FUNC(fooFunc);

SEC("uprobe.multi.s//tmp/shirudo-test-func-replace-target:fooFunc")
int replace_foo(struct pt_regs *ctx)
{
	return func_replace(ctx, fooFunc);
}
