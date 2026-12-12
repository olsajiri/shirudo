// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Load the library given to shirudo build --replace-lib wherever a
 * process on the test VM's Ubuntu 26.04 asks for one by its DT_SONAME.
 */

#include "lib_replace.h"

char _license[] SEC("license") = "Dual BSD/GPL";

SEC("uprobe.multi.s//usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2:_dl_map_new_object")
int replace_lib(struct pt_regs *ctx)
{
	return lib_replace(ctx);
}

SEC("uprobe.multi.s//usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2:_dl_new_object")
int replace_lib_name(struct pt_regs *ctx)
{
	return lib_replace_name(ctx);
}
