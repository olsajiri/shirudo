// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * Replace OpenSSL_version of the runtime image's libcrypto with the
 * function of the library given to shirudo build --replace-func, in every
 * program that calls it.
 */

#include "func_replace.h"

char _license[] SEC("license") = "Dual BSD/GPL";

REPLACE_FUNC(OpenSSL_version);

SEC("uprobe.multi.s//usr/lib/x86_64-linux-gnu/libcrypto.so.3:OpenSSL_version")
int replace_openssl_version(struct pt_regs *ctx)
{
	return func_replace(ctx, OpenSSL_version);
}
