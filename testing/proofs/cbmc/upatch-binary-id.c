// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * parse_binary_id() of util/upatch.c on a UPBI section of LEN bytes, each
 * length proofs.list names: it reads nothing outside the section and
 * accepts only an absolute path without a NUL and a build ID of 1 to
 * UPATCH_BUILD_ID_MAX bytes that together fill the section behind its
 * header, and on refusal leaves the binary unnamed.
 */

#include "proof.h"
#include "../../../util/upatch.c"

void harness(void)
{
	struct binary_id id = {};
	const __u8 *sec;

	sec = any_bytes(LEN);
	if (!parse_binary_id(sec, LEN, &id)) {
		__CPROVER_assert(!id.path && !id.path_len && !id.build_id && !id.build_id_len,
				 "a refusal leaves the binary unnamed");
		return;
	}
	__CPROVER_assert(id.path == (const char *)sec + sizeof(struct upatch_binary_id) &&
			 id.path_len && id.path_len < UPATCH_UPROBE_PATH_MAX &&
			 id.path[0] == '/' && !memchr(id.path, '\0', id.path_len),
			 "an absolute path without a NUL behind the header");
	__CPROVER_assert(id.build_id == (const __u8 *)id.path + id.path_len &&
			 id.build_id_len && id.build_id_len <= UPATCH_BUILD_ID_MAX &&
			 id.build_id + id.build_id_len == sec + LEN,
			 "a build ID behind its path that ends the section");
}
