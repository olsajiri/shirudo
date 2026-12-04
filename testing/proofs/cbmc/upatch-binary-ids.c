// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * parse_binary_ids() of util/upatch.c on a UPBI block of LEN bytes, each
 * length proofs.list names: it reads nothing outside the block, accepts 1
 * to UPATCH_BINARY_IDS_MAX records, each an absolute path without a NUL
 * and a build ID of 1 to UPATCH_BUILD_ID_MAX bytes inside the block, and
 * on refusal leaves the position and no count.
 */

#include "proof.h"
#include "../../../util/upatch.c"

static bool inside(const void *p, size_t len, const __u8 *block, const __u8 *end)
{
	const __u8 *b = p;

	return b >= block && b <= end && len <= (size_t)(end - b);
}

void harness(void)
{
	struct binary_ids ids = {};
	const __u8 *block, *pos;
	__u32 i;
	int ret;

	block = any_bytes(LEN);
	pos = block;
	ret = parse_binary_ids(&pos, block + LEN, &ids);
	if (ret) {
		__CPROVER_assert(ret == -EINVAL && pos == block && !ids.nr,
				 "a refusal leaves the position and no count");
		return;
	}
	__CPROVER_assert(ids.nr && ids.nr <= UPATCH_BINARY_IDS_MAX, "a count within its limit");
	__CPROVER_assert(pos > block && pos <= block + LEN, "an end within the block");
	for (i = 0; i < ids.nr; i++) {
		const struct binary_id *id = &ids.id[i];

		__CPROVER_assert(id->path_len && id->path_len < UPATCH_UPROBE_PATH_MAX &&
				 inside(id->path, id->path_len, block, pos) &&
				 id->path[0] == '/' && !memchr(id->path, '\0', id->path_len),
				 "an absolute path without a NUL inside the block");
		__CPROVER_assert(id->build_id_len && id->build_id_len <= UPATCH_BUILD_ID_MAX &&
				 id->build_id == (const __u8 *)id->path + id->path_len &&
				 inside(id->build_id, id->build_id_len, block, pos),
				 "a build ID behind its path inside the block");
	}
}
