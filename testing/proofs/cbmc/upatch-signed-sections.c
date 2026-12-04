// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The signed sections of a .upatch, read from its data before any
 * signature is checked, for data of LEN bytes, each length proofs.list
 * names, with one section where it can hold a name: util/upatch.c keeps
 * sections only behind a valid trailer that the directory ends at, each
 * inside the data and below the directory, the name terminated, the
 * library not empty, the path and build ID of a required binary filling
 * their section, none of a directory with a reserved word set or a tag
 * unknown or repeated, and no length or count without them.
 * upatch-binary-id.c proves what the path holds.
 */

#define PROOF_MEMCHR_QUANTIFIED
#include "proof.h"
#include "../../../util/upatch.c"

#define NAMED_LEN	(UPATCH_NAME_MAX + \
			 sizeof(struct upatch_signed_section) + \
			 sizeof(struct upatch_signed_trailer))

static bool below(const struct upatch *u, const void *p, size_t len,
		  __u32 dir_off)
{
	const __u8 *b = p;

	return b >= u->map && b <= u->map + dir_off &&
	       len <= (size_t)(u->map + dir_off - b);
}

/* The bit of a tag the format knows, 0 for any other. */
static __u32 tag_bit(__u32 tag)
{
	switch (tag) {
	case UPATCH_SECTION_NAME:
		return 1;
	case UPATCH_SECTION_ATTACH:
		return 2;
	case UPATCH_SECTION_UNLOAD:
		return 4;
	case UPATCH_SECTION_DECODERS:
		return 8;
	case UPATCH_SECTION_POLICY_LABELS:
		return 16;
	case UPATCH_SECTION_TYPE:
		return 32;
	case UPATCH_SECTION_JAR:
		return 64;
	case UPATCH_SECTION_CONFIG:
		return 128;
	case UPATCH_SECTION_SO:
		return 256;
	case UPATCH_SECTION_BINARY_ID:
		return 512;
	default:
		return 0;
	}
}

/* An entry with a reserved word set, a tag the format lacks or one seen before. */
static bool directory_broken(const struct upatch *u, __u32 dir_off, __u32 nr)
{
	__u32 seen = 0, i;

	for (i = 0; i < nr; i++) {
		const struct upatch_signed_section *s =
			(const void *)(u->map + dir_off + i * sizeof(*s));
		__u32 bit = tag_bit(get_le32(&s->tag));

		if (get_le32(&s->reserved) || !bit || (seen & bit))
			return true;
		seen |= bit;
	}
	return false;
}

static bool kept_any(const struct upatch *u)
{
	return u->signed_name || u->signed_attach ||
	       u->signed_unload_payload || u->signed_policy_labels ||
	       u->decoder_blob || u->signed_type || u->signed_jar ||
	       u->signed_config || u->signed_so || u->signed_binary_id.path;
}

/* A path and a build ID behind it, both within their limits, below the directory. */
static bool binary_id_sound(const struct upatch *u, __u32 dir_off)
{
	const struct binary_id *id = &u->signed_binary_id;

	return id->path_len && id->path_len < UPATCH_UPROBE_PATH_MAX &&
	       id->build_id_len && id->build_id_len <= UPATCH_BUILD_ID_MAX &&
	       id->build_id == (const __u8 *)id->path + id->path_len &&
	       below(u, id->path, (size_t)id->path_len + id->build_id_len, dir_off);
}

static void forgotten(const struct upatch *u)
{
	__CPROVER_assert(!u->signed_attach_len &&
			 !u->signed_policy_labels_len &&
			 !u->nr_decoders &&
			 !u->signed_policy_map_idx &&
			 !u->signed_socket_policy_map_idx &&
			 !u->signed_jar_len &&
			 !u->signed_so_len &&
			 !u->signed_binary_id.path_len &&
			 !u->signed_binary_id.build_id &&
			 !u->signed_binary_id.build_id_len,
			 "no length, count or map without a section");
}

void harness(void)
{
	const struct upatch_signed_trailer *tr;
	const size_t len = LEN;
	struct upatch u = {};
	__u32 dir_off, nr;

	u.map = any_bytes(len);
	tr = len < sizeof(*tr) ? NULL :
	     (const void *)(u.map + len - sizeof(*tr));
	if (len >= NAMED_LEN)
		__CPROVER_assume(get_le32(&tr->nr_sections) <= 1);
	u.map_size = len;
	u.hdr.data_len = len;
	/*
	 * No length here holds a policy labels section, which
	 * upatch-policy-labels.c proves; without maps, CBMC sees that the
	 * section is refused before its labels are read, and a config
	 * binding before it names a map.
	 */
	u.hdr.nr_maps = 0;
	parse_signed_sections(&u);
	if (!kept_any(&u)) {
		forgotten(&u);
		return;
	}
	dir_off = get_le32(&tr->dir_off);
	nr = get_le32(&tr->nr_sections);
	__CPROVER_assert(get_le32(&tr->magic) == UPATCH_SIGNED_TRAILER_MAGIC &&
			 get_le32(&tr->version) == UPATCH_SIGNED_VERSION &&
			 nr && nr <= UPATCH_SIGNED_SECTIONS_MAX,
			 "a valid trailer");
	__CPROVER_assert((__u64)dir_off + nr *
			 sizeof(struct upatch_signed_section) ==
			 len - sizeof(*tr),
			 "the directory ends where the trailer begins");
	__CPROVER_assert(!directory_broken(&u, dir_off, nr),
			 "nothing kept of a directory with a reserved word, unknown or repeated tag");
	__CPROVER_assert(!u.signed_name ||
			 (below(&u, u.signed_name, UPATCH_NAME_MAX, dir_off) &&
			  memchr(u.signed_name, '\0', UPATCH_NAME_MAX)),
			 "a terminated name below the directory");
	__CPROVER_assert(!u.signed_attach ||
			 (u.signed_attach_len &&
			  below(&u, u.signed_attach, u.signed_attach_len,
				dir_off)),
			 "attach metadata below the directory");
	__CPROVER_assert(!u.signed_unload_payload ||
			 below(&u, u.signed_unload_payload,
			       UPATCH_PAYLOAD_HASH_LEN, dir_off),
			 "an unload digest below the directory");
	__CPROVER_assert(!u.signed_type ||
			 below(&u, u.signed_type, sizeof(__le32), dir_off),
			 "a payload type below the directory");
	__CPROVER_assert(!u.signed_jar ||
			 (u.signed_jar_len &&
			  below(&u, u.signed_jar, u.signed_jar_len, dir_off)),
			 "a jar below the directory");
	__CPROVER_assert(!u.signed_config, "no config binding without a map");
	__CPROVER_assert(!u.signed_so ||
			 (u.signed_so_len &&
			  below(&u, u.signed_so, u.signed_so_len, dir_off)),
			 "a library below the directory");
	__CPROVER_assert(!u.signed_binary_id.path || binary_id_sound(&u, dir_off),
			 "a required binary's path and build ID below the directory");
	__CPROVER_assert(!u.signed_policy_labels, "no policy labels");
	__CPROVER_assert(!u.decoder_blob ||
			 (u.nr_decoders &&
			  below(&u, u.decoder_blob,
				sizeof(struct upatch_decoder_blob) +
				(size_t)u.nr_decoders *
				sizeof(struct upatch_decoder_entry),
				dir_off)),
			 "decoders below the directory");
}
