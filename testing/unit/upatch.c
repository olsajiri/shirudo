// SPDX-License-Identifier: BSD-2-Clause
/* Copyright (c) 2026 Authors of shirudo */

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <string.h>

#include "unit.h"
#include "upatch.h"

#define ONE_PROG_LEN \
	(sizeof(struct upatch_prog_metadata) + sizeof(struct upatch_prog_entry))

static void one_raw_tracepoint(__u8 *buf, __u32 nr_maps)
{
	struct upatch_prog_metadata md = {};
	struct upatch_prog_entry prog = {};

	md.magic = cpu_to_le32(UPATCH_PROG_MAGIC);
	md.version = cpu_to_le32(UPATCH_PROG_VERSION);
	md.nr_progs = cpu_to_le32(1);
	md.nr_maps = cpu_to_le32(nr_maps);
	prog.role = cpu_to_le32(UPATCH_PROG_ROLE_ATTACH);
	prog.kind = cpu_to_le32(UPATCH_ATTACH_RAW_TRACEPOINT);
	memcpy(buf, &md, sizeof(md));
	memcpy(buf + sizeof(md), &prog, sizeof(prog));
}

static void prog_specs_take_the_signed_counts(void)
{
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];

	one_raw_tracepoint(buf, 3);
	ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 3, 1, &specs), 0);
	ASSERT_TRUE(specs);
	EXPECT_UEQ(specs[0].role, UPATCH_PROG_ROLE_ATTACH);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_RAW_TRACEPOINT);
	EXPECT_EQ(specs[0].target_fd, -1);
	prog_specs_free(specs, 1);
}

static void prog_specs_refuse_another_header_count(void)
{
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];

	one_raw_tracepoint(buf, 3);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 4, 1, &specs), -EINVAL);
	EXPECT_FALSE(specs);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 2, 1, &specs), -EINVAL);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 3, 2, &specs), -EINVAL);
	EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 3, 0, &specs), -EINVAL);
	EXPECT_FALSE(specs);
}

#define KPROBE_BLOCK_LEN \
	(sizeof(struct upatch_kprobe_targets) + \
	 sizeof(struct upatch_kprobe_target))
#define KPROBE_NAMES_MAX	16

/* Metadata of one program whose UPKS block holds the given names. */
static __u32 one_kprobe_multi(__u8 *buf, __u32 kind, const char *names,
			      __u32 names_len, __u32 nr_syms)
{
	struct upatch_kprobe_targets targets = {};
	struct upatch_kprobe_target record = {};
	struct upatch_prog_entry prog;
	__u8 *cursor = buf + ONE_PROG_LEN;

	one_raw_tracepoint(buf, 0);
	memcpy(&prog, buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.kind = cpu_to_le32(kind);
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	targets.magic = cpu_to_le32(UPATCH_KPROBE_TARGET_MAGIC);
	targets.version = cpu_to_le32(UPATCH_KPROBE_TARGET_VERSION);
	targets.nr_targets = cpu_to_le32(1);
	record.nr_syms = cpu_to_le32(nr_syms);
	record.syms_len = cpu_to_le32(names_len);
	memcpy(cursor, &targets, sizeof(targets));
	cursor += sizeof(targets);
	memcpy(cursor, &record, sizeof(record));
	cursor += sizeof(record);
	memcpy(cursor, names, names_len);
	return (__u32)(ONE_PROG_LEN + KPROBE_BLOCK_LEN + names_len);
}

static int parse_one(const __u8 *buf, __u32 len)
{
	struct prog_spec *specs = NULL;
	int ret;

	ret = prog_specs_parse(buf, len, 0, 1, &specs);
	if (!ret)
		prog_specs_free(specs, 1);
	else
		EXPECT_FALSE(specs);
	return ret;
}

static void kprobe_multi_names_are_parsed_in_order(void)
{
	__u8 buf[ONE_PROG_LEN + KPROBE_BLOCK_LEN + KPROBE_NAMES_MAX];
	struct prog_spec *specs = NULL;
	__u32 len;

	len = one_kprobe_multi(buf, UPATCH_ATTACH_KRETPROBE_MULTI, "vfs_a\0vfs_b", 12, 2);
	ASSERT_EQ(prog_specs_parse(buf, len, 0, 1, &specs), 0);
	EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_KRETPROBE_MULTI);
	ASSERT_UEQ(specs[0].nr_kprobe_syms, 2);
	EXPECT_STREQ(specs[0].kprobe_syms[0], "vfs_a");
	EXPECT_STREQ(specs[0].kprobe_syms[1], "vfs_b");
	prog_specs_free(specs, 1);
}

static void kprobe_multi_refuses_a_malformed_list(void)
{
	__u8 buf[ONE_PROG_LEN + KPROBE_BLOCK_LEN + KPROBE_NAMES_MAX];
	const __u32 k = UPATCH_ATTACH_KPROBE_MULTI;
	__u32 len;

	len = one_kprobe_multi(buf, k, "b\0a", 4, 2);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a\0a", 4, 2);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a\0b", 4, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a", 2, 0);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "a*", 3, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "\0a", 3, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	len = one_kprobe_multi(buf, k, "abc", 3, 1);
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
}

static void kprobe_multi_block_is_exact(void)
{
	__u8 buf[ONE_PROG_LEN + KPROBE_BLOCK_LEN + KPROBE_NAMES_MAX];
	struct upatch_prog_entry prog;
	__u32 len;

	len = one_kprobe_multi(buf, UPATCH_ATTACH_KPROBE_MULTI, "a", 2, 1);
	EXPECT_EQ(parse_one(buf, len), 0);
	EXPECT_EQ(parse_one(buf, ONE_PROG_LEN), -EINVAL);
	EXPECT_EQ(parse_one(buf, len - 1), -EINVAL);
	EXPECT_EQ(parse_one(buf, len + 1), -EINVAL);

	buf[ONE_PROG_LEN] ^= 1;
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	buf[ONE_PROG_LEN] ^= 1;

	memcpy(&prog, buf + sizeof(struct upatch_prog_metadata), sizeof(prog));
	prog.target[0] = 'a';
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	prog.target[0] = '\0';
	prog.offset = cpu_to_le64(1);
	memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
}

static bool path_valid(const char *path)
{
	return policy_path_valid(path, strlen(path) + 1);
}

static void policy_path_takes_a_wildcard_in_its_last_component(void)
{
	EXPECT_TRUE(path_valid("/usr/sbin/httpd"));
	EXPECT_TRUE(path_valid("/httpd"));
	EXPECT_TRUE(path_valid("/usr/sbin/php-fpm*"));
	EXPECT_TRUE(path_valid("/usr/sbin/*fpm?.?"));
	EXPECT_TRUE(path_valid("/*"));
	EXPECT_FALSE(path_valid(""));
	EXPECT_FALSE(path_valid("usr/sbin/httpd"));
	EXPECT_FALSE(path_valid("/"));
	EXPECT_FALSE(path_valid("/usr/sbin/"));
	EXPECT_FALSE(path_valid("/usr/sbin/php-fpm*/"));
	EXPECT_FALSE(path_valid("/opt/*/bin/app"));
	EXPECT_FALSE(path_valid("/opt/app?/bin/app"));
	EXPECT_FALSE(path_valid("/*/*"));
}

static void policy_path_ends_within_its_field_and_its_limit(void)
{
	char path[UPATCH_POLICY_PATH_MAX];

	memset(path, 'a', sizeof(path));
	path[0] = '/';
	EXPECT_FALSE(policy_path_valid(path, sizeof(path)));
	EXPECT_FALSE(policy_path_valid(path, 0));
	path[UPATCH_POLICY_PATH_LEN_MAX] = '\0';
	EXPECT_TRUE(policy_path_valid(path, sizeof(path)));
	EXPECT_FALSE(policy_path_valid(path, UPATCH_POLICY_PATH_LEN_MAX));
	path[UPATCH_POLICY_PATH_LEN_MAX] = 'a';
	path[UPATCH_POLICY_PATH_LEN_MAX + 1] = '\0';
	EXPECT_FALSE(policy_path_valid(path, sizeof(path)));
}

static void policy_path_pattern_is_the_last_component_with_a_wildcard(void)
{
	static const char literal[] = "/usr/sbin/httpd";
	static const char pattern[] = "/usr/sbin/php-fpm*";
	static const char in_root[] = "/v?";

	EXPECT_TRUE(!policy_path_pattern(literal));
	EXPECT_STREQ(policy_path_pattern(pattern), "php-fpm*");
	EXPECT_TRUE(policy_path_pattern(pattern) == pattern + 10);
	EXPECT_STREQ(policy_path_pattern(in_root), "v?");
}

static void kprobe_sym_is_one_plain_name(void)
{
	char name[UPATCH_KPROBE_SYM_MAX + 1];

	EXPECT_TRUE(kprobe_sym_valid("vfs_read", 8));
	EXPECT_TRUE(kprobe_sym_valid("foo.cold.1", 10));
	EXPECT_FALSE(kprobe_sym_valid("", 0));
	EXPECT_FALSE(kprobe_sym_valid("a,b", 3));
	EXPECT_FALSE(kprobe_sym_valid("a*", 2));
	EXPECT_FALSE(kprobe_sym_valid("a?", 2));
	EXPECT_FALSE(kprobe_sym_valid("a|b", 3));
	EXPECT_FALSE(kprobe_sym_valid("a b", 3));
	EXPECT_FALSE(kprobe_sym_valid("a\n", 2));
	EXPECT_FALSE(kprobe_sym_valid("a\x7f", 2));
	EXPECT_FALSE(kprobe_sym_valid("a\xc3", 2));
	memset(name, 'a', sizeof(name));
	EXPECT_TRUE(kprobe_sym_valid(name, UPATCH_KPROBE_SYM_MAX - 1));
	EXPECT_FALSE(kprobe_sym_valid(name, UPATCH_KPROBE_SYM_MAX));
}

static void header_name_is_terminated(void)
{
	char out[UPATCH_NAME_MAX + 1];
	struct upatch u = {};

	memcpy(u.hdr.name, "kernel-obs", 10);
	upatch_header_name(&u, out);
	EXPECT_STREQ(out, "kernel-obs");
	memset(u.hdr.name, 'a', sizeof(u.hdr.name));
	upatch_header_name(&u, out);
	EXPECT_EQ(strlen(out), UPATCH_NAME_MAX);
}

static void prog_name_is_what_the_kernel_takes(void)
{
	char out[16];
	struct upatch u = {};

	memcpy(u.hdr.name, "fix-cve.2026", 12);
	upatch_prog_name(&u, out, sizeof(out));
	EXPECT_STREQ(out, "fix_cve.2026");
	memset(u.hdr.name, 'a', sizeof(u.hdr.name));
	upatch_prog_name(&u, out, sizeof(out));
	EXPECT_EQ(strlen(out), 15);
}

static void name_signed_is_the_header_name(void)
{
	char signed_name[UPATCH_NAME_MAX] = "fix";
	struct upatch u = {};

	memcpy(u.hdr.name, "fix", 3);
	u.map = (const __u8 *)signed_name;
	EXPECT_FALSE(upatch_name_signed(&u));
	u.signed_name = signed_name;
	EXPECT_TRUE(upatch_name_signed(&u));
	u.hdr.name[2] = 'y';
	EXPECT_FALSE(upatch_name_signed(&u));
}

#define PAYLOAD "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

static void member_is_a_name_and_a_payload(void)
{
	EXPECT_TRUE(upatch_member_valid("fix", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("a\nb", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("../fix", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("", PAYLOAD));
	EXPECT_FALSE(upatch_member_valid("fix", PAYLOAD "0"));
	EXPECT_FALSE(upatch_member_valid("fix", "00"));
	EXPECT_FALSE(upatch_member_valid("fix", NULL));
}

/* A name's pin directory spells each dot in two bytes, within NAME_MAX. */
static void name_fits_its_pin_directory(void)
{
	char name[NAME_MAX + 2];

	memset(name, 'a', NAME_MAX);
	name[NAME_MAX] = '\0';
	EXPECT_TRUE(upatch_name_valid(name));
	name[NAME_MAX - 1] = '.';
	EXPECT_FALSE(upatch_name_valid(name));
	name[NAME_MAX - 1] = '\0';
	name[NAME_MAX - 2] = '.';
	EXPECT_TRUE(upatch_name_valid(name));
	memset(name, 'a', NAME_MAX + 1);
	name[NAME_MAX + 1] = '\0';
	EXPECT_FALSE(upatch_name_valid(name));
}

static void xdp_classes_come_from_xdp_programs_alone(void)
{
	struct prog_spec specs[] = {
		{ .kind = UPATCH_ATTACH_XDP, .device_classes = 1 },
		{ .kind = UPATCH_ATTACH_RAW_TRACEPOINT, .device_classes = 16 },
		{ .kind = UPATCH_ATTACH_XDP, .device_classes = 8 },
	};

	EXPECT_UEQ(prog_specs_xdp_classes(specs, 3), 9);
	EXPECT_UEQ(prog_specs_xdp_classes(specs + 1, 1), 0);
	EXPECT_UEQ(prog_specs_xdp_classes(specs, 0), 0);
}

static void xdp_masks_are_signed_and_bounded(void)
{
	struct upatch_prog_entry prog = {};
	struct prog_spec *specs = NULL;
	__u8 buf[ONE_PROG_LEN];
	__u32 mask;

	EXPECT_UEQ(sizeof(prog), 160);
	for (mask = 1; mask <= 31; mask++) {
		one_raw_tracepoint(buf, 0);
		prog.kind = cpu_to_le32(UPATCH_ATTACH_XDP);
		prog.xdp.device_classes = cpu_to_le32(mask);
		memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
		if (mask & ~(__u32)UPATCH_XDP_ALL) {
			EXPECT_TRUE(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs) < 0);
			continue;
		}
		ASSERT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), 0);
		EXPECT_UEQ(specs[0].kind, UPATCH_ATTACH_XDP);
		EXPECT_UEQ(specs[0].device_classes, mask);
		EXPECT_UEQ(specs[0].offset, 0);
		prog_specs_free(specs, 1);
	}
	for (mask = 0; mask < 7; mask++) {
		memset(&prog, 0, sizeof(prog));
		prog.kind = cpu_to_le32(UPATCH_ATTACH_XDP);
		prog.xdp.device_classes = cpu_to_le32(UPATCH_XDP_ALL);
		if (mask == 0)
			prog.xdp.device_classes = 0;
		else if (mask == 1)
			prog.xdp.device_classes = cpu_to_le32(32);
		else if (mask == 2)
			prog.xdp.reserved = cpu_to_le32(1);
		else if (mask == 3)
			prog.target[0] = 'x';
		else if (mask == 4)
			prog.map[0] = 'x';
		else if (mask == 5)
			prog.target[sizeof(prog.target) - 1] = 'x';
		else
			prog.map[sizeof(prog.map) - 1] = 'x';
		memcpy(buf + sizeof(struct upatch_prog_metadata), &prog, sizeof(prog));
		EXPECT_EQ(prog_specs_parse(buf, sizeof(buf), 0, 1, &specs), -EINVAL);
		EXPECT_FALSE(specs);
	}
}

static int parse_two_xdp(__u32 first, __u32 second, struct prog_spec **specs)
{
	__u8 buf[sizeof(struct upatch_prog_metadata) +
		 2 * sizeof(struct upatch_prog_entry)];
	struct upatch_prog_metadata md = {};
	struct upatch_prog_entry prog = {};

	md.magic = cpu_to_le32(UPATCH_PROG_MAGIC);
	md.version = cpu_to_le32(UPATCH_PROG_VERSION);
	md.nr_progs = cpu_to_le32(2);
	memcpy(buf, &md, sizeof(md));
	prog.role = cpu_to_le32(UPATCH_PROG_ROLE_ATTACH);
	prog.kind = cpu_to_le32(UPATCH_ATTACH_XDP);
	prog.xdp.device_classes = cpu_to_le32(first);
	memcpy(buf + sizeof(md), &prog, sizeof(prog));
	prog.xdp.device_classes = cpu_to_le32(second);
	memcpy(buf + sizeof(md) + sizeof(prog), &prog, sizeof(prog));
	return prog_specs_parse(buf, sizeof(buf), 0, 2, specs);
}

static void xdp_programs_select_disjoint_classes(void)
{
	struct prog_spec *specs = NULL;

	ASSERT_EQ(parse_two_xdp(UPATCH_XDP_NETWORK, UPATCH_XDP_VIRTUAL, &specs),
		  0);
	prog_specs_free(specs, 2);
	specs = NULL;
	EXPECT_EQ(parse_two_xdp(UPATCH_XDP_NETWORK | UPATCH_XDP_VIRTUAL,
				UPATCH_XDP_VIRTUAL, &specs), -EINVAL);
	EXPECT_FALSE(specs);
}

struct java_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 jar[8];
	char name[UPATCH_NAME_MAX];
	__le32 type;
	__u8 pad[4];
	struct upatch_signed_section dir[3];
	struct upatch_signed_trailer trailer;
};

#define JAVA_DATA_OFF	offsetof(struct java_fixture, jar)

static void java_section(struct java_fixture *f, __u32 i, __u32 tag,
			 size_t off, __u32 len)
{
	f->dir[i].tag = cpu_to_le32(tag);
	f->dir[i].off = cpu_to_le32(off - JAVA_DATA_OFF);
	f->dir[i].len = cpu_to_le32(len);
}

static void java_load(struct java_fixture *f, __u32 signed_type)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_JAVA);
	memcpy(f->header.name, "agent", sizeof("agent"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct java_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.data_off = cpu_to_le32(JAVA_DATA_OFF);
	f->header.data_len = cpu_to_le32(sizeof(*f) - JAVA_DATA_OFF);
	memcpy(f->jar, "PK\x03\x04jar", sizeof(f->jar));
	memcpy(f->name, "agent", sizeof("agent"));
	f->type = cpu_to_le32(signed_type);
	java_section(f, 0, UPATCH_SECTION_NAME,
		     offsetof(struct java_fixture, name), sizeof(f->name));
	java_section(f, 1, UPATCH_SECTION_JAR,
		     offsetof(struct java_fixture, jar), sizeof(f->jar));
	java_section(f, 2, UPATCH_SECTION_TYPE,
		     offsetof(struct java_fixture, type), sizeof(f->type));
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off =
		cpu_to_le32(offsetof(struct java_fixture, dir) - JAVA_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(3);
}

static void java_load_opens_with_its_jar(void)
{
	struct java_fixture f;
	struct upatch u;
	const void *jar;
	__u32 len;

	java_load(&f, UPATCH_TYPE_JAVA);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_STREQ(upatch_type_str(&u), "java");
	EXPECT_UEQ(upatch_signed_type(&u), UPATCH_TYPE_JAVA);
	EXPECT_TRUE(upatch_name_signed(&u));
	jar = upatch_signed_jar(&u, &len);
	EXPECT_UEQ(len, sizeof(f.jar));
	EXPECT_TRUE(jar && !memcmp(jar, f.jar, sizeof(f.jar)));
	upatch_close(&u);
}

static void java_header_needs_the_signed_type(void)
{
	struct java_fixture f;
	struct upatch u;

	java_load(&f, UPATCH_TYPE_BPF);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.trailer.nr_sections = cpu_to_le32(2);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.type = cpu_to_le32(3);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
}

static void java_header_carries_no_loader(void)
{
	struct java_fixture f;
	struct upatch u;

	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.loader_insns_off = f.header.signature_off;
	f.header.loader_insns_len = cpu_to_le32(8);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.nr_progs = cpu_to_le32(1);
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
	java_load(&f, UPATCH_TYPE_JAVA);
	f.header.signature_len = 0;
	EXPECT_EQ(upatch_open_memory(&f, sizeof(f), &u), -EINVAL);
}

/*
 * A BPF upatch whose signed bytes, the loader and then the data, hold a
 * second directory where a split 16 bytes earlier looks for one.
 */
struct split_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 insns[32];
	char name[UPATCH_NAME_MAX];
	struct upatch_signed_section other_dir;
	struct upatch_signed_section dir;
	struct upatch_signed_trailer trailer;
};

#define SPLIT_DATA_OFF	offsetof(struct split_fixture, name)

/* The header gives the last shift bytes of the loader to the data. */
static void split_load(struct split_fixture *f, __u32 shift)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_BPF);
	memcpy(f->header.name, "fix", sizeof("fix"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct split_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.loader_insns_off =
		cpu_to_le32(offsetof(struct split_fixture, insns));
	f->header.loader_insns_len = cpu_to_le32(sizeof(f->insns) - shift);
	f->header.data_off = cpu_to_le32(SPLIT_DATA_OFF - shift);
	f->header.data_len = cpu_to_le32(sizeof(*f) - SPLIT_DATA_OFF + shift);
	memset(f->insns, 'x', sizeof(f->insns));
	memcpy(f->name, "fix", sizeof("fix"));
	f->other_dir.tag = cpu_to_le32(UPATCH_SECTION_NAME);
	f->other_dir.len = cpu_to_le32(sizeof(f->name));
	f->dir = f->other_dir;
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off =
		cpu_to_le32(offsetof(struct split_fixture, dir) - SPLIT_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(1);
}

static void one_signature_keeps_its_sections_in_one_split(void)
{
	struct split_fixture f;
	struct upatch u;

	split_load(&f, 0);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(upatch_name_signed(&u));
	upatch_close(&u);
	split_load(&f, 16);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	EXPECT_TRUE(!upatch_signed_name(&u));
	upatch_close(&u);
}

/* A BPF load with an SLIB section of up to sizeof(so_section) bytes. */
struct so_fixture {
	struct upatch_header header;
	__u8 signature[8];
	__u8 insns[8];
	char name[UPATCH_NAME_MAX];
	__u8 so_section[192];
	struct upatch_signed_section dir[2];
	struct upatch_signed_trailer trailer;
};

#define SO_DATA_OFF	offsetof(struct so_fixture, name)

struct so_lib {
	const char *name;
	__u32 name_len;
	const char *so;
	__u32 len;
};

#define SO_LIB(name, so)	{ name, sizeof(name) - 1, so, sizeof(so) - 1 }

static const struct so_lib two_libs[] = {
	SO_LIB("libfix.so.1", "\177ELFone"),
	SO_LIB("helper.so", "\177ELFsecond"),
};

/* The section of nr libraries whose header gives count, and its length. */
static __u32 so_section(__u8 *sec, __u32 count, const struct so_lib *libs, __u32 nr)
{
	struct upatch_so_header h = { .count = cpu_to_le32(count) };
	__u8 *cursor = sec;
	__u32 i;

	memcpy(cursor, &h, sizeof(h));
	cursor += sizeof(h);
	for (i = 0; i < nr; i++) {
		struct upatch_so_entry e = {
			.name_len = cpu_to_le32(libs[i].name_len),
			.len = cpu_to_le32(libs[i].len),
		};

		memcpy(cursor, &e, sizeof(e));
		cursor += sizeof(e);
	}
	for (i = 0; i < nr; i++) {
		memcpy(cursor, libs[i].name, libs[i].name_len);
		cursor += libs[i].name_len;
		memcpy(cursor, libs[i].so, libs[i].len);
		cursor += libs[i].len;
	}
	return (__u32)(cursor - sec);
}

static void so_load(struct so_fixture *f, __u32 count, const struct so_lib *libs, __u32 nr)
{
	memset(f, 0, sizeof(*f));
	f->header.magic = cpu_to_le64(UPATCH_MAGIC);
	f->header.version = cpu_to_le32(UPATCH_VERSION);
	f->header.type = cpu_to_le32(UPATCH_TYPE_BPF);
	memcpy(f->header.name, "fix", sizeof("fix"));
	f->header.signature_off =
		cpu_to_le32(offsetof(struct so_fixture, signature));
	f->header.signature_len = cpu_to_le32(sizeof(f->signature));
	f->header.loader_insns_off =
		cpu_to_le32(offsetof(struct so_fixture, insns));
	f->header.loader_insns_len = cpu_to_le32(sizeof(f->insns));
	f->header.data_off = cpu_to_le32(SO_DATA_OFF);
	f->header.data_len = cpu_to_le32(sizeof(*f) - SO_DATA_OFF);
	memcpy(f->name, "fix", sizeof("fix"));
	f->dir[0].tag = cpu_to_le32(UPATCH_SECTION_NAME);
	f->dir[0].len = cpu_to_le32(sizeof(f->name));
	f->dir[1].tag = cpu_to_le32(UPATCH_SECTION_SO);
	f->dir[1].off = cpu_to_le32(offsetof(struct so_fixture, so_section) - SO_DATA_OFF);
	f->dir[1].len = cpu_to_le32(so_section(f->so_section, count, libs, nr));
	f->trailer.magic = cpu_to_le32(UPATCH_SIGNED_TRAILER_MAGIC);
	f->trailer.version = cpu_to_le32(UPATCH_SIGNED_VERSION);
	f->trailer.dir_off =
		cpu_to_le32(offsetof(struct so_fixture, dir) - SO_DATA_OFF);
	f->trailer.nr_sections = cpu_to_le32(2);
}

/* Whether the file opens with its libraries; refused, it keeps no section. */
static bool so_kept(struct so_fixture *f)
{
	struct upatch u;
	bool kept;

	if (upatch_open_memory(f, sizeof(*f), &u))
		return false;
	kept = upatch_signed_so(&u, 0);
	EXPECT_TRUE(kept == !!upatch_signed_name(&u));
	upatch_close(&u);
	return kept;
}

static bool so_libs_kept(__u32 count, const struct so_lib *libs, __u32 nr)
{
	struct so_fixture f;

	so_load(&f, count, libs, nr);
	return so_kept(&f);
}

static void bpf_load_carries_its_libraries_by_name(void)
{
	const struct upatch_so *so;
	struct so_fixture f;
	struct upatch u;
	__u32 i;

	so_load(&f, 2, two_libs, 2);
	ASSERT_EQ(upatch_open_memory(&f, sizeof(f), &u), 0);
	for (i = 0; i < 2; i++) {
		so = upatch_signed_so(&u, i);
		ASSERT_TRUE(so);
		EXPECT_UEQ(so->name_len, two_libs[i].name_len);
		EXPECT_TRUE(!memcmp(so->name, two_libs[i].name, so->name_len));
		EXPECT_UEQ(so->len, two_libs[i].len);
		EXPECT_TRUE(!memcmp(so->so, two_libs[i].so, so->len));
	}
	EXPECT_TRUE(!upatch_signed_so(&u, 2));
	upatch_close(&u);
}

static void library_count_is_one_to_its_limit(void)
{
	struct so_lib libs[UPATCH_SO_MAX + 1];
	char names[UPATCH_SO_MAX + 1];
	__u32 i;

	for (i = 0; i < ARRAY_SIZE(libs); i++) {
		names[i] = (char)('a' + i);
		libs[i] = (struct so_lib){ &names[i], 1, "x", 1 };
	}
	EXPECT_TRUE(so_libs_kept(UPATCH_SO_MAX, libs, UPATCH_SO_MAX));
	EXPECT_FALSE(so_libs_kept(UPATCH_SO_MAX + 1, libs, UPATCH_SO_MAX + 1));
	EXPECT_FALSE(so_libs_kept(0, libs, 0));
	/* A count the entries behind it do not match. */
	EXPECT_FALSE(so_libs_kept(1, libs, 2));
	EXPECT_FALSE(so_libs_kept(2, libs, 1));
}

static void library_name_is_a_plain_file_name(void)
{
	static const struct so_lib refused[] = {
		SO_LIB("", "x"),
		SO_LIB("dir/lib.so", "x"),
		SO_LIB(".lib.so", "x"),
		SO_LIB("lib\0.so", "x"),
		SO_LIB("libstdc++.so.6", "x"),
		SO_LIB("lib so", "x"),
	};
	char longest[UPATCH_SO_NAME_MAX];
	struct so_lib lib = { longest, 0, "x", 1 };
	__u32 i;

	for (i = 0; i < ARRAY_SIZE(refused); i++)
		EXPECT_FALSE(so_libs_kept(1, &refused[i], 1));
	memset(longest, 'n', sizeof(longest));
	lib.name_len = UPATCH_SO_NAME_MAX - 1;
	EXPECT_TRUE(so_libs_kept(1, &lib, 1));
	lib.name_len = UPATCH_SO_NAME_MAX;
	EXPECT_FALSE(so_libs_kept(1, &lib, 1));
}

static void two_libraries_do_not_share_a_name(void)
{
	static const struct so_lib same[] = {
		SO_LIB("libfix.so", "one"),
		SO_LIB("libfix.so", "two"),
	};
	static const struct so_lib prefix[] = {
		SO_LIB("libfix.so", "one"),
		SO_LIB("libfix.so.1", "two"),
	};

	EXPECT_FALSE(so_libs_kept(2, same, 2));
	EXPECT_TRUE(so_libs_kept(2, prefix, 2));
}

static void library_section_ends_with_its_last_library(void)
{
	static const struct so_lib empty = SO_LIB("libfix.so", "");
	struct upatch_so_header h;
	struct so_fixture f;
	__u32 len;

	EXPECT_FALSE(so_libs_kept(1, &empty, 1));
	so_load(&f, 2, two_libs, 2);
	len = le32_to_cpu(f.dir[1].len);
	f.dir[1].len = cpu_to_le32(len + 1);
	EXPECT_FALSE(so_kept(&f));
	f.dir[1].len = cpu_to_le32(len - 1);
	EXPECT_FALSE(so_kept(&f));
	f.dir[1].len = cpu_to_le32(sizeof(h) - 1);
	EXPECT_FALSE(so_kept(&f));
	f.dir[1].len = cpu_to_le32(len);
	EXPECT_TRUE(so_kept(&f));
	memcpy(&h, f.so_section, sizeof(h));
	h.reserved = cpu_to_le32(1);
	memcpy(f.so_section, &h, sizeof(h));
	EXPECT_FALSE(so_kept(&f));
}

#define BINARY_IDS_MAX_LEN	64

/* Metadata of one program that ends with a UPBI block of nr records. */
static __u32 one_binary_id(__u8 *buf, __u32 nr_ids, const char *path, __u32 path_len,
			   __u32 build_id_len)
{
	struct upatch_binary_ids block = {
		.magic = cpu_to_le32(UPATCH_BINARY_ID_MAGIC),
		.version = cpu_to_le32(UPATCH_BINARY_ID_VERSION),
		.nr_ids = cpu_to_le32(nr_ids),
	};
	struct upatch_binary_id record = {
		.path_len = cpu_to_le32(path_len),
		.build_id_len = cpu_to_le32(build_id_len),
	};
	__u8 *cursor = buf + ONE_PROG_LEN;

	one_raw_tracepoint(buf, 0);
	memcpy(cursor, &block, sizeof(block));
	cursor += sizeof(block);
	memcpy(cursor, &record, sizeof(record));
	cursor += sizeof(record);
	memcpy(cursor, path, path_len);
	cursor += path_len;
	memset(cursor, 0xb1, build_id_len);
	cursor += build_id_len;
	return (__u32)(cursor - buf);
}

static void metadata_names_the_builds_it_requires(void)
{
	__u8 buf[ONE_PROG_LEN + BINARY_IDS_MAX_LEN];
	struct prog_spec *specs = NULL;
	struct binary_ids ids;
	__u32 len;

	one_raw_tracepoint(buf, 0);
	ASSERT_EQ(attach_metadata_parse(buf, ONE_PROG_LEN, 0, 1, &specs, &ids), 0);
	EXPECT_UEQ(ids.nr, 0);
	prog_specs_free(specs, 1);

	len = one_binary_id(buf, 1, "/lib/libc.so.6", 14, 20);
	ASSERT_EQ(attach_metadata_parse(buf, len, 0, 1, &specs, &ids), 0);
	ASSERT_UEQ(ids.nr, 1);
	EXPECT_UEQ(ids.id[0].path_len, 14);
	EXPECT_TRUE(!memcmp(ids.id[0].path, "/lib/libc.so.6", 14));
	EXPECT_UEQ(ids.id[0].build_id_len, 20);
	EXPECT_UEQ(ids.id[0].build_id[19], 0xb1);
	prog_specs_free(specs, 1);
	/* A reader of the specs alone takes the same metadata. */
	EXPECT_EQ(parse_one(buf, len), 0);
}

static void required_build_is_an_absolute_path_and_a_build_id(void)
{
	__u8 buf[ONE_PROG_LEN + BINARY_IDS_MAX_LEN + UPATCH_BUILD_ID_MAX];
	struct upatch_binary_ids block;
	__u32 len;

	EXPECT_EQ(parse_one(buf, one_binary_id(buf, 1, "lib/libc.so.6", 13, 20)), -EINVAL);
	EXPECT_EQ(parse_one(buf, one_binary_id(buf, 1, "/lib/li\0c.so.6", 14, 20)), -EINVAL);
	EXPECT_EQ(parse_one(buf, one_binary_id(buf, 1, "/lib/libc.so.6", 0, 20)), -EINVAL);
	EXPECT_EQ(parse_one(buf, one_binary_id(buf, 1, "/lib/libc.so.6", 14, 0)), -EINVAL);
	EXPECT_EQ(parse_one(buf, one_binary_id(buf, 1, "/lib/libc.so.6", 14,
					       UPATCH_BUILD_ID_MAX + 1)), -EINVAL);
	EXPECT_EQ(parse_one(buf, one_binary_id(buf, 1, "/lib/libc.so.6", 14,
					       UPATCH_BUILD_ID_MAX)), 0);
	EXPECT_EQ(parse_one(buf, one_binary_id(buf, 0, "/lib/libc.so.6", 14, 20)), -EINVAL);
	EXPECT_EQ(parse_one(buf, one_binary_id(buf, 2, "/lib/libc.so.6", 14, 20)), -EINVAL);

	len = one_binary_id(buf, 1, "/lib/libc.so.6", 14, 20);
	EXPECT_EQ(parse_one(buf, len - 1), -EINVAL);
	buf[len] = 0;
	EXPECT_EQ(parse_one(buf, len + 1), -EINVAL);
	memcpy(&block, buf + ONE_PROG_LEN, sizeof(block));
	block.reserved = cpu_to_le32(1);
	memcpy(buf + ONE_PROG_LEN, &block, sizeof(block));
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
	block.reserved = 0;
	block.version = cpu_to_le32(UPATCH_BINARY_ID_VERSION + 1);
	memcpy(buf + ONE_PROG_LEN, &block, sizeof(block));
	EXPECT_EQ(parse_one(buf, len), -EINVAL);
}

static const struct unit_case cases[] = {
	UNIT_CASE(prog_specs_take_the_signed_counts),
	UNIT_CASE(prog_specs_refuse_another_header_count),
	UNIT_CASE(kprobe_multi_names_are_parsed_in_order),
	UNIT_CASE(kprobe_multi_refuses_a_malformed_list),
	UNIT_CASE(kprobe_multi_block_is_exact),
	UNIT_CASE(policy_path_takes_a_wildcard_in_its_last_component),
	UNIT_CASE(policy_path_ends_within_its_field_and_its_limit),
	UNIT_CASE(policy_path_pattern_is_the_last_component_with_a_wildcard),
	UNIT_CASE(kprobe_sym_is_one_plain_name),
	UNIT_CASE(header_name_is_terminated),
	UNIT_CASE(prog_name_is_what_the_kernel_takes),
	UNIT_CASE(name_signed_is_the_header_name),
	UNIT_CASE(member_is_a_name_and_a_payload),
	UNIT_CASE(name_fits_its_pin_directory),
	UNIT_CASE(xdp_classes_come_from_xdp_programs_alone),
	UNIT_CASE(xdp_masks_are_signed_and_bounded),
	UNIT_CASE(xdp_programs_select_disjoint_classes),
	UNIT_CASE(java_load_opens_with_its_jar),
	UNIT_CASE(java_header_needs_the_signed_type),
	UNIT_CASE(java_header_carries_no_loader),
	UNIT_CASE(one_signature_keeps_its_sections_in_one_split),
	UNIT_CASE(bpf_load_carries_its_libraries_by_name),
	UNIT_CASE(library_count_is_one_to_its_limit),
	UNIT_CASE(library_name_is_a_plain_file_name),
	UNIT_CASE(two_libraries_do_not_share_a_name),
	UNIT_CASE(library_section_ends_with_its_last_library),
	UNIT_CASE(metadata_names_the_builds_it_requires),
	UNIT_CASE(required_build_is_an_absolute_path_and_a_build_id),
	{}
};

UNIT_SUITE(upatch, cases);
