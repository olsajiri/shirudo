// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The sealed shared libraries of the loaded upatches that carry one.
 */

#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#include "paths.h"
#include "seal.h"
#include "upatch_so.h"

/*
 * The label is what the seal protects: an unlabelled directory here is
 * one root made, whose libraries root could swap.
 */
static int so_dir_check(void)
{
	struct stat st;

	if (lstat(UPATCH_SO_DIR, &st))
		return -errno;
	if (!S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022) ||
	    !seal_parent_labeled(UPATCH_SO_DIR "/."))
		return -EPERM;
	return 0;
}

int upatch_so_dir_prepare(void)
{
	int ret;

	if (mkdir(UPATCH_SO_DIR, 0755)) {
		if (errno != EEXIST)
			return -errno;
		return so_dir_check();
	}
	ret = chmod(UPATCH_SO_DIR, 0755) ? -errno : seal_label(UPATCH_SO_DIR);
	if (ret) {
		rmdir(UPATCH_SO_DIR);
		return ret;
	}
	return 0;
}

int upatch_so_install(const char *upatch, const void *so, size_t len)
{
	char path[PATH_MAX];
	int ret;

	ret = upatch_so_path(path, sizeof(path), upatch);
	if (!ret)
		ret = upatch_so_dir_prepare();
	if (!ret)
		ret = seal_write_file_mode(path, so, len, 0644);
	return ret;
}

int upatch_so_remove(const char *upatch)
{
	char path[PATH_MAX];
	int ret;

	ret = upatch_so_path(path, sizeof(path), upatch);
	if (ret)
		return ret;
	if (unlink(path) && errno != ENOENT)
		return -errno;
	return 0;
}
