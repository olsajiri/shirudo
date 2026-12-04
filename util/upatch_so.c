// SPDX-License-Identifier: BSD-2-Clause
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The sealed shared libraries of the loaded upatches that carry any.
 */

#include <errno.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

#include <shirudo/string.h>

#include "paths.h"
#include "seal.h"
#include "upatch_so.h"

/*
 * The label is what the seal protects: an unlabelled directory here is
 * one root made, whose libraries root could swap.
 */
static int so_dir_check(const char *dir)
{
	char self[PATH_MAX];
	struct stat st;

	if (strsprintf(self, sizeof(self), "%s/.", dir) < 0)
		return -ENAMETOOLONG;
	if (lstat(dir, &st))
		return -errno;
	if (!S_ISDIR(st.st_mode) || st.st_uid || (st.st_mode & 0022) || !seal_parent_labeled(self))
		return -EPERM;
	return 0;
}

static int so_dir_make(const char *dir)
{
	int ret;

	if (mkdir(dir, 0755)) {
		if (errno != EEXIST)
			return -errno;
		return so_dir_check(dir);
	}
	ret = chmod(dir, 0755) ? -errno : seal_label(dir);
	if (ret) {
		rmdir(dir);
		return ret;
	}
	return 0;
}

int upatch_so_dir_prepare(void)
{
	return so_dir_make(UPATCH_SO_DIR);
}

int upatch_so_install(const char *upatch, const char *name, const void *so, size_t len)
{
	char dir[PATH_MAX], path[PATH_MAX];
	int ret;

	ret = upatch_so_path(dir, sizeof(dir), upatch, NULL);
	if (!ret)
		ret = upatch_so_path(path, sizeof(path), upatch, name);
	if (!ret)
		ret = upatch_so_dir_prepare();
	if (!ret)
		ret = so_dir_make(dir);
	if (!ret)
		ret = seal_write_file_mode(path, so, len, 0644);
	return ret;
}
