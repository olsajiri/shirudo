/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The shared libraries of the loaded upatches that carry any, each
 * sealed in its upatch's directory under UPATCH_SO_DIR, where a uprobe of
 * the upatch makes a process load it.
 */

#ifndef SHIRUDO_UTIL_UPATCH_SO_H
#define SHIRUDO_UTIL_UPATCH_SO_H

#include <stddef.h>

#include <shirudo/misc.h>

/*
 * UPATCH_SO_DIR made 0755 and labelled, or, when it is there, checked to
 * be root's, not writable by others, and labelled. 0, -EPERM for one of
 * someone else's making, or -errno.
 */
int __must_check upatch_so_dir_prepare(void);

/*
 * The library name of upatch written sealed and 0644, readable by every
 * process a uprobe makes load it, in the directory of upatch, which is
 * made or checked as UPATCH_SO_DIR is. 0 or -errno.
 */
int upatch_so_install(const char *upatch, const char *name, const void *so,
		      size_t len) __must_check;

#endif
