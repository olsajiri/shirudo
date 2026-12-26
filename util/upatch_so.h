/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Copyright (c) 2026 Authors of shirudo
 *
 * The shared libraries of the loaded upatches that carry one, each
 * sealed under UPATCH_SO_DIR, where a uprobe of the upatch makes a process
 * load it.
 */

#ifndef SHIRUDO_UTIL_UPATCH_SO_H
#define SHIRUDO_UTIL_UPATCH_SO_H

#include <stddef.h>

#include <shirudo/misc.h>

/**
 * upatch_so_dir_prepare() - make or check UPATCH_SO_DIR
 *
 * The directory is made 0755 and labelled. One that is there must be
 * root's, not writable by others, and labelled.
 *
 * Return: 0, -EPERM for a directory of someone else's making, or -errno.
 */
int __must_check upatch_so_dir_prepare(void);

/**
 * upatch_so_install() - write the library of a upatch, sealed
 * @upatch: name of the upatch
 * @so: the library
 * @len: its size
 *
 * The file is 0644, readable by every process a uprobe makes load it, and
 * takes the place of one an earlier load left there.
 *
 * Return: 0 or -errno.
 */
int upatch_so_install(const char *upatch, const void *so, size_t len) __must_check;

/**
 * upatch_so_remove() - remove the library of a upatch
 * @upatch: name of the upatch
 *
 * Return: 0, also when there is none, or -errno.
 */
int upatch_so_remove(const char *upatch) __must_check;

#endif
