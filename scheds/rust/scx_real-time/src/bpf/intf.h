/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Copyright (c) 2026, Oracle and/or its affiliates.
 * Copyright (c) 2026, Joseph Salisbury <joseph.salisbury@oracle.com>
 *
 * This software may be used and distributed according to the terms of the
 * GNU General Public License version 2.
 */
#ifndef __INTF_H
#define __INTF_H

#define REAL_TIME_TASK_COMM_LEN 16
#define RT_NAME_MAP_MAX_ENTRIES 256
#define RT_CONTROL_MAP_MAX_ENTRIES 1

#ifndef __VMLINUX_H__
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long u64;

typedef signed char s8;
typedef signed short s16;
typedef signed int s32;
typedef signed long s64;

typedef int pid_t;
#endif /* __VMLINUX_H__ */

struct rt_name_key {
	char comm[REAL_TIME_TASK_COMM_LEN];
};

struct rt_name_config {
	u32 policy;
	u32 rt_priority;
};

struct rt_control_config {
	u32 nr_rules;
	u32 reserved;
};

#endif /* __INTF_H */
