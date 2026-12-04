/* SPDX-License-Identifier: GPL-2.0+ WITH Linux-syscall-note */
/*
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 */

#ifndef _UAPI_LINUX_KAIROS_H
#define _UAPI_LINUX_KAIROS_H

#include <linux/types.h>
#include <uapi/linux/eventpoll.h>

/* Kairos event masks, lifted from eventpoll.h */

#ifdef __x86_64__
#define KAIROS_PACKED __attribute__((packed))
#else
#define KAIROS_PACKED
#endif

#define KAIROS_MASK		(O_CLOEXEC)

typedef enum {
	KAIROS_READ,        // Requesting a read of the fd
	KAIROS_WRITE,       // Requesting a write of the fd
	KAIROS_ACCEPT,      // Requesting an accept4 on the fd (will imply SOCK_NONBLOCK)
	KAIROS_VEC,         // Give the struct iovec array at buf with len items to the kernel
	KAIROS_CLOSE,		// Requesting the close of the fd
	NR_ACTIONS      // Error checking
} kairos_action_t;

struct kairos_event {
	int32_t		fd;
	int32_t		result;
	void		__user *buf;
	uint64_t	len;
	void		(*work_fn)(struct kairos_event *arg);
	union {
		kairos_action_t	type;
		uint64_t	pad;
	};
} KAIROS_PACKED;

#endif
