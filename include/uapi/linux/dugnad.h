/* SPDX-License-Identifier: GPL-2.0+ WITH Linux-syscall-note */
/*
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 */

#ifndef _UAPI_LINUX_DUGNAD_H
#define _UAPI_LINUX_DUGNAD_H

#include <linux/types.h>
#include <uapi/linux/eventpoll.h>

/* Dugnad event masks, lifted from eventpoll.h */

#ifdef __x86_64__
#define DUGNAD_PACKED __attribute__((packed))
#else
#define DUGNAD_PACKED
#endif

#define DUGNAD_MASK		(O_CLOEXEC)

typedef enum {
	DUGNAD_READ,        // Requesting a read of the fd
	DUGNAD_WRITE,       // Requesting a write of the fd
	DUGNAD_ACCEPT,      // Requesting an accept4 on the fd (will imply SOCK_NONBLOCK)
	DUGNAD_VEC,         // Give the struct iovec array at buf with len items to the kernel
	DUGNAD_CLOSE,		// Requesting the close of the fd
	NR_ACTIONS      // Error checking
} dugnad_action_t;

struct dugnad_event {
	int32_t		fd;
	int32_t		result;
	void		__user *buf;
	uint64_t	len;
	void		(*work_fn)(struct dugnad_event *arg);
	union {
		dugnad_action_t	type;
		uint64_t	pad;
	};
} DUGNAD_PACKED;

#endif
