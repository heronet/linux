/* SPDX-License-Identifier: GPL-2.0 */
/*
 * The Biometrics subsystem core
 *
 * Copyright (C) 2027 Siratul Islam <siratul.islam@linux.dev>
 */

#ifndef _BIOMETRICS_CORE_H_
#define _BIOMETRICS_CORE_H_

#include <linux/bits.h>
#include <linux/cdev.h>
#include <linux/compiler_attributes.h>
#include <linux/device.h>
#include <linux/kfifo.h>
#include <linux/kthread.h>
#include <linux/ktime.h>
#include <linux/mutex.h>
#include <linux/minmax.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/wait.h>

#include <linux/biometrics/biometrics.h>

extern const struct file_operations biometrics_fops;

struct biometric_device {
	struct device dev;
	struct cdev cdev;

	const struct biometric_ops *ops;
	const struct biometric_profile *profiles;
	u32 num_profiles;
	u32 modalities;

	/* for serialization etc. of the devie itself */
	struct mutex lock;
	bool opened;
	struct kthread_worker *worker;
	struct kthread_work work;

	struct biometric_capture_request request;
	u64 request_id;
	ktime_t capture_deadline;
	bool needs_removal;

	/* protects request states. mainly between userspace and worker threads */
	spinlock_t request_lock;
	bool request_active;
	bool cancel_requested;
	bool outcome_reported;

	wait_queue_head_t waitq;
	DECLARE_KFIFO(events, struct biometric_event, 32);
	/* for event serialization */
	struct mutex event_read_lock;

	u8 priv[] __aligned(BIOMETRICS_DMA_MINALIGN);
};

void biometric_close_session(struct biometric_device *bdev);

int biometric_prepare_request(struct biometric_device *bdev,
			      const struct biometric_start *start);
int biometric_queue_request(struct biometric_device *bdev);
int biometric_cancel_request(struct biometric_device *bdev, u64 request_id);

const struct biometric_profile *biometric_find_profile(struct biometric_device *bdev, u32 modality);

static inline bool
biometric_samples_supported(const struct biometric_profile *p, u32 count)
{
	return in_range(count, 1, BITS_PER_TYPE(p->enroll_samples_mask)) &&
	       (p->enroll_samples_mask & BIOMETRIC_SAMPLE_COUNT(count));
}

static inline bool
biometric_id_valid(const struct biometric_profile *p, u32 id)
{
	return (!p->id_min && !p->id_max) || (id >= p->id_min && id <= p->id_max);
}

#endif
