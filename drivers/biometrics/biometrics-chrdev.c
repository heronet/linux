// SPDX-License-Identifier: GPL-2.0
/*
 * Biometrics subsystem character device interface
 *
 * Copyright (C) 2027 Siratul Islam <siratul.islam@linux.dev>
 */

#include <linux/poll.h>
#include <linux/nospec.h>
#include <linux/uaccess.h>
#include <linux/cleanup.h>
#include <linux/container_of.h>
#include <linux/fs.h>
#include <linux/lockdep.h>
#include <linux/init.h>

#include <linux/biometrics/biometrics.h>

#include "biometrics-core.h"

void biometric_close_session(struct biometric_device *bdev)
{
	lockdep_assert_held(&bdev->lock);

	if (!bdev->opened)
		return;

	if (bdev->worker) {
		biometric_cancel_request(bdev, 0);
		kthread_destroy_worker(bdev->worker);
		bdev->worker = NULL;
	}

	if (bdev->ops->close)
		bdev->ops->close(bdev);

	bdev->opened = false;
}

static int biometric_open(struct inode *inode, struct file *filp)
{
	struct biometric_device *bdev;

	if (!(filp->f_mode & FMODE_READ))
		return -EACCES;

	bdev = container_of(inode->i_cdev, struct biometric_device, cdev);

	guard(mutex)(&bdev->lock);

	if (bdev->opened)
		return -EBUSY;
	if (!bdev->ops)
		return -ENODEV;

	bdev->opened = true;

	filp->private_data = bdev;

	return stream_open(inode, filp);
}

static int biometric_release(struct inode *inode, struct file *filp)
{
	struct biometric_device *bdev = filp->private_data;

	guard(mutex)(&bdev->lock);

	biometric_close_session(bdev);
	kfifo_reset(&bdev->events);

	return 0;
}

static __poll_t biometric_poll_mask(struct biometric_device *bdev)
{
	__poll_t mask = 0;

	guard(spinlock)(&bdev->request_lock);

	if (!kfifo_is_empty(&bdev->events))
		mask |= EPOLLIN | EPOLLRDNORM;

	if (!bdev->ops)
		mask |= EPOLLHUP;

	return mask;
}

static __poll_t biometric_poll(struct file *filp, poll_table *wait)
{
	struct biometric_device *bdev = filp->private_data;

	poll_wait(filp, &bdev->waitq, wait);

	return biometric_poll_mask(bdev);
}

static ssize_t biometric_read(struct file *filp, char __user *buf, size_t count, loff_t *pos)
{
	struct biometric_device *bdev = filp->private_data;
	bool nonblock = filp->f_flags & O_NONBLOCK;
	unsigned int copied;
	__poll_t mask;
	int ret;

	if (!count)
		return 0;
	if (count < sizeof(struct biometric_event))
		return -EINVAL;

	for (;;) {
		if (nonblock) {
			if (!mutex_trylock(&bdev->event_read_lock))
				return -EAGAIN;
		} else if (mutex_lock_interruptible(&bdev->event_read_lock)) {
			return -ERESTARTSYS;
		}

		mask = biometric_poll_mask(bdev);
		if (mask & EPOLLIN)
			break;

		mutex_unlock(&bdev->event_read_lock);

		if (mask & EPOLLHUP)
			return 0;

		if (nonblock)
			return -EAGAIN;

		ret = wait_event_interruptible(bdev->waitq, biometric_poll_mask(bdev));
		if (ret)
			return ret;
	}

	ret = kfifo_to_user(&bdev->events, buf, sizeof(struct biometric_event), &copied);

	mutex_unlock(&bdev->event_read_lock);

	if (ret)
		return ret;

	return copied;
}

static int biometric_get_caps(struct biometric_device *bdev,
			      struct biometric_caps __user *ucaps)
{
	struct biometric_caps caps = {};

	scoped_guard(mutex, &bdev->lock) {
		if (!bdev->ops)
			return -ENODEV;

		caps.modalities = bdev->modalities;
		caps.num_profiles = bdev->num_profiles;
	}

	if (copy_to_user(ucaps, &caps, sizeof(caps)))
		return -EFAULT;

	return 0;
}

static int biometric_get_profile(struct biometric_device *bdev,
				 struct biometric_profile_query __user *upquery)
{
	struct biometric_profile profile;
	u32 idx;

	if (get_user(idx, &upquery->index))
		return -EFAULT;

	scoped_guard(mutex, &bdev->lock) {
		if (!bdev->ops)
			return -ENODEV;

		if (idx >= bdev->num_profiles)
			return -EINVAL;

		idx = array_index_nospec(idx, bdev->num_profiles);
		profile = bdev->profiles[idx];
	}

	if (copy_to_user(&upquery->profile, &profile, sizeof(profile)))
		return -EFAULT;

	return 0;
}

static int biometric_start(struct biometric_device *bdev,
			   struct biometric_start __user *ustart)
{
	struct biometric_start start;
	int ret;

	if (copy_from_user(&start, ustart, sizeof(start)))
		return -EFAULT;

	guard(mutex)(&bdev->lock);

	if (!bdev->ops)
		return -ENODEV;

	ret = biometric_prepare_request(bdev, &start);
	if (ret)
		return ret;

	if (put_user(bdev->request_id, &ustart->request_id))
		return -EFAULT;

	return biometric_queue_request(bdev);
}

static int biometric_cancel(struct biometric_device *bdev,
			    struct biometric_cancel __user *ucancel)
{
	u64 request_id;

	if (get_user(request_id, &ucancel->request_id))
		return -EFAULT;

	guard(mutex)(&bdev->lock);

	if (!bdev->ops)
		return -ENODEV;

	if (!request_id)
		return -EINVAL;

	return biometric_cancel_request(bdev, request_id);
}

static long biometric_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
	struct biometric_device *bdev = filp->private_data;
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case BIOMETRIC_IOC_GET_CAPS:
		return biometric_get_caps(bdev, argp);
	case BIOMETRIC_IOC_GET_PROFILE:
		return biometric_get_profile(bdev, argp);
	case BIOMETRIC_IOC_START:
		if (!(filp->f_mode & FMODE_WRITE))
			return -EACCES;
		return biometric_start(bdev, argp);
	case BIOMETRIC_IOC_CANCEL:
		if (!(filp->f_mode & FMODE_WRITE))
			return -EACCES;
		return biometric_cancel(bdev, argp);
	default:
		return -ENOTTY;
	}
}

const struct file_operations biometrics_fops = {
	.owner = THIS_MODULE,
	.open = biometric_open,
	.release = biometric_release,
	.poll = biometric_poll,
	.read = biometric_read,
	.unlocked_ioctl = biometric_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
};
