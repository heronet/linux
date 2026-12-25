// SPDX-License-Identifier: GPL-2.0
/*
 * The Biometrics subsystem core
 *
 * Copyright (C) 2027 Siratul Islam <siratul.islam@linux.dev>
 */

#include <linux/cleanup.h>
#include <linux/cdev.h>
#include <linux/slab.h>
#include <linux/container_of.h>
#include <linux/device/class.h>
#include <linux/device.h>
#include <linux/device/devres.h>
#include <linux/export.h>
#include <linux/fs.h>
#include <linux/idr.h>
#include <linux/init.h>
#include <linux/kfifo.h>
#include <linux/log2.h>
#include <linux/module.h>
#include <linux/types.h>

#include <linux/biometrics/biometrics.h>

#include "biometrics-core.h"

#define BIOMETRICS_MINORS 256

#define BIOMETRIC_MODALITIES	(BIOMETRIC_MODALITY_FINGERPRINT | \
				BIOMETRIC_MODALITY_FACE | \
				BIOMETRIC_MODALITY_PALM | \
				BIOMETRIC_MODALITY_FINGER_VEIN)

static DEFINE_IDA(biometrics_ida);

static dev_t biometrics_devt;

static const struct class biometrics_class = {
	.name = "biometrics",
};

static void biometric_device_release(struct device *dev)
{
	struct biometric_device *bdev;

	bdev = container_of(dev, struct biometric_device, dev);

	ida_free(&biometrics_ida, bdev->dev.id);
	kfree(bdev);
}

static void biometric_device_put(void *data)
{
	struct biometric_device *bdev = data;

	put_device(&bdev->dev);
}

static void biometric_device_unregister(void *data)
{
	struct biometric_device *bdev = data;

	scoped_guard(mutex, &bdev->lock) {
		biometric_close_session(bdev);

		scoped_guard(spinlock, &bdev->request_lock)
			bdev->ops = NULL;
	}

	wake_up_interruptible(&bdev->waitq);
	cdev_device_del(&bdev->cdev, &bdev->dev);
}

const struct biometric_profile *biometric_find_profile(struct biometric_device *bdev, u32 modality)
{
	for (unsigned int i = 0; i != bdev->num_profiles; ++i)
		if (bdev->profiles[i].modality == modality)
			return &bdev->profiles[i];

	return NULL;
}

static int biometric_validate_profiles(struct biometric_device *bdev,
				       const struct biometric_ops *ops)
{
	const struct biometric_profile *p;
	bool has_auto = false;
	u32 modalities = 0;
	u32 supported = 0;
	u32 features = 0;

	if (ops->enroll)
		supported |= BIOMETRIC_CAP_ENROLL_ID | BIOMETRIC_CAP_ENROLL_AUTO_ID;
	if (ops->verify)
		supported |= BIOMETRIC_CAP_VERIFY;
	if (ops->identify)
		supported |= BIOMETRIC_CAP_IDENTIFY | BIOMETRIC_CAP_IDENTIFY_CONTINUOUS;
	if (ops->delete)
		supported |= BIOMETRIC_CAP_DELETE;
	if (ops->list)
		supported |= BIOMETRIC_CAP_LIST;

	for (unsigned int i = 0; i != bdev->num_profiles; ++i) {
		p = &bdev->profiles[i];

		if (p->features & ~supported)
			return -EINVAL;

		features |= p->features;

		if (p->id_min > p->id_max)
			return -EINVAL;

		if ((p->enroll_samples || p->enroll_samples_mask) &&
		    !(p->features & (BIOMETRIC_CAP_ENROLL_ID | BIOMETRIC_CAP_ENROLL_AUTO_ID)))
			return -EINVAL;

		if (p->enroll_samples && p->enroll_samples_mask &&
		    !biometric_samples_supported(p, p->enroll_samples))
			return -EINVAL;

		if (p->timeout_step_ms || p->timeout_max_ms) {
			if (!p->timeout_step_ms || !p->timeout_max_ms ||
			    p->timeout_max_ms % p->timeout_step_ms)
				return -EINVAL;
		}

		if (p->modality == BIOMETRIC_MODALITY_AUTO) {
			if (has_auto || !p->features ||
			    (p->features &
			     (BIOMETRIC_CAP_VERIFY | BIOMETRIC_CAP_DELETE |
			      BIOMETRIC_CAP_LIST)))
				return -EINVAL;

			has_auto = true;
			continue;
		}

		if (!is_power_of_2(p->modality) ||
		    (p->modality & ~BIOMETRIC_MODALITIES) ||
		    (p->modality & modalities))
			return -EINVAL;

		modalities |= p->modality;
	}

	if (!modalities || !features)
		return -EINVAL;

	bdev->modalities = modalities;

	return 0;
}

struct biometric_device *devm_biometric_device_alloc(struct device *parent,
						     size_t sizeof_priv)
{
	struct biometric_device *bdev;
	int id;

	if (!parent)
		return NULL;

	bdev = kzalloc_flex(*bdev, priv, sizeof_priv);
	if (!bdev)
		return NULL;

	id = ida_alloc_max(&biometrics_ida, BIOMETRICS_MINORS - 1, GFP_KERNEL);
	if (id < 0) {
		kfree(bdev);
		return NULL;
	}

	device_initialize(&bdev->dev);

	bdev->dev.class = &biometrics_class;
	bdev->dev.id = id;
	bdev->dev.devt = biometrics_devt + id;
	bdev->dev.parent = parent;
	bdev->dev.release = biometric_device_release;
	mutex_init(&bdev->lock);
	spin_lock_init(&bdev->request_lock);
	init_waitqueue_head(&bdev->waitq);
	INIT_KFIFO(bdev->events);
	mutex_init(&bdev->event_read_lock);

	if (dev_set_name(&bdev->dev, "biometric%d", id)) {
		put_device(&bdev->dev);
		return NULL;
	}

	if (sizeof_priv)
		dev_set_drvdata(&bdev->dev, bdev->priv);

	if (devm_add_action_or_reset(parent, biometric_device_put, bdev))
		return NULL;

	cdev_init(&bdev->cdev, &biometrics_fops);
	bdev->cdev.owner = THIS_MODULE;

	return bdev;
}
EXPORT_SYMBOL(devm_biometric_device_alloc);

void *biometric_priv(const struct biometric_device *bdev)
{
	return dev_get_drvdata(&bdev->dev);
}
EXPORT_SYMBOL(biometric_priv);

int devm_biometric_device_register(struct biometric_device *bdev,
				   const struct biometric_ops *ops,
				   const struct biometric_profile *profiles,
				   u32 num_profiles)
{
	int ret;

	if (!ops || !profiles || !num_profiles)
		return -EINVAL;

	bdev->profiles = profiles;
	bdev->num_profiles = num_profiles;

	ret = biometric_validate_profiles(bdev, ops);
	if (ret)
		return ret;

	ret = devm_add_action(bdev->dev.parent, biometric_device_unregister,
			      bdev);
	if (ret)
		return ret;

	guard(mutex)(&bdev->lock);

	ret = cdev_device_add(&bdev->cdev, &bdev->dev);
	if (ret) {
		dev_err(&bdev->dev, "failed to add device: %d\n", ret);
		devm_remove_action(bdev->dev.parent,
				   biometric_device_unregister, bdev);
		return ret;
	}

	bdev->ops = ops;

	return 0;
}
EXPORT_SYMBOL(devm_biometric_device_register);

static int __init biometrics_init(void)
{
	int ret;

	ret = class_register(&biometrics_class);
	if (ret) {
		pr_err("biometrics: failed to register class");
		return ret;
	}

	ret = alloc_chrdev_region(&biometrics_devt, 0, BIOMETRICS_MINORS,
				  "biometrics");
	if (ret) {
		pr_err("biometrics: failed to allocate chrdev");
		class_unregister(&biometrics_class);
		return ret;
	}

	return 0;
}

static void __exit biometrics_exit(void)
{
	unregister_chrdev_region(biometrics_devt, BIOMETRICS_MINORS);
	class_unregister(&biometrics_class);
}

subsys_initcall(biometrics_init);
module_exit(biometrics_exit);

MODULE_AUTHOR("Siratul Islam <siratul.islam@linux.dev>");
MODULE_DESCRIPTION("The Biometrics Subsystem");
MODULE_LICENSE("GPL");
