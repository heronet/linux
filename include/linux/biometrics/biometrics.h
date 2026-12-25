/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Biometrics driver API
 *
 * Copyright (C) 2027 Siratul Islam <siratul.islam@linux.dev>
 */

#ifndef _LINUX_BIOMETRICS_H
#define _LINUX_BIOMETRICS_H

#include <linux/device.h>
#include <linux/types.h>

#include <uapi/linux/biometrics.h>

/* Borrowed from IIO */
#define BIOMETRICS_DMA_MINALIGN MAX(ARCH_DMA_MINALIGN, sizeof(s64))

struct biometric_device;
struct biometric_capture_request {
	struct biometric_device *bdev;
	u32 operation;
	struct biometric_record_ref target;
	u32 timeout_ms;
	u32 enroll_samples;
	bool auto_id;
	bool continuous;
};

struct biometric_ops {
	void (*close)(struct biometric_device *bdev);
	int (*enroll)(const struct biometric_capture_request *req);
	int (*verify)(const struct biometric_capture_request *req);
	int (*identify)(const struct biometric_capture_request *req);
	void (*cancel)(const struct biometric_capture_request *req);
	int (*detect)(const struct biometric_capture_request *req, bool *present);
	int (*delete)(struct biometric_device *bdev, const struct biometric_record_ref *ref);
	int (*list)(struct biometric_device *bdev, u64 *cursor,
		    struct biometric_record_ref *refs, unsigned int max_refs);
};

struct biometric_device *devm_biometric_device_alloc(struct device *parent,
						     size_t sizeof_priv);
int devm_biometric_device_register(struct biometric_device *bdev,
				   const struct biometric_ops *ops,
				   const struct biometric_profile *profiles,
				   const u32 num_profiles);
void *biometric_priv(const struct biometric_device *bdev);

bool biometric_request_cancelled(const struct biometric_capture_request *req);
int __must_check biometric_check_cancel_or_timeout(const struct biometric_capture_request *req);
int __must_check biometric_wait_for_presence(const struct biometric_capture_request *req);

int __must_check biometric_report_guidance(const struct biometric_capture_request *req, u32 guidance);
int __must_check biometric_report_progress(const struct biometric_capture_request *req, u32 completed);
int __must_check biometric_report_enrolled(const struct biometric_capture_request *req,
					   const struct biometric_record_ref *ref);
int __must_check biometric_report_match(const struct biometric_capture_request *req,
					const struct biometric_match_result *match);
int __must_check biometric_report_no_match(const struct biometric_capture_request *req, u32 reason);

#endif
