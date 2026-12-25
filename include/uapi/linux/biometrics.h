/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * Biometrics userspace API
 *
 * Copyright (C) 2027 Siratul Islam <siratul.islam@linux.dev>
 */

#ifndef _UAPI_LINUX_BIOMETRICS_H
#define _UAPI_LINUX_BIOMETRICS_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define BIOMETRIC_MODALITY_AUTO		0
#define BIOMETRIC_MODALITY_FINGERPRINT	(1 << 0)
#define BIOMETRIC_MODALITY_FACE		(1 << 1)
#define BIOMETRIC_MODALITY_PALM		(1 << 2)
#define BIOMETRIC_MODALITY_FINGER_VEIN	(1 << 3)

#define BIOMETRIC_CAP_ENROLL_ID			(1 << 0)
#define BIOMETRIC_CAP_ENROLL_AUTO_ID		(1 << 1)
#define BIOMETRIC_CAP_VERIFY			(1 << 2)
#define BIOMETRIC_CAP_IDENTIFY			(1 << 3)
#define BIOMETRIC_CAP_IDENTIFY_CONTINUOUS	(1 << 4)
#define BIOMETRIC_CAP_DELETE			(1 << 5)
#define BIOMETRIC_CAP_LIST			(1 << 6)

/*
 * for devices that can have multiple variations of required samples,
 * allow userspace to choose.
 */
#define BIOMETRIC_SAMPLE_COUNT(n) (1U << ((n) - 1))

#define BIOMETRIC_OP_ENROLL	1
#define BIOMETRIC_OP_VERIFY	2
#define BIOMETRIC_OP_IDENTIFY	3

#define BIOMETRIC_EVENT_GUIDANCE 1
#define BIOMETRIC_EVENT_PROGRESS 2
#define BIOMETRIC_EVENT_ENROLLED 3
#define BIOMETRIC_EVENT_MATCH	 4
#define BIOMETRIC_EVENT_NO_MATCH 5
#define BIOMETRIC_EVENT_DONE	 6

#define BIOMETRIC_GUIDANCE_PRESENT	1
#define BIOMETRIC_GUIDANCE_REMOVE	2
#define BIOMETRIC_GUIDANCE_REPOSITION	3
#define BIOMETRIC_GUIDANCE_MOVE_CLOSER	4
#define BIOMETRIC_GUIDANCE_MOVE_AWAY	5
#define BIOMETRIC_GUIDANCE_UNCOVER	6

#define BIOMETRIC_NO_MATCH_NOT_FOUND	 1
#define BIOMETRIC_NO_MATCH_POOR_QUALITY	 2
#define BIOMETRIC_NO_MATCH_LIVENESS	 3
#define BIOMETRIC_NO_MATCH_TIMEOUT	 4

#define BIOMETRIC_F_AUTO_ID	(1 << 0)
#define BIOMETRIC_F_CONTINUOUS	(1 << 1)

#define BIOMETRIC_MATCH_SCORE_VALID	(1 << 0)

#define BIOMETRIC_LIST_MAX	16

struct biometric_profile {
	__u32 modality;
	__u32 features;
	__u32 capacity;
	__u32 enroll_samples;
	__u32 id_min;
	__u32 id_max;
	__u32 enroll_samples_mask;
	__u32 timeout_step_ms;
	__u32 timeout_max_ms;
};

struct biometric_caps {
	__u32 modalities;
	__u32 num_profiles;
};

struct biometric_profile_query {
	__u32 index;
	struct biometric_profile profile;
};

struct biometric_record_ref {
	__u32 modality;
	__u32 id;
};

struct biometric_start {
	__aligned_u64 request_id;
	__u32 operation;
	__u32 flags;
	struct biometric_record_ref target;
	__u32 timeout_ms;
	__u32 enroll_samples;
	__u32 reserved[2];
};

struct biometric_cancel {
	__aligned_u64 request_id;
};

struct biometric_record_list {
	__aligned_u64 cursor;
	__u32 count;
	__u32 reserved;
	struct biometric_record_ref records[BIOMETRIC_LIST_MAX];
};

struct biometric_match_result {
	struct biometric_record_ref ref;
	__u32 valid;
	__s32 score;
};

struct biometric_event {
	__aligned_u64 request_id;
	__u32 type;
	__s32 status;

	union {
		struct biometric_match_result match;
		__u32 guidance;
		struct {
			__u32 completed;
			__u32 total;
		} progress;
		struct biometric_record_ref enrolled;
		__u32 reason;
	};
};

#define BIOMETRIC_IOC_MAGIC	0x9b
#define BIOMETRIC_IOC_GET_CAPS \
	_IOR(BIOMETRIC_IOC_MAGIC, 1, struct biometric_caps)
#define BIOMETRIC_IOC_GET_PROFILE \
	_IOWR(BIOMETRIC_IOC_MAGIC, 2, struct biometric_profile_query)
#define BIOMETRIC_IOC_START \
	_IOWR(BIOMETRIC_IOC_MAGIC, 3, struct biometric_start)
#define BIOMETRIC_IOC_CANCEL \
	_IOW(BIOMETRIC_IOC_MAGIC, 4, struct biometric_cancel)
#define BIOMETRIC_IOC_DELETE \
	_IOW(BIOMETRIC_IOC_MAGIC, 5, struct biometric_record_ref)
#define BIOMETRIC_IOC_LIST \
	_IOWR(BIOMETRIC_IOC_MAGIC, 6, struct biometric_record_list)

#endif /* _UAPI_LINUX_BIOMETRICS_H */
