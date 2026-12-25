// SPDX-License-Identifier: GPL-2.0
/*
 * Biometrics subsystem request helper
 *
 * Copyright (C) 2027 Siratul Islam <siratul.islam@linux.dev>
 */

#include <linux/cleanup.h>
#include <linux/compiler.h>
#include <linux/container_of.h>
#include <linux/device.h>
#include <linux/errno.h>
#include <linux/export.h>
#include <linux/hrtimer.h>
#include <linux/lockdep.h>
#include <linux/string.h>

#include <linux/biometrics/biometrics.h>

#include "biometrics-core.h"

/* These are called by drivers */

static int biometric_queue_event(const struct biometric_capture_request *req,
				 struct biometric_event *event)
{
	struct biometric_device *bdev = req->bdev;
	bool is_outcome = event->type == BIOMETRIC_EVENT_ENROLLED ||
			  event->type == BIOMETRIC_EVENT_MATCH ||
			  event->type == BIOMETRIC_EVENT_NO_MATCH;

	if (bdev->outcome_reported && !req->continuous)
		return -EPROTO;

	event->request_id = bdev->request_id;

	scoped_guard(spinlock, &bdev->request_lock) {
		unsigned int avail = kfifo_avail(&bdev->events);

		if (!is_outcome && avail <= 2) /* keep room for outcome and DONE. */
			return 0;

		if (avail <= 1) /* DONE handled somewhere else */
			return -EOVERFLOW;

		kfifo_put(&bdev->events, *event);
	}

	if (is_outcome)
		bdev->outcome_reported = true;

	wake_up_interruptible(&bdev->waitq);

	return 0;
}

int biometric_report_guidance(const struct biometric_capture_request *req, u32 guidance)
{
	struct biometric_event event = {
		.type = BIOMETRIC_EVENT_GUIDANCE,
		.guidance = guidance,
	};

	return biometric_queue_event(req, &event);
}
EXPORT_SYMBOL_GPL(biometric_report_guidance);

int biometric_report_progress(const struct biometric_capture_request *req, u32 completed)
{
	struct biometric_event event = {
		.type = BIOMETRIC_EVENT_PROGRESS,
		.progress.completed = completed,
		.progress.total = req->enroll_samples,
	};

	if (req->operation != BIOMETRIC_OP_ENROLL || !completed ||
	    (req->enroll_samples && completed > req->enroll_samples))
		return -EINVAL;

	return biometric_queue_event(req, &event);
}
EXPORT_SYMBOL_GPL(biometric_report_progress);

static bool biometric_result_valid(const struct biometric_capture_request *req,
				   const struct biometric_record_ref *ref)
{
	const struct biometric_record_ref *target = &req->target;
	const struct biometric_profile *profile;

	if (ref->modality == BIOMETRIC_MODALITY_AUTO) /* result modality can't be auto */
		return false;

	if (target->modality != BIOMETRIC_MODALITY_AUTO && target->modality != ref->modality)
		return false;

	profile = biometric_find_profile(req->bdev, ref->modality);
	if (!profile || !biometric_id_valid(profile, ref->id))
		return false;

	if (req->operation == BIOMETRIC_OP_IDENTIFY || req->auto_id)
		return true;

	return ref->id == target->id;
}

int biometric_report_enrolled(const struct biometric_capture_request *req,
			      const struct biometric_record_ref *ref)
{
	struct biometric_event event = {
		.type = BIOMETRIC_EVENT_ENROLLED,
	};

	if (req->operation != BIOMETRIC_OP_ENROLL || !biometric_result_valid(req, ref))
		return -EINVAL;

	event.enrolled = *ref;

	return biometric_queue_event(req, &event);
}
EXPORT_SYMBOL_GPL(biometric_report_enrolled);

int biometric_report_match(const struct biometric_capture_request *req,
			   const struct biometric_match_result *match)
{
	struct biometric_event event = {
		.type = BIOMETRIC_EVENT_MATCH,
	};

	if (req->operation == BIOMETRIC_OP_ENROLL ||
	    !biometric_result_valid(req, &match->ref) ||
	    (match->valid & ~BIOMETRIC_MATCH_SCORE_VALID))
		return -EINVAL;

	event.match.ref = match->ref;
	event.match.valid = match->valid;

	if (match->valid & BIOMETRIC_MATCH_SCORE_VALID)
		event.match.score = match->score;

	return biometric_queue_event(req, &event);
}
EXPORT_SYMBOL_GPL(biometric_report_match);

int biometric_report_no_match(const struct biometric_capture_request *req, u32 reason)
{
	struct biometric_event event = {
		.type = BIOMETRIC_EVENT_NO_MATCH,
		.reason = reason,
	};

	if (req->operation == BIOMETRIC_OP_ENROLL ||
	    reason < BIOMETRIC_NO_MATCH_NOT_FOUND ||
	    reason > BIOMETRIC_NO_MATCH_TIMEOUT)
		return -EINVAL;

	return biometric_queue_event(req, &event);
}
EXPORT_SYMBOL_GPL(biometric_report_no_match);

static int biometric_capture_timeout(const struct biometric_capture_request *req)
{
	return req->operation == BIOMETRIC_OP_ENROLL ? -ETIME : BIOMETRIC_NO_MATCH_TIMEOUT;
}

int biometric_check_cancel_or_timeout(const struct biometric_capture_request *req)
{
	if (biometric_request_cancelled(req))
		return -ECANCELED;

	if (!ktime_before(ktime_get(), req->bdev->capture_deadline))
		return biometric_capture_timeout(req);

	return 0;
}
EXPORT_SYMBOL_GPL(biometric_check_cancel_or_timeout);

static int
biometric_wait_for_presence_state(const struct biometric_capture_request *req,
				  u32 guidance)
{
	struct biometric_device *bdev = req->bdev;
	bool want_present = guidance == BIOMETRIC_GUIDANCE_PRESENT;
	ktime_t interval = ms_to_ktime(80);
	ktime_t remaining;
	bool present;
	int ret;

	ret = biometric_check_cancel_or_timeout(req);
	if (ret)
		return ret;

	ret = biometric_report_guidance(req, guidance);
	if (ret)
		return ret;

	for (;;) {
		ret = biometric_check_cancel_or_timeout(req);
		if (ret)
			return ret;

		ret = bdev->ops->detect(req, &present);
		/* no NO_MATCH events during enroll i.e., > 0*/
		if (ret > BIOMETRIC_NO_MATCH_TIMEOUT ||
		    (ret > 0 && req->operation == BIOMETRIC_OP_ENROLL))
			return -EPROTO;
		if (ret)
			return ret;

		if (present == want_present)
			return biometric_check_cancel_or_timeout(req);

		remaining = ktime_sub(bdev->capture_deadline, ktime_get());
		if (remaining > 0)
			wait_event_hrtimeout(bdev->waitq, biometric_request_cancelled(req),
					     min(remaining, interval));
	}
}

int biometric_wait_for_presence(const struct biometric_capture_request *req)
{
	struct biometric_device *bdev = req->bdev;
	int ret;

	if (!bdev->ops->detect)
		return -EOPNOTSUPP;

	if (bdev->needs_removal) {
		ret = biometric_wait_for_presence_state(req, BIOMETRIC_GUIDANCE_REMOVE);
		if (ret)
			return ret;
	}

	ret = biometric_wait_for_presence_state(req, BIOMETRIC_GUIDANCE_PRESENT);
	if (ret)
		return ret;

	/* verify/identify don't need this */
	bdev->needs_removal = req->operation == BIOMETRIC_OP_ENROLL;

	return 0;
}
EXPORT_SYMBOL_GPL(biometric_wait_for_presence);

/* These are called by core/chardev */

static ktime_t biometric_capture_deadline(const struct biometric_capture_request *req)
{
	u32 timeout_ms = req->timeout_ms;

	if (!timeout_ms)
		timeout_ms = req->operation == BIOMETRIC_OP_ENROLL ? 15000 : 5000;

	return ktime_add_ms(ktime_get(), timeout_ms);
}

static int biometric_execute_request(struct biometric_device *bdev)
{
	const struct biometric_capture_request *req = &bdev->request;
	const struct biometric_ops *ops = bdev->ops;

	if (biometric_request_cancelled(req))
		return -ECANCELED;

	switch (req->operation) {
	case BIOMETRIC_OP_ENROLL:
		return ops->enroll(req);
	case BIOMETRIC_OP_VERIFY:
		return ops->verify(req);
	case BIOMETRIC_OP_IDENTIFY:
		return ops->identify(req);
	default:
		return -EINVAL;
	}
}

static void biometric_request_work(struct kthread_work *work)
{
	struct biometric_device *bdev = container_of(work, struct biometric_device, work);
	struct biometric_event done = {
		.request_id = bdev->request_id,
		.type = BIOMETRIC_EVENT_DONE,
	};
	int ret;

	bdev->needs_removal = false;
	bdev->outcome_reported = false;
	bdev->capture_deadline = biometric_capture_deadline(&bdev->request);

	ret = biometric_execute_request(bdev);

	scoped_guard(spinlock, &bdev->request_lock) {
		/*
		 * no cancelling after outcome reported. enrollment etc are hardware
		 * ops and can't be undone without another command. so we ignore late
		 * cancel requests. except with continuous support, where devices can
		 * keep spitting outcomes.
		 */
		if (!ret && bdev->cancel_requested &&
		    (!bdev->outcome_reported || bdev->request.continuous))
			ret = -ECANCELED;

		/* driver must report outcome */
		if (ret > 0 || (!ret && !bdev->outcome_reported))
			ret = -EPROTO;

		done.status = ret;
		kfifo_put(&bdev->events, done);
		bdev->request_active = false;
	}

	/*
	 * kept this one out of guard for readers to immediately have request_lock after wakeup.
	 * not sure how effective it is though. could have used guard() otherwise.
	 */
	wake_up_interruptible(&bdev->waitq);
}

static int biometric_init_worker(struct biometric_device *bdev)
{
	struct kthread_worker *worker;

	if (bdev->worker)
		return 0;

	worker = kthread_run_worker(0, "%s", dev_name(&bdev->dev));
	if (IS_ERR(worker))
		return PTR_ERR(worker);

	kthread_init_work(&bdev->work, biometric_request_work);

	bdev->worker = worker;

	return 0;
}

int biometric_prepare_request(struct biometric_device *bdev, const struct biometric_start *start)
{
	const struct biometric_record_ref *target = &start->target;
	const struct biometric_profile *profile;
	u32 required_feature, samples = 0;
	int ret;

	lockdep_assert_held(&bdev->lock);

	scoped_guard(spinlock, &bdev->request_lock) {
		/*
		 * one request at a time, also dont let new request
		 * until all of the current events are consumed
		 */
		if (bdev->request_active || !kfifo_is_empty(&bdev->events))
			return -EBUSY;
	}

	if ((start->operation != BIOMETRIC_OP_ENROLL && start->enroll_samples) ||
	    !mem_is_zero(start->reserved, sizeof(start->reserved)))
		return -EINVAL;

	switch (start->operation) {
	case BIOMETRIC_OP_ENROLL:
		if (start->flags & ~BIOMETRIC_F_AUTO_ID)
			return -EINVAL;

		required_feature = start->flags & BIOMETRIC_F_AUTO_ID ?
			BIOMETRIC_CAP_ENROLL_AUTO_ID :
			BIOMETRIC_CAP_ENROLL_ID;
		break;
	case BIOMETRIC_OP_VERIFY:
		if (start->flags)
			return -EINVAL;

		required_feature = BIOMETRIC_CAP_VERIFY;
		break;
	case BIOMETRIC_OP_IDENTIFY:
		if (start->flags & ~BIOMETRIC_F_CONTINUOUS)
			return -EINVAL;

		required_feature = start->flags & BIOMETRIC_F_CONTINUOUS ?
				   BIOMETRIC_CAP_IDENTIFY_CONTINUOUS :
				   BIOMETRIC_CAP_IDENTIFY;
		break;
	default:
		return -EINVAL;
	}

	profile = biometric_find_profile(bdev, target->modality);
	if (!profile || !(profile->features & required_feature))
		return -EOPNOTSUPP;

	if (start->timeout_ms > profile->timeout_max_ms ||
	    (profile->timeout_step_ms &&
	     start->timeout_ms % profile->timeout_step_ms))
	     return -ERANGE;

	if (required_feature == BIOMETRIC_CAP_ENROLL_ID ||
	    required_feature == BIOMETRIC_CAP_VERIFY) {
		if (!biometric_id_valid(profile, target->id))
			return -EINVAL;
	} else if (target->id)
		return -EINVAL;

	if (start->operation == BIOMETRIC_OP_ENROLL) {
		if (start->enroll_samples &&
		    !biometric_samples_supported(profile,
						 start->enroll_samples))
			return -EINVAL;

		samples = start->enroll_samples ?: profile->enroll_samples;
	}

	ret = biometric_init_worker(bdev);
	if (ret)
		return ret;

	bdev->request = (struct biometric_capture_request) {
		.bdev = bdev,
		.operation = start->operation,
		.target = *target,
		.timeout_ms = start->timeout_ms,
		.enroll_samples = samples,
		.auto_id = start->flags & BIOMETRIC_F_AUTO_ID,
		.continuous = start->flags & BIOMETRIC_F_CONTINUOUS,
	};

	++bdev->request_id;
	if (!bdev->request_id) /* 0 is reserved for calcellataion */
		++bdev->request_id;

	return 0;
}

int biometric_queue_request(struct biometric_device *bdev)
{
	lockdep_assert_held(&bdev->lock);

	guard(spinlock)(&bdev->request_lock);

	WRITE_ONCE(bdev->cancel_requested, false); /* discard previous cancels if any */
	bdev->request_active = true;

	if (!kthread_queue_work(bdev->worker, &bdev->work)) {
		bdev->request_active = false;
		return -EBUSY;
	}

	return 0;

}

int biometric_cancel_request(struct biometric_device *bdev, u64 request_id)
{
	lockdep_assert_held(&bdev->lock);

	scoped_guard(spinlock, &bdev->request_lock) {
		if (!bdev->request_active)
			return -ENOENT;

		if (request_id && request_id != bdev->request_id)
			return -ENOENT;

		if (bdev->cancel_requested) /* we ignore multiple cancels */
			return 0;

		WRITE_ONCE(bdev->cancel_requested, true);
	}

	wake_up(&bdev->waitq);

	if (bdev->ops->cancel)
		bdev->ops->cancel(&bdev->request);

	return 0;
}

bool biometric_request_cancelled(const struct biometric_capture_request *req)
{
	return READ_ONCE(req->bdev->cancel_requested);
}
EXPORT_SYMBOL(biometric_request_cancelled);
