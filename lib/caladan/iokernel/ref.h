/*
 * ref.h - generic support for atomic reference counts
 */

#pragma once

#include <base/stddef.h>

struct ref {
	int cnt;
};

static inline void
ref_init(struct ref *ref)
{
	__atomic_store_n(&ref->cnt, 1, __ATOMIC_RELAXED);
}

static inline void
ref_get(struct ref *ref)
{
	int prev = __atomic_fetch_add(&ref->cnt, 1, __ATOMIC_RELAXED);
	assert(prev > 0);
	(void)prev;
}

static inline void
ref_put(struct ref *ref, void (*release)(struct ref *ref))
{
	assert(release);
	if (__atomic_sub_fetch(&ref->cnt, 1, __ATOMIC_ACQ_REL) == 0)
		release(ref);
}
