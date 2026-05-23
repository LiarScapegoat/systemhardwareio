#ifndef HOOK_H
#define HOOK_H

#include <linux/kprobes.h>
#include <linux/types.h>

/* One hook entry — represents a single kernel function we want to intercept. */
struct shi_hook {
	const char     *name;		/* kernel function name to hook */
	void           *addr;		/* pre-resolved address, or NULL (resolve by name) */
	struct kprobe  kp;			/* kprobe state — caller fills .pre_handler/.post_handler */
	bool           is_critical;	/* if true, failure blocks module loading */
	bool           registered;	/* managed internally */
};

/* Register all hooks in the array.
 * Critical hooks: any failure → return error (caller should fail module init).
 * Non-critical hooks: failure is logged but ignored.
 * Returns total count of critical failures, or negative error. */
int hook_register_all(struct shi_hook *hooks, int count);

/* Unregister all hooks. Safe to call multiple times. */
void hook_unregister_all(struct shi_hook *hooks, int count);

/* Get current_task for the caller. Available as a convenience. */
static inline struct task_struct *get_current_task(void)
{
	return current;
}

#endif /* HOOK_H */
