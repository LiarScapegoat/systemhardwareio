#include "hook.h"
#include "config.h"

extern struct shi_hook hook_table[];
extern int hook_count;

static int mounts_pre(struct kprobe *p, struct pt_regs *regs) { return 0; }
static int mountinfo_pre(struct kprobe *p, struct pt_regs *regs) { return 0; }

int hid_mount_setup(void)
{
	struct shi_hook *h;

	h = &hook_table[hook_count++]; h->name = "__arm64_sys_openat"; h->is_critical = false; h->kp.pre_handler = mounts_pre;
	h = &hook_table[hook_count++]; h->name = "__arm64_sys_openat"; h->is_critical = false; h->kp.pre_handler = mountinfo_pre;

	debug_print("hide_mount: added 2 hooks\n");
	return 0;
}
