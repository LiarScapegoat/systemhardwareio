#include "hook.h"
#include "config.h"

extern struct shi_hook hook_table[];
extern int hook_count;

static int kallsyms_read_pre(struct kprobe *p, struct pt_regs *regs) { return 0; }

int hid_kallsyms_setup(void)
{
	struct shi_hook *h;

	h = &hook_table[hook_count++];
	h->name = "__arm64_sys_read";
	h->addr = NULL;
	h->is_critical = false;
	h->kp.pre_handler = kallsyms_read_pre;

	debug_print("hide_kallsyms: added 1 hook\n");
	return 0;
}
