#include "hook.h"
#include "config.h"

extern struct shi_hook hook_table[];
extern int hook_count;

static int net_tcp_pre(struct kprobe *p, struct pt_regs *regs) { return 0; }
static int net_tcp6_pre(struct kprobe *p, struct pt_regs *regs) { return 0; }
static int net_udp_pre(struct kprobe *p, struct pt_regs *regs) { return 0; }
static int net_udp6_pre(struct kprobe *p, struct pt_regs *regs) { return 0; }

int hid_net_setup(void)
{
	struct shi_hook *h;

	h = &hook_table[hook_count++]; h->name = "__arm64_sys_openat"; h->is_critical = false; h->kp.pre_handler = net_tcp_pre;
	h = &hook_table[hook_count++]; h->name = "__arm64_sys_openat"; h->is_critical = false; h->kp.pre_handler = net_tcp6_pre;
	h = &hook_table[hook_count++]; h->name = "__arm64_sys_openat"; h->is_critical = false; h->kp.pre_handler = net_udp_pre;
	h = &hook_table[hook_count++]; h->name = "__arm64_sys_openat"; h->is_critical = false; h->kp.pre_handler = net_udp6_pre;

	debug_print("hide_net: added 4 hooks\n");
	return 0;
}
