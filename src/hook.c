#include "hook.h"
#include "config.h"
#include <linux/kernel.h>
#include <linux/slab.h>

int hook_register_all(struct shi_hook *hooks, int count)
{
	int i;
	int critical_fails = 0;

	for (i = 0; i < count; i++) {
		struct shi_hook *h = &hooks[i];
		int ret;

		/* Resolve address from name if not pre-resolved. */
		if (h->addr == NULL) {
			h->addr = kallsyms_lookup_name(h->name);
			if (!h->addr) {
				debug_print("hook: symbol '%s' not found\n", h->name);
				goto fail;
			}
		}

		h->kp.addr = (kprobe_opcode_t *)h->addr;

		ret = register_kprobe(&h->kp);
		if (ret < 0) {
			debug_print("hook: register_kprobe '%s' failed: %d\n", h->name, ret);
			goto fail;
		}

		h->registered = true;
		debug_print("hook: '%s' registered\n", h->name);
		continue;

fail:
		if (h->is_critical) {
			critical_fails++;
			debug_print("hook: critical hook '%s' failed — aborting\n", h->name);
		}
		/* Non-critical failures are logged; continue with remaining hooks. */
	}

	if (critical_fails > 0) {
		/* Roll back all registered hooks. */
		hook_unregister_all(hooks, count);
		return -ENODEV;
	}

	return 0;
}

void hook_unregister_all(struct shi_hook *hooks, int count)
{
	int i;

	for (i = 0; i < count; i++) {
		if (hooks[i].registered) {
			unregister_kprobe(&hooks[i].kp);
			hooks[i].registered = false;
			debug_print("hook: '%s' unregistered\n", hooks[i].name);
		}
	}
}
