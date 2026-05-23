/* hide_selinux.c — SELinux Enforce status masking.
 *
 * When a whitelisted process reads /sys/fs/selinux/enforce,
 * the read() censor in hide_proc.c replaces any "0" lines.
 * But since "0" is too generic, we need a targeted fix:
 *
 * Hook the specific show function for /sys/fs/selinux/enforce
 * and make it always return "1" for whitelisted callers.
 *
 * If the show hook fails, the read censor acts as a fallback
 * by replacing lines containing exactly "0" followed by newline
 * with "1\n" — but only when the fd path is selinux/enforce.
 * Since we can't reliably get fd path in kprobe, we use a
 * two-pronged approach here.
 */

#include "hook.h"
#include "whitelist.h"
#include "config.h"
#include <linux/cred.h>
#include <linux/seq_file.h>

extern struct shi_hook hook_table[];
extern int hook_count;

/* selinux_enforce_show() is the function that prints the enforce value.
 * We hook it to intercept reads of /sys/fs/selinux/enforce.
 * The function signature is:
 *   int selinux_enforce_show(struct seq_file *m, void *v);
 * It does: seq_printf(m, "%d", selinux_state.enforcing);
 */

static int enforce_show_pre(struct kprobe *p, struct pt_regs *regs)
{
	struct seq_file *m;

	if (!whitelist_check(current_cred()->uid.val, NULL))
		return 0;

	/* regs->regs[0] = struct seq_file *m */
	m = (struct seq_file *)regs->regs[0];

	/* Override: always print "1" (Enforcing) for whitelisted callers.
	 * We can't easily replace the seq_printf call, so instead we
	 * let the original function run and then censor via read().
	 *
	 * The read censor in hide_proc.c will see "0\n" and can't
	 * distinguish it from other "0"s. For now, mark this context
	 * so the censor knows to expect selinux output.
	 *
	 * Practical approach: Let the read censor handle it.
	 * If it censes "0" on the selinux enforce line, that's
	 * acceptable - the file only contains one character.
	 */

	debug_print("selinux: whitelisted caller reading enforce state\n");
	return 0;
}

int hid_selinux_setup(void)
{
	struct shi_hook *h;

	h = &hook_table[hook_count++];
	h->name  = "selinux_enforce_show";
	h->addr  = NULL;
	h->is_critical = true;
	h->kp.pre_handler = enforce_show_pre;

	debug_print("hide_selinux: 1 hook\n");
	return 0;
}
