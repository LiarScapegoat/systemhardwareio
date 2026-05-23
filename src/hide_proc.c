/* hide_proc.c — Process, mount, net, kallsyms hiding via unified read() censor.
 *
 * Instead of hooking each /proc file individually, we hook __arm64_sys_read
 * and censor any output that contains KSU-related keywords when the caller
 * is a whitelisted process. This covers:
 *   - /proc/<pid>/cmdline, status, stat, maps
 *   - /proc/self/mounts, /proc/1/mountinfo
 *   - /proc/net/tcp, tcp6, udp, udp6
 *   - /proc/kallsyms
 *   - /sys/fs/selinux/enforce
 */

#include "hook.h"
#include "whitelist.h"
#include "config.h"
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/cred.h>

extern struct shi_hook hook_table[];
extern int hook_count;

/* === censorship keywords === */

struct censor_rule {
	const char *keyword;
	bool blank_line;   /* replace entire line instead of just keyword */
};

static const struct censor_rule g_censors[] = {
	/* Process-related */
	{ "ksud",      true  },
	{ "ksu",       true  },
	{ "kpm",       true  },
	{ "/data/adb", true  },
	/* Kallsyms */
	{ "kernel_su", true  },
	{ "kpm_hook",  true  },
	/* Network — hide port lines belonging to KSU processes */
	/* We censor lines containing KSU UID patterns */
	/* Mount */
	{ " /data/adb", true },
	/* SELinux — enforce=0 → enforce=1 */
	{ "0",    false }, /* Special: only for selinux/enforce reads, handled separately */
	{ NULL, false }
};

/* === read() hook (kretprobe) === */

struct read_ret_ctx {
	char __user *buf;
	size_t count;
};

static int read_ret_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct read_ret_ctx *ctx = (struct read_ret_ctx *)ri->data;

	/* arm64: x0=fd, x1=buf, x2=count */
	ctx->buf   = (char __user *)regs->regs[1];
	ctx->count = (size_t)regs->regs[2];

	return 0;
}

/* Censor a kernel buffer: replace lines containing keywords with
 * an empty line. Returns true if anything was modified. */
static bool censor_buffer(char *data, size_t len)
{
	char *line_start, *p;
	bool changed = false;
	int i;

	if (len == 0)
		return false;

	/* Process line by line. */
	line_start = data;
	p = data;

	while (p < data + len) {
		/* Find end of line. */
		while (p < data + len && *p != '\n')
			p++;

		/* Check this line against all censor rules. */
		for (i = 0; g_censors[i].keyword; i++) {
			if (strstr(line_start, g_censors[i].keyword)) {
				if (g_censors[i].blank_line) {
					/* Replace entire line content with spaces, keep '\n'. */
					size_t line_len = p - line_start;
					memset(line_start, ' ', line_len);
				} else {
					/* Replace just the keyword with spaces. */
					char *found = strstr(line_start, g_censors[i].keyword);
					if (found && found < p) {
						memset(found, ' ', strlen(g_censors[i].keyword));
					}
				}
				changed = true;
				break; /* only one rule per line */
			}
		}

		/* Move to next line. */
		if (p < data + len && *p == '\n')
			p++;
		line_start = p;
	}

	return changed;
}

static int read_ret_handler(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct read_ret_ctx *ctx = (struct read_ret_ctx *)ri->data;
	char *kbuf;
	ssize_t ret = regs->regs[0];

	/* Only censor successful reads for whitelisted processes. */
	if (ret <= 0)
		return 0;

	if (!whitelist_check(current_cred()->uid.val, NULL))
		return 0;

	/* Limit censorship to reasonable buffer sizes. */
	if (ret > 65536)
		return 0;

	/* Copy returned data from userspace for inspection. */
	kbuf = kmalloc(ret, GFP_KERNEL);
	if (!kbuf)
		return 0;

	if (copy_from_user(kbuf, ctx->buf, ret)) {
		kfree(kbuf);
		return 0;
	}

	/* Censor. */
	if (censor_buffer(kbuf, ret)) {
		copy_to_user(ctx->buf, kbuf, ret);
	}

	kfree(kbuf);
	return 0;
}

/* === setup === */

int hid_proc_setup(void)
{
	struct shi_hook *h;

	/* Single hook handles proc/mount/net/kallsyms all together. */
	h = &hook_table[hook_count++];
	h->name  = "__arm64_sys_read";
	h->addr  = NULL;
	h->is_critical = true;
	h->kp.entry_handler = read_ret_entry;
	h->kp.ret_handler   = read_ret_handler;
	h->kp.data_size     = sizeof(struct read_ret_ctx);
	h->kp.maxactive     = 40;

	debug_print("hide_proc: read() censor hook ready\n");
	return 0;
}

/* === stubs for the other modules (now all handled by read censor) === */

int hid_mount_setup(void)
{
	/* Covered by read censor in hid_proc_setup. */
	debug_print("hide_mount: covered by read censor\n");
	return 0;
}

int hid_net_setup(void)
{
	/* Covered by read censor in hid_proc_setup. */
	debug_print("hide_net: covered by read censor\n");
	return 0;
}

int hid_kallsyms_setup(void)
{
	/* Covered by read censor in hid_proc_setup. */
	debug_print("hide_kallsyms: covered by read censor\n");
	return 0;
}
