#include "hide_file.h"
#include "hook.h"
#include "whitelist.h"
#include "config.h"
#include <linux/dcache.h>
#include <linux/cred.h>
#include <linux/fdtable.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <asm/syscall.h>

extern struct shi_hook hook_table[];
extern int hook_count;

/* === hidden path prefixes === */

static const char *g_hidden_prefixes[] = {
	"/data/adb/ksu",
	"/data/adb/modules",
	"/data/adb/ksud",
	"/data/app",           /* Sui APK */
	"/data/data",          /* Sui data */
	"/data/local/tmp",     /* su tmp dir */
	"/dev/__properties__", /* property files */
	NULL
};

static const char *g_hidden_substrings[] = {
	"sui",
	"ksu",
	"ksud",
	"kernelspace",
	"kpm_hook",
	"kernel_su",
	"superuser",
	"magisk",              /* belt-and-suspenders */
	NULL
};

/* === helpers === */

static bool path_match(const char *path, const char *prefix)
{
	size_t plen = strlen(prefix);

	if (strncmp(path, prefix, plen) != 0)
		return false;
	return (path[plen] == '/' || path[plen] == '\0');
}

bool should_hide_path(const char *path)
{
	int i;

	if (!path || !path[0])
		return false;

	/* Check prefix matches first. */
	for (i = 0; g_hidden_prefixes[i]; i++) {
		if (path_match(path, g_hidden_prefixes[i]))
			return true;
	}

	/* Also check substrings for apps with "sui" etc in name. */
	for (i = 0; g_hidden_substrings[i]; i++) {
		if (strstr(path, g_hidden_substrings[i]))
			return true;
	}

	return false;
}

bool should_hide_dirent(const char *name)
{
	int i;

	if (!name)
		return false;

	for (i = 0; g_hidden_substrings[i]; i++) {
		if (strstr(name, g_hidden_substrings[i]))
			return true;
	}

	return false;
}

/* Copy a userspace string to kernel buffer. Returns length or -EFAULT. */
static int copy_user_str(const char __user *src, char *dst, int maxlen)
{
	int n;

	if (!src)
		return -1;

	n = strncpy_from_user(dst, src, maxlen);
	if (n < 0)
		return n;
	dst[maxlen - 1] = '\0';
	return n;
}

/* Check whether we should hide content from the current process. */
static bool check_hide(void)
{
	const struct cred *cred = current_cred();
	return whitelist_check(cred->uid.val, NULL);
}

/* Resolve a directory fd + path to a full kernel path.
 * Caller must free the result with putname(). */
static char *resolve_full_path(int dfd, const char __user *user_path)
{
	struct path path;
	char *buf, *resolved;
	int ret;

	if (!user_path)
		return NULL;

	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return NULL;

	ret = strncpy_from_user(buf, user_path, PATH_MAX);
	if (ret < 0) {
		kfree(buf);
		return NULL;
	}
	buf[PATH_MAX - 1] = '\0';

	/* Resolve against dfd if needed. */
	if (buf[0] == '/') {
		/* Absolute path — just return it. */
		return buf;
	}

	/* Relative path — resolve via dfd. */
	if (dfd == AT_FDCWD) {
		char *cwd = kmalloc(PATH_MAX, GFP_KERNEL);
		if (!cwd) { kfree(buf); return NULL; }

		/* Get current working directory from task. */
		get_fs_root(current->fs, &path);
		resolved = d_path(&path, cwd, PATH_MAX);
		path_put(&path);

		snprintf(cwd + strlen(resolved), PATH_MAX - strlen(resolved),
			 "/%s", buf);
		kfree(buf);
		return cwd;
	}

	kfree(buf);
	return NULL;
}

/* =================================================================
 * getdents64 — filter directory entries (kretprobe)
 * ================================================================= */

struct getdents64_ctx {
	char __user *dirent;
	unsigned int count;
};

static int getdents64_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct getdents64_ctx *ctx;

	ctx = (struct getdents64_ctx *)ri->data;

	/* arm64: x0=fd, x1=dirent, x2=count */
	ctx->dirent = (char __user *)regs->regs[1];
	ctx->count  = (unsigned int)regs->regs[2];

	return 0;
}

static int getdents64_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct getdents64_ctx *ctx = (struct getdents64_ctx *)ri->data;
	struct linux_dirent64 {
		u64        d_ino;
		s64        d_off;
		unsigned short d_reclen;
		unsigned char  d_type;
		char           d_name[];
	};
	struct linux_dirent64 *prev, *cur, *buf;
	long ret = regs->regs[0];
	long pos;
	bool filtered;

	if (ret <= 0)
		return 0;

	/* Only filter for whitelisted processes. */
	if (!check_hide())
		return 0;

	/* Copy the returned buffer from userspace. */
	buf = kmalloc(ctx->count, GFP_KERNEL);
	if (!buf)
		return 0;

	if (copy_from_user(buf, ctx->dirent, ret)) {
		kfree(buf);
		return 0;
	}

	/* Walk through entries and filter out hidden ones. */
	prev = NULL;
	cur = buf;
	pos = 0;
	filtered = false;

	while (pos < ret) {
		unsigned short reclen = cur->d_reclen;

		if (reclen == 0) {
			pos++;
			cur = (struct linux_dirent64 *)((char *)cur + 1);
			continue;
		}

		if (should_hide_dirent(cur->d_name)) {
			/* Remove this entry by merging its space into previous. */
			filtered = true;
			if (prev)
				prev->d_reclen += reclen;
			else
				cur->d_reclen = 0; /* first entry hidden — zero it */
		} else {
			prev = cur;
		}

		pos += reclen;
		cur = (struct linux_dirent64 *)((char *)cur + reclen);
	}

	if (filtered) {
		/* Copy filtered result back to userspace. */
		copy_to_user(ctx->dirent, buf, ret);
	}

	kfree(buf);
	return 0;
}

/* =================================================================
 * newfstatat — return ENOENT for hidden paths
 * ================================================================= */

static int newfstatat_pre(struct kprobe *p, struct pt_regs *regs)
{
	int dfd = (int)regs->regs[0];
	const char __user *path = (const char __user *)regs->regs[1];
	char *kpath, fbuf[PATH_MAX];
	int n;

	if (!check_hide())
		return 0;

	/* Try absolute path first. */
	n = copy_user_str(path, fbuf, PATH_MAX);
	if (n <= 0)
		return 0;

	if (should_hide_path(fbuf)) {
		/* Block: set return value & skip syscall. */
		regs->regs[0] = -ENOENT;
		/* On arm64, skip syscall by manipulating syscallno in x8. */
		regs->regs[8] = __NR_getpid; /* harmless syscall */
		regs->pstate |= (1UL << 21); /* set N flag to indicate error */
		return 1; /* skip the original probe target */
	}

	return 0;
}

/* =================================================================
 * openat — return ENOENT for hidden paths
 * ================================================================= */

static int openat_pre(struct kprobe *p, struct pt_regs *regs)
{
	int dfd = (int)regs->regs[0];
	const char __user *path = (const char __user *)regs->regs[1];
	char fbuf[PATH_MAX];

	if (!check_hide())
		return 0;

	if (copy_user_str(path, fbuf, PATH_MAX) <= 0)
		return 0;

	if (should_hide_path(fbuf)) {
		regs->regs[0] = -ENOENT;
		regs->regs[8] = __NR_getpid;
		regs->pstate |= (1UL << 21);
		return 1;
	}

	return 0;
}

/* =================================================================
 * readlinkat — filter symlink targets
 * ================================================================= */

static int readlinkat_pre(struct kprobe *p, struct pt_regs *regs)
{
	int dfd = (int)regs->regs[0];
	const char __user *path = (const char __user *)regs->regs[1];
	char fbuf[PATH_MAX];

	if (!check_hide())
		return 0;

	if (copy_user_str(path, fbuf, PATH_MAX) <= 0)
		return 0;

	if (should_hide_path(fbuf)) {
		regs->regs[0] = -ENOENT;
		regs->regs[8] = __NR_getpid;
		regs->pstate |= (1UL << 21);
		return 1;
	}

	return 0;
}

/* =================================================================
 * faccessat — return ENOENT for hidden paths
 * ================================================================= */

static int faccessat_pre(struct kprobe *p, struct pt_regs *regs)
{
	int dfd = (int)regs->regs[0];
	const char __user *path = (const char __user *)regs->regs[1];
	char fbuf[PATH_MAX];

	if (!check_hide())
		return 0;

	if (copy_user_str(path, fbuf, PATH_MAX) <= 0)
		return 0;

	if (should_hide_path(fbuf)) {
		regs->regs[0] = -ENOENT;
		regs->regs[8] = __NR_getpid;
		regs->pstate |= (1UL << 21);
		return 1;
	}

	return 0;
}

/* =================================================================
 * Setup
 * ================================================================= */

int hid_file_syscall_setup(void)
{
	int base = hook_count;
	struct shi_hook *h;

	/* getdents64 — uses kretprobe for post-filtering */
	h = &hook_table[hook_count++];
	h->name  = "__arm64_sys_getdents64";
	h->addr  = NULL;
	h->is_critical = true;
	h->kp.entry_handler = getdents64_entry;
	h->kp.ret_handler   = getdents64_ret;
	h->kp.data_size     = sizeof(struct getdents64_ctx);
	h->kp.maxactive     = 20;

	/* newfstatat */
	h = &hook_table[hook_count++];
	h->name  = "__arm64_sys_newfstatat";
	h->addr  = NULL;
	h->is_critical = true;
	h->kp.pre_handler = newfstatat_pre;

	/* openat */
	h = &hook_table[hook_count++];
	h->name  = "__arm64_sys_openat";
	h->addr  = NULL;
	h->is_critical = true;
	h->kp.pre_handler = openat_pre;

	/* readlinkat */
	h = &hook_table[hook_count++];
	h->name  = "__arm64_sys_readlinkat";
	h->addr  = NULL;
	h->is_critical = false;
	h->kp.pre_handler = readlinkat_pre;

	/* faccessat */
	h = &hook_table[hook_count++];
	h->name  = "__arm64_sys_faccessat";
	h->addr  = NULL;
	h->is_critical = false;
	h->kp.pre_handler = faccessat_pre;

	debug_print("hide_file: syscall layer: %d hooks\n", hook_count - base);
	return 0;
}

int hid_file_vfs_setup(void)
{
	/* VFS layer hooks added in Issue #05 implementation. */
	return 0;
}
