#include "whitelist.h"
#include "config.h"
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#define MAX_LINE    256
#define MAX_TARGETS 128

/* A single whitelist entry. */
struct target {
	char pkg_name[MAX_LINE];	/* "" for wildcard */
	bool is_wildcard;			/* * = all UID >= 10000 */
};

static struct target *targets;
static int target_count;

/* ---- file reading helpers ---- */

static char *read_file(const char *path, loff_t *out_size)
{
	struct file *f;
	char *buf;
	loff_t size;
	ssize_t n;

	f = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(f))
		return NULL;

	size = i_size_read(file_inode(f));
	if (size <= 0 || size > 8192) {
		filp_close(f, NULL);
		return NULL;
	}

	buf = kmalloc(size + 1, GFP_KERNEL);
	if (!buf) {
		filp_close(f, NULL);
		return NULL;
	}

	n = kernel_read(f, buf, size, &f->f_pos);
	filp_close(f, NULL);

	if (n <= 0) {
		kfree(buf);
		return NULL;
	}

	buf[n] = '\0';
	if (out_size)
		*out_size = n;
	return buf;
}

/* ---- parsing ---- */

static int parse_targets(const char *data, size_t len)
{
	const char *p = data;
	const char *end = data + len;
	int count = 0;

	while (p < end && count < MAX_TARGETS) {
		const char *line_start = p;
		const char *line_end;
		size_t line_len;

		/* Find end of current line. */
		line_end = p;
		while (line_end < end && *line_end != '\n')
			line_end++;

		line_len = line_end - line_start;

		/* Trim trailing carriage return. */
		if (line_len > 0 && *(line_end - 1) == '\r')
			line_len--;

		p = line_end + 1;

		/* Skip empty lines. */
		if (line_len == 0)
			continue;

		/* Trim leading whitespace. */
		while (line_len > 0 && (*line_start == ' ' || *line_start == '\t')) {
			line_start++;
			line_len--;
		}

		if (line_len == 0)
			continue;

		/* Skip comments. */
		if (*line_start == '#')
			continue;

		/* Wildcard "*" */
		if (line_len == 1 && *line_start == '*') {
			targets[count].is_wildcard = true;
			targets[count].pkg_name[0] = '\0';
			debug_print("whitelist: added wildcard (all UID >= 10000)\n");
			count++;
			continue;
		}

		/* Package name. */
		if (line_len >= MAX_LINE)
			line_len = MAX_LINE - 1;

		memcpy(targets[count].pkg_name, line_start, line_len);
		targets[count].pkg_name[line_len] = '\0';
		targets[count].is_wildcard = false;
		debug_print("whitelist: added package '%s'\n", targets[count].pkg_name);
		count++;
	}

	return count;
}

/* ---- public API ---- */

int whitelist_init(const char *config_path)
{
	char *data;
	int ret;

	targets = kzalloc(sizeof(struct target) * MAX_TARGETS, GFP_KERNEL);
	if (!targets)
		return -ENOMEM;

	data = read_file(config_path, NULL);
	if (!data) {
		debug_print("whitelist: config not found at %s, hiding nothing\n", config_path);
		target_count = 0;
		return 0;
	}

	ret = parse_targets(data, strlen(data));
	kfree(data);

	if (ret < 0) {
		target_count = 0;
		return ret;
	}

	target_count = ret;
	debug_print("whitelist: loaded %d target(s)\n", target_count);
	return 0;
}

void whitelist_cleanup(void)
{
	kfree(targets);
	targets = NULL;
	target_count = 0;
}

bool whitelist_check(uid_t uid, const char *pkg)
{
	int i;

	if (!targets || target_count == 0)
		return false;

	for (i = 0; i < target_count; i++) {
		if (targets[i].is_wildcard) {
			/* Wildcard: hide from all third-party apps. */
			if (uid >= 10000)
				return true;
			continue;
		}

		/* Package name match. */
		if (pkg && strcmp(targets[i].pkg_name, pkg) == 0)
			return true;
	}

	return false;
}
