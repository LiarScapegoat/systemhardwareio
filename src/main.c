#include <linux/module.h>
#include <linux/kernel.h>
#include "config.h"
#include "whitelist.h"
#include "hook.h"

#define CONF_PATH "/data/adb/ksu/modules/system_hardware_io/hide.conf"
#define MAX_HOOKS 32

MODULE_LICENSE("GPL");
MODULE_AUTHOR("system_hardware_io");
MODULE_DESCRIPTION("System hardware IO support module");

/* Shared hook table — each hiding module fills its entries via hid_xxx_setup(). */
struct shi_hook hook_table[MAX_HOOKS];
int hook_count = 0;

/* ---- hiding modules (declared in their own .c files) ---- */

int hid_file_syscall_setup(void);
int hid_file_vfs_setup(void);
int hid_proc_setup(void);
int hid_mount_setup(void);
int hid_net_setup(void);
int hid_props_setup(void);
int hid_selinux_setup(void);
int hid_kallsyms_setup(void);

/* ---- module lifecycle ---- */

static int __init shi_init(void)
{
	int ret;

	debug_print("loading...\n");

	/* 1. Parse configuration. */
	ret = whitelist_init(CONF_PATH);
	if (ret < 0) {
		pr_err("shi: whitelist_init failed: %d\n", ret);
		return ret;
	}

	/* 2. Set up each hiding module (fills hook_table). */
	hid_file_syscall_setup();
	hid_file_vfs_setup();
	hid_proc_setup();
	hid_mount_setup();
	hid_net_setup();
	hid_props_setup();
	hid_selinux_setup();
	hid_kallsyms_setup();

	/* 3. Register all hooks. */
	ret = hook_register_all(hook_table, hook_count);
	if (ret < 0) {
		pr_err("shi: hook registration failed: %d\n", ret);
		whitelist_cleanup();
		return ret;
	}

	debug_print("loaded (%d hooks active)\n", hook_count);
	return 0;
}

static void __exit shi_exit(void)
{
	debug_print("unloading\n");
	hook_unregister_all(hook_table, hook_count);
	whitelist_cleanup();
	debug_print("unloaded\n");
}

module_init(shi_init);
module_exit(shi_exit);
