#ifndef HIDE_FILE_H
#define HIDE_FILE_H

/* Set up file-hiding hooks in the shared hook_table.
 * Called once from main.c during module init. */
int hid_file_syscall_setup(void);
int hid_file_vfs_setup(void);

/* Check whether a path should be hidden from the current caller.
 * Returns true if the path matches a hidden prefix. */
bool should_hide_path(const char *path);

/* Check whether a filename (single entry within a directory) should be hidden. */
bool should_hide_dirent(const char *name);

#endif /* HIDE_FILE_H */
