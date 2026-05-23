#ifndef WHITELIST_H
#define WHITELIST_H

#include <linux/types.h>

/* Call once on module load. Reads and parses hide.conf.
 * Returns 0 on success, negative error on failure. */
int whitelist_init(const char *config_path);

/* Release all memory allocated by whitelist_init. */
void whitelist_cleanup(void);

/* Check whether to hide root from this caller.
 * uid   - caller's UID
 * pkg   - caller's package name (may be NULL if unknown)
 * Returns true if the caller should see hidden content. */
bool whitelist_check(uid_t uid, const char *pkg);

#endif /* WHITELIST_H */
