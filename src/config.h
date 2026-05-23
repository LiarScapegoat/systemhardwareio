#ifndef CONFIG_H
#define CONFIG_H

#ifdef DEBUG
#define debug_print(fmt, ...) pr_info("shi: " fmt, ##__VA_ARGS__)
#else
#define debug_print(fmt, ...) do { } while (0)
#endif

#endif /* CONFIG_H */
