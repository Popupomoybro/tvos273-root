#ifndef RUNNER_H
#define RUNNER_H
#include <stdint.h>

typedef void (*tvos_log_fn)(const char *line);
void tvos_set_log(tvos_log_fn fn);
void tvos_logf(const char *fmt, ...);

/* trigger modes */
#define MODE_VNODE 1
#define MODE_VMO   2
#define MODE_IOKIT 3

int tvos_run(int mode);       /* 0 == root achieved */
int tvos_check_device(void);  /* 0 == expected build */
int tvos_workdir(char *buf, size_t n); /* sandbox-safe scratch dir (TMPDIR-based) */
int trigger_vnode_link_lock(int mode);
void tvos_log_network_init(void);   /* UDP log sender to PC */
void tvos_log_network_send(const char *msg);
int trigger_vmo_snapshot(int mode);
int trigger_iokit(int mode);

#endif