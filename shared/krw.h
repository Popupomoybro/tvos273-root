#ifndef KRW_H
#define KRW_H
#include <stdint.h>
#include <stddef.h>

struct krw {
    uint64_t kslide;
    uint64_t a_current_proc;
    uint64_t a_proc_ucred;
    uint64_t a_ucred_cr_uid;
};

int  krw_init(struct krw *k);
void krw_kread (struct krw *k, uint64_t addr, void *buf, size_t len);
void krw_kwrite(struct krw *k, uint64_t addr, const void *buf, size_t len);
int  krw_root (struct krw *k);
uint64_t krw_current_proc(void);   /* provided by the fake-object stage */
uint64_t krw_sym(const char *name);
void krw_wire(uint64_t (*r)(uint64_t), void (*w)(uint64_t, uint64_t));

#endif