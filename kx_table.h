/* kx_table.h - generated from kernel.symtab.txt (tvOS 27.3 beta 24K5286g, T8110) */
#ifndef KX_TABLE_H
#define KX_TABLE_H
#include <stdint.h>
#include <stddef.h>

struct kx { const char *name; uint64_t va; };
extern const struct kx kx_table[];
extern const size_t kx_table_len;

#endif
