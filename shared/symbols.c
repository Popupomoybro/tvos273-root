/* symbols.c - kernel symbol table (generated per target build).
 *
 * REGENERATE for the target device: the trigger leaks the kernel image base +
 * slide, and the local build script dumps a name->static-address table from
 * work/kernel.macho (see ../tools/symgen.sh). For the tvOS 27.3 beta build the
 * release kernelcache is symbol-stripped, so resolution falls back to the
 * on-device image-load descriptors + the leak; the table below is filled by
 * symgen when a symbol source is available.
 */
#include "krw.h"

struct kx { const char *name; uint64_t va; };

const struct kx kx_table[] = {
    { "current_proc",   0 },  /* filled by symgen.sh at build time */
    { "proc_ucred",     0 },
    { "posix_cred_get", 0 },
    { NULL, 0 }
};
const size_t kx_table_len = sizeof(kx_table) / sizeof(kx_table[0]) - 1;