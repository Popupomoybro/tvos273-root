/* trigger_iokit.c - IOKit user-client sweep on the confirmed-live kext set
 * (com.apple.AGXG14P, AppleAVE2UserClient, IOSurfaceRoot, IOGPUFamily...)
 *
 * NOTE: IOKitLib.h is not part of the tvOS app SDK, so the sweep is compiled
 * only when the header exists (iOS/macOS). On tvOS the stage is a no-op and
 * the kernel attack surface is covered by trigger_vnode.c / trigger_vmo.c.
 */
#include "runner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__has_include)
#  if __has_include(<IOKit/IOKitLib.h>)
#    define TVOS_HAVE_IOKIT 1
#  endif
#endif

#ifdef TVOS_HAVE_IOKIT
#include <unistd.h>
#include <mach/mach.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

struct target { const char *cls; const char *note; };
static const struct target targets[] = {
    { "AppleAVE2UserClient",   "video encoder UC" },
    { "AGXAcceleratorG14P",    "GPU UC (AGXG14P)" },
    { "IOSurfaceRoot",         "IOSurface shared-memory UC" },
    { "IOGPUUserClient",       "IOGPUFamily UC" },
    { NULL, NULL }
};

int trigger_iokit(int mode) {
    (void)mode;
    tvos_logf("[iokit] stage start: user-client sweep");
    for (const struct target *t = targets; t->cls; t++) {
        CFMutableDictionaryRef m = IOServiceMatching(t->cls);
        if (!m) continue;
        io_iterator_t it = 0;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMainPortDefault, m, &it);
        if (kr != KERN_SUCCESS || !it) { tvos_logf("[iokit] %s not present", t->cls); continue; }
        io_service_t sv = IOIteratorNext(it);
        while (sv) {
            io_connect_t conn = 0;
            kr = IOServiceOpen(sv, mach_task_self(), 0, &conn);
            tvos_logf("[iokit] %s IOServiceOpen -> %#x (%s)", t->cls, kr, t->note);
            if (kr == KERN_SUCCESS) {
                uint64_t in[16];
                for (uint32_t sel = 0; sel < 64; sel++) {
                    memset(in, 0, sizeof(in));
                    in[0] = sel;
                    uint32_t inc = 0;
                    kr = IOConnectCallMethod(conn, sel, in, 16, NULL, 0, NULL, NULL, NULL, &inc);
                }
                IOServiceClose(conn);
            }
            sv = IOIteratorNext(it);
        }
        IOObjectRelease(it);
    }
    tvos_logf("[iokit] sweep done - watch the panic log for the kext name");
    return -1;
}

#else /* tvOS / no IOKitLib */

int trigger_iokit(int mode) {
    (void)mode;
    tvos_logf("[iokit] IOKitLib.h absent in tvOS app SDK - stage skipped");
    tvos_logf("[iokit] kernel surface is carried by [vnode] (CVE-2026-132409) and [vmo] triggers");
    return -1;
}

#endif