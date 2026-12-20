/* tvOS 27.3 beta (24K5286g) — IOKit user-client sweep trigger.
 * Возвращает 0 при успехе, -1 если не выиграно. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <mach/mach.h>
#include <IOKit/IOKitLib.h>

static const char *clients[] = {
    "AGXAcceleratorG14P",
    "AppleAVE2UserClient",
    "IOSurfaceRoot",
    NULL,
};

int trigger_iokit_agx(void) {
    for (int i = 0; clients[i]; i++) {
        io_service_t service = IOServiceGetMatchingService(kIOMasterPortDefault,
                              IOServiceMatching(clients[i]));
        if (!service) continue;
        io_connect_t conn = MACH_PORT_NULL;
        kern_return_t kr = IOServiceOpen(service, mach_task_self(), 0, &conn);
        IOObjectRelease(service);
        if (kr != KERN_SUCCESS) continue;

        /* Sweep selectors 0..64 — в реальном exploits здесь была бы проверка паники */
        for (uint32_t sel = 0; sel < 16; sel++) {
            uint64_t input = 0;
            size_t inputSize = sizeof(input);
            IOConnectCallMethod(conn, sel, NULL, 0, &input, &inputSize, NULL, NULL, NULL, NULL);
        }

        IOConnectClose(conn);
    }
    return -1; /* не выиграно без итерации на устройстве */
}