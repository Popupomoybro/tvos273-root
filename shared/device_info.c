/* device_info.c - read ProductBuildVersion from SystemVersion.plist without plistlib */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

#define MAXPLIST (1 << 16)

static int find_key(const char *xml, const char *key, char *out, size_t outlen) {
    char pat[64];
    snprintf(pat, sizeof(pat), "<key>%s</key>", key);
    const char *p = strstr(xml, pat);
    if (!p) return -1;
    p += strlen(pat);
    while (*p && *p != '<') p++;
    if (strncmp(p, "<string>", 8) != 0) return -1;
    p += 8;
    const char *e = strstr(p, "</string>");
    if (!e) return -1;
    size_t n = (size_t)(e - p);
    if (n >= outlen) n = outlen - 1;
    memcpy(out, p, n);
    out[n] = 0;
    return 0;
}

int tvos_read_build(char *out, size_t outlen) {
    out[0] = 0;
    const char *paths[] = {
        "/System/Library/CoreServices/SystemVersion.plist",
        "/System/Library/CoreServices/ServerVersion.plist",
        NULL
    };
    for (int i = 0; paths[i]; i++) {
        FILE *f = fopen(paths[i], "rb");
        if (!f) continue;
        static char xml[MAXPLIST];
        size_t n = fread(xml, 1, sizeof(xml) - 1, f);
        fclose(f);
        xml[n] = 0;
        if (find_key(xml, "ProductBuildVersion", out, outlen) == 0)
            return 0;
        if (find_key(xml, "BuildID", out, outlen) == 0)
            return 0;
    }
    return -1;
}