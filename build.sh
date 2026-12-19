#!/bin/bash
# build.sh - build the tvOS 27.3 beta root PoC for arm64e (Apple TV 4K 3gen, T8110)
# Requires Xcode with tvOS SDK. Runs on macOS (GitHub Actions macos-15 or local).
set -e

SDK=$(xcrun -sdk appletvos --show-sdk-path 2>/dev/null || true)
if [ -z "$SDK" ]; then
    echo "no tvOS SDK found; install Xcode"; exit 1
fi

xcrun -sdk appletvos clang -arch arm64e -isysroot "$SDK" \
    -framework IOKit -framework CoreFoundation \
    -o tvos273-root \
    main.c krw.c trigger_vnode_link_lock.c trigger_vmo_snapshot.c trigger_iokit.c \
    -lpthread

echo "built ./tvos273-root"
echo "package into IPA and install on Apple TV 4K 3gen via Xcode Devices / Configurator / Sideloadly"
echo "run modes: 1=vnode link-lock UAF  2=vmo snapshot  3=IOKit sweep  0=all"
# triggered build via GitHub Actions
