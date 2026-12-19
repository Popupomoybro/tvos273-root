#!/bin/bash
# build.sh - build the tvOS 27.3 beta auto-root PoC for arm64e (Apple TV 4K 3gen, T8110)
# Requires Xcode with tvOS SDK.
set -e

SDK=$(xcrun -sdk appletvos --show-sdk-path 2>/dev/null || true)
if [ -z "$SDK" ]; then
    echo "no tvOS SDK found; install Xcode"; exit 1
fi

xcrun -sdk appletvos clang -arch arm64e -isysroot "$SDK" \
    -framework IOKit -framework CoreFoundation \
    -o tvos273-root \
    ExploitRunner.c trigger_vnode_link_lock.c trigger_vmo_snapshot.c trigger_iokit.c \
    -lpthread

echo "built ./tvos273-root"
echo "This is a SwiftUI app — build via xcodebuild/project.yml for IPA packaging"