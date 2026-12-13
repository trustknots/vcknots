#!/bin/sh
set -eu

if [ "$(uname -s)" != Darwin ] || [ "$#" -ne 1 ]; then
    echo "Usage on macOS with Xcode: $0 OUTPUT_DIRECTORY" >&2
    exit 1
fi

mkdir -p "$1"
output=$(cd "$1" && pwd)
cd "$(dirname "$0")"

for sdk in iphoneos iphonesimulator; do
    case "$sdk" in
        iphoneos) target=arm64-apple-ios14.0 ;;
        iphonesimulator) target=arm64-apple-ios14.0-simulator ;;
    esac
    sysroot=$(xcrun --sdk "$sdk" --show-sdk-path)
    mkdir -p "$output/$sdk/Headers"
    cp wallet.h "$output/$sdk/Headers/"
    CGO_ENABLED=1 GOOS=ios GOARCH=arm64 \
        CC="$(xcrun --sdk "$sdk" --find clang)" \
        CGO_CFLAGS="-isysroot $sysroot -target $target" \
        CGO_LDFLAGS="-isysroot $sysroot -target $target" \
        go build -buildmode=c-archive -o "$output/$sdk/libwallet.a" .
done

xcodebuild -create-xcframework \
    -library "$output/iphoneos/libwallet.a" -headers "$output/iphoneos/Headers" \
    -library "$output/iphonesimulator/libwallet.a" -headers "$output/iphonesimulator/Headers" \
    -output "$output/Wallet.xcframework"
