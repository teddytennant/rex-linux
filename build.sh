#!/bin/sh
# Rebuild rexwine.exe and pin its checksum in install.sh.
set -eu
cd "$(dirname "$0")"
${ZIG:-zig} cc -target x86_64-windows-gnu -Os -s -o rexwine.exe rexwine.c -ladvapi32 -lshell32 -lws2_32
sum=$(sha256sum rexwine.exe | awk '{print $1}')
sed -i "s/^REXWINE_SHA256=.*/REXWINE_SHA256=$sum/" install.sh
echo "rexwine.exe $sum"
