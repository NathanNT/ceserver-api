#!/bin/bash
# Builds ceserver and its extension library from upstream sources.
#
#   build_ceserver.sh <new directory> [commit] [patch]
#
# The result is in <new directory>/bin. Needs git, gcc, make and zlib's headers.
set -eu
directory=$1
commit=${2:-ec45d5f47f92a239ba0bf51ec5d04a7509c3fd37}
patch=${3:+$(realpath "$3")}
mkdir "$directory"
cd "$directory"
git init -q source
cd source
git remote add origin https://github.com/cheat-engine/cheat-engine.git
git sparse-checkout set --cone "Cheat Engine/ceserver"
git fetch -q --depth 1 --filter=blob:none origin "$commit"
git -c advice.detachedHead=false checkout -q FETCH_HEAD
[ -z "$patch" ] || git apply "$patch"
cd "Cheat Engine/ceserver"
# GCC 14 made errors of three old habits found in upstream's code, and GCC 15
# reads it as C23: keep the rules it was written for.
compiler="gcc -std=gnu17 -Wno-incompatible-pointer-types -Wno-implicit-function-declaration -Wno-int-conversion"
make -s -C gcc COMPILER="$compiler" > "$directory/build.log" 2>&1 || { tail -n 40 "$directory/build.log"; exit 1; }
make -s -C extension/gcc COMPILER="$compiler" >> "$directory/build.log" 2>&1 || { tail -n 40 "$directory/build.log"; exit 1; }
mkdir "$directory/bin"
cp gcc/ceserver "$directory/bin/"
# ceserver looks for its extension next to itself, under this name
cp extension/gcc/libceserver-extension.so "$directory/bin/libceserver-extension_$(uname -m).so"
echo "Built $directory/bin/ceserver"
