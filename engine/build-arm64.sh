#!/usr/bin/env bash
# Build the Linux CLI, including the hybrid TCP lane, without depending on
# Entware's dynamic loader or replacing the router's libc. Run on x86-64 Linux.
set -euo pipefail

if [[ $(uname -sm) != 'Linux x86_64' ]]; then
    echo 'This cross-build requires x86-64 Linux.' >&2
    exit 1
fi

out=$(realpath -m "${1:?Usage: build-arm64.sh OUTPUT_DIRECTORY}")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1788220800
export CMAKE_BUILD_PARALLEL_LEVEL="${JOBS:-2}"

fetch_commit() {
    local url=$1 commit=$2 dest=$3
    git init -q "$dest"
    git -C "$dest" fetch --quiet --depth=1 "$url" "$commit"
    git -C "$dest" checkout -q --detach FETCH_HEAD
    [[ $(git -C "$dest" rev-parse HEAD) == "$commit" ]]
}

fetch_commit https://github.com/mp0rta/mqvpn.git a37fbac0eee79bda504b0eb9d1032ca67e610658 mqvpn
git -C mqvpn submodule update --init --recursive --depth 1
fetch_commit https://github.com/libevent/libevent.git 5df3037d10556bfcb675bc73e516978b75fc7bc7 libevent

sdk=aarch64--musl--stable-2025.08-1
curl -fsSL --retry 3 "https://toolchains.bootlin.com/downloads/releases/toolchains/aarch64/tarballs/$sdk.tar.xz" -o sdk.tar.xz
echo 'defba831ffa1175236f137069333e21ed46d4d19feb5080a90cf248b6fc2cb08  sdk.tar.xz' | sha256sum -c -
mkdir sdk
tar -xf sdk.tar.xz --strip-components=1 -C sdk
if [[ -f sdk/relocate-sdk.sh ]]; then (cd sdk && bash relocate-sdk.sh); fi
compilers=("$work"/sdk/bin/aarch64*-gcc)
cc=${compilers[0]}
test -x "$cc"
prefix=${cc%gcc}
export PATH="$work/sdk/bin:$PATH"
xc=(
    -G Ninja -DCMAKE_BUILD_TYPE=Release
    -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR=aarch64
    "-DCMAKE_C_COMPILER=${prefix}gcc" "-DCMAKE_CXX_COMPILER=${prefix}g++"
    "-DCMAKE_AR=${prefix}ar" "-DCMAKE_RANLIB=${prefix}ranlib"
    "-DCMAKE_C_FLAGS=-ffile-prefix-map=$work=/src -fPIC"
    "-DCMAKE_CXX_FLAGS=-ffile-prefix-map=$work=/src -fPIC"
    "-DCMAKE_FIND_ROOT_PATH=$("$cc" -print-sysroot)"
    -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER
    -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5
)

cmake -S libevent -B event-build "${xc[@]}" \
    -DEVENT__LIBRARY_TYPE=STATIC -DEVENT__DISABLE_OPENSSL=ON \
    -DEVENT__DISABLE_TESTS=ON -DEVENT__DISABLE_SAMPLES=ON -DEVENT__DISABLE_BENCHMARK=ON \
    "-DCMAKE_INSTALL_PREFIX=$work/event-install"
cmake --build event-build
cmake --install event-build
event_lib=$(find "$work/event-install" -name libevent.a -print -quit)
test -f "$event_lib"

src="$work/mqvpn"
xq="$src/third_party/xquic"
bssl="$xq/third_party/boringssl"
cmake -S "$bssl" -B "$bssl/build" "${xc[@]}" -DBUILD_TESTING=OFF -DBUILD_SHARED_LIBS=OFF
cmake --build "$bssl/build" --target ssl crypto
mapfile -t xq_flags < "$src/scripts/xquic-cmake-flags"
cmake -S "$xq" -B "$xq/build" "${xc[@]}" "${xq_flags[@]}" \
    "-DSSL_INC_PATH=$bssl/include" "-DSSL_LIB_PATH=$bssl/build/libssl.a;$bssl/build/libcrypto.a"
cmake --build "$xq/build" --target xquic-static

cmake -S "$src" -B "$src/build" "${xc[@]}" \
    "-DXQUIC_BUILD_DIR=$xq/build" "-DEVENT_LIB=$event_lib" \
    "-DEVENT_INCLUDE_DIR=$work/event-install/include" \
    -DMQVPN_ENABLE_HYBRID_TCP_LANE=ON -DCMAKE_EXE_LINKER_FLAGS=-static -DBUILD_TESTING=ON
cmake --build "$src/build" --target mqvpn test_config test_path_line
mkdir -p "$out/licenses"
"${prefix}strip" -o "$out/mqvpn" "$src/build/mqvpn"
readelf -h "$out/mqvpn" | grep -q AArch64
if readelf -l "$out/mqvpn" | grep INTERP || readelf -d "$out/mqvpn" | grep NEEDED; then
    echo 'Unexpected dynamic dependencies' >&2
    exit 1
fi
qemu-aarch64 "$out/mqvpn" --version | tee "$out/VERSION"
grep -qF 0.20.0 "$out/VERSION"
(cd "$src/build" && qemu-aarch64 ./tests/test_config && qemu-aarch64 ./tests/test_path_line)

for project in mqvpn libevent; do
    (cd "$project" && find . \( -name .git -o -name build \) -prune -o \
        -type f \( -iname 'license*' -o -iname 'copying*' -o -iname 'notice*' -o -name TRADEMARK.md \) -print0 |
        while IFS= read -r -d '' name; do
            install -Dm644 "$name" "$out/licenses/$project/${name#./}"
        done)
done
install -Dm644 "$src/NOTICE" "$out/NOTICE"
# License texts for the static musl and GCC runtimes. The SDK's
# share/buildroot/legal-info directory, if present, contains extra notices.
curl -fsSL --retry 3 'https://git.musl-libc.org/cgit/musl/plain/COPYRIGHT?h=v1.2.5' -o "$out/licenses/musl-COPYRIGHT"
for name in COPYING3 COPYING.RUNTIME; do
    curl -fsSL --retry 3 "https://raw.githubusercontent.com/gcc-mirror/gcc/releases/gcc-13.4.0/$name" -o "$out/licenses/gcc-$name"
done
(cd "$out" && sha256sum mqvpn > SHA256SUMS)
