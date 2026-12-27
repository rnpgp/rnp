#!/usr/bin/env bash
# ci/build_backend.sh
#
# Build the crypto backend version pinned in ci/prebuilt-versions.env from
# its GitHub source into a prefix directory, verifying the archive against
# the SHA-256 in ci/backend-sources.env.
#
# Usage:
#   ci/build_backend.sh <botan|openssl> <prefix>
#
# A shared, build-targets=shared Botan (minimized to ci/botan3-pqc-modules)
# or a shared OpenSSL is installed into <prefix>; set CMAKE_PREFIX_PATH (and
# OPENSSL_ROOT_DIR for OpenSSL) to <prefix> when configuring rnp. Used by
# the interop and bench workflows so the backend matches the release pins.
set -euo pipefail

backend="${1:?usage: build_backend.sh <botan|openssl> <prefix>}"
prefix="${2:?usage: build_backend.sh <botan|openssl> <prefix>}"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$script_dir/prebuilt-versions.env"
# shellcheck disable=SC1091
source "$script_dir/backend-sources.env"
: "${BOTAN_VERSION:?missing in prebuilt-versions.env}"
: "${OPENSSL_VERSION:?missing in prebuilt-versions.env}"

src="$(mktemp -d)"
trap 'rm -rf "$src"' EXIT
mkdir -p "$prefix"
cd "$src"

case "$backend" in
    botan)
        tarball="botan-$BOTAN_VERSION.tar.gz"
        curl -fsSL -o "$tarball" \
            "https://github.com/randombit/botan/archive/refs/tags/$BOTAN_VERSION.tar.gz"
        echo "${BOTAN_SOURCE_SHA256:?missing in backend-sources.env}  $tarball" | sha256sum -c -
        tar -xzf "$tarball"
        cd "botan-$BOTAN_VERSION"
        modules="$(tr '\n' ',' < "$script_dir/botan3-pqc-modules" | sed 's/,$//')"
        python3 configure.py \
            --prefix="$prefix" \
            --without-documentation \
            --build-targets=shared \
            --minimized-build \
            --enable-modules="$modules" \
            --cc-abi-flags="-O2 -fPIC"
        make -j"$(nproc)"
        make install
        ;;
    openssl)
        tarball="openssl-$OPENSSL_VERSION.tar.gz"
        curl -fsSL -o "$tarball" \
            "https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/$tarball"
        echo "${OPENSSL_SOURCE_SHA256:?missing in backend-sources.env}  $tarball" | sha256sum -c -
        tar -xzf "$tarball"
        cd "openssl-$OPENSSL_VERSION"
        ./Configure linux-x86_64 shared --prefix="$prefix" --libdir=lib
        make -j"$(nproc)"
        make install_sw
        ;;
    *)
        echo "unknown backend: $backend (expected botan or openssl)" >&2
        exit 2
        ;;
esac
