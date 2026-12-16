#!/bin/bash
# Build the s32p RPMs (packaging/rpm/s32p.spec) for x86-64-v3.
#
#   scripts/build-rpms.sh [--no-lustre] [--release <rel>] [--allow-dirty]
#
# Run it on the oldest EL release the packages are meant for (EL9 here): the
# binaries link against that host's glibc. It needs
#   - rustup, with the toolchain rust-toolchain.toml names,
#   - pixi (Node for the portal's frontend comes from pixi.toml),
#   - rpm-build and systemd-rpm-macros,
#   - for the Lustre gateway: lustre-devel (or lustre-client-devel) and
#     pkg-config, ideally the same Lustre release as the clients.
#
# Output: target/rpm/RPMS/x86_64/*.rpm
#
# Release, unless --release says otherwise: `1` when HEAD is tagged
# v<version>, otherwise a snapshot `0.<date>git<commit>`, which sorts before
# the release of the same version. Either gets `.dirty` appended when built
# over uncommitted changes (--allow-dirty).
set -euo pipefail

lustre=1
release=""
allow_dirty=0
while [ $# -gt 0 ]; do
    case "$1" in
        --no-lustre)   lustre=0 ;;
        --release)     release="$2"; shift ;;
        --allow-dirty) allow_dirty=1 ;;
        -h|--help)     sed -n '2,20p' "$0"; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$root"

die() { echo "build-rpms: $*" >&2; exit 1; }

for tool in cargo pixi rpmbuild git tar; do
    command -v "$tool" >/dev/null || die "$tool is not installed"
done
[ "$(uname -m)" = x86_64 ] || die "builds x86_64 packages only, on x86_64"
[ -f crates/restricted-exec/Cargo.toml ] \
    || die "the restricted-exec submodule is missing: git submodule update --init"
if [ "$allow_dirty" = 0 ] && [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    die "the working tree has uncommitted changes (--allow-dirty to build anyway)"
fi
if [ "$lustre" = 1 ]; then
    pkg-config --exists lustre \
        || die "pkg-config cannot find lustre: install lustre-devel, or pass --no-lustre"
fi

version=$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)
[ -n "$version" ] || die "no version in Cargo.toml's [workspace.package]"
commit=$(git rev-parse --short=7 HEAD)
if [ -z "$release" ]; then
    if git describe --exact-match --tags --match "v$version" HEAD >/dev/null 2>&1; then
        release=1
    else
        release="0.$(date -u +%Y%m%d)git$commit"
    fi
fi
# A build over uncommitted changes says so in its release, so it cannot pass
# for the commit it names.
dirty=""
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
    dirty=" (with uncommitted changes)"
    release="$release.dirty"
fi
echo "build-rpms: s32p $version-$release from $commit$dirty"

# 1. The portal's frontend, which s32p-webui embeds at compile time. A build
#    without it would ship the "frontend is not built" placeholder.
pixi run webui-build
pixi run node scripts/check-dist.mjs

# 2. Every binary, without Lustre.
# --locked: the versions Cargo.lock names, which are the ones that were tested.
cargo build --locked --profile dist --workspace --bins

# 3. The Lustre gateway: the only binary the feature changes. Its own target
#    directory, so the two builds of s32p-gateway do not overwrite each other.
if [ "$lustre" = 1 ]; then
    CARGO_TARGET_DIR="$root/target/dist-lustre" \
        cargo build --locked --profile dist -p s32p-gateway --features lustre --bin s32p-gateway
fi

# 4. Source0: the binaries, plus the files the spec installs.
top="$root/target/rpm"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
mkdir -p "$stage/bin" "$stage/packaging" "$top/SOURCES"
for b in s32p-proxy s32p-gateway restricted-exec s32p-admind s32p-webui s32p-ctl s32p; do
    install -m 0755 "target/dist/$b" "$stage/bin/$b"
done
if [ "$lustre" = 1 ]; then
    mkdir -p "$stage/bin-lustre"
    install -m 0755 target/dist-lustre/dist/s32p-gateway "$stage/bin-lustre/s32p-gateway"
fi
cp -a etc LICENSE.txt "$stage/"
cp -a packaging/rpm "$stage/packaging/"
tar -C "$stage" -czf "$top/SOURCES/s32p-$version-bin.tar.gz" .
cp packaging/rpm/s32p-admin.sysusers packaging/rpm/s32p-webui.sysusers "$top/SOURCES/"

# 5. The packages: everything but the Lustre proxy, then the Lustre proxy.
build() {
    rpmbuild -bb packaging/rpm/s32p.spec \
        --define "_topdir $top" \
        --define "s32p_version $version" \
        --define "s32p_release $release" \
        "$@"
}
build --without lustre
[ "$lustre" = 1 ] && build --with lustre

echo
echo "build-rpms: done"
ls -1 "$top/RPMS/x86_64/"*"-$version-$release."*.rpm
