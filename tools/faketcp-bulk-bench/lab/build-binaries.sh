#!/bin/bash
# Build the Linux EasyTier binaries the lab runs, inside GigaLab, and copy them to
# $LAB_BIN_ROOT/<name>/ (easytier-core, easytier-cli, VERSION).
#
#   build-binaries.sh giga-263            Giga's production core (vendor pin 1fd1befc, 2.6.3 + Giga)
#   build-binaries.sh giga-271            WP1 base 5a29ef00 (upstream v2.7.1 + one Giga commit)
#   build-binaries.sh commit <name> <rev> any commit of Giga's EasyTier fork (e.g. the final WP3 core)
#   build-binaries.sh gateway <name> <rev> a 2.7.x commit with the gateway's release feature list
#                                         (no kcp/quic; LAB_EXTRA_FEATURES adds lab-only features)
#   build-binaries.sh import <name> <dir> copy already-built binaries (e.g. StreamTier from WP0)
#   build-binaries.sh clean               delete the lab's cargo target dirs (keeps $LAB_BIN_ROOT)
#
# The source is a bare clone of the fork's git dir on the Windows side (read only); the
# Windows checkout is never touched. Builds share one lock so only one cargo runs in
# GigaLab at a time, and use 4 jobs. While the FakeTCP workers share this PC, start any
# build (not import) through the GigaLab build lane (one GigaLab build at a time, starts
# only with >= 10 GB commit free), from Windows (Git Bash):
#   bash <scratchpad>/tools/ft-slot-lab.sh ft5 -- \
#     wsl -d GigaLab -u root -- bash -lc 'bash <lab>/build-binaries.sh commit final <rev>'
# LAB_WORK (default /root/ft5) is the worker's own directory: bare clone, source trees,
# target dirs and bin/ live under it.
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo "run as root" >&2; exit 1; }
export PATH=/root/.cargo/bin:$PATH
WORK=${LAB_WORK:-/root/ft5}
LAB_BIN_ROOT=${LAB_BIN_ROOT:-$WORK/bin}
SRC_GIT=${EASYTIER_SRC_GIT:-/mnt/c/Users/Alvin/giga-portal-remote/.git/modules/components/giga-portal/modules/vendor/easytier}
BARE=$WORK/easytier.git
LOCK=/tmp/ft-gigalab-cargo.lock

# Portal's Windows and Linux bundle features (scripts/canary-v2/build-canary-bundle.ps1).
GIGA_263_FEATURES=websocket,aes-gcm,smoltcp,tun,socks5,zstd,magic-dns,faketcp,wireguard
# The 2.7.x gateway release list: 2.7 moved the CLI, the management RPC, TCP hole punching
# and more behind features, so they are named; kcp, quic and upnp stay out (the
# integrator's final release list, 2026-12-09).
GIGA_GW_FEATURES=websocket,aes-gcm,smoltcp,tun,socks5,zstd,magic-dns,faketcp,wireguard,cli,management,tcp-hole-punch,icmp-proxy,endpoint-discovery,extended-services,linux-netlink,lzo,dhcp-ipv4

ensure_bare() {
  if [[ ! -d $BARE ]]; then
    git -c safe.directory='*' clone --bare --no-tags "$SRC_GIT" "$BARE"
  else
    git -C "$BARE" -c safe.directory='*' fetch --no-tags "$SRC_GIT" '+refs/heads/*:refs/heads/*'
  fi
}

checkout() { # checkout <dir> <rev>
  local dir=$1 rev=$2
  if [[ -d $dir ]]; then git -C "$dir" checkout -q --detach "$rev"
  else git -C "$BARE" worktree add -f --detach "$dir" "$rev" >/dev/null; fi
}

cargo_build() { # cargo_build <tree> <target> <feature args...>
  local tree=$1 target=$2; shift 2
  ( cd "$tree"
    # The tree's .cargo/config.toml asks for mold; Portal's Linux build overrides the
    # linker the same way.
    flock "$LOCK" env CARGO_TARGET_DIR="$target" RUSTFLAGS="-C linker=gcc" \
      cargo build -j 4 --release --locked -p easytier --bin easytier-core --bin easytier-cli "$@" )
}

install_bin() { # install_bin <name> <dir with easytier-core/cli> [note]
  local name=$1 from=$2 note=${3:-}
  mkdir -p "$LAB_BIN_ROOT/$name"
  install -m 0755 "$from/easytier-core" "$from/easytier-cli" "$LAB_BIN_ROOT/$name/"
  { "$LAB_BIN_ROOT/$name/easytier-core" --version; printf '%s\n' "$note"; } >"$LAB_BIN_ROOT/$name/VERSION"
  echo "installed $LAB_BIN_ROOT/$name: $(head -1 "$LAB_BIN_ROOT/$name/VERSION")"
}

build_rev() { # build_rev <name> <rev> <feature args...>
  local name=$1 rev=$2; shift 2
  # LAB_TREE: source/target dir suffix (default: the name). Builds that share a tree
  # (e.g. a dress rehearsal and the final core) reuse the compiled dependencies.
  local tree=${LAB_TREE:-$name}
  ensure_bare
  local full; full=$(git -C "$BARE" rev-parse "$rev^{commit}")
  checkout "$WORK/src-$tree" "$full"
  cargo_build "$WORK/src-$tree" "$WORK/target-$tree" "$@"
  install_bin "$name" "$WORK/target-$tree/release" "source $full features: $*"
}

case ${1:-} in
  giga-263) build_rev giga-263 1fd1befc --no-default-features --features "$GIGA_263_FEATURES" ;;
  # 2.7 moved TCP hole punching, the management RPC and the CLI behind features; the
  # upstream default set has them, aes-gcm is what Giga adds.
  giga-271) build_rev giga-271 5a29ef00 --features aes-gcm ;;
  commit) build_rev "${2:?name}" "${3:?rev}" --features "${4:-aes-gcm}" ;;
  gateway) build_rev "${2:?name}" "${3:?rev}" --no-default-features \
    --features "$GIGA_GW_FEATURES${LAB_EXTRA_FEATURES:+,$LAB_EXTRA_FEATURES}"
    if [[ -n ${LAB_EXTRA_FEATURES:-} ]]; then
      # A lab variant: never a release binary.
      { echo "NOT FOR RELEASE. Lab build: never sign it, never put it in a bundle."
        echo "Commit: $(git -C "$BARE" rev-parse "$3^{commit}")"
        echo "Features: the gateway release list plus: $LAB_EXTRA_FEATURES"
        [[ ,$LAB_EXTRA_FEATURES, == *,faketcp-lab-private-addrs,* ]] && \
          echo "faketcp-lab-private-addrs lets private, CGNAT and other non-global hole-punch targets through (lab addresses only)."
        [[ ,$LAB_EXTRA_FEATURES, == *,kcp,* ]] && \
          echo "kcp is present only to switch the packet proxy on for the no-TUN lab gateway; not a release feature. enable_kcp_proxy stays off."
      } >"$LAB_BIN_ROOT/$2/NOT-FOR-RELEASE.txt"
      echo "NOT FOR RELEASE: $LAB_BIN_ROOT/$2/NOT-FOR-RELEASE.txt"
    fi ;;
  import) install_bin "${2:?name}" "${3:?dir}" "imported from $3" ;;
  clean) rm -rf "$WORK"/target-*; echo "deleted $WORK/target-*" ;;
  *) sed -n '2,21p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
