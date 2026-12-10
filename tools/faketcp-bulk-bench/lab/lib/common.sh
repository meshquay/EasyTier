# shellcheck shell=bash
# Shared helpers for the FakeTCP lab. Sourced by lab.sh; not run directly.

# Lab instance. LAB_PREFIX names the namespaces (<prefix>-inet, <prefix>-gw, ...) and the
# state directory, so two workers can run labs side by side in GigaLab without touching
# each other's namespaces or processes (cleanup.sh removes only its own prefix). The
# default instance is "ftl" (state in /run/ftlab). Choose a prefix that does not start
# with another instance's name followed by "-" (e.g. not "ftl-x").
LAB_PREFIX=${LAB_PREFIX:-ftl}
if [[ ! $LAB_PREFIX =~ ^[a-z][a-z0-9]{1,7}$ ]]; then
  echo "LAB_PREFIX must be 2-8 lower-case letters or digits, starting with a letter" >&2
  exit 1
fi
if [[ $LAB_PREFIX == ftl ]]; then LAB_RUN=/run/ftlab; else LAB_RUN=/run/ftlab-$LAB_PREFIX; fi
LAB_SECRETS=$LAB_RUN/secrets
# LAB_WORK: the worker's own directory (binaries, results, build trees).
LAB_WORK=${LAB_WORK:-/root/ft5}
LAB_BIN_ROOT=${LAB_BIN_ROOT:-$LAB_WORK/bin}
LAB_RESULTS_ROOT=${LAB_RESULTS_ROOT:-$LAB_WORK/lab-results}

# "Internet" segment. Addresses must look global (some hardening rejects private,
# CGNAT, benchmark and documentation ranges as hole-punch targets). The segment exists
# only inside the ftl-inet namespace, so nothing here is ever routed off this machine.
# A scenario may set WAN_NET (e.g. a CGNAT or private /24 for the H1 negative tests);
# set_wan derives every public address from it.
WAN_NET=${WAN_NET:-11.1.0}
set_wan() {
  [[ $WAN_NET =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]] || die "WAN_NET must be the first three octets, e.g. 11.1.0"
  case $WAN_NET in
    192.168.10|192.168.20|192.168.30|10.88.0|127.*) die "WAN_NET $WAN_NET collides with a lab LAN, the overlay or loopback" ;;
  esac
  INET_IP=$WAN_NET.1
  AUTH_WAN=$WAN_NET.10
  STUN_IP1=$WAN_NET.20
  STUN_IP2=$WAN_NET.21
  STUN_ALT1=$WAN_NET.22
  STUN_ALT2=$WAN_NET.23
  declare -gA NAT_WAN=([gw]=$WAN_NET.101 [a]=$WAN_NET.102 [b]=$WAN_NET.103)
}

# Overlay (EasyTier virtual network).
OVERLAY_PREFIX=${OVERLAY_PREFIX:-10.88.0}
OVERLAY_MASK=24
AUTH_RPC=127.0.0.1:15989
NODE_RPC=127.0.0.1:15888
AUTH_PORT=11011
GW_PORT=11021

# Role table: role -> namespace / NAT namespace / WAN ip / LAN net / overlay ip.
ROLES=(gw a b)
declare -A NS=([auth]=$LAB_PREFIX-auth [gw]=$LAB_PREFIX-gw [a]=$LAB_PREFIX-a [b]=$LAB_PREFIX-b)
declare -A NATNS=([gw]=$LAB_PREFIX-natgw [a]=$LAB_PREFIX-nata [b]=$LAB_PREFIX-natb)
declare -A LAN_NET=([gw]=192.168.10 [a]=192.168.20 [b]=192.168.30)
declare -A OVERLAY=([auth]=$OVERLAY_PREFIX.1 [gw]=$OVERLAY_PREFIX.2 [a]=$OVERLAY_PREFIX.11 [b]=$OVERLAY_PREFIX.12)
declare -A HOSTNAME_OF=([auth]=giga-lab-authority [gw]=giga-lab-gateway [a]=giga-lab-client-a [b]=giga-lab-client-b)

# Default STUN host names compiled into EasyTier 2.6.3, 2.7.x and StreamTier. Inside the
# lab every node resolves them (via /etc/netns/<ns>/hosts) to the lab STUN server, so
# production defaults are kept and no flag differs from production.
UDP_STUN_HOSTS=(stun.miwifi.com stun.chat.bilibili.com stun.hitv.com)
TCP_STUN_HOSTS=(stun.hot-chilli.net stun.fitauto.ru fwa.lifesizecloud.com global.turn.twilio.com
  turn.cloudflare.com stun.voip.blackberry.com stun.radiojar.com)

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

# Result lines. Every check prints exactly one of these, and appends it to results.
result() { # result <PASS|FAIL|INFO|SKIP|WARN> <name> <detail...>
  local status=$1 name=$2; shift 2
  local line
  line=$(printf '%-4s %-34s %s' "$status" "$name" "$*")
  printf '%s\n' "$line"
  if [[ -n ${RESULTS:-} ]]; then printf '%s\n' "$line" >>"$RESULTS/checks.txt"; fi
}

nsx() { # nsx <ns> <cmd...>: run in a namespace with a clean environment
  local ns=$1; shift
  ip netns exec "$ns" env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root "$@"
}

resolve_bin() { # resolve_bin <name-or-dir> -> directory with easytier-core and easytier-cli
  local value=$1 dir
  if [[ $value == */* ]]; then dir=$value; else dir=$LAB_BIN_ROOT/$value; fi
  [[ -x $dir/easytier-core && -x $dir/easytier-cli ]] || die "no easytier-core/easytier-cli in $dir"
  printf '%s\n' "$dir"
}

core_help() { # cached --help text of a core binary
  local dir=$1 cache
  cache=$LAB_RUN/help.$(printf '%s' "$dir" | md5sum | cut -c1-12)
  if [[ ! -s $cache ]]; then mkdir -p "$LAB_RUN"; "$dir/easytier-core" --help >"$cache" 2>&1 || true; fi
  cat "$cache"
}

has_flag() { core_help "$1" | grep -Eq -- "$2([ =,<]|$)"; }

core_version() { "$1/easytier-core" --version 2>/dev/null | head -1; }
# core_source <bin-dir>: the source commit the binary was built from (build-binaries.sh writes
# "source <sha> ..." into VERSION); else the hash in "--version" (2.7.1-<hash8>-<date>).
core_source() {
  local sha
  sha=$(sed -n 's/^ *\(([^)]*) \)\{0,1\}source \([0-9a-f]\{7,40\}\)\b.*/\2/p' "$1/VERSION" 2>/dev/null | head -1)
  [[ -n $sha ]] || sha=$(core_version "$1" | sed -n 's/.* [0-9.]*-\([0-9a-f]\{7,40\}\)\(-.*\)\{0,1\}$/\1/p')
  printf '%s\n' "${sha:-unknown}"
}

# One run at a time per instance: lab.sh up/run, matrix.sh and final-core.sh take this
# lock (child scripts inherit it through LAB_LOCK_HELD). The lock file lives outside
# $LAB_RUN, which cleanup.sh deletes.
lab_lock() {
  [[ ${LAB_LOCK_HELD:-} == "$LAB_PREFIX" ]] && return 0
  mkdir -p /run/lock
  exec 9>"/run/lock/ftlab-$LAB_PREFIX.lock"
  flock -n 9 || die "lab instance '$LAB_PREFIX' is busy (another run holds /run/lock/ftlab-$LAB_PREFIX.lock)"
  export LAB_LOCK_HELD=$LAB_PREFIX
}

# Public addresses from WAN_NET (a scenario that sets WAN_NET calls set_wan again).
set_wan
