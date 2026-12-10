#!/bin/bash
# FakeTCP / EasyTier interop lab (Linux network namespaces). Run as root in GigaLab.
#
#   lab.sh run <scenario> [KEY=VALUE ...]   build, start, check, tear down (LAB_KEEP=1 keeps it up)
#   lab.sh up <scenario> [KEY=VALUE ...]    build and start only
#   lab.sh check                            run the checks against the running lab
#   lab.sh down                             stop everything and delete the namespaces
#   lab.sh cli <auth|gw|a|b> <args...>      easytier-cli of one node (JSON)
#   lab.sh exec <auth|gw|a|b|natgw|nata|natb|inet|stun> <cmd...>
#   lab.sh list                             scenarios and binaries
#
# A scenario is scenarios/<name>.env (or a path). KEY=VALUE arguments override it.
# Environment: LAB_PREFIX (instance name, default ftl), LAB_WORK (binaries and results,
# default /root/ft5); see lib/common.sh.
set -euo pipefail
LAB_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=lib/common.sh
. "$LAB_DIR/lib/common.sh"
# shellcheck source=lib/net.sh
. "$LAB_DIR/lib/net.sh"
# shellcheck source=lib/nodes.sh
. "$LAB_DIR/lib/nodes.sh"
# shellcheck source=lib/checks.sh
. "$LAB_DIR/lib/checks.sh"

[[ $(id -u) == 0 ]] || die "run as root (wsl -d GigaLab -u root ...)"

load_scenario() {
  local name=$1; shift
  local file=$name
  [[ -f $file ]] || file=$LAB_DIR/scenarios/$name.env
  [[ -f $file ]] || die "no scenario '$name' (see: lab.sh list)"
  SCENARIO=$(basename "$file" .env)
  # defaults
  BIN_AUTH=giga-263 BIN_GW=giga-263 BIN_A=giga-263 BIN_B=giga-263
  NAT_GW=cone NAT_A=cone NAT_B=cone GW_PORTFWD=0
  ENTITLED_A=1 ENTITLED_B=1 FAKETCP=auto MTU= WAIT_DIRECT=90 IPERF=1
  # shellcheck disable=SC1090
  . "$file"
  local kv
  for kv in "$@"; do
    [[ $kv == *=* ]] || die "override '$kv' is not KEY=VALUE"
    declare -g "${kv%%=*}=${kv#*=}"
  done
  BIN_AUTH=$(resolve_bin "$BIN_AUTH"); BIN_GW=$(resolve_bin "$BIN_GW")
  BIN_A=$(resolve_bin "$BIN_A"); BIN_B=$(resolve_bin "$BIN_B")
  declare -gA NAT_TYPE_OF=([gw]=$NAT_GW [a]=$NAT_A [b]=$NAT_B)
  set_wan
}

save_state() {
  local v
  {
    for v in SCENARIO RESULTS NETWORK_NAME AUTH_INSTANCE_ID BIN_AUTH BIN_GW BIN_A BIN_B NAT_GW NAT_A NAT_B \
      ENTITLED_A ENTITLED_B FAKETCP MTU WAIT_DIRECT IPERF IPERF_CLIENTS IPERF_TIME IPERF_UDP_RATE \
      EXPECT_DIRECT_A EXPECT_DIRECT_B EXPECT_TUNNEL_A EXPECT_TUNNEL_B AUTH_UDP PEERS_GW PEERS_A PEERS_B \
      SETTLE FORBID_TUNNEL_A FORBID_TUNNEL_B ENTITLEMENT_RULE EXPECT_ROUTE_A EXPECT_ROUTE_B \
      IMPAIR_GW IMPAIR_A IMPAIR_B IMPAIR_LATE_GW IMPAIR_LATE_A IMPAIR_LATE_B DETOUR DETOUR_WAIT \
      DETOUR_AT HOLD HOLD_CLIENT HOLD_RATE CHECK_CONVERGED WAN_NET SNIFF CAP_WATCH CAP_WAIT PAIR \
      EXPECT_PAIR_TUNNEL GW_PORTFWD PATH_MTU MTU_CELL BULK BULK_TIMEOUT STREAM_LEN STREAM_RATE STREAM_TIME \
      LAUNCH PORTFWD_A PORTFWD_B SMOLTCP_A SMOLTCP_B MTU_GW MTU_A MTU_B CLIENT_MTU NO_PMTU_DISC BIG_TIME STALL_ABORT \
      CRED_ALLOW_RELAY EXPECT_FAIL EXPECT_FAIL_MATCH MAY_FAIL NO_TUN_GW NO_TUN_A NO_TUN_B MTU_PHASES \
      OFFSWITCH GW_FAKETCP_PORT; do
      printf '%s=%q\n' "$v" "${!v:-}"
    done
  } >"$LAB_RUN/state.env"
}

load_state() {
  [[ -f $LAB_RUN/state.env ]] || die "no running lab (lab.sh up <scenario>)"
  # shellcheck disable=SC1091
  . "$LAB_RUN/state.env"
  declare -gA NAT_TYPE_OF=([gw]=$NAT_GW [a]=$NAT_A [b]=$NAT_B)
  set_wan
}

lab_up() {
  load_scenario "$@"
  [[ ! -e $LAB_RUN/state.env ]] || die "a lab is already up; run: lab.sh down"
  bash "$LAB_DIR/cleanup.sh" >/dev/null 2>&1 || true
  mkdir -p "$LAB_RUN" "$LAB_RESULTS_ROOT"
  install -d -m 700 "$LAB_SECRETS"
  : >"$LAB_SECRETS/all"; chmod 600 "$LAB_SECRETS/all"
  RESULTS=$LAB_RESULTS_ROOT/$(date +%Y%m%d-%H%M%S)-$SCENARIO
  mkdir -p "$RESULTS/logs"
  : >"$LAB_RUN/pids"
  {
    printf 'scenario: %s\n' "$SCENARIO"
    printf 'authority: %s | %s | source %s\n' "$BIN_AUTH" "$(core_version "$BIN_AUTH")" "$(core_source "$BIN_AUTH")"
    printf 'gateway:   %s | %s | source %s | NAT %s | credential peer, groups=easytier:direct-tcp,giga:v2:<network>:node:<gateway>\n' "$BIN_GW" "$(core_version "$BIN_GW")" "$(core_source "$BIN_GW")" "$NAT_GW"
    printf 'client a:  %s | %s | source %s | NAT %s | entitled=%s | impair=%s | credential peer, groups=%s\n' "$BIN_A" "$(core_version "$BIN_A")" "$(core_source "$BIN_A")" "$NAT_A" "$ENTITLED_A" "${IMPAIR_A:-}" "$(client_groups a)"
    printf 'client b:  %s | %s | source %s | NAT %s | entitled=%s | impair=%s | credential peer, groups=%s\n' "$BIN_B" "$(core_version "$BIN_B")" "$(core_source "$BIN_B")" "$NAT_B" "$ENTITLED_B" "${IMPAIR_B:-}" "$(client_groups b)"
    [[ -z ${NO_TUN_GW:-}${NO_TUN_A:-}${NO_TUN_B:-} ]] || printf 'no TUN device (--no-tun true) gw/a/b: %s/%s/%s; MTU phases: %s\n' \
      "${NO_TUN_GW:-0}" "${NO_TUN_A:-0}" "${NO_TUN_B:-0}" "${MTU_PHASES:-all}"
    [[ -z ${OFFSWITCH:-} ]] || printf 'OFF SWITCH: FakeTCP off on %s; gateway faketcp:// listener on port %s (NAT-forwarded: %s)\n' "$OFFSWITCH" "${GW_FAKETCP_PORT:-none}" "${GW_PORTFWD:-0}"
    [[ -z ${EXPECT_FAIL:-} ]] || printf 'NEGATIVE CONTROL: must FAIL: %s%s; may fail: %s\n' "$EXPECT_FAIL" "${EXPECT_FAIL_MATCH:+ (/$EXPECT_FAIL_MATCH/)}" "${MAY_FAIL:-none}"
    [[ -z ${CRED_ALLOW_RELAY:-} ]] || printf 'LAB-ONLY DEVIATION: credentials of %s issued with --allow-relay (production never issues it)\n' "$CRED_ALLOW_RELAY"
    printf 'faketcp=%s mtu=%s wait_direct=%s auth_udp=%s peers(gw/a/b)=%s/%s/%s\n' "$FAKETCP" \
      "${MTU:-default}" "$WAIT_DIRECT" "${AUTH_UDP:-0}" "${PEERS_GW:-tcp}" "${PEERS_A:-tcp}" "${PEERS_B:-tcp}"
    printf 'per node (gw/a/b): faketcp=%s/%s/%s mtu=%s/%s/%s impair_gw=%s nat_liberal=%s\n' \
      "${FAKETCP_GW:-$FAKETCP}" "${FAKETCP_A:-$FAKETCP}" "${FAKETCP_B:-$FAKETCP}" \
      "${MTU_GW:-${MTU:-default}}" "${MTU_A:-${MTU:-default}}" "${MTU_B:-${MTU:-default}}" \
      "${IMPAIR_GW:-}" "${NAT_LIBERAL:-0}"
    printf 'internet %s.0/24 path_mtu=%s gw_portfwd=%s sniff=%s cap_watch=%s pair=%s%s\n' "$WAN_NET" "${PATH_MTU:-1500}" "${GW_PORTFWD:-0}" \
      "${SNIFF:-0}" "${CAP_WATCH:-none}" "${PAIR:-none}" "${EXPECT_PAIR_TUNNEL:+ (wanted ${EXPECT_PAIR_TUNNEL})}"
  } | tee "$RESULTS/scenario.txt" >&2
  build_topology
  sniff_start
  start_stun
  start_authority
  local net_uuid gw_node
  net_uuid=$(new_uuid); gw_node=$(new_uuid)
  issue_credential gw "easytier:direct-tcp,giga:v2:$net_uuid:node:$gw_node"
  local c
  for c in a b; do
    issue_credential "$c" "$(client_groups "$c")"
  done
  check_revoke_json
  if [[ -n ${DETOUR:-} ]]; then
    # DETOUR=<dst>:<via> (M1): clients first; the gateway starts only once the authority's
    # least-latency path to dst runs through via, so its relay handshakes cross that detour.
    [[ $DETOUR =~ ^(a:b|b:a)$ ]] || die "DETOUR must be a:b or b:a"
    start_node a
    start_node b
    wait_detour
    save_state
    start_node gw
  else
    save_state
    start_node gw
    sleep "${GW_HEAD_START:-2}"
    start_node a
    start_node b
  fi
  cap_watch_start
  log "lab up; results in $RESULTS"
}

lab_check() {
  # Checks report failures as FAIL lines; a failing command must not abort the run.
  set +e
  load_state
  log "waiting up to ${WAIT_DIRECT}s for routes and direct links"
  wait_links
  {
    printf '# %s  %s\n' "$SCENARIO" "$(date -Is)"
    sed 's/^/# /' "$RESULTS/scenario.txt"
  } >"$RESULTS/checks.txt"
  check_alive
  check_containment
  apply_late_impairments
  if [[ -n ${HOLD:-} ]]; then check_hold; clear_late_impairments; fi
  check_cli_json
  check_flags
  check_links
  check_sniff
  check_pair
  check_detour
  check_converged
  check_ping
  check_mtu
  check_iperf
  check_mtu_cell
  check_capability
  check_offswitch
  snapshot
  check_logs
  cap_logs
  check_secrets
  check_expected_failures
  # final-core.sh and m5-gate.sh count a run only when this line is there (a run that died
  # half-way must not look green).
  result INFO "run-complete" "all checks ran"
  local fails; fails=$(grep -c '^FAIL' "$RESULTS/checks.txt" || true)
  log "results: $RESULTS/checks.txt ($fails FAIL)"
  return 0
}

lab_down() {
  bash "$LAB_DIR/cleanup.sh"
}

cmd=${1:-help}; shift || true
case $cmd in
  run)
    lab_lock
    lab_up "$@"
    trap '[[ ${LAB_KEEP:-0} == 1 ]] || lab_down' EXIT
    lab_check
    ;;
  up) lab_lock; lab_up "$@" ;;
  check) lab_check ;;
  down) lab_down ;;
  cli) load_state; cli "$@" | jq . ;;
  exec)
    role=$1; shift
    case $role in
      auth|gw|a|b) ns=${NS[$role]} ;;
      natgw|nata|natb|inet|stun) ns=$LAB_PREFIX-$role ;;
      *) die "unknown node '$role'" ;;
    esac
    ip netns exec "$ns" "$@" ;;
  list)
    echo "scenarios:"; for f in "$LAB_DIR"/scenarios/*.env; do
      printf '  %-28s %s\n' "$(basename "$f" .env)" "$(sed -n 's/^# //p' "$f" | head -1)"; done
    echo "binaries ($LAB_BIN_ROOT):"; for d in "$LAB_BIN_ROOT"/*/; do
      [[ -x $d/easytier-core ]] && printf '  %-28s %s\n' "$(basename "$d")" "$("$d/easytier-core" --version 2>/dev/null)"; done ;;
  *) sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
