# shellcheck shell=bash
# Checks. Each prints PASS/FAIL/INFO/SKIP lines through result().

peer_list() { # peer_list <role>: JSON array of peer rows (one per known node)
  cli "$1" peer list 2>/dev/null | jq -c 'if type=="array" and (.[0]|has("result")) then .[0].result else . end' 2>/dev/null
}

peer_row() { # peer_row <role> <overlay-ip>: JSON row or empty
  peer_list "$1" | jq -c --arg ip "$2" '.[]? | select(.ipv4==$ip or (.cidr|tostring|startswith($ip+"/")))' 2>/dev/null | head -1
}

row_field() { jq -r --arg f "$1" '.[$f] // "" | tostring' 2>/dev/null; }

is_direct_row() { # a row is a direct link when it lists at least one tunnel of its own
  local tun
  tun=$(row_field tunnel_proto <<<"$1")
  [[ -n $tun && $tun != "-" ]]
}

entitled() { local v=ENTITLED_${1^^}; [[ ${!v:-1} == 1 ]]; }
# The groups of a client's credential (production: every staff credential carries
# easytier:direct-tcp plus a group, Portal credential_authority.rs).
client_groups() { if entitled "$1"; then printf 'easytier:direct-tcp,giga:v2:stream-client'; else printf 'giga:v2:stream-client'; fi; }

expect_direct() { # yes | no | any
  local v=EXPECT_DIRECT_${1^^}
  if [[ -n ${!v:-} ]]; then printf '%s' "${!v}"; return; fi
  # Unentitled: under ENTITLEMENT_RULE=all no direct link at all; under the default
  # rule (tcp) a UDP link is allowed and entitlement-tcp-<c> is the gate.
  if ! entitled "$1" && [[ ${ENTITLEMENT_RULE:-tcp} == all ]]; then printf 'no'; return; fi
  printf 'any'
}

admitted() { # EXPECT_ROUTE_<C>=no: the client is expected to be refused everywhere
  local v=EXPECT_ROUTE_${1^^}
  [[ ${!v:-yes} != no ]]
}

log_first_direct() { # "<secs>s <tunnel>": client start -> first direct connection to the gateway in its log
  local c=$1 gwid start line ts tun
  gwid=$(cli gw node info 2>/dev/null | jq -r 'if type=="array" then .[0].result.peer_id else .peer_id end' 2>/dev/null)
  [[ $gwid =~ ^[0-9]+$ ]] || return 0
  start=$(cat "$LAB_RUN/start.$c")
  line=$(cat "$RESULTS/logs/$c"/* 2>/dev/null | grep -a 'new peer connection added' | grep -a "dst_peer_id: $gwid," | sort | head -1)
  [[ -n $line ]] || return 0
  ts=${line%% *}
  tun=$(grep -o 'tunnel_type: "[a-z_0-9]*"' <<<"$line" | head -1 | cut -d'"' -f2)
  awk -v t="$(date -d "$ts" +%s.%N 2>/dev/null)" -v s="$start" -v u="$tun" 'BEGIN{if (t != "") printf "%.1fs %s", t-s, u}'
}

# Poll every second until each client has a route to the gateway and (if possible) a
# direct link, or until WAIT_DIRECT seconds have passed. Records times since that
# client's core was started, and every tunnel type seen on the way.
wait_links() {
  local wait=${WAIT_DIRECT:-90} t0 now c row done_at=
  declare -gA SEEN_AT=() DIRECT_AT=() TUNNELS_SEEN=() TUNNEL_FIRST=() DIRECT_GAP=() LOG_DIRECT=()
  local -A last_poll=()
  PAIR_SEEN_AT= PAIR_DIRECT_AT= PAIR_TUNNELS= PAIR_TUNNEL_FIRST= PAIR_FIRST_ROUTE=
  t0=$(date +%s)
  while :; do
    local pending=0
    # PAIR=a:b (M5): the client-to-client link is watched in the same loop.
    if [[ -n ${PAIR:-} ]] && ! pair_poll; then pending=1; fi
    for c in a b; do
      row=$(peer_row "$c" "${OVERLAY[gw]}")
      now=$(date +%s.%N)
      local since
      since=$(awk -v n="$now" -v s="$(cat "$LAB_RUN/start.$c")" 'BEGIN{printf "%.1f", n-s}')
      # gap = time since this client was last polled: the uncertainty of a new event
      local gap
      gap=$(awk -v n="$now" -v p="${last_poll[$c]:-$now}" 'BEGIN{printf "%.1f", n-p}')
      last_poll[$c]=$now
      if [[ -n $row ]]; then
        [[ -n ${SEEN_AT[$c]:-} ]] || SEEN_AT[$c]=$since
        if is_direct_row "$row"; then
          local tun; tun=$(row_field tunnel_proto <<<"$row")
          [[ -n ${DIRECT_AT[$c]:-} ]] || { DIRECT_AT[$c]=$since; TUNNEL_FIRST[$c]=$tun; DIRECT_GAP[$c]=$gap; }
          local x
          for x in ${tun//,/ }; do
            [[ " ${TUNNELS_SEEN[$c]:-} " == *" $x "* ]] || TUNNELS_SEEN[$c]="${TUNNELS_SEEN[$c]:-} $x"
          done
        fi
      fi
      if [[ -z ${SEEN_AT[$c]:-} ]]; then pending=1; fi
      if [[ -z ${DIRECT_AT[$c]:-} ]]; then pending=1; fi
      local tv=EXPECT_TUNNEL_${c^^}
      if [[ -n ${!tv:-} && ${TUNNELS_SEEN[$c]:-} != *${!tv}* ]]; then pending=1; fi
    done
    # Once everything wanted is there, keep watching SETTLE seconds more so that
    # later links (e.g. UDP after TCP) are recorded too.
    if (( pending == 0 )); then
      [[ -n ${done_at:-} ]] || done_at=$(date +%s)
      (( $(date +%s) - done_at >= ${SETTLE:-15} )) && break
    fi
    (( $(date +%s) - t0 >= wait )) && break
    sleep 1
  done
  # Second measurement from the client's own log (independent of the polling).
  for c in a b; do LOG_DIRECT[$c]=$(log_first_direct "$c"); done
  # Also record the gateway's own view of each client.
  declare -gA GW_VIEW=()
  for c in a b; do
    row=$(peer_row gw "${OVERLAY[$c]}")
    GW_VIEW[$c]="cost=$(row_field cost <<<"$row") tunnel='$(row_field tunnel_proto <<<"$row")' version=$(row_field version <<<"$row")"
  done
}

check_alive() {
  local r
  for r in auth "${ROLES[@]}"; do
    if node_alive "$r"; then result PASS "alive-$r" "$(core_version "$(bin_of "$r")")"
    else result FAIL "alive-$r" "process exited; see logs/$r.out"; fi
  done
}

bin_of() { local v=BIN_${1^^}; printf '%s' "${!v}"; }

check_links() {
  local c
  for c in a b; do
    if ! admitted "$c"; then
      if [[ -z ${SEEN_AT[$c]:-} ]]; then result PASS "route-$c-to-gw" "(expected none: not admitted) no route within ${WAIT_DIRECT:-90}s"
      else result FAIL "route-$c-to-gw" "(expected none: not admitted) gateway route after ${SEEN_AT[$c]}s"; fi
    elif [[ -n ${SEEN_AT[$c]:-} ]]; then result PASS "route-$c-to-gw" "gateway route after ${SEEN_AT[$c]}s"
    else result FAIL "route-$c-to-gw" "no route to the gateway within ${WAIT_DIRECT:-90}s"; fi
    local row now_tun cost
    row=$(peer_row "$c" "${OVERLAY[gw]}")
    now_tun=$(row_field tunnel_proto <<<"$row"); cost=$(row_field cost <<<"$row")
    local exp; exp=$(expect_direct "$c")
    local detail="NAT ${NAT_TYPE_OF[$c]}/${NAT_TYPE_OF[gw]}; first direct after ${DIRECT_AT[$c]:-never}s via '${TUNNEL_FIRST[$c]:-}'; seen:${TUNNELS_SEEN[$c]:- none}; now: cost=${cost:-?} tunnel='${now_tun:-}'; log: ${LOG_DIRECT[$c]:-none}; poll gap ${DIRECT_GAP[$c]:--}s; conns now: $(pair_dialer "$c" gw)"
    case $exp in
      yes) if [[ -n ${DIRECT_AT[$c]:-} ]]; then result PASS "direct-$c-gw" "$detail"; else result FAIL "direct-$c-gw" "$detail"; fi ;;
      no)  if [[ -z ${DIRECT_AT[$c]:-} ]]; then result PASS "direct-$c-gw" "(expected none) $detail"; else result FAIL "direct-$c-gw" "(expected none) $detail"; fi ;;
      *)   result INFO "direct-$c-gw" "$detail" ;;
    esac
    result INFO "gw-view-$c" "${GW_VIEW[$c]:-}"
    local tv=EXPECT_TUNNEL_${c^^}
    if [[ -n ${!tv:-} ]]; then
      if [[ ${TUNNELS_SEEN[$c]:-} == *${!tv}* ]]; then result PASS "tunnel-$c-gw" "wanted '${!tv}', seen:${TUNNELS_SEEN[$c]:-}"
      else result FAIL "tunnel-$c-gw" "wanted '${!tv}', seen:${TUNNELS_SEEN[$c]:- none}"; fi
    fi
    local fv=FORBID_TUNNEL_${c^^}
    if [[ -n ${!fv:-} ]]; then
      if [[ ${TUNNELS_SEEN[$c]:-} == *${!fv}* ]]; then result FAIL "no-${!fv}-$c-gw" "'${!fv}' link formed; seen:${TUNNELS_SEEN[$c]}"
      else result PASS "no-${!fv}-$c-gw" "no '${!fv}' link; seen:${TUNNELS_SEEN[$c]:- none}"; fi
    fi
    if ! entitled "$c"; then
      # ENTITLEMENT_RULE=tcp (default): the rule the cores enforce (2.6.3 and WP1 ft1b):
      # only tcp and faketcp* links need easytier:direct-tcp; a UDP direct link is allowed
      # (gating UDP is the open owner decision, plan 5.4). ENTITLEMENT_RULE=all: no direct
      # link of any kind may form.
      local strict=INFO; [[ ${ENTITLEMENT_RULE:-tcp} == all ]] && strict=FAIL
      if [[ -z ${DIRECT_AT[$c]:-} && -n ${SEEN_AT[$c]:-} ]]; then
        result PASS "entitlement-$c" "no direct link without easytier:direct-tcp; relayed (cost=${cost:-?})"
      elif [[ -z ${DIRECT_AT[$c]:-} ]]; then
        result PASS "entitlement-$c" "no direct link; but the client has no route at all (not admitted anywhere; see ping checks)"
      else
        result "$strict" "entitlement-$c" "direct link formed without easytier:direct-tcp:${TUNNELS_SEEN[$c]} (rule=${ENTITLEMENT_RULE:-tcp})"
      fi
      if [[ ${TUNNELS_SEEN[$c]:-} == *tcp* ]]; then
        result FAIL "entitlement-tcp-$c" "TCP-family link formed:${TUNNELS_SEEN[$c]}"
      else
        result PASS "entitlement-tcp-$c" "no tcp/faketcp link"
      fi
    fi
  done
}

ping_check() { # ping_check <from> <to> [name]
  local from=$1 to=$2 name=${3:-ping-$1-to-$2} out recv
  out=$(nsx "${NS[$from]}" ping -n -c 5 -i 0.3 -W 2 "${OVERLAY[$to]}" 2>&1 || true)
  recv=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' <<<"$out")
  local rtt; rtt=$(sed -n 's/^rtt .* = \(.*\) ms/\1/p' <<<"$out")
  if [[ ${recv:-0} -ge 3 ]]; then result PASS "$name" "$recv/5 replies, rtt min/avg/max/mdev ${rtt:-?} ms"
  else result FAIL "$name" "${recv:-0}/5 replies"; fi
}

has_tun() { local v=NO_TUN_${1^^}; [[ ${!v:-0} != 1 ]]; }   # NO_TUN_<ROLE>=1: no TUN device

check_ping() {
  local c
  for c in a b; do
    if ! admitted "$c"; then result SKIP "ping-$c-gw" "client $c is expected not to be admitted (EXPECT_ROUTE_${c^^}=no)"
    elif ! has_tun "$c" || ! has_tun gw; then result SKIP "ping-$c-gw" "no TUN device on $c or the gateway (NO_TUN_*=1): no kernel ping"
    else ping_check "$c" gw; ping_check gw "$c"; fi
  done
  out=$(nsx "${NS[a]}" ping -n -c 3 -i 0.3 -W 2 "${OVERLAY[b]}" 2>&1 || true)
  result INFO "ping-a-to-b" "$(sed -n 's/.* \([0-9]*\) received.*/\1/p' <<<"$out")/3 replies (client to client is not a production path)"
}

dev_mtu() { nsx "${NS[$1]}" cat "/sys/class/net/$2/mtu" 2>/dev/null; }

check_mtu() {
  local c dev=GigaEnergy
  for c in a b; do
    if ! admitted "$c"; then result SKIP "mtu-$c-gw" "client $c is expected not to be admitted"; continue; fi
    if ! has_tun "$c" || ! has_tun gw; then result SKIP "mtu-$c-gw" "no TUN device on $c or the gateway (NO_TUN_*=1)"; continue; fi
    local mtu; mtu=$(dev_mtu "$c" "$dev")
    if [[ -z $mtu ]]; then result FAIL "mtu-$c-gw" "no TUN device $dev"; continue; fi
    local size=$((mtu - 28)) out recv
    out=$(nsx "${NS[$c]}" ping -n -M do -s "$size" -c 3 -i 0.3 -W 2 "${OVERLAY[gw]}" 2>&1 || true)
    recv=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' <<<"$out")
    local path; path=$(row_field tunnel_proto <<<"$(peer_row "$c" "${OVERLAY[gw]}")")
    if [[ ${recv:-0} -ge 1 ]]; then result PASS "mtu-$c-gw" "TUN mtu $mtu: $size-byte DF ping ok (${recv}/3) path='${path:-relay}'"
    else
      # find the largest payload that does get through
      local lo=500 hi=$size mid best=0
      while (( lo <= hi )); do
        mid=$(((lo + hi) / 2))
        if nsx "${NS[$c]}" ping -n -M do -s "$mid" -c 2 -i 0.2 -W 1 "${OVERLAY[gw]}" >/dev/null 2>&1; then best=$mid; lo=$((mid + 1)); else hi=$((mid - 1)); fi
      done
      result FAIL "mtu-$c-gw" "TUN mtu $mtu: $size-byte DF ping lost; largest payload that passes: $best path='${path:-relay}'"
    fi
  done
}

iperf_error() { # the error iperf3 reported in its JSON, or why there is none
  if [[ -z $1 ]]; then printf 'no output (timed out?)'; return; fi
  jq -r '.error // "no error field"' <<<"$1" 2>/dev/null | head -c 160 || printf 'unparsable output'
}

IPERF_SRV=
iperf_server_start() { # one-shot iperf3 server on the gateway; returns once it listens
  iperf_server_stop
  nsx "${NS[gw]}" timeout 40 iperf3 -s -1 -B "${OVERLAY[gw]}" -p 5201 >/dev/null 2>&1 &
  IPERF_SRV=$!
  local i
  for i in $(seq 1 50); do
    nsx "${NS[gw]}" ss -Hltn 'sport = :5201' 2>/dev/null | grep -q . && return 0
    sleep 0.1
  done
}

iperf_server_stop() { # stop every iperf3 left in the gateway namespace
  local p
  for p in $(ip netns pids "${NS[gw]}" 2>/dev/null); do
    [[ $(cat "/proc/$p/comm" 2>/dev/null) == iperf3 ]] && kill "$p" 2>/dev/null
  done
  if [[ -n $IPERF_SRV ]]; then wait "$IPERF_SRV" 2>/dev/null; IPERF_SRV=; fi
  return 0
}

check_iperf() {
  [[ ${IPERF:-1} == 1 ]] || { result SKIP iperf "IPERF=0"; return; }
  command -v iperf3 >/dev/null || { result SKIP iperf "iperf3 not installed"; return; }
  local c
  for c in ${IPERF_CLIENTS:-a}; do
    local j
    iperf_server_start
    j=$(nsx "${NS[$c]}" timeout 25 iperf3 -c "${OVERLAY[gw]}" -p 5201 -t "${IPERF_TIME:-8}" -J 2>/dev/null || true)
    printf '%s\n' "$j" >"$RESULTS/iperf-tcp-$c.json"
    local up down retr
    up=$(jq -r '.end.sum_sent.bits_per_second // empty' <<<"$j" 2>/dev/null)
    retr=$(jq -r '.end.sum_sent.retransmits // empty' <<<"$j" 2>/dev/null)
    if [[ -n $up ]]; then result INFO "iperf-tcp-$c-to-gw" "$(awk -v b="$up" 'BEGIN{printf "%.1f Mbit/s", b/1e6}') retransmits=${retr:-?}"
    else result FAIL "iperf-tcp-$c-to-gw" "no result: $(iperf_error "$j")"; fi
    iperf_server_stop
    iperf_server_start
    j=$(nsx "${NS[$c]}" timeout 25 iperf3 -c "${OVERLAY[gw]}" -p 5201 -u -b "${IPERF_UDP_RATE:-20M}" -l 1200 -t "${IPERF_TIME:-8}" -R -J 2>/dev/null || true)
    printf '%s\n' "$j" >"$RESULTS/iperf-udp-$c.json"
    down=$(jq -r '.end.sum.bits_per_second // empty' <<<"$j" 2>/dev/null)
    local lost jit
    lost=$(jq -r '.end.sum.lost_percent // empty' <<<"$j" 2>/dev/null)
    jit=$(jq -r '.end.sum.jitter_ms // empty' <<<"$j" 2>/dev/null)
    if [[ -n $down ]]; then result INFO "iperf-udp-gw-to-$c" "$(awk -v b="$down" 'BEGIN{printf "%.1f Mbit/s", b/1e6}') offered ${IPERF_UDP_RATE:-20M}, loss ${lost:-?}%, jitter $(printf "%.2f" "${jit:-0}") ms (stream direction)"
    else result FAIL "iperf-udp-gw-to-$c" "no result: $(iperf_error "$j")"; fi
    iperf_server_stop
  done
}

snapshot() { # save CLI views (never the node config: it may hold the network secret)
  local r d=$RESULTS/snap
  mkdir -p "$d"
  for r in auth "${ROLES[@]}"; do
    cli "$r" peer list >"$d/$r.peer.json" 2>&1 || true
    cli "$r" route list >"$d/$r.route.json" 2>&1 || true
    cli "$r" connector list >"$d/$r.connector.json" 2>&1 || true
    cli "$r" -v peer list >"$d/$r.peer-verbose.json" 2>&1 || true
    cli "$r" node info 2>/dev/null | jq 'del(.config)?, del(.[]?.result.config)?' >"$d/$r.node.json" 2>/dev/null || true
  done
}

check_logs() {
  local f summary=$RESULTS/log-summary.txt panics=0
  : >"$summary"
  for f in $(find "$RESULTS/logs" -type f | sort); do
    local n_err n_warn
    n_err=$(grep -c -E '\bERROR\b' "$f" || true)
    n_warn=$(grep -c -E '\bWARN\b' "$f" || true)
    printf '== %s: %s ERROR, %s WARN\n' "${f#"$RESULTS"/}" "$n_err" "$n_warn" >>"$summary"
    # most frequent messages, with timestamps and ids stripped
    grep -E '\b(ERROR|WARN)\b' "$f" | sed -E 's/^[0-9TZ:.+ -]+//; s/[0-9a-f]{8}-[0-9a-f-]{27}/<uuid>/g; s/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+/<addr>/g; s/\b[0-9]{3,}\b/<n>/g' \
      | cut -c1-220 | sort | uniq -c | sort -rn | head -12 >>"$summary" || true
    if grep -q 'panicked' "$f"; then
      panics=1
      result FAIL "panic-$(basename "$f")" "$(grep -m1 'panicked' "$f" | cut -c1-200)"
    fi
  done
  (( panics == 0 )) && result PASS "no-panics" "no 'panicked' in any core log"
  # Evidence for the entitlement checks: refusals logged by each node (2.6.3 and WP1 wording).
  local r n denials=
  for r in auth "${ROLES[@]}"; do
    [[ -d $RESULTS/logs/$r ]] || continue
    n=$(cat "$RESULTS/logs/$r"/* "$RESULTS/logs/$r.out" 2>/dev/null \
      | grep -c -i -E 'direct tcp entitlement denied|lacks the entitlement|direct tcp (link )?(denied|refused)' || true)
    (( n > 0 )) && denials+="$r=$n "
  done
  result INFO "entitlement-denials" "${denials:-none logged}"
  result INFO "log-summary" "see log-summary.txt"
}

cap_logs() { # keep the first 2 MB and last 1 MB of logs over LOG_CAP_MB (after check_logs counted them)
  local cap=$(( ${LOG_CAP_MB:-20} * 1024 * 1024 )) f size
  while IFS= read -r f; do
    size=$(stat -c %s "$f")
    (( size > cap )) || continue
    { head -c 2097152 "$f"; printf '\n[... %s bytes cut by cap_logs ...]\n' "$size"; tail -c 1048576 "$f"; } >"$f.cap"
    mv "$f.cap" "$f"
    printf '%s: %s bytes, cut to the first 2 MB and last 1 MB\n' "${f#"$RESULTS"/}" "$size" >>"$RESULTS/logs/TRUNCATED.txt"
  done < <(find "$RESULTS/logs" -type f ! -name TRUNCATED.txt)
}

check_secrets() {
  if grep -rqF -f "$LAB_SECRETS/all" "$RESULTS" 2>/dev/null; then
    local files; files=$(grep -rlF -f "$LAB_SECRETS/all" "$RESULTS" | sed "s|$RESULTS/||" | tr '\n' ' ')
    # Never keep a result directory that holds a secret.
    find "$RESULTS" -type f -print0 | xargs -0 grep -lF -f "$LAB_SECRETS/all" | xargs -r rm -f
    result FAIL "secret-scan" "a lab secret appeared in: $files (files removed)"
  else
    result PASS "secret-scan" "no lab secret in the result files"
  fi
}

check_cli_json() { # the authority CLI output the control plane parses (credential_authority.rs)
  local f=$RESULTS/cli-json.txt
  [[ -f $f ]] || { result SKIP cli-json "no record"; return; }
  local extra
  # proxy-server's GenerateCredentialResponse and RevokeCredentialResponse use
  # serde(deny_unknown_fields): any extra key makes credential issuance fail.
  extra=$(grep ' generate keys=' "$f" | sed 's/.* keys=//' | tr ',' '\n' \
    | grep -vxE 'credential_id|credential_secret' | sort -u | tr '\n' ' ')
  if grep -q ' generate keys=' "$f" && [[ -z $extra ]] \
    && grep -q 'revoke keys=success success=true$' "$f"; then
    result PASS cli-json "authority $(core_version "$BIN_AUTH"): credential generate/revoke JSON has exactly the fields proxy-server expects"
  else
    result FAIL cli-json "authority $(core_version "$BIN_AUTH"): ${extra:+generate adds unknown key(s) ${extra}(proxy-server parses with deny_unknown_fields); }$(tr '\n' ';' <"$f")"
  fi
}

check_flags() {
  local r f
  for r in "${ROLES[@]}"; do
    f=$RESULTS/dropped-flags.$r
    if [[ -s $f ]]; then result INFO "flags-$r" "not supported by this binary, left out: $(tr '\n' ' ' <"$f")"; fi
  done
  if [[ -s $RESULTS/faketcp-enabled ]]; then result INFO "faketcp" "enabled on: $(tr '\n' ' ' <"$RESULTS/faketcp-enabled")"
  else result INFO "faketcp" "not enabled on any node"; fi
}

check_containment() { # the global-looking "internet" segment stays inside the lab (leakcheck.sh)
  if WAN_NET=$WAN_NET bash "$LAB_DIR/leakcheck.sh" lab >"$RESULTS/leakcheck-lab.txt" 2>&1; then
    result PASS "containment" "$WAN_NET.0/24 only inside $LAB_PREFIX-* namespaces; nothing in the root namespace (leakcheck-lab.txt)"
  else
    result FAIL "containment" "$(grep '^FAIL' "$RESULTS/leakcheck-lab.txt" | head -2 | tr '\n' ' ' | cut -c1-200)"
  fi
}

# --- ft1e interop scenarios (M1 relay detour, M2 late pongs, M3 secure mode) ---

norm_rows() { jq -c 'if type=="array" and (.[0]|has("result")) then .[0].result else . end' 2>/dev/null; }

route_row() { # route_row <role> <hostname>: that node's route-list row for a hostname
  cli "$1" route list 2>/dev/null | norm_rows | jq -c --arg h "$2" '.[]? | select(.hostname==$h)' 2>/dev/null | head -1
}

wait_detour() { # DETOUR=<dst>:<via>: wait until the authority's latency-first next hop to dst is via
  local dst=${DETOUR%%:*} via=${DETOUR#*:} t0 row= hop=
  t0=$(date +%s); DETOUR_AT=
  while (( $(date +%s) - t0 < ${DETOUR_WAIT:-120} )); do
    # lab_up runs under set -e: no failing command may end the run here
    row=$(route_row auth "${HOSTNAME_OF[$dst]}" || true)
    hop=$(row_field next_hop_hostname_lat_first <<<"$row" || true)
    if [[ $hop == "${HOSTNAME_OF[$via]}" ]]; then DETOUR_AT=$(( $(date +%s) - t0 )); break; fi
    sleep 1
  done
  printf 'before the gateway started: authority -> %s latency-first next hop %s after %ss; row %s\n' \
    "$dst" "${hop:-none}" "${DETOUR_AT:-never (waited ${DETOUR_WAIT:-120})}" "$row" >"$RESULTS/detour.txt"
  log "detour $dst via $via: ${DETOUR_AT:+after ${DETOUR_AT}s}${DETOUR_AT:-not formed}"
}

check_detour() { # M1 (ft1e H8): the gateway's relay session to dst crosses an old hop that detours
  [[ -n ${DETOUR:-} ]] || return 0
  local dst=${DETOUR%%:*} via=${DETOUR#*:} row hop
  row=$(route_row auth "${HOSTNAME_OF[$dst]}")
  hop=$(row_field next_hop_hostname_lat_first <<<"$row")
  local detail="authority -> $dst: latency-first next hop '${hop:-?}' (path_len $(row_field path_len_lat_first <<<"$row"), latency $(row_field path_latency_lat_first <<<"$row")), plain next hop '$(row_field next_hop_hostname <<<"$row")'; $(cat "$RESULTS/detour.txt" 2>/dev/null)"
  if [[ $hop == "${HOSTNAME_OF[$via]}" ]]; then result PASS "detour-auth-$dst" "$detail"
  else result FAIL "detour-auth-$dst" "precondition not met (the test proves nothing): $detail"; fi
  # detour-before-gw-<dst> (integrator 12-09): the precondition the README states. The detour must
  # form BEFORE the gateway starts (wait_detour, within DETOUR_WAIT). If it did not, the gateway's
  # relay session is set up on the direct route, H8 is never exercised and the run is INVALID.
  # It is not a negative-control result; such a run is rerun.
  local pre; pre=$(cut -d';' -f1 "$RESULTS/detour.txt" 2>/dev/null)
  if grep -qE "^before the gateway started: authority -> $dst latency-first next hop ${HOSTNAME_OF[$via]} after [0-9]+s;" "$RESULTS/detour.txt" 2>/dev/null
  then result PASS "detour-before-gw-$dst" "${pre:-no detour.txt}"
  else result FAIL "detour-before-gw-$dst" "precondition not met, run INVALID (the detour did not form before the gateway started): ${pre:-no detour.txt}"; fi
  local grow; grow=$(route_row gw "${HOSTNAME_OF[$dst]}")
  result INFO "route-gw-$dst" "next hop '$(row_field next_hop_hostname <<<"$grow")', latency-first '$(row_field next_hop_hostname_lat_first <<<"$grow")', path_len $(row_field path_len <<<"$grow")"
  local prow out recv
  prow=$(peer_row gw "${OVERLAY[$dst]}")
  out=$(nsx "${NS[gw]}" ping -n -c 5 -i 0.3 -W 3 "${OVERLAY[$dst]}" 2>&1 || true)
  recv=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' <<<"$out")
  local view="gateway's view of $dst: cost=$(row_field cost <<<"$prow") tunnel='$(row_field tunnel_proto <<<"$prow")'; gw->$dst pings ${recv:-0}/5"
  if is_direct_row "$prow"; then result FAIL "relay-session-gw-$dst" "direct link exists, so the relay path is not tested: $view"
  elif [[ ${recv:-0} -ge 3 ]]; then result PASS "relay-session-gw-$dst" "relay session through the authority works: $view"
  else result FAIL "relay-session-gw-$dst" "no working relay session: $view"; fi
  local r n counts=
  for r in gw "$dst" auth "$via"; do
    n=$(cat "$RESULTS/logs/$r"/* "$RESULTS/logs/$r.out" 2>/dev/null | grep -a -i 'relay' | grep -a -c -i -E 'fail|error|timeout|decrypt|invalid' || true)
    counts+="$r=$n "
  done
  result INFO "relay-errors" "log lines mentioning relay with fail/error/timeout/decrypt/invalid: $counts"
}

core_pid_in() { # core_pid_in <role>: pid of the easytier-core in that node's namespace
  local p
  for p in $(ip netns pids "${NS[$1]}" 2>/dev/null); do
    [[ $(cat "/proc/$p/comm" 2>/dev/null) == easytier-core ]] && { echo "$p"; return; }
  done
}

core_packet_sockets() { # core_packet_sockets <role>: inodes of the AF_PACKET sockets that core holds
  # FakeTCP on Linux is AF_PACKET + a BPF filter (socket/fake_tcp/netfilter/linux_bpf.rs).
  local pid; pid=$(core_pid_in "$1"); [[ -n $pid ]] || { echo "no-core"; return; }
  local fds; fds=$(ls -l "/proc/$pid/fd" 2>/dev/null | grep -o 'socket:\[[0-9]*\]' | tr -dc '0-9\n' | sort -u)
  awk 'NR > 1 { print $9 }' "/proc/$pid/net/packet" 2>/dev/null | sort -u | comm -12 - <(printf '%s\n' "$fds") | tr '\n' ' '
}

# The one log line the OFF-switch check exempts (see check_offswitch, offswitch-rule).
OFFSWITCH_ADVERT_RE='^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z +INFO +easytier_core::connectivity::direct: got direct-connect IP list ip_list=GetIpListResponse [{]'

check_offswitch() { # OFFSWITCH=<role>: that node has FakeTCP off; nothing of FakeTCP may appear on it
  [[ -n ${OFFSWITCH:-} ]] || return 0
  local r=$OFFSWITCH tl n lines
  # 1. Connections of r to every peer at check time (no-faketcp-<r>-gw watched the whole wait).
  tl=$(cli "$r" -v peer list 2>/dev/null | jq -r '(if type == "array" and length > 0 and (.[0] | has("result")) then .[0].result else . end)
    | [.[] | (.route.hostname // "?") as $h | (.peer.conns // [])[] | "\($h):\(.tunnel.tunnel_type)"] | join(" ")' 2>/dev/null)
  if grep -qi faketcp <<<"$tl"; then result FAIL "offswitch-tunnels-$r" "FakeTCP connection(s) on $r: $tl"
  else result PASS "offswitch-tunnels-$r" "no FakeTCP connection on $r; its connections: ${tl:-none}"; fi
  # 2. Log lines mentioning FakeTCP (case-insensitive) in r's file log and console output.
  #    The ONLY exemption (integrator ruling 12-09, kept narrow because it came after a result):
  #    a line matching OFFSWITCH_ADVERT_RE, i.e. an INFO event of target
  #    easytier_core::connectivity::direct whose message is exactly "got direct-connect IP list".
  #    It quotes a peer's advertised listeners; the gateway's faketcp:// listener in it is this
  #    scenario's precondition (offswitch-advert). Every other line fails offswitch-log, URLs and
  #    skip lines at any level included.
  local all adv
  all=$(cat "$RESULTS/logs/$r"/* "$RESULTS/logs/$r.out" 2>/dev/null | grep -a -i faketcp || true)
  result INFO "offswitch-rule" "offswitch-log exempts only lines matching the ERE $OFFSWITCH_ADVERT_RE (target easytier_core::connectivity::direct, message \"got direct-connect IP list\"); every other line mentioning faketcp fails"
  adv=$(grep -a -E "$OFFSWITCH_ADVERT_RE" <<<"$all" | grep -c 'faketcp://' || true)
  if (( adv > 0 )); then result PASS "offswitch-advert-$r" "$r received the gateway's faketcp:// listener in $adv direct-connect IP list line(s) (the precondition)"
  else result FAIL "offswitch-advert-$r" "no direct-connect IP list line with a faketcp:// listener in $r's log: the precondition is not shown, so the run proves nothing"; fi
  lines=$(grep -a -v -E "$OFFSWITCH_ADVERT_RE" <<<"$all" || true)
  n=$(grep -c . <<<"$lines" || true)
  if (( n == 0 )); then result PASS "offswitch-log-$r" "0 lines mentioning FakeTCP in $r's logs besides the exempt direct-connect IP list line(s) (offswitch-rule)"
  else result FAIL "offswitch-log-$r" "$n line(s) mentioning FakeTCP in $r's logs, e.g.: $(sed -E 's/^[^ ]+ +//' <<<"$lines" | cut -c1-140 | sort | uniq -c | sort -rn | head -2 | tr '\n' ';')"; fi
  # 3. FakeTCP sockets (AF_PACKET) held by r's core; the gateway (FakeTCP on, faketcp:// listener)
  #    is the probe's positive control. ss output kept in offswitch-ss-<role>.txt.
  local role s
  for role in "$r" gw; do
    { echo "## ss -a -p -0 (packet sockets) in ${NS[$role]}"; nsx "${NS[$role]}" ss -a -p -0 2>&1
      echo "## ss -a -p -w (raw sockets)"; nsx "${NS[$role]}" ss -a -p -w 2>&1
      echo "## core pid $(core_pid_in "$role"): AF_PACKET socket inodes: $(core_packet_sockets "$role")"; } >"$RESULTS/offswitch-ss-$role.txt"
  done
  s=$(core_packet_sockets "$r")
  if [[ $s == no-core ]]; then result FAIL "offswitch-sockets-$r" "no easytier-core running in ${NS[$r]}"
  elif [[ -z ${s// } ]]; then result PASS "offswitch-sockets-$r" "the core holds no AF_PACKET (FakeTCP) socket (offswitch-ss-$r.txt)"
  else result FAIL "offswitch-sockets-$r" "the core holds AF_PACKET socket(s), inodes $s (offswitch-ss-$r.txt)"; fi
  s=$(core_packet_sockets gw)
  if [[ -n ${s// } && $s != no-core ]]; then result PASS "offswitch-probe-gw" "the probe sees the gateway's FakeTCP sockets (inodes $s), so it is not blind"
  else result FAIL "offswitch-probe-gw" "the probe sees no AF_PACKET socket on the gateway (FakeTCP on) either ($s): offswitch-sockets-$r proves nothing"; fi
}

check_expected_failures() { # negative controls (M1b control): run after every other check
  # EXPECT_FAIL="<check>...": each must FAIL, with a detail matching EXPECT_FAIL_MATCH (ERE) if
  # set; then control-<check> PASSes. MAY_FAIL="<check>...": consequences that may fail too.
  # Both are relabelled XFAIL, so final-core.sh and m5-gate.sh count only real failures; a
  # control whose fault is no longer caught gets a FAIL control-<check>.
  [[ -n ${EXPECT_FAIL:-}${MAY_FAIL:-} ]] || return 0
  local f=$RESULTS/checks.txt c line st
  local -a out=()
  for c in ${EXPECT_FAIL:-}; do
    line=$(awk -v c="$c" '$2==c' "$f" | tail -1); st=${line%% *}
    if [[ -z $line ]]; then out+=("FAIL|control-$c|the check did not run")
    elif [[ $st != FAIL ]]; then out+=("FAIL|control-$c|expected FAIL, got $st: this control no longer catches the fault, so the scenario it guards proves nothing")
    elif [[ -n ${EXPECT_FAIL_MATCH:-} ]] && ! grep -qE -- "$EXPECT_FAIL_MATCH" <<<"$line"; then
      out+=("FAIL|control-$c|FAIL for another reason than /$EXPECT_FAIL_MATCH/")
    else out+=("PASS|control-$c|expected failure seen (negative control)"); fi
  done
  awk -v names=" ${EXPECT_FAIL:-} ${MAY_FAIL:-} " \
    '$1=="FAIL" && index(names, " " $2 " ") { sub(/^FAIL/, "XFAIL") } { print }' "$f" >"$f.tmp" \
    && cat "$f.tmp" >"$f" && rm -f "$f.tmp"
  for line in "${out[@]}"; do IFS='|' read -r st c line <<<"$line"; result "$st" "$c" "$line"; done
}

netem_sent() { # netem_sent <ns> <dev> <handle>: packets sent through that netem qdisc
  ip netns exec "$1" tc -s qdisc show dev "$2" 2>/dev/null \
    | awk -v h="qdisc netem $3" 'index($0, h) == 1 {f=1; next} f && /Sent/ {print $4; exit}'
}

apply_late_impairments() { # IMPAIR_LATE_<ROLE>: shaping added once the links are up
  local r v e
  LATE_ROLES=
  for r in gw a b; do
    v=IMPAIR_LATE_${r^^}; e=IMPAIR_${r^^}
    [[ -n ${!v:-} ]] || continue
    if [[ -n ${!e:-} ]]; then result FAIL "impair-late-$r" "IMPAIR_LATE_${r^^} cannot be combined with IMPAIR_${r^^}"; continue; fi
    apply_impairment "$r" "${!v}"
    LATE_ROLES+="$r "
    result INFO "impair-late-$r" "applied after the links were up: ${!v}"
  done
}

clear_late_impairments() {
  local r
  for r in ${LATE_ROLES:-}; do clear_impairment "$r"; done
  LATE_ROLES=
}

pingloss_closes() { # pingloss_closes <role>: connections closed for lost pings (2.6.3 and 2.7 wording)
  cat "$RESULTS/logs/$1"/* "$RESULTS/logs/$1.out" 2>/dev/null \
    | grep -a -c -E 'too many consecutive pingpong failures|pingpong loss too much pingpong packet' || true
}

check_hold() { # M2 (ft1e B1): keep a busy direct link up while the client's packets to the gateway are late
  [[ -n ${HOLD:-} ]] || return 0
  local c=${HOLD_CLIENT:-a} secs=$HOLD rate=${HOLD_RATE:-2M} gwip=${OVERLAY[gw]}
  local out=$RESULTS/hold-$c.txt   # a separate local: $c is not set while one local line expands
  local sent0 sent1 rtt
  sent0=$(netem_sent "${NATNS[$c]}" wan 30:)
  # The pong path: the gateway pings the client over the overlay; the reply is delayed.
  rtt=$(nsx "${NS[gw]}" ping -n -c 3 -i 1 -W 8 "${OVERLAY[$c]}" 2>&1 | sed -n 's/^rtt .* = \(.*\) ms/\1/p')
  nsx "${NS[gw]}" timeout $((secs + 60)) iperf3 -s -1 -B "$gwip" -p 5202 >/dev/null 2>&1 &
  local srv=$! i
  for i in $(seq 1 50); do nsx "${NS[gw]}" ss -Hltn 'sport = :5202' 2>/dev/null | grep -q . && break; sleep 0.1; done
  nsx "${NS[$c]}" timeout $((secs + 45)) iperf3 -c "$gwip" -p 5202 -u -b "$rate" -l 1200 -t "$secs" -J \
    >"$RESULTS/hold-iperf-$c.json" 2>/dev/null &
  local cl=$! t0 n=0 bad=0 first_bad= rg rc dg dc
  t0=$(date +%s)
  log "hold: $c <-> gw for ${secs}s with ${IMPAIR_LATE_A:-}${IMPAIR_LATE_B:-}${IMPAIR_LATE_GW:-} and a ${rate} UDP stream"
  while (( $(date +%s) - t0 < secs )); do
    rg=$(peer_row gw "${OVERLAY[$c]}"); rc=$(peer_row "$c" "$gwip")
    dg=no; is_direct_row "$rg" && dg=yes
    dc=no; is_direct_row "$rc" && dc=yes
    n=$((n + 1))
    if [[ $dg != yes || $dc != yes ]]; then
      bad=$((bad + 1)); [[ -n $first_bad ]] || first_bad=$(( $(date +%s) - t0 ))
    fi
    printf 't=%ss gw-view: direct=%s cost=%s tunnel=%s lat=%s rx=%s | %s-view: direct=%s cost=%s tunnel=%s\n' \
      "$(( $(date +%s) - t0 ))" "$dg" "$(row_field cost <<<"$rg")" "$(row_field tunnel_proto <<<"$rg")" \
      "$(row_field lat_ms <<<"$rg")" "$(row_field rx_bytes <<<"$rg")" "$c" "$dc" "$(row_field cost <<<"$rc")" \
      "$(row_field tunnel_proto <<<"$rc")" >>"$out"
    sleep 2
  done
  local elapsed=$(( $(date +%s) - t0 ))
  wait "$cl" 2>/dev/null
  kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null
  sent1=$(netem_sent "${NATNS[$c]}" wan 30:)
  local delayed=$(( ${sent1:-0} - ${sent0:-0} ))
  if (( delayed > 0 )); then result PASS "hold-delay-$c" "$delayed packets from $c to the gateway delayed during the hold; overlay ping gw->$c rtt min/avg/max/mdev ${rtt:-none} ms"
  else result FAIL "hold-delay-$c" "no packet went through the delay (the test proves nothing); overlay rtt ${rtt:-none} ms"; fi
  local cg cc
  cg=$(pingloss_closes gw); cc=$(pingloss_closes "$c")
  local detail="${elapsed}s, $n polls, $bad without the direct link${first_bad:+ (first at ${first_bad}s)}; ping-loss closes logged: gw=$cg $c=$cc (hold-$c.txt)"
  if (( bad == 0 && cg == 0 && cc == 0 && elapsed >= 180 )); then result PASS "hold-$c-gw" "direct link held: $detail"
  else result FAIL "hold-$c-gw" "$detail"; fi
  local j=$RESULTS/hold-iperf-$c.json bps lost
  bps=$(jq -r '.end.sum.bits_per_second // empty' "$j" 2>/dev/null); lost=$(jq -r '.end.sum.lost_percent // empty' "$j" 2>/dev/null)
  result INFO "hold-iperf-$c-to-gw" "${bps:+$(awk -v b="$bps" 'BEGIN{printf "%.2f Mbit/s", b/1e6}')}${bps:-no result: $(iperf_error "$(cat "$j" 2>/dev/null)")} offered $rate, loss ${lost:-?}%"
}

check_converged() { # M3: every node has a route to the other three
  [[ ${CHECK_CONVERGED:-0} == 1 ]] || return 0
  local r h hosts missing=
  for r in auth gw a b; do
    hosts=$(cli "$r" route list 2>/dev/null | norm_rows | jq -r '.[]?.hostname' 2>/dev/null)
    for h in auth gw a b; do
      [[ $h == "$r" ]] && continue
      grep -qxF "${HOSTNAME_OF[$h]}" <<<"$hosts" || missing+="$r->$h "
    done
  done
  if [[ -z $missing ]]; then result PASS "routes-converged" "every node has a route to the other three"
  else result FAIL "routes-converged" "missing routes: $missing"; fi
  local secure=
  for r in gw a b; do grep -q -- '--secure-mode true' "$RESULTS/cmdline.$r" && secure+="$r "; done
  result INFO "secure-mode" "authority: [secure_mode] enabled; --secure-mode true on: ${secure:-none}; credentials from the authority's CLI: $(wc -l <"$RESULTS/credentials.txt") (credentials.txt, ids and groups only)"
}

# --- M5: two clients that meet only through the gateway (PAIR=a:b) ---

pair_poll() { # called by wait_links; returns 0 once the pair link is direct (and EXPECT_PAIR_TUNNEL seen)
  local x=${PAIR%%:*} y=${PAIR#*:} row now since start
  start=$(awk -v p="$(cat "$LAB_RUN/start.$x")" -v q="$(cat "$LAB_RUN/start.$y")" 'BEGIN{print (p>q)?p:q}')
  row=$(peer_row "$x" "${OVERLAY[$y]}")
  now=$(date +%s.%N)
  since=$(awk -v n="$now" -v s="$start" 'BEGIN{printf "%.1f", n-s}')
  if [[ -n $row ]]; then
    if [[ -z ${PAIR_SEEN_AT:-} ]]; then
      PAIR_SEEN_AT=$since
      PAIR_FIRST_ROUTE=$(route_row "$x" "${HOSTNAME_OF[$y]}")
    fi
    if is_direct_row "$row"; then
      local tun t
      tun=$(row_field tunnel_proto <<<"$row")
      [[ -n ${PAIR_DIRECT_AT:-} ]] || { PAIR_DIRECT_AT=$since; PAIR_TUNNEL_FIRST=$tun; }
      for t in ${tun//,/ }; do [[ " ${PAIR_TUNNELS:-} " == *" $t "* ]] || PAIR_TUNNELS="${PAIR_TUNNELS:-} $t"; done
    fi
  fi
  [[ -n ${PAIR_DIRECT_AT:-} ]] || return 1
  [[ -z ${EXPECT_PAIR_TUNNEL:-} || ${PAIR_TUNNELS:-} == *$EXPECT_PAIR_TUNNEL* ]]
}

log_first_conn() { # log_first_conn <role> <peer-role> <t0>: "<secs>s <tunnel>" of role's first connection to peer
  local r=$1 p=$2 t0=$3 pid line ts tun
  pid=$(cli "$p" node info 2>/dev/null | jq -r 'if type=="array" then .[0].result.peer_id else .peer_id end' 2>/dev/null)
  [[ $pid =~ ^[0-9]+$ ]] || { printf 'none'; return 0; }
  line=$(cat "$RESULTS/logs/$r"/* 2>/dev/null | grep -a 'new peer connection added' | grep -a "dst_peer_id: $pid," | sort | head -1)
  [[ -n $line ]] || { printf 'none'; return 0; }
  ts=${line%% *}
  tun=$(grep -o 'tunnel_type: "[a-z_0-9]*"' <<<"$line" | head -1 | cut -d'"' -f2)
  awk -v t="$(date -d "$ts" +%s.%N 2>/dev/null)" -v s="$t0" -v u="$tun" 'BEGIN{if (t != "") printf "%.1fs %s", t-s, u; else printf "none"}'
}

pair_dialer() { # which side dialed each direct connection between $1 and $2 (is_client)
  cli "$1" -v peer list 2>/dev/null | norm_rows | jq -r --arg h "${HOSTNAME_OF[$2]}" --arg x "$1" --arg y "$2" \
    '[.[]? | select(.route.hostname==$h) | .peer.conns[]? | "\(.tunnel.tunnel_type) dialed by \(if .is_client == true then $x elif .is_client == false then $y else "unknown (no is_client)" end)"] | join(", ")' 2>/dev/null
}

check_pair() { # M5: ordinary UDP P2P between an old and a new client whose only common node is the gateway
  [[ -n ${PAIR:-} ]] || return 0
  local x=${PAIR%%:*} y=${PAIR#*:} hop lhop ax ay
  hop=$(row_field next_hop_hostname <<<"${PAIR_FIRST_ROUTE:-}")
  lhop=$(row_field next_hop_hostname_lat_first <<<"${PAIR_FIRST_ROUTE:-}")
  ax=$(peer_row "$x" "${OVERLAY[auth]}"); ay=$(peer_row "$y" "${OVERLAY[auth]}")
  local pre="first route $x->$y after ${PAIR_SEEN_AT:-never}s: next hop '${hop:-?}', latency-first '${lhop:-?}'; $x-authority tunnel '$(row_field tunnel_proto <<<"$ax")', $y-authority tunnel '$(row_field tunnel_proto <<<"$ay")'"
  if [[ $hop == "${HOSTNAME_OF[gw]}" || $lhop == "${HOSTNAME_OF[gw]}" ]] && ! is_direct_row "$ax" && ! is_direct_row "$ay"; then
    result PASS "pair-via-gw" "the clients meet only through the gateway: $pre"
  else
    result FAIL "pair-via-gw" "precondition not met (the clients must meet only through the gateway): $pre"
  fi
  local start row
  start=$(awk -v p="$(cat "$LAB_RUN/start.$x")" -v q="$(cat "$LAB_RUN/start.$y")" 'BEGIN{print (p>q)?p:q}')
  row=$(peer_row "$x" "${OVERLAY[$y]}")
  local detail="$x $(core_version "$(bin_of "$x")") <-> $y $(core_version "$(bin_of "$y")"): first direct after ${PAIR_DIRECT_AT:-never}s via '${PAIR_TUNNEL_FIRST:-}' (from the later client start); seen:${PAIR_TUNNELS:- none}; now tunnel='$(row_field tunnel_proto <<<"$row")'; $(pair_dialer "$x" "$y"); log $x: $(log_first_conn "$x" "$y" "$start"), log $y: $(log_first_conn "$y" "$x" "$start")"
  if [[ -n ${PAIR_DIRECT_AT:-} ]]; then result PASS "pair-direct-$x-$y" "$detail"
  else result FAIL "pair-direct-$x-$y" "no direct link within ${WAIT_DIRECT:-90}s: $detail"; fi
  if [[ -n ${EXPECT_PAIR_TUNNEL:-} ]]; then
    if [[ ${PAIR_TUNNELS:-} == *$EXPECT_PAIR_TUNNEL* ]]; then result PASS "pair-tunnel-$x-$y" "wanted '$EXPECT_PAIR_TUNNEL', seen:${PAIR_TUNNELS}"
    else result FAIL "pair-tunnel-$x-$y" "wanted '$EXPECT_PAIR_TUNNEL', seen:${PAIR_TUNNELS:- none}"; fi
  fi
  ping_check "$x" "$y" "pair-ping-$x-to-$y"
  ping_check "$y" "$x" "pair-ping-$y-to-$x"
}

# --- M4: the gateway's FakeTCP capability reaches a client through the 2.6.3 authority ---

dump_peer_block() { # the RoutePeerInfo blocks of a pretty-printed route dump that name hostname $1
  # 2.6.3 prints hostname: "<h>"; 2.7.1 prints hostname: Some( and "<h>" on the next line,
  # so the quoted name is matched anywhere in the block.
  awk -v h="\"$1\"" '
    !inb && /RoutePeerInfo \{$/ { inb=1; match($0, /^ */); ind=RLENGTH; buf=$0 "\n"; hit=0; next }
    inb { buf = buf $0 "\n"; if (index($0, h)) hit=1
          if ($0 ~ /^ *\},?$/) { match($0, /^ */); if (RLENGTH == ind) { if (hit) printf "%s", buf; inb=0 } } }'
}

cap_state() { # "direct=<yes|no|absent> cap=<true|false|absent> src=<cli|dump> keys=<k=v,...>" for $1's view of the gateway
  local c=$1 row keys direct cap src=cli out txt
  row=$(cli "$c" -v peer list 2>/dev/null | norm_rows | jq -c --arg h "${HOSTNAME_OF[gw]}" '.[]? | select(.route.hostname==$h)' 2>/dev/null | head -1)
  [[ -n $row ]] || { printf 'direct=absent cap=absent src=- keys='; return 0; }
  if [[ $(jq -r '[.peer.conns[]?] | length' <<<"$row" 2>/dev/null) -gt 0 ]]; then direct=yes; else direct=no; fi
  keys=$(jq -r '[.route | paths(scalars) as $p | ($p | map(tostring) | join(".")) as $k
    | select($k | test("faketcp"; "i")) | "\($k)=\(getpath($p))"] | join(",")' <<<"$row" 2>/dev/null)
  if [[ -z $keys ]]; then
    # Not in the CLI's route view: look in the route dump (Debug of the synced route info).
    src=dump
    out=$(cli "$c" route dump 2>/dev/null)
    txt=$(jq -r 'if type=="array" then (.[0].result // .[0]) else . end | if type=="string" then . else tostring end' <<<"$out" 2>/dev/null) || txt=$out
    keys=$(dump_peer_block "${HOSTNAME_OF[gw]}" <<<"$txt" | grep -i -o '[a-z_]*faketcp[a-z_]*: *[a-z]*' | tr -d ' ' | sed 's/:/=/' | sort -u | paste -sd, -)
  fi
  if [[ $keys == *=true* ]]; then cap=true; elif [[ -n $keys ]]; then cap=false; else cap=absent; fi
  printf 'direct=%s cap=%s src=%s keys=%s' "$direct" "$cap" "$src" "$keys"
}

cap_watch_start() { # CAP_WATCH=<client>: poll its view of the gateway from its start (lab_up)
  [[ -n ${CAP_WATCH:-} ]] || return 0
  local c=$CAP_WATCH
  (
    set +e
    t0=$(cat "$LAB_RUN/start.$c"); end=$(( $(date +%s) + ${CAP_WAIT:-120} )); last=
    while (( $(date +%s) < end )); do
      line=$(cap_state "$c")
      if [[ $line != "$last" ]]; then
        printf '+%ss %s\n' "$(awk -v n="$(date +%s.%N)" -v s="$t0" 'BEGIN{printf "%.1f", n-s}')" "$line" >>"$RESULTS/cap-watch.txt"
        last=$line
      fi
      [[ $line == "direct=yes cap=true"* ]] && break
      sleep 0.5
    done
  ) >/dev/null 2>&1 </dev/null &
  echo "capwatch $!" >>"$LAB_RUN/pids"
  return 0
}

check_capability() { # M4 (a) bit seen through the authority, (b) FakeTCP punch, (c) FakeTCP path with traffic
  [[ -n ${CAP_WATCH:-} ]] || return 0
  local c=$CAP_WATCH f=$RESULTS/cap-watch.txt pid
  pid=$(node_pid capwatch); [[ -n $pid ]] && kill "$pid" 2>/dev/null
  local rel any hist
  rel=$(grep -m1 ' direct=no cap=true' "$f" 2>/dev/null)
  any=$(grep -m1 ' cap=true' "$f" 2>/dev/null)
  hist=$(head -6 "$f" 2>/dev/null | cut -c1-200 | tr '\n' ';')
  if [[ -n $rel ]]; then result PASS "m4-cap-$c-sees-gw" "gateway's FakeTCP bit seen by $c before any direct link (so through the authority): $rel"
  elif [[ -n $any ]]; then result FAIL "m4-cap-$c-sees-gw" "bit seen only after a direct link existed, not through the authority: $hist"
  else result FAIL "m4-cap-$c-sees-gw" "gateway's FakeTCP bit never seen by $c (cap-watch.txt): ${hist:-no record}"; fi
  local r n counts= total=0 re='mode[=:] ?FakeTcp|FakeTCP (sweep|spray|hole-punch)'
  for r in "$c" gw; do
    n=$(cat "$RESULTS/logs/$r"/* 2>/dev/null | grep -a -c -E "$re" || true)
    counts+="$r=$n "; total=$((total + n))
  done
  local first
  first=$(cat "$RESULTS/logs/$c"/* "$RESULTS/logs/gw"/* 2>/dev/null | grep -a -E "$re" | sort | head -1 | cut -c1-220)
  if (( total > 0 )); then result PASS "m4-faketcp-punch" "FakeTCP punch log lines: $counts; first: $first"
  else
    result FAIL "m4-faketcp-punch" "no FakeTCP punch round logged ($counts); ordinary TCP round lines: $(cat "$RESULTS/logs/$c"/* "$RESULTS/logs/gw"/* 2>/dev/null | grep -a -c -E 'mode[=:] ?Tcp\b' || true)"
  fi
  local row conns ft
  row=$(cli "$c" -v peer list 2>/dev/null | norm_rows | jq -c --arg h "${HOSTNAME_OF[gw]}" '.[]? | select(.route.hostname==$h)' 2>/dev/null | head -1)
  conns=$(jq -r '[.peer.conns[]? | "\(.tunnel.tunnel_type) rx=\(.stats.rx_bytes) tx=\(.stats.tx_bytes)"] | join(", ")' <<<"$row" 2>/dev/null)
  ft=$(jq -r '[.peer.conns[]? | select(.tunnel.tunnel_type | test("faketcp"; "i")) | (((.stats.rx_bytes // 0) | tonumber) + ((.stats.tx_bytes // 0) | tonumber))] | add // 0' <<<"$row" 2>/dev/null)
  if [[ ${ft:-0} =~ ^[0-9]+$ ]] && (( ft >= 1000000 )); then result PASS "m4-faketcp-traffic" "the FakeTCP connection carried $((ft / 1000000)) MB (pings and iperf); $c's connections to the gateway: $conns"
  else result FAIL "m4-faketcp-traffic" "FakeTCP connection bytes: ${ft:-0}; $c's connections to the gateway: ${conns:-none}"; fi
}

# --- H1 negative scenarios: what each node sends toward its peers (SNIFF=1) ---

sniff_start() { # capture on each node's LAN interface from before the cores start (lab_up)
  [[ ${SNIFF:-0} == 1 ]] || return 0
  local r i ready
  mkdir -p "$RESULTS/pcap"
  for r in "${ROLES[@]}"; do
    ip netns exec "${NS[$r]}" setsid python3 "$LAB_DIR/lib/sniff.py" capture eth0 "$RESULTS/pcap/$r.pcap" \
      >"$RESULTS/pcap/$r.log" 2>&1 </dev/null &
    echo "sniff-$r $!" >>"$LAB_RUN/pids"
  done
  for i in $(seq 1 50); do
    ready=0
    for r in "${ROLES[@]}"; do grep -q SNIFF_READY "$RESULTS/pcap/$r.log" 2>/dev/null && ready=$((ready + 1)); done
    if (( ready == ${#ROLES[@]} )); then log "packet capture running on eth0 of gw, a and b"; return 0; fi
    sleep 0.1
  done
  die "packet capture did not start (see $RESULTS/pcap/*.log)"
}

sniff_stop() {
  local r pid i
  for r in "${ROLES[@]}"; do pid=$(node_pid "sniff-$r"); [[ -n $pid ]] && kill -TERM "$pid" 2>/dev/null; done
  for i in $(seq 1 30); do
    local done_n=0
    for r in "${ROLES[@]}"; do grep -q SNIFF_DONE "$RESULTS/pcap/$r.log" 2>/dev/null && done_n=$((done_n + 1)); done
    (( done_n == ${#ROLES[@]} )) && return 0
    sleep 0.1
  done
}

listener_ports() { # listener_ports <role> <tcp|udp>: JSON array of that node's listener ports
  cli "$1" node info 2>/dev/null | jq -c --arg p "$2" '[(if type=="array" then .[0].result else . end).listeners[]?
    | select(startswith($p + "://")) | capture(":(?<port>[0-9]+)/?$").port | tonumber]' 2>/dev/null || echo '[]'
}

check_sniff() { # H1 negative: no punch packet toward non-global targets, and the refusal is logged
  [[ ${SNIFF:-0} == 1 ]] || return 0
  sniff_stop
  local r o
  for r in "${ROLES[@]}"; do
    local targets='{}' spec=$RESULTS/pcap/$r.spec.json sum=$RESULTS/pcap/$r.summary.json
    for o in "${ROLES[@]}"; do
      [[ $o == "$r" ]] && continue
      local tcp udp
      tcp=$(listener_ports "$o" tcp); udp=$(listener_ports "$o" udp)
      targets=$(jq -c --arg w "${NAT_WAN[$o]}" --arg l "${LAN_NET[$o]}.2" --arg n "$o" \
        --argjson t "${tcp:-[]}" --argjson u "${udp:-[]}" \
        '. + {($w): {node: $n, tcp: $t, udp: $u}, ($l): {node: $n, tcp: $t, udp: $u}}' <<<"$targets")
    done
    jq -n --arg s "${LAN_NET[$r]}.2" --argjson t "$targets" '{src: $s, targets: $t}' >"$spec"
    python3 "$LAB_DIR/lib/sniff.py" summary "$RESULTS/pcap/$r.pcap" "$spec" >"$sum" 2>&1
    local sent punch lst auth_n classes lclasses
    sent=$(jq -r '.sent_by_node // 0' "$sum" 2>/dev/null); punch=$(jq -r '.punch_packets // "?"' "$sum" 2>/dev/null)
    lst=$(jq -r '.listener_packets // 0' "$sum" 2>/dev/null)
    auth_n=$(jq -r --arg a "$AUTH_WAN" '.other_destinations[$a] // 0' "$sum" 2>/dev/null)
    # Punch classes and listener (direct connector) classes are listed separately.
    classes=$(jq -r '[.classes[] | select(.class | IN("udp-holepunch", "udp-other", "tcp-syn-punch", "tcp-other"))
      | "\(.class) to \(.node) \(.dst) x\(.count) (+\(.first_after_s)s, e.g. \(.example))"] | join("; ")' "$sum" 2>/dev/null | cut -c1-600)
    lclasses=$(jq -r '[.classes[] | select(.class | endswith("-to-listener"))
      | "\(.class) to \(.node) \(.dst) x\(.count) (+\(.first_after_s)s, e.g. \(.example))"] | join("; ")' "$sum" 2>/dev/null | cut -c1-600)
    if ! [[ ${sent:-0} =~ ^[0-9]+$ && ${auth_n:-0} =~ ^[0-9]+$ ]] || (( sent == 0 || auth_n == 0 )); then
      result FAIL "h1-no-punch-$r" "capture not usable: ${sent:-?} packets from $r, ${auth_n:-?} to the authority (pcap/$r.log, $r.summary.json)"
    elif [[ $punch == 0 ]]; then
      result PASS "h1-no-punch-$r" "no punch packet from $r toward the peers' $WAN_NET.x or LAN addresses ($sent packets from $r captured, $auth_n to the authority)"
    else
      result FAIL "h1-no-punch-$r" "$punch punch packet(s) from $r toward refused targets: $classes"
    fi
    if [[ ${lst:-0} =~ ^[0-9]+$ ]] && (( lst > 0 )); then
      result INFO "h1-direct-connect-$r" "$lst packet(s) to the peers' advertised listener ports (direct connector, not a punch): $lclasses"
    fi
  done
  local n counts= total=0
  for r in "${ROLES[@]}"; do
    n=$(cat "$RESULTS/logs/$r"/* "$RESULTS/logs/$r.out" 2>/dev/null \
      | grep -a -c -E 'hole-punch (target|target address|mapped address|request) (refused|dropped)|invalid TCP hole-punch mapped address|no allowed target address' || true)
    counts+="$r=$n "; total=$((total + n))
  done
  if (( total > 0 )); then result PASS "h1-refused" "hole-punch targets refused, as logged: $counts"
  else result FAIL "h1-refused" "no hole-punch refusal logged by gw, a or b: $counts"; fi
}

# --- MTU matrix cell (MTU_CELL=1, run by mtu-matrix.sh): lib/mtu.sh ---
# shellcheck source=lib/mtu.sh
. "$LAB_DIR/lib/mtu.sh"
