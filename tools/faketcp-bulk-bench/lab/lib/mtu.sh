# shellcheck shell=bash
# MTU matrix cell (MTU_CELL=1, run by mtu-matrix.sh): client a <-> gateway over one
# transport. Sourced by lib/checks.sh. Phases, each with its own packet counters (both
# outer LAN interfaces filtered to the peer's public address, both TUN devices filtered to
# the peer's overlay address), IP counters of the nodes and NAT routers, and the gateway's
# per-connection byte counters before and after:
#   tun   bulk TCP over the overlay, gateway -> client then client -> gateway
#   ml    Moonlight-like UDP stream gateway -> client (STREAM_LEN, default 1100 bytes, at
#         STREAM_RATE 20 Mbit/s for STREAM_TIME 20 s; ft6's datagram size)
#   big   the same with 1400-byte datagrams (BIG_TIME 15 s): datagrams larger than a small
#         overlay MTU are fragmented inside the tunnel
#   pf    bulk TCP through the client's port forward (PORTFWD_A=<local>:5201: the client's
#         data-plane smoltcp stack, MSS 1244, whatever --use-smoltcp says), both directions

snmp_frag() { # snmp_frag <ns>: IP fragmentation and ICMP unreachable counters of that namespace
  ip netns exec "$1" cat /proc/net/snmp | awk '
    $1 == "Ip:" { if (!ih) { for (i = 2; i <= NF; i++) ik[i] = $i; ih = 1 } else for (i = 2; i <= NF; i++) iv[ik[i]] = $i }
    $1 == "Icmp:" { if (!ch) { for (i = 2; i <= NF; i++) ck[i] = $i; ch = 1 } else for (i = 2; i <= NF; i++) cv[ck[i]] = $i }
    END { printf "%d %d %d %d %d %d %d %d", iv["FragCreates"], iv["FragOKs"], iv["FragFails"], iv["ReasmReqds"],
            iv["ReasmOKs"], iv["ReasmFails"], cv["InDestUnreachs"], cv["OutDestUnreachs"] }'
}

snmp_delta_json() { # snmp_delta_json <before> <after>
  awk -v b="$1" -v a="$2" 'BEGIN { split(b, x, " "); split(a, y, " ")
    n = split("frag_creates frag_oks frag_fails reasm_reqds reasm_oks reasm_fails icmp_in_unreach icmp_out_unreach", k, " ")
    printf "{"; for (i = 1; i <= n; i++) printf "%s\"%s\":%d", (i > 1 ? "," : ""), k[i], y[i] - x[i]; printf "}" }'
}

mtu_ns_of() { case $1 in gw|a) printf '%s' "${NS[$1]}" ;; *) printf '%s' "$LAB_PREFIX-$1" ;; esac; }

mtu_snmp_all() { # one line per namespace: "<name> <counters>"
  local r
  for r in gw a natgw nata; do printf '%s %s\n' "$r" "$(snmp_frag "$(mtu_ns_of "$r")")"; done
}

mtu_snmp_delta() { # mtu_snmp_delta <before lines> <after lines>: JSON {ns: {counters}}
  local out='{}' r b a
  for r in gw a natgw nata; do
    b=$(awk -v r="$r" '$1 == r { $1 = ""; print substr($0, 2) }' <<<"$1")
    a=$(awk -v r="$r" '$1 == r { $1 = ""; print substr($0, 2) }' <<<"$2")
    out=$(jq -c --arg r "$r" --argjson d "$(snmp_delta_json "$b" "$a")" '. + {($r): $d}' <<<"$out")
  done
  printf '%s\n' "$out"
}

mtu_stats_start() { # mtu_stats_start <phase>: packet counters on both outer interfaces and both TUN devices
  local ph=$1 spec i ready
  MTU_PHASE=$ph
  MTU_TAPS=("gw-eth0 ${NS[gw]} eth0 ${NAT_WAN[a]}" "a-eth0 ${NS[a]} eth0 ${NAT_WAN[gw]}")
  # A node without a TUN (NO_TUN_<ROLE>=1) has nothing to count inside the tunnel.
  [[ -n $(dev_mtu gw giga-gw) ]] && MTU_TAPS+=("gw-tun ${NS[gw]} giga-gw ${OVERLAY[a]}")
  [[ -n $(dev_mtu a GigaEnergy) ]] && MTU_TAPS+=("a-tun ${NS[a]} GigaEnergy ${OVERLAY[gw]}")
  for spec in "${MTU_TAPS[@]}"; do
    read -r -a t <<<"$spec"
    ip netns exec "${t[1]}" setsid python3 "$LAB_DIR/lib/sniff.py" stats "${t[2]}" "$RESULTS/mtu/$ph-${t[0]}.json" ${t[3]:-} \
      >"$RESULTS/mtu/$ph-${t[0]}.log" 2>&1 </dev/null &
    echo "stats-$ph-${t[0]} $!" >>"$LAB_RUN/pids"
  done
  for i in $(seq 1 50); do
    ready=0
    for spec in "${MTU_TAPS[@]}"; do grep -q STATS_READY "$RESULTS/mtu/$ph-${spec%% *}.log" 2>/dev/null && ready=$((ready + 1)); done
    (( ready == ${#MTU_TAPS[@]} )) && return 0
    sleep 0.1
  done
  log "WARNING: not every packet counter started for phase $ph (see $RESULTS/mtu/$ph-*.log)"
}

mtu_stats_stop() { # mtu_stats_stop: JSON {tap: stats} of the current phase
  local ph=$MTU_PHASE spec pid i n taps='{}' tap
  for spec in "${MTU_TAPS[@]}"; do pid=$(node_pid "stats-$ph-${spec%% *}"); [[ -n $pid ]] && kill -TERM "$pid" 2>/dev/null; done
  for i in $(seq 1 50); do
    n=0
    for spec in "${MTU_TAPS[@]}"; do grep -q STATS_DONE "$RESULTS/mtu/$ph-${spec%% *}.log" 2>/dev/null && n=$((n + 1)); done
    (( n == ${#MTU_TAPS[@]} )) && break
    sleep 0.1
  done
  for spec in "${MTU_TAPS[@]}"; do
    tap=${spec%% *}
    taps=$(jq -c --arg t "$tap" --slurpfile d "$RESULTS/mtu/$ph-$tap.json" '. + {($t): $d[0]}' <<<"$taps" 2>/dev/null || echo "$taps")
  done
  printf '%s\n' "$taps"
}

link_view() { # link_view <role> <peer hostname>: that node's connections to the peer (verbose peer list)
  cli "$1" -v peer list 2>/dev/null | jq -c --arg h "$2" '
    def hex8: [range(7; -1; -1) as $i | (((. / pow(16; $i)) | floor) % 16)] | map("0123456789abcdef"[.:(. + 1)]) | join("");
    def uuid: if (.part1 // null) == null then "" else
      (.part1 | hex8) as $a | (.part2 | hex8) as $b | (.part3 | hex8) as $c | (.part4 | hex8) as $d
      | "\($a)-\($b[0:4])-\($b[4:8])-\($c[0:4])-\($c[4:8])\($d)" end;
    (if type == "array" and length > 0 and (.[0] | has("result")) then .[0].result else . end)
    | map(select(.route.hostname == $h)) | (.[0] // {})
    | {default_conn: ((.peer.default_conn_id // {}) | uuid),
       conns: [(.peer.conns // [])[] | {id: .conn_id, type: .tunnel.tunnel_type,
         rx: ((.stats.rx_bytes // "0") | tonumber), tx: ((.stats.tx_bytes // "0") | tonumber),
         is_client: (.is_client // null)}]}' 2>/dev/null || echo '{}'
}

link_delta() { # link_delta <before> <after>: per connection byte deltas and the carrier
  jq -nc --argjson b "${1:-{\}}" --argjson a "${2:-{\}}" '
    ($b.conns // []) as $bc
    | [($a.conns // [])[] | . as $c | ([$bc[] | select(.id == $c.id)][0] // {rx: 0, tx: 0}) as $o
        | {id: .id, type: .type, is_client: .is_client, rx: (.rx - $o.rx), tx: (.tx - $o.tx),
           default: (.id == $a.default_conn)}] as $d
    | ($d | max_by(.rx + .tx) // null) as $top
    | {default_before: ($b.default_conn // ""), default_after: ($a.default_conn // ""), conns: $d,
       carrier: (if $top == null or ($top.rx + $top.tx) == 0 then "none"
         else "\($top.type) \($top.id[0:8]) (\(($top.rx + $top.tx) / 1048576 * 10 | floor / 10) MiB\(if $top.default then ", the default connection" else ", NOT the default connection" end))" end)}'
}

kill_ns_iperf() { # stop every iperf3 in that namespace
  local p
  for p in $(ip netns pids "$1" 2>/dev/null); do
    [[ $(cat "/proc/$p/comm" 2>/dev/null) == iperf3 ]] && kill "$p" 2>/dev/null
  done
  return 0
}

iperf_ival_parse() { # iperf3 text output on stdin: "<bytes> <bytes in the first 20 s> <last second with data> <last second>"
  awk '
    function bytes(v, u) { if (u ~ /^G/) return v * 1073741824; if (u ~ /^M/) return v * 1048576; if (u ~ /^K/) return v * 1024; return v }
    /^\[ *[0-9]+\] +[0-9.]+-[0-9.]+ +sec / && $0 !~ /sender|receiver/ {
      split($3, t, "-"); e = t[2] + 0; b = bytes($5 + 0, $6)
      tot += b; if (e <= 20.5) by20 += b; if (b > 0) last = e; end = e }
    END { printf "%d %d %.0f %.0f\n", tot, by20, last, end }'
}

gw_iperf_server() { # gw_iperf_server <output file>: one-shot iperf3 server on the gateway, with per-second output
  kill_ns_iperf "${NS[gw]}"
  # A no-TUN gateway hands TCP for its virtual IP to 127.0.0.1:<port> (wrapped_tcp_proxy.rs).
  local bind=${OVERLAY[gw]}; [[ ${NO_TUN_GW:-0} == 1 ]] && bind=127.0.0.1
  nsx "${NS[gw]}" timeout 120 iperf3 -s -1 -B "$bind" -p 5201 -i 1 --forceflush -f m >"$1" 2>&1 &
  IPERF_SRV=$!
  local i
  for i in $(seq 1 50); do nsx "${NS[gw]}" ss -Hltn 'sport = :5201' 2>/dev/null | grep -q . && return 0; sleep 0.1; done
}

bulk_tcp() { # bulk_tcp <phase> <down|up> <host> <port>: JSON for one bulk TCP transfer (receiver's view)
  local ph=$1 dir=$2 host=$3 port=$4 rflag=() want t0 secs el b aborted=0
  local srv=$RESULTS/mtu/$ph-bulk-$dir-server.txt clo=$RESULTS/mtu/$ph-bulk-$dir-client.txt recv
  [[ $dir == down ]] && rflag=(-R)
  recv=$clo; [[ $dir == up ]] && recv=$srv
  want=$(numfmt --from=iec "${BULK:-64M}")
  gw_iperf_server "$srv"
  t0=$(date +%s.%N)
  nsx "${NS[a]}" timeout "${BULK_TIMEOUT:-60}" iperf3 -c "$host" -p "$port" "${rflag[@]}" -n "${BULK:-64M}" \
    -i 1 --forceflush -f m >"$clo" 2>&1 &
  local cpid=$!
  # Early stall abort: nothing received STALL_ABORT (22) seconds after the start.
  while kill -0 "$cpid" 2>/dev/null; do
    sleep 1
    el=$(awk -v s="$t0" -v e="$(date +%s.%N)" 'BEGIN{printf "%d", e-s}')
    if (( el >= ${STALL_ABORT:-22} )); then
      read -r b _ <<<"$(iperf_ival_parse <"$recv")"
      if (( ${b:-0} == 0 )); then aborted=1; kill_ns_iperf "${NS[a]}"; break; fi
    fi
  done
  wait "$cpid" 2>/dev/null
  secs=$(awk -v s="$t0" -v e="$(date +%s.%N)" 'BEGIN{printf "%.1f", e-s}')
  kill_ns_iperf "${NS[gw]}"; [[ -n ${IPERF_SRV:-} ]] && { wait "$IPERF_SRV" 2>/dev/null; IPERF_SRV=; }
  local tot by20 last end res
  read -r tot by20 last end <<<"$(iperf_ival_parse <"$recv")"
  if (( tot >= want * 99 / 100 )); then res=ok
  elif (( aborted )); then res=stall
  elif (( by20 == 0 )); then res=stall
  elif (( end - last >= 10 )); then res=stalled-after-start
  else res=incomplete; fi
  jq -nc --arg r "$res" --argjson b "${tot:-0}" --argjson b20 "${by20:-0}" --argjson last "${last:-0}" \
    --argjson end "${end:-0}" --argjson want "$want" --arg secs "$secs" --argjson ab "$aborted" \
    '{result: $r, bytes: $b, wanted: $want, bytes_first_20s: $b20, last_data_s: $last, intervals_s: $end,
      wall_s: ($secs | tonumber), aborted_early: ($ab == 1),
      mbit_s: (if $last > 0 then ($b * 8 / 1e6 / $last * 10 | floor) / 10 else 0 end)}'
}

udp_stream() { # udp_stream <phase> <len> <rate> <secs>: stream gateway -> client, JSON with loss and rate
  local ph=$1 len=$2 rate=$3 secs=$4 j=$RESULTS/mtu/$1-udp-stream.json
  iperf_server_start
  nsx "${NS[a]}" timeout $(( secs + 20 )) iperf3 -c "${OVERLAY[gw]}" -p 5201 -u -l "$len" -b "$rate" -t "$secs" -R -J \
    >"$j" 2>/dev/null
  iperf_server_stop
  local out
  out=$(jq -c --arg len "$len" --arg rate "$rate" --arg secs "$secs" \
    '{len: ($len | tonumber), rate: $rate, secs: ($secs | tonumber),
      mbit_s: ((.end.sum.bits_per_second // 0) / 1e5 | floor / 10),
      lost_percent: (.end.sum.lost_percent // null), packets: (.end.sum.packets // null),
      lost_packets: (.end.sum.lost_packets // null), jitter_ms: (.end.sum.jitter_ms // null),
      datagrams_per_s: (if (.end.sum.packets // null) != null then (.end.sum.packets / ($secs | tonumber) | floor) else null end),
      error: (.error // null)}' "$j" 2>/dev/null)
  [[ -n $out ]] || out=$(jq -nc --arg e "$(iperf_error "$(cat "$j" 2>/dev/null)")" '{error: $e}')
  printf '%s\n' "$out"
}

log_lines_since() { # log_lines_since <role> <line count before>: the role's file log lines written since
  cat "$RESULTS/logs/$1"/* 2>/dev/null | tail -n +"$(( $2 + 1 ))"
}

mtu_phase() { # mtu_phase <phase> <command...>: run the phase's tests with counters; JSON
  local ph=$1; shift
  local s0 s1 l0 l1 res taps t0 t1
  s0=$(mtu_snmp_all)
  l0=$(link_view gw "${HOSTNAME_OF[a]}")
  mtu_stats_start "$ph"
  t0=$(date +%s.%N)
  res=$("$@")
  t1=$(date +%s.%N)
  taps=$(mtu_stats_stop)
  l1=$(link_view gw "${HOSTNAME_OF[a]}")
  s1=$(mtu_snmp_all)
  printf '%s\n' "$l0" >"$RESULTS/mtu/$ph-link-before.json"; printf '%s\n' "$l1" >"$RESULTS/mtu/$ph-link-after.json"
  jq -nc --arg ph "$ph" --argjson res "${res:-null}" --argjson taps "$taps" --argjson ip "$(mtu_snmp_delta "$s0" "$s1")" \
    --argjson link "$(link_delta "$l0" "$l1")" --arg secs "$(awk -v a="$t0" -v b="$t1" 'BEGIN{printf "%.1f", b-a}')" '
    def o(t): $taps[t].out // {};
    def dur(t): (o(t) | if .first_ts != null and .last_ts != null and .last_ts > .first_ts then .last_ts - .first_ts else null end);
    def pps(t): (if dur(t) then ((o(t).packets / dur(t)) | floor) else null end);
    {phase: $ph, secs: ($secs | tonumber), result: $res, taps: $taps, ip: $ip, link: $link,
     outer: {gw_to_a: {packets: o("gw-eth0").packets, pps: pps("gw-eth0"), df: o("gw-eth0").df, fragments: o("gw-eth0").fragments,
                       max_ip_len: o("gw-eth0").max_ip_len, icmp_frag_needed_in: ($taps["gw-eth0"].in.icmp_frag_needed // null)},
             a_to_gw: {packets: o("a-eth0").packets, pps: pps("a-eth0"), df: o("a-eth0").df, fragments: o("a-eth0").fragments,
                       max_ip_len: o("a-eth0").max_ip_len, icmp_frag_needed_in: ($taps["a-eth0"].in.icmp_frag_needed // null)}},
     inner: {gw_to_a: {packets: o("gw-tun").packets, pps: pps("gw-tun"), fragments: o("gw-tun").fragments, max_ip_len: o("gw-tun").max_ip_len,
                       syn_mss: o("gw-tun").syn_mss, syn_mss_in: ($taps["gw-tun"].in.syn_mss // {})},
             a_to_gw: {packets: o("a-tun").packets, pps: pps("a-tun"), fragments: o("a-tun").fragments, max_ip_len: o("a-tun").max_ip_len,
                       syn_mss: o("a-tun").syn_mss}},
     overhead: {gw_to_a: (if (o("gw-eth0").max_ip_len // 0) > 0 and (o("gw-tun").max_ip_len // 0) > 0 then o("gw-eth0").max_ip_len - o("gw-tun").max_ip_len else null end),
                a_to_gw: (if (o("a-eth0").max_ip_len // 0) > 0 and (o("a-tun").max_ip_len // 0) > 0 then o("a-eth0").max_ip_len - o("a-tun").max_ip_len else null end)},
     router_fragments: {natgw_frag_creates: $ip.natgw.frag_creates, nata_frag_creates: $ip.nata.frag_creates,
                        natgw_frag_fails: $ip.natgw.frag_fails, nata_frag_fails: $ip.nata.frag_fails,
                        gw_reasm_oks: $ip.gw.reasm_oks, a_reasm_oks: $ip.a.reasm_oks}}' >"$RESULTS/mtu/$ph.json"
  cat "$RESULTS/mtu/$ph.json"
}

phase_tun() { jq -nc --argjson d "$(bulk_tcp tun down "${OVERLAY[gw]}" 5201)" --argjson u "$(bulk_tcp tun up "${OVERLAY[gw]}" 5201)" '{down: $d, up: $u}'; }
phase_pf() {
  local lp=${PORTFWD_A%%:*}
  jq -nc --argjson d "$(bulk_tcp pf down 127.0.0.1 "$lp")" --argjson u "$(bulk_tcp pf up 127.0.0.1 "$lp")" '{down: $d, up: $u}'
}
phase_ml() { udp_stream ml "${STREAM_LEN:-1100}" "${STREAM_RATE:-20M}" "${STREAM_TIME:-20}"; }
phase_big() { udp_stream big 1400 "${STREAM_RATE:-20M}" "${BIG_TIME:-15}"; }

check_mtu_cell() {
  [[ ${MTU_CELL:-0} == 1 ]] || return 0
  mkdir -p "$RESULTS/mtu"
  local want=${EXPECT_TUNNEL_A:-} r
  local -A l0=()
  for r in gw a; do l0[$r]=$(cat "$RESULTS/logs/$r"/* 2>/dev/null | wc -l); done
  # The devices as the cores set them up (the gateway runs with its TUN, as on Windows).
  local devs
  # A TUN device has no carrier, so its operstate reads UNKNOWN even when it is up: keep the
  # link flags (UP, LOWER_UP) as well.
  tun_state() { nsx "${NS[$1]}" ip -o link show "$2" 2>/dev/null \
    | sed -n 's/.*<\([^>]*\)>.* state \([A-Z]*\).*/\1 state \2/p' | head -1; }
  devs=$(jq -nc --arg gm "$(dev_mtu gw giga-gw)" --arg am "$(dev_mtu a GigaEnergy)" \
    --arg gs "$(tun_state gw giga-gw)" --arg as "$(tun_state a GigaEnergy)" \
    --arg ge "$(dev_mtu gw eth0)" --arg ae "$(dev_mtu a eth0)" \
    --arg pmtu "$(nsx "${NS[gw]}" sysctl -n net.ipv4.ip_no_pmtu_disc 2>/dev/null)" \
    '{gw_tun: {dev: "giga-gw", mtu: $gm, state: $gs}, a_tun: {dev: "GigaEnergy", mtu: $am, state: $as},
      gw_eth0_mtu: $ge, a_eth0_mtu: $ae, ip_no_pmtu_disc: $pmtu}')
  log "MTU cell: path ${PATH_MTU:-1500}, gateway --mtu ${MTU_GW:-${MTU:-default}}, client --mtu ${CLIENT_MTU:-${MTU_A:-as shipped}}; devices $devs"
  # MTU_PHASES (default all): e.g. "pf" for a client without a TUN (F1 cells), where only the
  # port forward can carry traffic.
  local tun=null ml=null big=null pf=null phases=" ${MTU_PHASES:-tun ml big pf} "
  [[ $phases == *" tun "* ]] && tun=$(mtu_phase tun phase_tun)
  [[ $phases == *" ml "* ]] && ml=$(mtu_phase ml phase_ml)
  [[ $phases == *" big "* ]] && big=$(mtu_phase big phase_big)
  if [[ -n ${PORTFWD_A:-} && $phases == *" pf "* ]]; then pf=$(mtu_phase pf phase_pf); fi
  local bulk=$tun bulk_ph=tun; [[ $tun == null ]] && { bulk=$pf; bulk_ph=pf; }
  local logs='{}'
  for r in gw a; do
    local txt n_warn n_err notable top
    txt=$(log_lines_since "$r" "${l0[$r]}")
    n_warn=$(grep -a -c -E '\bWARN\b' <<<"$txt" || true); n_err=$(grep -a -c -E '\bERROR\b' <<<"$txt" || true)
    notable=$(grep -a -i -E 'mtu|too (long|large|big)|EMSGSIZE|os error 90|fragment' <<<"$txt" | cut -c1-240 | sort | uniq -c | sort -rn | head -5)
    top=$(grep -a -E '\b(WARN|ERROR)\b' <<<"$txt" | sed -E 's/^[0-9TZ:.+-]+ +//; s/[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:[0-9]+/<addr>/g; s/\b[0-9]{3,}\b/<n>/g' \
      | cut -c1-200 | sort | uniq -c | sort -rn | head -5)
    logs=$(jq -c --arg r "$r" --argjson w "${n_warn:-0}" --argjson e "${n_err:-0}" --arg n "$notable" --arg t "$top" \
      '. + {($r): {warn: $w, error: $e, mtu_related: $n, top_warn_error: $t}}' <<<"$logs")
  done
  local dfping; dfping=$(grep -m1 '^[A-Z]* *mtu-a-gw ' "$RESULTS/checks.txt" | cut -c1-200)
  jq -n --arg path "${PATH_MTU:-1500}" --arg gwmtu "${MTU_GW:-${MTU:-default}}" --arg cmtu "${CLIENT_MTU:-${MTU_A:-}}" \
    --arg want "$want" --arg dfping "$dfping" --argjson devs "$devs" \
    --argjson tun "$tun" --argjson ml "$ml" --argjson big "$big" --argjson pf "$pf" --argjson logs "$logs" \
    --arg gwv "$(core_version "$BIN_GW")" --arg av "$(core_version "$BIN_A")" --arg gws "$(core_source "$BIN_GW")" \
    --arg smol "${SMOLTCP_A:-true}" --arg nodf "${NO_PMTU_DISC:-0}" --arg launch "${LAUNCH:-lab}" \
    '{path_mtu: $path, gateway_mtu: $gwmtu, client_mtu: $cmtu, transport: $want, gateway: $gwv, gateway_source: $gws, client: $av,
      client_smoltcp: $smol, no_pmtu_disc: $nodf, launch: $launch, devices: $devs, df_ping: $dfping,
      phases: {tun: $tun, ml: $ml, big: $big, pf: $pf}, core_logs: $logs}' >"$RESULTS/mtu/cell.json"
  local carrier valid=PASS
  carrier=$(jq -r '.link.carrier // "none"' <<<"$bulk")
  [[ -n $want && $carrier == "$want"* ]] || valid=FAIL
  result "$valid" "mtu-cell-link" "wanted '$want'; data in the $bulk_ph bulk phase carried by: $carrier"
  local ph
  for ph in tun pf; do
    [[ $(jq -c ".phases.$ph" "$RESULTS/mtu/cell.json") == null ]] && continue
    result INFO "mtu-$ph-bulk" "$(jq -r '.result | "down \(.down.result) \(.down.mbit_s) Mbit/s (\(.down.bytes/1048576|floor)/\(.down.wanted/1048576|floor) MiB); up \(.up.result) \(.up.mbit_s) Mbit/s (\(.up.bytes/1048576|floor)/\(.up.wanted/1048576|floor) MiB)"' <<<"$(jq -c ".phases.$ph" "$RESULTS/mtu/cell.json")")"
    # F1: the outer packet sizes on the wire and the MSS each kernel end advertised (a no-TUN
    # end's MSS is inside the encrypted tunnel and cannot be seen).
    result INFO "mtu-$ph-sizes" "$(jq -r '"outer max IP length gw->a \(.outer.gw_to_a.max_ip_len // "?"), a->gw \(.outer.a_to_gw.max_ip_len // "?"); largest outer sizes gw->a \(.taps["gw-eth0"].out.big_sizes // {} | to_entries | sort_by(.key | tonumber) | reverse | .[0:3] | map("\(.key)x\(.value)") | join(" ")), a->gw \(.taps["a-eth0"].out.big_sizes // {} | to_entries | sort_by(.key | tonumber) | reverse | .[0:3] | map("\(.key)x\(.value)") | join(" ")); SYN MSS on the gateway TUN: sent \(.inner.gw_to_a.syn_mss // {} | keys | join(",") | if . == "" then "-" else . end), received \(.inner.gw_to_a.syn_mss_in // {} | keys | join(",") | if . == "" then "-" else . end); on the client TUN: sent \(.inner.a_to_gw.syn_mss // {} | keys | join(",") | if . == "" then "-" else . end)"' <<<"$(jq -c ".phases.$ph" "$RESULTS/mtu/cell.json")")"
  done
  for ph in ml big; do
    [[ $(jq -c ".phases.$ph" "$RESULTS/mtu/cell.json") == null ]] && continue
    result INFO "mtu-$ph-stream" "$(jq -r '"\(.result.len)-byte datagrams at \(.result.rate): \(.result.mbit_s // "?") Mbit/s, loss \(.result.lost_percent // "?")%, \(.result.datagrams_per_s // "?") datagrams/s; outer gw->a \(.outer.gw_to_a.pps // "?") pkt/s, DF \(.outer.gw_to_a.df // "?")/\(.outer.gw_to_a.packets // "?"), router fragments natgw \(.router_fragments.natgw_frag_creates); inner fragments on the gw TUN \(.inner.gw_to_a.fragments // "?")\(if .result.error then ", error: " + .result.error else "" end)"' <<<"$(jq -c ".phases.$ph" "$RESULTS/mtu/cell.json")")"
  done
  result INFO "mtu-overhead" "$(jq -r --arg ph "$bulk_ph" '.phases[$ph] | "\($ph) phase: outer minus inner largest packet: gw->a \(.overhead.gw_to_a // "?"), a->gw \(.overhead.a_to_gw // "?"); DF on outer: gw->a \(.outer.gw_to_a.df)/\(.outer.gw_to_a.packets), a->gw \(.outer.a_to_gw.df)/\(.outer.a_to_gw.packets)"' "$RESULTS/mtu/cell.json")"
  result INFO "mtu-devices" "$(jq -r '.devices | "gateway TUN \(.gw_tun.dev) mtu \(.gw_tun.mtu) \(.gw_tun.state); client TUN \(.a_tun.dev) mtu \(.a_tun.mtu) \(.a_tun.state); ip_no_pmtu_disc=\(.ip_no_pmtu_disc)"' "$RESULTS/mtu/cell.json")"
  result INFO "mtu-core-logs" "$(jq -r 'to_entries | map("\(.key): \(.value.warn) WARN, \(.value.error) ERROR") | join("; ")' <<<"$logs") (mtu/cell.json has the messages)"
}
