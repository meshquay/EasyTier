#!/bin/bash
# Bulk-transfer bench for punched FakeTCP links (Linux network namespaces, run as root in the
# GigaLab WSL distro). Brings up the FakeTCP interop lab (lab/, authority + gateway + client
# behind strict-conntrack NAT routers, the shipped client/gateway flags), shapes client a's
# access link and measures inner TCP throughput per second between client a and the gateway
# over the overlay (iperf3 on the TUN), for each transport variant and emulated condition.
#
#   bulk-bench.sh [--bin NAME] [--variants "udp ftc2 ftc1"] [--conds "base asym loss police"]
#                 [--dirs "down up"] [--streams "1 4"] [--time 20] [--cc cubic] [--label TEXT]
#
#   --bin       lab binary (dir under $LAB_WORK/bin) for the gateway and client a
#   --variants  transport variants (see variant_args): udp, ftc2 (shipped: client 2 copies),
#               ftc1 (client 1 copy), and prototype variants named in variant_args
#   --conds     emulated access-link conditions (see cond_spec)
#   --dirs      down = gateway -> client (iperf3 -R), up = client -> gateway
#   --streams   parallel inner TCP streams (iperf3 -P)
#   --time      seconds per test
#   --cc        inner TCP congestion control (iperf3 -C), e.g. cubic or bbr
#   --path-mtu  MTU of every lab internet link (PMTU emulation; default 1500)
#   --app       file-transfer modes instead of iperf3 (see run_app): http1 = one HTTP stream
#               (curl), http1p = the same paced at --pace, aria4 = 4 parallel ranged
#               connections with resume (aria2c -x4 -s4 -k1M), aria4p = the same paced at --pace
#               in total. A fixed --app-size MB file, each transfer capped at --app-time seconds.
#   --pace      sender pacing for the *p modes, bytes/s with K/M suffix (default 1950K, about
#               16 Mbit/s: just under a 20 Mbit/s policer once overlay headers are counted)
#   --via       tun: iperf3 to the gateway's virtual IP over the client's TUN (kernel TCP);
#               pf: through the client's port forward 127.0.0.1:15201 -> gateway:5201 (the
#               client's smoltcp stack carries the client end of the TCP connection)
#
# Output: $LAB_WORK/bench/<time>-<label>/cells.tsv (one row per test, per-second Mbit/s
# series included; relay_mb = bytes the authority sent during the test, i.e. how much of the
# transfer fell back to the relay path), SUMMARY.md, and per-test iperf3 JSON. BENCH_DUMP=1
# also saves router counters and, mid-test, client a's routes, peers, qdiscs and sockets.
set -uo pipefail
BENCH_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
LAB=$BENCH_DIR/lab
export LAB_PREFIX=${LAB_PREFIX:-pb}
export LAB_WORK=${LAB_WORK:-/root/pbulk}
# shellcheck source=lab/lib/common.sh
. "$LAB/lib/common.sh"
[[ $(id -u) == 0 ]] || die "run as root"

bin=final-15772da7 variants="udp ftc2 ftc1" conds="base asym loss police" dirs="down up"
streams="1 4" t=20 cc=cubic label= path_mtu= via=tun app= pace=1950K app_size=48 app_time=90
while (( $# )); do
  case $1 in
    --bin) bin=$2; shift 2 ;;
    --variants) variants=$2; shift 2 ;;
    --conds) conds=$2; shift 2 ;;
    --dirs) dirs=$2; shift 2 ;;
    --streams) streams=$2; shift 2 ;;
    --time) t=$2; shift 2 ;;
    --cc) cc=$2; shift 2 ;;
    --path-mtu) path_mtu=$2; shift 2 ;;
    --via) via=$2; shift 2 ;;
    --app) app=$2; shift 2 ;;
    --pace) pace=$2; shift 2 ;;
    --app-size) app_size=$2; shift 2 ;;
    --app-time) app_time=$2; shift 2 ;;
    --label) label=$2; shift 2 ;;
    -h|--help) sed -n '2,/^set /p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown option $1" ;;
  esac
done

OUT=$LAB_WORK/bench/$(date +%Y%m%d-%H%M%S)${label:+-$label}
mkdir -p "$OUT"
export LAB_RESULTS_ROOT=$OUT/lab
TSV=$OUT/cells.tsv
printf 'variant\tvia\tcond\tdir\tstreams\tcc\tmbit_mean\tmbit_first3\tmbit_last10\tretrans\twire_up_mb\twire_down_mb\toffered_up_mb\tqdrop_up\tqdrop_down\tgoodput_mb\tinvalid_drops\tcarrier\tper_second\trelay_mb\n' >"$TSV"

GW_IP=10.88.0.2
lab() { bash "$LAB/lab.sh" "$@"; }
kill_ns_iperf() { # stop every iperf3 in that namespace (and nothing outside it)
  local p
  for p in $(ip netns pids "$1" 2>/dev/null); do
    [[ $(cat "/proc/$p/comm" 2>/dev/null) == iperf3 ]] && kill "$p" 2>/dev/null
  done
  return 0
}

# Transport variant -> lab.sh overrides. The client runs the shipped Windows client flags
# (LAUNCH=portal in mtu-cell: FakeTCP hole punching, --mtu 1260, tunables off, 2 copies),
# the gateway the gateway runner's flags (1 copy). UDP blocked on client a's site = FakeTCP;
# TCP blocked = UDP.
variant_args() {
  case $1 in
    udp)  echo "IMPAIR_A=tcp_block=peers EXPECT=udp" ;;
    ftc2) echo "IMPAIR_A=udp_block=1 EXPECT=faketcp" ;;
    ftc1) echo "IMPAIR_A=udp_block=1 EXPECT=faketcp COPIES_A=1" ;;
    # Prototype: copies only for small datagrams (bulk-sized datagrams go once).
    ftc2s) echo "IMPAIR_A=udp_block=1 EXPECT=faketcp EXTRA_ARGS_A=--faketcp-tx-copies-max-len=400" ;;
    # Prototype: small-datagram copies plus delayed raw ACKs on both ends.
    ftc2sa) echo "IMPAIR_A=udp_block=1 EXPECT=faketcp EXTRA_ARGS_A=--faketcp-tx-copies-max-len=400@--faketcp-ack-every=8 EXTRA_ARGS_GW=--faketcp-ack-every=8" ;;
    # Lab variant: the shipped transport with latency-first routing off on client a and the
    # gateway (route by hop count: the direct link always beats the relay through the authority).
    ftc2h) echo "IMPAIR_A=udp_block=1 EXPECT=faketcp LATENCY_FIRST_A=false LATENCY_FIRST_GW=false" ;;
    ftc1h) echo "IMPAIR_A=udp_block=1 EXPECT=faketcp COPIES_A=1 LATENCY_FIRST_A=false LATENCY_FIRST_GW=false" ;;
    ftc2sah) echo "IMPAIR_A=udp_block=1 EXPECT=faketcp EXTRA_ARGS_A=--faketcp-tx-copies-max-len=400@--faketcp-ack-every=8 EXTRA_ARGS_GW=--faketcp-ack-every=8 LATENCY_FIRST_A=false LATENCY_FIRST_GW=false" ;;
    ftc1a) echo "IMPAIR_A=udp_block=1 EXPECT=faketcp COPIES_A=1 EXTRA_ARGS_A=--faketcp-ack-every=8 EXTRA_ARGS_GW=--faketcp-ack-every=8" ;;
    *) die "unknown variant $1" ;;
  esac
}

# Condition -> "down_rate up_rate oneway_delay loss policer"
#   policer: <rate>/<burst> token bucket on both directions (drop above), or -
cond_spec() {
  case $1 in
    base)   echo "100mbit 100mbit 15ms 0% -" ;;        # 30 ms RTT, clean
    asym)   echo "100mbit 10mbit 15ms 0% -" ;;         # home line, 10 Mbit/s up
    asym5)  echo "50mbit 5mbit 15ms 0% -" ;;
    loss)   echo "100mbit 100mbit 30ms 1% -" ;;        # 60 ms RTT, 1% random loss each way
    loss3)  echo "100mbit 100mbit 30ms 3% -" ;;
    police) echo "100mbit 100mbit 15ms 0% 20mbit/12mb" ;;   # token bucket: 12 MB burst, then 20 Mbit/s
    police2) echo "100mbit 100mbit 15ms 0% 20mbit/64kb" ;;  # the same rate with a 64 KB burst
    *) die "unknown condition $1" ;;
  esac
}

rate_bps() { # 100mbit -> 100000000
  local v=${1%bit}
  case $v in
    *k) echo $(( ${v%k} * 1000 )) ;; *m) echo $(( ${v%m} * 1000000 )) ;;
    *g) echo $(( ${v%g} * 1000000000 )) ;; *) echo "$v" ;;
  esac
}

# Client a's access link, each direction a rate stage (the bottleneck: htb at the line rate,
# a FIFO holding 50 ms of line rate in bytes) and a delay stage (netem delay + random loss,
# a pipe that never fills). A direction carrying many small packets (ACKs) is limited by
# bytes, as on a real line, not by a packet count.
#   uplink   a -> gw: rate at nata:wan, delay at inet:v-gw
#   downlink gw -> a: delay at natgw:wan, rate at inet:v-a
# The optional policer drops at the ingress of the same links (token bucket, no queue).
RATE_STAGES=("nata wan" "inet v-a")
DELAY_STAGES=("inet v-gw" "natgw wan")
shape() {
  local down=$1 up=$2 delay=$3 loss=$4 pol=$5 i ns dev rate fifo x
  unshape
  # Packet-sized segments on the routers, so byte counters and the shaper see each
  # segment's own headers (GRO would merge the client's segments on the way through).
  for x in "nata lan" "nata wan" "natgw wan" "natgw lan" "inet v-a" "inet v-gw"; do
    read -r ns dev <<<"$x"
    ip netns exec "$LAB_PREFIX-$ns" ethtool -K "$dev" gro off gso off tso off >/dev/null 2>&1
  done
  local rates=("$up" "$down")
  for i in 0 1; do
    read -r ns dev <<<"${RATE_STAGES[$i]}"; rate=${rates[$i]}
    fifo=$(( $(rate_bps "$rate") / 8 * 50 / 1000 ))
    (( fifo < 30000 )) && fifo=30000
    ip netns exec "$LAB_PREFIX-$ns" tc qdisc add dev "$dev" root handle 1: htb default 10
    ip netns exec "$LAB_PREFIX-$ns" tc class add dev "$dev" parent 1: classid 1:10 htb rate "$rate" ceil "$rate" quantum 1514
    ip netns exec "$LAB_PREFIX-$ns" tc qdisc add dev "$dev" parent 1:10 handle 10: bfifo limit "$fifo"
    read -r ns dev <<<"${DELAY_STAGES[$i]}"
    ip netns exec "$LAB_PREFIX-$ns" tc qdisc add dev "$dev" root netem delay "$delay" loss "$loss" limit 100000
  done
  if [[ $pol != - ]]; then
    for x in "nata wan" "inet v-a"; do
      read -r ns dev <<<"$x"
      ip netns exec "$LAB_PREFIX-$ns" tc qdisc add dev "$dev" handle ffff: ingress
      ip netns exec "$LAB_PREFIX-$ns" tc filter add dev "$dev" parent ffff: protocol ip prio 1 u32 match u32 0 0 \
        police rate "${pol%/*}" burst "${pol#*/}" drop flowid :1
    done
  fi
}
unshape() {
  local x ns dev
  for x in "${RATE_STAGES[@]}" "${DELAY_STAGES[@]}"; do
    read -r ns dev <<<"$x"
    ip netns exec "$LAB_PREFIX-$ns" tc qdisc del dev "$dev" root 2>/dev/null
    ip netns exec "$LAB_PREFIX-$ns" tc qdisc del dev "$dev" ingress 2>/dev/null
  done
  return 0
}
# Packets the bottleneck FIFOs dropped: "<up> <down>".
queue_drops() {
  local x ns dev out=()
  for x in "${RATE_STAGES[@]}"; do
    read -r ns dev <<<"$x"
    out+=("$(ip netns exec "$LAB_PREFIX-$ns" tc -s qdisc show dev "$dev" | awk '/^qdisc bfifo/ {f = 1} f && match($0, /dropped [0-9]+/) {print substr($0, RSTART + 8, RLENGTH - 8); exit}')")
  done
  echo "${out[0]:-0} ${out[1]:-0}"
}

# Bytes the authority sent into the lab internet: overlay traffic it relays onward plus its
# own control traffic (the bridge floods frames to its port, so only its transmit side counts).
relay_bytes() {
  ip netns exec "$LAB_PREFIX-inet" cat /sys/class/net/v-auth/statistics/rx_bytes
}
# Packets the policers dropped: "<up> <down>" (0 0 without a policer).
police_drops() {
  local x ns dev out=()
  for x in "inet v-a" "nata wan"; do
    read -r ns dev <<<"$x"
    out+=("$(ip netns exec "$LAB_PREFIX-$ns" tc -s filter show dev "$dev" ingress 2>/dev/null | awk 'match($0, /dropped [0-9]+/) {print substr($0, RSTART + 8, RLENGTH - 8); exit}')")
  done
  echo "${out[0]:-0} ${out[1]:-0}"
}
# Bytes at client a's NAT box: "<wan tx> <wan rx> <lan rx>". wan tx is the uplink that
# passed the bottleneck, wan rx the downlink that did, lan rx what client a offered.
wan_bytes() {
  ip netns exec "$LAB_PREFIX-nata" cat /sys/class/net/wan/statistics/tx_bytes \
    /sys/class/net/wan/statistics/rx_bytes /sys/class/net/lan/statistics/rx_bytes | paste -sd' '
}
# Packets the NAT routers dropped as conntrack INVALID (strict TCP window tracking).
invalid_drops() {
  local n=0 ns v
  for ns in "$LAB_PREFIX-nata" "$LAB_PREFIX-natgw"; do
    v=$(ip netns exec "$ns" iptables -nvxL FORWARD | awk '/ctstate INVALID/ && /DROP/ {s += $1} END {print s + 0}')
    n=$(( n + v ))
  done
  echo "$n"
}

carrier() { # the tunnel type(s) of client a's connections to the gateway
  lab cli a -v peer list 2>/dev/null | jq -r '
    (if type == "array" and length > 0 and (.[0] | has("result")) then .[0].result else . end)
    | map(select(.route.hostname == "giga-lab-gateway")) | (.[0].peer.conns // [])
    | map(.tunnel.tunnel_type) | join(",")' 2>/dev/null
}

wait_carrier() { # wait_carrier <type>: up to 150 s for a direct link of that type, then 5 s
  local want=$1 i c
  for i in $(seq 1 150); do
    c=$(carrier)
    # tunnel types: udp, faketcp_<driver> (e.g. faketcp_linux_bpf)
    if [[ ,$c == *,$want* ]]; then sleep 5; echo "$c"; return 0; fi
    sleep 1
  done
  echo "${c:-none}"; return 1
}

run_test() { # run_test <variant> <cond> <dir> <streams>
  local v=$1 c=$2 d=$3 p=$4 j rflag=() b0 b1 i0 i1 q0 q1 r0 r1 car
  j=$OUT/json/$v-$via-$c-$d-P$p-$cc.json
  mkdir -p "$OUT/json"
  [[ $d == down ]] && rflag=(-R)
  kill_ns_iperf "$LAB_PREFIX-gw"
  ip netns exec "$LAB_PREFIX-gw" timeout $(( t + 30 )) iperf3 -s -1 -B "$GW_IP" -p 5201 >/dev/null 2>&1 &
  sleep 0.5
  b0=$(wan_bytes); i0=$(invalid_drops); q0=$(queue_drops); r0=$(relay_bytes)
  local host=$GW_IP port=5201
  [[ $via == pf ]] && { host=127.0.0.1; port=15201; }
  if [[ -n ${BENCH_DUMP:-} ]]; then # client a's view of the route to the gateway, mid-test
    ( sleep $(( t / 2 )); { lab cli a -v route list; lab cli a -v peer list
      echo "### tc a"; ip netns exec "$LAB_PREFIX-a" tc -s qdisc
      echo "### ss a"; ip netns exec "$LAB_PREFIX-a" ss -tin; } >"$j.mid.txt" 2>&1 ) &
  fi
  ip netns exec "$LAB_PREFIX-a" timeout $(( t + 25 )) iperf3 -c "$host" -p "$port" -t "$t" -i 1 -P "$p" \
    -C "$cc" "${rflag[@]}" -J >"$j" 2>/dev/null
  b1=$(wan_bytes); i1=$(invalid_drops); q1=$(queue_drops); r1=$(relay_bytes)
  if [[ -n ${BENCH_DUMP:-} ]]; then # router counters after the test, for drop hunting
    { for ns in nata inet; do
        echo "### $ns"; ip netns exec "$LAB_PREFIX-$ns" sh -c 'tc -s qdisc; ip -s link; nstat -az; iptables-save -c'
      done; } >"$OUT/json/${j##*/}.routers.txt" 2>&1
  fi
  wait 2>/dev/null
  car=$(carrier)
  local tx0 rx0 of0 tx1 rx1 of1 qu0 qd0 qu1 qd1
  read -r tx0 rx0 of0 <<<"$b0"; read -r tx1 rx1 of1 <<<"$b1"
  read -r qu0 qd0 <<<"$q0"; read -r qu1 qd1 <<<"$q1"
  jq -r --arg v "$v" --arg via "$via" --arg c "$c" --arg d "$d" --arg p "$p" --arg cc "$cc" \
    --arg up "$(( (tx1 - tx0) / 1000000 ))" --arg dn "$(( (rx1 - rx0) / 1000000 ))" \
    --arg of "$(( (of1 - of0) / 1000000 ))" --arg qu "$(( qu1 - qu0 ))" --arg qd "$(( qd1 - qd0 ))" \
    --arg inv "$(( i1 - i0 ))" --arg car "$car" --arg relay "$(( (r1 - r0) / 1000000 ))" '
    def r1: . * 10 | round / 10;
    def mean: if length == 0 then 0 else add / length end;
    [.intervals[]?.sum.bits_per_second / 1e6] as $s
    | [$v, $via, $c, $d, $p, $cc,
       ($s | mean | r1), ($s[0:3] | mean | r1), ($s[-10:] | mean | r1),
       (.end.sum_sent.retransmits // 0),
       $up, $dn, $of, $qu, $qd, ((.end.sum_received.bytes // 0) / 1e6 | round),
       $inv, $car, ($s | map(round) | map(tostring) | join(",")), $relay] | @tsv' "$j" 2>/dev/null >>"$TSV" \
    || printf '%s\t%s\t%s\t%s\t%s\t%s\tERR\t\t\t\t\t\t\t\t\t\t\t%s\t\n' "$v" "$via" "$c" "$d" "$p" "$cc" "$car" >>"$TSV"
  tail -1 "$TSV" | cut -f1-18 >&2
}

# File transfer between client a and the gateway over the overlay. down: the gateway serves
# (nginx, range requests), client a fetches; up: the other way round.
APP_TSV=$OUT/app.tsv
[[ -n $app ]] && printf 'variant\tcond\tdir\tmode\tpace\tmb\tsecs\tmbit\tfinished\twire_up_mb\twire_down_mb\tqdrop_up\tqdrop_down\tpdrop_up\tpdrop_down\tcarrier\trelay_mb\n' >"$APP_TSV"
app_server() { # app_server <ns> <ip>: nginx serving $LAB_WORK/app/www on <ip>:8080
  local ns=$1 ip=$2 dir=$LAB_WORK/app/srv-$1
  mkdir -p "$dir/logs" "$LAB_WORK/app/www"
  [[ -f $LAB_WORK/app/www/f.bin && $(stat -c %s "$LAB_WORK/app/www/f.bin") == $(( app_size * 1000000 )) ]] \
    || head -c $(( app_size * 1000000 )) /dev/urandom >"$LAB_WORK/app/www/f.bin"
  printf '%s\n' "user root; daemon on; pid $dir/nginx.pid; error_log $dir/logs/error.log; worker_processes 2;" \
    'events { worker_connections 256; }' \
    "http { access_log off; sendfile on; tcp_nopush on; server { listen $ip:8080; root $LAB_WORK/app/www; } }" \
    >"$dir/nginx.conf"
  [[ -f $dir/nginx.pid ]] || ip netns exec "$ns" nginx -p "$dir" -c "$dir/nginx.conf"
}
app_server_stop() {
  local ns dir
  for ns in "$LAB_PREFIX-gw" "$LAB_PREFIX-a"; do
    dir=$LAB_WORK/app/srv-$ns
    [[ -f $dir/nginx.pid ]] && ip netns exec "$ns" nginx -p "$dir" -c "$dir/nginx.conf" -s stop 2>/dev/null
    rm -f "$dir/nginx.pid"
  done
  return 0
}
run_app() { # run_app <variant> <cond> <dir> <mode>
  local v=$1 c=$2 d=$3 m=$4 srv cli ip out=$LAB_WORK/app/dl b0 b1 q0 q1 p0 p1 r0 r1 t0 t1 bytes fin=no rate=0
  if [[ $d == down ]]; then srv=$LAB_PREFIX-gw cli=$LAB_PREFIX-a ip=$GW_IP
  else srv=$LAB_PREFIX-a cli=$LAB_PREFIX-gw ip=${OVERLAY[a]}; fi
  local url=http://$ip:8080/f.bin
  app_server "$srv" "$ip"
  rm -rf "$out"; mkdir -p "$out"
  [[ $m == *p ]] && rate=$pace
  b0=$(wan_bytes); q0=$(queue_drops); p0=$(police_drops); r0=$(relay_bytes); t0=$(date +%s.%N)
  case $m in
    http1|http1p)
      bytes=$(ip netns exec "$cli" curl -s -o "$out/f.bin" --max-time "$app_time" --limit-rate "$rate" \
        -w '%{size_download}' "$url" || true) ;;
    aria4|aria4p)
      ip netns exec "$cli" timeout "$app_time" aria2c -q -d "$out" -o f.bin -x4 -s4 -k1M \
        --file-allocation=none --max-tries=0 --retry-wait=1 --max-overall-download-limit="$rate" "$url" || true
      bytes=$(du -B1 "$out/f.bin" 2>/dev/null | cut -f1) ;;
    *) die "unknown app mode $m" ;;
  esac
  t1=$(date +%s.%N); b1=$(wan_bytes); q1=$(queue_drops); p1=$(police_drops); r1=$(relay_bytes)
  [[ -f $out/f.bin && ! -f $out/f.bin.aria2 ]] && cmp -s "$out/f.bin" "$LAB_WORK/app/www/f.bin" && fin=yes
  [[ $fin == yes ]] && bytes=$(( app_size * 1000000 ))
  local tx0 rx0 of0 tx1 rx1 of1 qu0 qd0 qu1 qd1
  read -r tx0 rx0 of0 <<<"$b0"; read -r tx1 rx1 of1 <<<"$b1"
  read -r qu0 qd0 <<<"$q0"; read -r qu1 qd1 <<<"$q1"
  local pu0 pd0 pu1 pd1; read -r pu0 pd0 <<<"$p0"; read -r pu1 pd1 <<<"$p1"
  awk -v v="$v" -v c="$c" -v d="$d" -v m="$m" -v r="$rate" -v b="${bytes:-0}" -v t0="$t0" -v t1="$t1" -v f="$fin" \
    -v up="$(( (tx1 - tx0) / 1000000 ))" -v dn="$(( (rx1 - rx0) / 1000000 ))" -v qu="$(( qu1 - qu0 ))" \
    -v qd="$(( qd1 - qd0 ))" -v pu="$(( pu1 - pu0 ))" -v pd="$(( pd1 - pd0 ))" -v car="$(carrier)" -v rl="$(( (r1 - r0) / 1000000 ))" 'BEGIN {
      s = t1 - t0; printf "%s\t%s\t%s\t%s\t%s\t%.1f\t%.1f\t%.1f\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
        v, c, d, m, r, b / 1e6, s, b * 8 / s / 1e6, f, up, dn, qu, qd, pu, pd, car, rl }' >>"$APP_TSV"
  tail -1 "$APP_TSV" >&2
  rm -rf "$out"
}

trap 'app_server_stop; unshape 2>/dev/null; bash "$LAB/cleanup.sh" >/dev/null 2>&1' EXIT
log "bench: bin=$bin variants=[$variants] conds=[$conds] dirs=[$dirs] streams=[$streams] t=${t}s cc=$cc -> $OUT"
for v in $variants; do
  read -r -a va <<<"$(variant_args "$v")"
  want=faketcp; ov=()
  for kv in "${va[@]}"; do
    case $kv in
      EXPECT=*) want=${kv#EXPECT=} ;;
      EXTRA_ARGS_*) ov+=("${kv//@/ }") ;;
      *) ov+=("$kv") ;;
    esac
  done
  [[ -n $path_mtu ]] && ov+=("PATH_MTU=$path_mtu")
  bash "$LAB/cleanup.sh" >/dev/null 2>&1
  log "=== variant $v: ${ov[*]}"
  if ! NEW=$bin lab up mtu-cell "BIN_A=$bin" FAKETCP=on MTU_GW=1260 "${ov[@]}" >"$OUT/up-$v.log" 2>&1; then
    log "lab up failed for $v (see $OUT/up-$v.log)"; continue
  fi
  car=$(wait_carrier "$want") || { log "no direct $want link for $v (carrier: $car)"; printf '%s\t%s\t-\t-\t-\t-\tNO-LINK\t\t\t\t\t\t\t\t\t\t\t%s\t\n' "$v" "$via" "$car" >>"$TSV"; continue; }
  log "variant $v carrier: $car"
  for c in $conds; do
    read -r dn up dl ls pol <<<"$(cond_spec "$c")"
    shape "$dn" "$up" "$dl" "$ls" "$pol"
    for d in $dirs; do
      if [[ -n $app ]]; then
        for m in $app; do run_app "$v" "$c" "$d" "$m"; sleep 2; done
      else
        for p in $streams; do run_test "$v" "$c" "$d" "$p"; sleep 2; done
      fi
    done
    unshape
  done
  app_server_stop
  cp -a "$LAB_RUN/state.env" "$OUT/state-$v.env" 2>/dev/null
  bash "$LAB/cleanup.sh" >/dev/null 2>&1
done

{
  echo "# FakeTCP bulk bench $(date -Is)"
  echo
  echo "bin=$bin, cc=$cc, via=$via, ${t}s per test, path MTU ${path_mtu:-1500}"
  echo
  echo '| variant | via | cond | dir | P | mean Mbit/s | first 3 s | last 10 s | retrans | wire up MB | wire down MB | offered up MB | queue drops up | queue drops down | goodput MB | INVALID drops | carrier | relayed MB |'
  echo '|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|'
  tail -n +2 "$TSV" | awk -F'\t' '{printf "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", $1,$2,$3,$4,$5,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$20}'
  echo
  echo "Per-second series: cells.tsv, last column."
  if [[ -n $app ]]; then
    echo
    echo "File transfers: ${app_size} MB file, at most ${app_time}s each, pace $pace for the *p modes."
    echo
    echo '| variant | cond | dir | mode | pace | MB | s | Mbit/s | finished | wire up MB | wire down MB | queue drops up | queue drops down | policer drops up | policer drops down | carrier | relayed MB |'
    echo '|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|'
    tail -n +2 "$APP_TSV" | awk -F'\t' -v OFS=' | ' '{$1 = $1; print "| " $0 " |"}'
  fi
} >"$OUT/SUMMARY.md"
log "done: $OUT/SUMMARY.md"
