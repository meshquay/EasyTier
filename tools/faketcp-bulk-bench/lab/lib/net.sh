# shellcheck shell=bash
# Topology: one "internet" bridge, a public authority/relay, a STUN server with two
# addresses, and three NATed sites (gateway, client a, client b).
#
#   ftl-auth (11.1.0.10) ─┐
#   ftl-stun (.20-.23) ───┤
#                         ├─ br0 in ftl-inet (11.1.0.1) ─┬─ ftl-natgw .101 ── 192.168.10.0/24 ── ftl-gw
#                         │                               ├─ ftl-nata  .102 ── 192.168.20.0/24 ── ftl-a
#                         │                               └─ ftl-natb  .103 ── 192.168.30.0/24 ── ftl-b

mk_ns() {
  local ns=$1
  ip netns add "$ns"
  ip -n "$ns" link set lo up
  # Name resolution inside the namespace: the lab STUN server for every default STUN
  # host, and a resolver that fails fast (nothing listens on 127.0.0.1:53).
  mkdir -p "/etc/netns/$ns"
  {
    printf '127.0.0.1 localhost\n'
    local i=0 h
    for h in "${UDP_STUN_HOSTS[@]}" "${TCP_STUN_HOSTS[@]}"; do
      if (( i % 2 == 0 )); then printf '%s %s\n' "$STUN_IP1" "$h"; else printf '%s %s\n' "$STUN_IP2" "$h"; fi
      i=$((i + 1))
    done
  } >"/etc/netns/$ns/hosts"
  printf 'nameserver 127.0.0.1\noptions timeout:1 attempts:1\n' >"/etc/netns/$ns/resolv.conf"
}

attach_wan() { # attach_wan <ns> <ifname-in-inet> <ip> [extra ip]
  local ns=$1 port=$2 ip=$3 extra=${4:-}
  ip -n "$LAB_PREFIX-inet" link add "$port" type veth peer name wan netns "$ns"
  ip -n "$LAB_PREFIX-inet" link set "$port" master br0 up
  ip -n "$ns" addr add "$ip/24" dev wan
  if [[ -n $extra ]]; then ip -n "$ns" addr add "$extra/24" dev wan; fi
  ip -n "$ns" link set wan up
}

setup_nat_box() { # setup_nat_box <role> <cone|symmetric> <portfwd 0|1>
  local role=$1 type=$2 portfwd=$3
  local nat=${NATNS[$role]} node=${NS[$role]} lan=${LAN_NET[$role]}
  mk_ns "$nat"
  mk_ns "$node"
  attach_wan "$nat" "v-${role}" "${NAT_WAN[$role]}"
  ip -n "$nat" route add default via "$INET_IP"
  ip -n "$nat" link add lan type veth peer name eth0 netns "$node"
  ip -n "$nat" addr add "$lan.1/24" dev lan
  ip -n "$nat" link set lan up
  ip -n "$node" addr add "$lan.2/24" dev eth0
  ip -n "$node" link set eth0 up
  ip -n "$node" route add default via "$lan.1"
  # A home/office router: strict conntrack, no unsolicited inbound, NAT on the uplink.
  ip netns exec "$nat" sysctl -q -w net.ipv4.ip_forward=1
  # NAT_LIBERAL=1: a lenient router (accepts out-of-window TCP, keeps INVALID packets).
  # A FakeTCP failure that goes away with it points at TCP state tracking in routers.
  local liberal=${NAT_LIBERAL:-0}
  ip netns exec "$nat" sysctl -q -w net.netfilter.nf_conntrack_tcp_be_liberal="$liberal"
  # Unsolicited inbound packets to the router itself are dropped in INPUT, as on a
  # typical home router (OpenWrt: wan input REJECT). This matters for hole punching:
  # a dropped packet never confirms a conntrack entry. With INPUT open, an early punch
  # packet from the peer would create an entry for the public port, and the outbound
  # flow from that port would then be mapped to a different port (a conntrack clash).
  ip netns exec "$nat" iptables -P INPUT DROP
  ip netns exec "$nat" iptables -A INPUT -i lo -j ACCEPT
  ip netns exec "$nat" iptables -A INPUT -i lan -j ACCEPT
  ip netns exec "$nat" iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip netns exec "$nat" iptables -P FORWARD DROP
  if [[ $liberal != 1 ]]; then
    ip netns exec "$nat" iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP
  fi
  ip netns exec "$nat" iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  ip netns exec "$nat" iptables -A FORWARD -i lan -o wan -m conntrack --ctstate NEW -j ACCEPT
  case $type in
    cone) # endpoint-independent mapping, port preserved when free; filtering is
          # address-and-port dependent (a "port restricted cone" in STUN terms)
      ip netns exec "$nat" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE ;;
    symmetric) # a new random public port for every new 5-tuple
      ip netns exec "$nat" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE --random-fully ;;
    *) die "unknown NAT type '$type' for $role (cone|symmetric)" ;;
  esac
  if [[ $portfwd == 1 ]]; then
    local proto
    for proto in tcp udp; do
      ip netns exec "$nat" iptables -t nat -A PREROUTING -i wan -p "$proto" --dport "$GW_PORT" \
        -j DNAT --to-destination "$lan.2:$GW_PORT"
      ip netns exec "$nat" iptables -A FORWARD -i wan -o lan -p "$proto" --dport "$GW_PORT" \
        -m conntrack --ctstate NEW -j ACCEPT
    done
    if [[ -n ${GW_FAKETCP_PORT:-} ]]; then   # the gateway's faketcp:// listener (TCP-shaped)
      ip netns exec "$nat" iptables -t nat -A PREROUTING -i wan -p tcp --dport "$GW_FAKETCP_PORT" \
        -j DNAT --to-destination "$lan.2:$GW_FAKETCP_PORT"
      ip netns exec "$nat" iptables -A FORWARD -i wan -o lan -p tcp --dport "$GW_FAKETCP_PORT" \
        -m conntrack --ctstate NEW -j ACCEPT
    fi
  fi
}

# Impairment spec: space-separated key=value list.
#   delay=30ms loss=1%       all traffic on the uplink
#   udp_loss=10%             extra random loss for UDP only (STUN 3478-3479 exempt)
#   udp_rate=2mbit           rate limit for UDP only
#   udp_block=1              drop all UDP except STUN
#   udp_block=peers          drop UDP except STUN and the authority (UDP relay leg kept)
#   tcp_block=peers          drop TCP (also FakeTCP) except STUN and the authority
#   drop_to=auth,b/tcp       drop this site's packets to those nodes' public addresses
#                            (<auth|gw|a|b>[/tcp|/udp], comma-separated), e.g. so that two
#                            clients meet only through the gateway (M5)
#   dir=up|both              upload only (default) or also download
apply_impairment() { # apply_impairment <role> <spec>
  local role=$1 spec=$2
  [[ -n $spec ]] || return 0
  local delay=0ms loss=0% udp_loss=0% udp_rate=10gbit udp_block=0 tcp_block=0 dir=up kv
  local slow= slow_ip= slow_delay= drop_to=
  for kv in $spec; do
    case ${kv%%=*} in
      delay) delay=${kv#*=} ;; loss) loss=${kv#*=} ;; udp_loss) udp_loss=${kv#*=} ;;
      udp_rate) udp_rate=${kv#*=} ;; udp_block) udp_block=${kv#*=} ;; dir) dir=${kv#*=} ;;
      tcp_block) tcp_block=${kv#*=} ;; slow) slow=${kv#*=} ;; drop_to) drop_to=${kv#*=} ;;
      *) die "unknown impairment key in '$kv'" ;;
    esac
  done
  [[ $udp_block =~ ^(0|1|peers)$ ]] || die "udp_block must be 0, 1 or peers"
  [[ $tcp_block =~ ^(0|peers)$ ]] || die "tcp_block must be 0 or peers"
  if [[ -n $slow ]]; then
    # slow=<auth|gw|a|b>@<delay>: extra delay only for packets between this site and that
    # node's public address (e.g. one slow link while the others stay fast).
    [[ $slow =~ ^(auth|gw|a|b)@[0-9]+(ms|s)$ ]] || die "slow must be <auth|gw|a|b>@<delay>, e.g. gw@2500ms"
    local target=${slow%@*}; slow_delay=${slow#*@}
    [[ $target != "$role" ]] || die "slow: $role cannot slow its own link"
    if [[ $target == auth ]]; then slow_ip=$AUTH_WAN; else slow_ip=${NAT_WAN[$target]}; fi
  fi
  local total_udp_loss
  total_udp_loss=$(awk -v a="${loss%\%}" -v b="${udp_loss%\%}" 'BEGIN{printf "%.3f%%", 100*(1-(1-a/100)*(1-b/100))}')
  local targets=("${NATNS[$role]} wan")
  [[ $dir == both ]] && targets+=("$LAB_PREFIX-inet v-$role")
  local t ns dev
  for t in "${targets[@]}"; do
    ns=${t% *}; dev=${t#* }
    ip netns exec "$ns" tc qdisc add dev "$dev" root handle 1: htb default 10
    if [[ -n $slow_ip ]]; then
      # Upload (the site's wan): packets to the target; download (the inet port): from it.
      local match=dst; [[ $dev == wan ]] || match=src
      ip netns exec "$ns" tc class add dev "$dev" parent 1: classid 1:30 htb rate 10gbit quantum 1514
      ip netns exec "$ns" tc qdisc add dev "$dev" parent 1:30 handle 30: netem delay "$slow_delay" limit 50000
      ip netns exec "$ns" tc filter add dev "$dev" parent 1: protocol ip prio 1 u32 \
        match ip "$match" "$slow_ip/32" flowid 1:30
    fi
    ip netns exec "$ns" tc class add dev "$dev" parent 1: classid 1:10 htb rate 10gbit quantum 1514
    ip netns exec "$ns" tc class add dev "$dev" parent 1: classid 1:20 htb rate "$udp_rate" ceil "$udp_rate" quantum 1514
    ip netns exec "$ns" tc qdisc add dev "$dev" parent 1:10 handle 10: netem delay "$delay" loss "$loss" limit 20000
    ip netns exec "$ns" tc qdisc add dev "$dev" parent 1:20 handle 20: netem delay "$delay" loss "$total_udp_loss" limit 20000
    # STUN stays in the plain class so NAT type detection is not disturbed.
    ip netns exec "$ns" tc filter add dev "$dev" parent 1: protocol ip prio 1 u32 \
      match ip protocol 17 0xff match ip dport 3478 0xfffe flowid 1:10
    ip netns exec "$ns" tc filter add dev "$dev" parent 1: protocol ip prio 1 u32 \
      match ip protocol 17 0xff match ip sport 3478 0xfffe flowid 1:10
    ip netns exec "$ns" tc filter add dev "$dev" parent 1: protocol ip prio 2 u32 \
      match ip protocol 17 0xff flowid 1:20
  done
  # Inserted at the top of FORWARD, so they also hit packets of established flows.
  local nat=${NATNS[$role]}
  if [[ $udp_block != 0 ]]; then
    ip netns exec "$nat" iptables -I FORWARD 1 -i lan -o wan -p udp \
      -m multiport ! --dports 3478,3479 -j DROP
    if [[ $udp_block == peers ]]; then
      ip netns exec "$nat" iptables -I FORWARD 1 -i lan -o wan -p udp \
        -d "$AUTH_WAN" --dport "$AUTH_PORT" -j ACCEPT
    fi
  fi
  if [[ $tcp_block == peers ]]; then
    ip netns exec "$nat" iptables -I FORWARD 1 -i lan -o wan -p tcp ! --dport 3478 -j DROP
    ip netns exec "$nat" iptables -I FORWARD 1 -i lan -o wan -p tcp \
      -d "$AUTH_WAN" --dport "$AUTH_PORT" -j ACCEPT
  fi
  if [[ -n $drop_to ]]; then
    local item node proto ip
    for item in ${drop_to//,/ }; do
      [[ $item =~ ^(auth|gw|a|b)(/(tcp|udp))?$ ]] || die "drop_to: '$item' is not <auth|gw|a|b>[/tcp|/udp]"
      node=${item%%/*}; proto=; [[ $item == */* ]] && proto=${item#*/}
      [[ $node != "$role" ]] || die "drop_to: $role cannot drop its own address"
      if [[ $node == auth ]]; then ip=$AUTH_WAN; else ip=${NAT_WAN[$node]}; fi
      ip netns exec "$nat" iptables -I FORWARD 1 -i lan -o wan -d "$ip" ${proto:+-p "$proto"} -j DROP
    done
  fi
  log "impairment on $role uplink ($dir): delay=$delay loss=$loss udp_loss=$udp_loss udp_rate=$udp_rate udp_block=$udp_block tcp_block=$tcp_block slow=${slow:-none} drop_to=${drop_to:-none}"
}

clear_impairment() { # clear_impairment <role>: remove the shaping of a late impairment (tc only)
  local role=$1
  ip netns exec "${NATNS[$role]}" tc qdisc del dev wan root 2>/dev/null || true
  ip netns exec "$LAB_PREFIX-inet" tc qdisc del dev "v-$role" root 2>/dev/null || true
  log "impairment on $role cleared"
}

build_topology() {
  mk_ns "$LAB_PREFIX-inet"
  ip -n "$LAB_PREFIX-inet" link add br0 type bridge
  ip -n "$LAB_PREFIX-inet" addr add "$INET_IP/24" dev br0
  ip -n "$LAB_PREFIX-inet" link set br0 up
  mk_ns "${NS[auth]}"
  attach_wan "${NS[auth]}" v-auth "$AUTH_WAN"
  ip -n "${NS[auth]}" route add default via "$INET_IP"
  mk_ns "$LAB_PREFIX-stun"
  attach_wan "$LAB_PREFIX-stun" v-stun "$STUN_IP1" "$STUN_IP2"
  ip -n "$LAB_PREFIX-stun" addr add "$STUN_ALT1/24" dev wan
  ip -n "$LAB_PREFIX-stun" addr add "$STUN_ALT2/24" dev wan
  local role
  for role in "${ROLES[@]}"; do
    local nat_var=NAT_${role^^}
    local fwd=0
    [[ $role == gw ]] && fwd=${GW_PORTFWD:-0}
    setup_nat_box "$role" "${!nat_var:-cone}" "$fwd"
  done
  for role in "${ROLES[@]}"; do
    local imp_var=IMPAIR_${role^^}
    apply_impairment "$role" "${!imp_var:-}"
  done
  apply_path_mtu
  apply_no_pmtu_disc
}

apply_no_pmtu_disc() { # NO_PMTU_DISC=1: the nodes send UDP without DF, as Windows does
  [[ ${NO_PMTU_DISC:-0} == 1 ]] || return 0
  local role
  # net.ipv4.ip_no_pmtu_disc=1: sockets that do not choose a PMTU mode themselves get
  # IP_PMTUDISC_DONT (no DF); Linux's default is IP_PMTUDISC_WANT (DF set). Per namespace.
  for role in "${ROLES[@]}"; do ip netns exec "${NS[$role]}" sysctl -qw net.ipv4.ip_no_pmtu_disc=1; done
  log "nodes send without DF unless a socket asks for it (net.ipv4.ip_no_pmtu_disc=1 in ${ROLES[*]})"
}

apply_path_mtu() { # PATH_MTU=<n>: MTU of every link of the lab internet (both ends of each veth, br0)
  [[ -n ${PATH_MTU:-} ]] || return 0
  [[ $PATH_MTU =~ ^[0-9]+$ ]] && (( PATH_MTU >= 576 && PATH_MTU <= 1500 )) || die "PATH_MTU must be 576-1500"
  local ns dev
  for ns in "${NS[auth]}" "$LAB_PREFIX-stun" "${NATNS[gw]}" "${NATNS[a]}" "${NATNS[b]}"; do
    ip -n "$ns" link set wan mtu "$PATH_MTU"
  done
  for dev in $(ip -n "$LAB_PREFIX-inet" -o link show | awk -F': ' '{print $2}' | cut -d@ -f1 | grep '^v-'); do
    ip -n "$LAB_PREFIX-inet" link set "$dev" mtu "$PATH_MTU"
  done
  ip -n "$LAB_PREFIX-inet" link set br0 mtu "$PATH_MTU"
  log "path MTU $PATH_MTU on every lab-internet link (the sites' LANs stay at 1500)"
}

start_stun() {
  # Two independent STUN servers, each with its own alternate address, so that an
  # answer "from another IP" never comes from an address the client has contacted.
  nsx "$LAB_PREFIX-stun" setsid python3 "$LAB_DIR/lib/stun_server.py" "$STUN_IP1" "$STUN_ALT1" \
    >"$RESULTS/stun1.log" 2>&1 </dev/null &
  nsx "$LAB_PREFIX-stun" setsid python3 "$LAB_DIR/lib/stun_server.py" "$STUN_IP2" "$STUN_ALT2" \
    >"$RESULTS/stun2.log" 2>&1 </dev/null &
  local i
  for i in $(seq 1 50); do
    if grep -q STUN_READY "$RESULTS/stun1.log" 2>/dev/null && grep -q STUN_READY "$RESULTS/stun2.log" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  die "STUN servers did not start (see $RESULTS/stun*.log)"
}
