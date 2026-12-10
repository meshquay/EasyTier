# shellcheck shell=bash
# EasyTier nodes with Giga-like settings. Secrets live only in $LAB_SECRETS (tmpfs,
# mode 700) and in the processes' environment; they are never printed or logged.

new_secret() { head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n'; }
new_uuid() { cat /proc/sys/kernel/random/uuid; }

remember_secret() { printf '%s\n' "$1" >>"$LAB_SECRETS/all"; }

cli() { # cli <role> <args...>: easytier-cli of that node, JSON output
  local role=$1; shift
  local bin_var=BIN_${role^^} rpc=$NODE_RPC
  [[ $role == auth ]] && rpc=$AUTH_RPC
  local t0 rc ms
  t0=$(date +%s%N)
  nsx "${NS[$role]}" timeout 10 "${!bin_var}/easytier-cli" -p "$rpc" -o json "$@"
  rc=$?
  # Slow CLI calls delay the link-time polling; record them so a late "first direct"
  # can be told apart from a slow poll.
  ms=$(( ($(date +%s%N) - t0) / 1000000 ))
  if (( ms > 2000 )) && [[ -n ${RESULTS:-} && -d ${RESULTS:-} ]]; then
    printf '%s %s %s rc=%s %sms\n' "$(date +%T)" "$role" "$*" "$rc" "$ms" >>"$RESULTS/cli-slow.txt"
  fi
  return "$rc"
}

start_authority() {
  local dir=$BIN_AUTH cfg=$LAB_SECRETS/authority.toml logdir=$RESULTS/logs/auth
  mkdir -p "$logdir" "$LAB_RUN/auth"
  NETWORK_NAME=giga-lab-$(new_uuid | cut -c1-8)
  NETWORK_SECRET=$(new_secret)
  remember_secret "$NETWORK_SECRET"
  AUTH_INSTANCE_ID=$(new_uuid)
  # Mirrors Portal deploy/canary-v2/easytier/authority.toml (values are lab values).
  # Production listens on TCP only; AUTH_UDP=1 adds the UDP listener of plan section 9.
  local auth_listeners="\"tcp://0.0.0.0:$AUTH_PORT\""
  if [[ ${AUTH_UDP:-0} == 1 ]]; then auth_listeners+=", \"udp://0.0.0.0:$AUTH_PORT\""; fi
  umask 077
  cat >"$cfg" <<EOF
hostname = "${HOSTNAME_OF[auth]}"
instance_name = "${HOSTNAME_OF[auth]}"
instance_id = "$AUTH_INSTANCE_ID"
ipv4 = "${OVERLAY[auth]}/$OVERLAY_MASK"
dhcp = false
listeners = [$auth_listeners]
credential_file = "$LAB_RUN/auth/credentials.json"

[network_identity]
network_name = "$NETWORK_NAME"
network_secret = "$NETWORK_SECRET"

[flags]
no_tun = true
disable_upnp = true
relay_all_peer_rpc = false
latency_first = true
encryption_algorithm = "aes-gcm"

[secure_mode]
enabled = true

[[acl.acl_v1.chains]]
name = "giga_v2_canary_bootstrap_inbound_deny"
chain_type = 1
enabled = true
default_action = 2

[console_logger]
level = "warn"

[file_logger]
level = "info"
dir = "$logdir"
EOF
  umask 022
  # The core takes its log settings from the command line, not from [file_logger].
  nsx "${NS[auth]}" setsid "$dir/easytier-core" --config-file "$cfg" --rpc-portal "$AUTH_RPC" \
    --file-log-level info --file-log-dir "$logdir" --console-log-level warn \
    >"$RESULTS/logs/auth.out" 2>&1 </dev/null &
  echo "auth $!" >>"$LAB_RUN/pids"
  local i
  for i in $(seq 1 60); do
    if cli auth node info >/dev/null 2>&1; then log "authority up ($(core_version "$dir"))"; return 0; fi
    sleep 0.5
  done
  die "authority RPC did not come up (see $RESULTS/logs/auth.out)"
}

issue_credential() { # issue_credential <role> <groups>
  local role=$1 groups=$2 id out note=
  local -a extra=()
  id=giga-v2-$(new_uuid)   # AuthorityCredentialId::for_portal_credential
  out=$LAB_SECRETS/cred-$role.json
  # CRED_ALLOW_RELAY="<roles>" (M1b only): LAB-ONLY DEVIATION. Production never passes
  # --allow-relay (credential_authority.rs pins its absence); with it, 2.6.3 accepts that
  # credential node's link reports and may route through it.
  if [[ " ${CRED_ALLOW_RELAY:-} " == *" $role "* ]]; then
    extra=(--allow-relay); note=" allow_relay=true (LAB-ONLY DEVIATION, production never issues it)"
  fi
  # Same CLI call as proxy-server/src/postgres/credential_authority.rs (issue()).
  ( umask 077
    cli auth --instance-id "$AUTH_INSTANCE_ID" credential generate --ttl 86400 \
      --credential-id "$id" --groups "$groups" --reusable false "${extra[@]}" >"$out" 2>"$out.err" ) \
    || die "credential generate for $role failed: $(head -c 300 "$out.err")"
  # proxy-server parses this output with deny_unknown_fields: exactly these two keys.
  local keys
  keys=$(jq -r 'if type=="object" then (keys|join(",")) else "not-an-object:"+type end' "$out" 2>/dev/null || true)
  printf '%s generate keys=%s\n' "$role" "$keys" >>"$RESULTS/cli-json.txt"
  local secret
  secret=$(jq -r 'if type=="array" then .[0].result.credential_secret else .credential_secret end' "$out")
  [[ ${#secret} -eq 44 ]] || die "credential for $role has an unexpected shape"
  remember_secret "$secret"
  printf '%s' "$secret" >"$LAB_SECRETS/cred-$role"
  printf '%s %s %s%s\n' "$role" "$id" "$groups" "$note" >>"$RESULTS/credentials.txt"   # ids and groups only
  log "issued credential for $role: groups=$groups$note"
}

check_revoke_json() { # issue a spare credential and revoke it, as proxy-server's revoke() does
  local id out
  id=giga-v2-$(new_uuid)
  out=$LAB_SECRETS/cred-spare.json
  ( umask 077
    cli auth --instance-id "$AUTH_INSTANCE_ID" credential generate --ttl 600 --credential-id "$id" \
      --groups easytier:direct-tcp,giga:v2:stream-client --reusable false >"$out" 2>/dev/null ) || true
  jq -r '.credential_secret // empty' "$out" 2>/dev/null >>"$LAB_SECRETS/all" || true
  local r keys
  r=$(cli auth --instance-id "$AUTH_INSTANCE_ID" credential revoke "$id" 2>&1 || true)
  keys=$(jq -r 'if type=="object" then (keys|join(",")) + " success=" + (.success|tostring) else "not-an-object" end' <<<"$r" 2>/dev/null || true)
  printf 'spare revoke keys=%s\n' "${keys:-unparsable: $(head -c 120 <<<"$r")}" >>"$RESULTS/cli-json.txt"
}

append_flag() { # append_flag <bin-dir> <array-name> <flag> [value...]; skips unknown flags
  local dir=$1 arr=$2 flag=$3; shift 3
  if has_flag "$dir" "$flag"; then
    eval "$arr+=(\"\$flag\" \"\$@\")"
  else
    printf '%s\n' "$flag" >>"$RESULTS/dropped-flags.$CURRENT_ROLE"
  fi
}

start_node() { # start_node <role>
  local role=$1
  local bin_var=BIN_${role^^}
  local dir=${!bin_var} logdir=$RESULTS/logs/$role
  CURRENT_ROLE=$role
  mkdir -p "$logdir"
  # Peer URLs: production allows tcp:// only. PEERS_<ROLE>=udp|both is a lab option
  # (needs AUTH_UDP=1), e.g. to let a credential without easytier:direct-tcp reach the
  # relay, which a 2.6.3 authority refuses over TCP.
  local peers_var=PEERS_${role^^} peers
  case ${!peers_var:-tcp} in
    tcp) peers="tcp://$AUTH_WAN:$AUTH_PORT" ;;
    udp) peers="udp://$AUTH_WAN:$AUTH_PORT" ;;
    both) peers="tcp://$AUTH_WAN:$AUTH_PORT,udp://$AUTH_WAN:$AUTH_PORT" ;;
    gw) # M5: a client that joins through the gateway's forwarded listener (GW_PORTFWD=1)
      [[ $role != gw ]] || die "PEERS_GW cannot be gw"
      peers="tcp://${NAT_WAN[gw]}:$GW_PORT" ;;
    *) die "PEERS_${role^^} must be tcp, udp, both or gw" ;;
  esac
  local -a args=(--disable-env-parsing --network-name "$NETWORK_NAME"
    --peers "$peers" --encryption-algorithm aes-gcm)
  append_flag "$dir" args --secure-mode true
  append_flag "$dir" args --relay-all-peer-rpc false
  # NO_TUN_<ROLE>=1 (MTU matrix, F1 cells): the node runs without a TUN device, as a no-TUN
  # client does; TCP to its virtual IP then goes to 127.0.0.1 (wrapped_tcp_proxy.rs).
  local notun_var=NO_TUN_${role^^} notun=false
  [[ ${!notun_var:-0} == 1 ]] && notun=true
  args+=(--hostname "${HOSTNAME_OF[$role]}" --rpc-portal "$NODE_RPC"
    --ipv4 "${OVERLAY[$role]}/$OVERLAY_MASK" --dhcp false --no-tun "$notun")
  append_flag "$dir" args --bind-device true
  append_flag "$dir" args --default-protocol udp
  append_flag "$dir" args --disable-p2p false
  append_flag "$dir" args --disable-udp-hole-punching false
  append_flag "$dir" args --disable-tcp-hole-punching false
  append_flag "$dir" args --need-p2p true
  # LATENCY_FIRST_<ROLE>=false is a lab variant (production nodes run latency-first routing).
  local lf_var=LATENCY_FIRST_${role^^}
  append_flag "$dir" args --latency-first "${!lf_var:-true}"
  append_flag "$dir" args --file-log-level info
  append_flag "$dir" args --file-log-dir "$logdir"
  append_flag "$dir" args --console-log-level warn
  if [[ $role == gw ]]; then
    # gateway-server-windows/src/v2_core.rs LaunchSpec::build
    # GW_FAKETCP_PORT=<port> (OFF-switch scenario): the gateway also listens on faketcp://, so
    # its peers see that listener advertised (forwarded on its NAT with GW_PORTFWD=1).
    args+=(--instance-name "${HOSTNAME_OF[$role]}" --dev-name giga-gw
      --listeners "tcp://0.0.0.0:$GW_PORT,udp://0.0.0.0:$GW_PORT${GW_FAKETCP_PORT:+,faketcp://0.0.0.0:$GW_FAKETCP_PORT}")
  else
    # proxy-client-windows/src-tauri/src/lib.rs (schema 3 profile, smart transport on)
    args+=(--dev-name GigaEnergy --listeners tcp://0.0.0.0:0 udp://0.0.0.0:0)
    # SMOLTCP_<ROLE>=false is a lab variant (the client always sends true).
    local smol_var=SMOLTCP_${role^^}
    append_flag "$dir" args --use-smoltcp "${!smol_var:-true}"
    append_flag "$dir" args --disable-upnp false
    append_flag "$dir" args --p2p-only false
    # PORTFWD_<ROLE>=<local port>:<gateway overlay port>: the schema-3 profile's one TCP port
    # forward (canary_http.rs build_scoped_profile: 127.0.0.1:<local> -> gateway overlay:<listener>).
    local pf_var=PORTFWD_${role^^}
    if [[ -n ${!pf_var:-} ]]; then
      [[ ${!pf_var} =~ ^[0-9]+:[0-9]+$ ]] || die "$pf_var must be <local port>:<gateway port>"
      append_flag "$dir" args --port-forward "tcp://127.0.0.1:${!pf_var%%:*}/${OVERLAY[gw]}:${!pf_var##*:}"
    fi
  fi
  # MTU_<ROLE> and FAKETCP_<ROLE> override MTU and FAKETCP for one node (e.g. an old
  # client that never gets the new settings: MTU_A=default FAKETCP_A=off).
  local mtu_var=MTU_${role^^} ftcp_var=FAKETCP_${role^^}
  local mtu=${!mtu_var:-${MTU:-}} ftcp=${!ftcp_var:-${FAKETCP:-auto}}
  [[ $ftcp =~ ^(on|auto|off)$ ]] || die "$ftcp_var/FAKETCP must be auto, on or off (got '$ftcp')"
  if [[ ${LAUNCH:-lab} == portal ]]; then
    # LAUNCH=portal: the shipped MTU and FakeTCP flags. Client: faketcp.rs
    # add_faketcp_arguments (agent/ft4c-on-cau2 55f121d): with FakeTCP on, any --mtu is
    # dropped and "--enable-faketcp-hole-punching --mtu 1260", the four tunables off and
    # two copies are appended; with it off the client passes no --mtu (only MTU_<ROLE>
    # sets one here). Gateway: v2_core.rs LaunchSpec::build (agent/ft4g-copies-one
    # 3c9598a): "--mtu <config>" and, with FakeTCP on, "--enable-faketcp-hole-punching
    # true", the four tunables off and one copy. CLIENT_MTU=<n> is a lab variant for the MTU
    # matrix: the clients' --mtu set to n (a client matched to the gateway) instead of 1260/none.
    # COPIES_A / COPIES_GW (bulk bench): lab override of the shipped copies (client 2, gateway 1).
    local copies=${COPIES_A:-2}
    if [[ $role == gw ]]; then
      copies=${COPIES_GW:-1}
      if [[ -n $mtu && $mtu != default ]]; then append_flag "$dir" args --mtu "$mtu"; fi
    fi
    if [[ $ftcp != off ]] && has_flag "$dir" --enable-faketcp-hole-punching; then
      if [[ $role == gw ]]; then args+=(--enable-faketcp-hole-punching true)
      else args+=(--enable-faketcp-hole-punching --mtu "${CLIENT_MTU:-1260}"); fi
      append_flag "$dir" args --faketcp-fec false
      append_flag "$dir" args --faketcp-pacer false
      append_flag "$dir" args --faketcp-spray false
      append_flag "$dir" args --faketcp-sweep false
      append_flag "$dir" args --faketcp-tx-copies "$copies"
      echo "$role" >>"$RESULTS/faketcp-enabled"
    else
      [[ $ftcp != on ]] || printf '%s\n' --enable-faketcp-hole-punching >>"$RESULTS/dropped-flags.$role"
      local cmtu=${!mtu_var:-${CLIENT_MTU:-}}
      if [[ $role != gw && -n $cmtu && $cmtu != default ]]; then append_flag "$dir" args --mtu "$cmtu"; fi
    fi
  else
    if [[ -n $mtu && $mtu != default ]]; then append_flag "$dir" args --mtu "$mtu"; fi
    case $ftcp in
      on|auto)
        if has_flag "$dir" --enable-faketcp-hole-punching; then
          args+=(--enable-faketcp-hole-punching true)
          echo "$role" >>"$RESULTS/faketcp-enabled"
        elif [[ $ftcp == on ]]; then
          printf '%s\n' --enable-faketcp-hole-punching >>"$RESULTS/dropped-flags.$role"
        fi ;;
    esac
  fi
  local extra_var=EXTRA_ARGS_${role^^}
  if [[ -n ${!extra_var:-} ]]; then read -r -a extra <<<"${!extra_var}"; args+=("${extra[@]}"); fi
  printf '%q ' "$dir/easytier-core" "${args[@]}" >"$RESULTS/cmdline.$role"; echo >>"$RESULTS/cmdline.$role"
  # The exact flags of every node in scenario.txt too (the credential is never on argv).
  printf 'flags %s: %s' "$role" "$(cat "$RESULTS/cmdline.$role")" >>"$RESULTS/scenario.txt"; echo >>"$RESULTS/scenario.txt"
  local env_var=ENV_${role^^}
  local -a node_env=()
  if [[ -n ${!env_var:-} ]]; then read -r -a node_env <<<"${!env_var}"; fi
  # The credential reaches the core through ET_CREDENTIAL, as on Windows (never argv).
  ip netns exec "${NS[$role]}" env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/root \
    ET_CREDENTIAL="$(cat "$LAB_SECRETS/cred-$role")" "${node_env[@]}" \
    setsid "$dir/easytier-core" "${args[@]}" >"$RESULTS/logs/$role.out" 2>&1 </dev/null &
  echo "$role $!" >>"$LAB_RUN/pids"
  date +%s.%N >"$LAB_RUN/start.$role"
  log "started $role ($(core_version "$dir")) behind ${NAT_TYPE_OF[$role]} NAT"
}

node_pid() { awk -v r="$1" '$1==r{print $2}' "$LAB_RUN/pids" | tail -1; }
node_alive() { local p; p=$(node_pid "$1"); [[ -n $p ]] && kill -0 "$p" 2>/dev/null; }
