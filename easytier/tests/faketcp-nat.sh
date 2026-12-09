#!/bin/sh
# Run the ignored native socket test across two isolated Linux NAT routers.
set -eu
TEST_BINARY=${1:?pass the native Rust unit-test binary}
RESULT_DIR=${2:?pass an empty result directory}
TEST_FILTER=${3:-socket::fake_tcp::punch::e2e::faketcp_namespace_endpoint}
CASE=${4:-loss}
case "$CASE" in
    loss) DROP=1; COUNT=32768; TRANSPORT=faketcp;;
    smoke) DROP=0; COUNT=256; TRANSPORT=faketcp;;
    tcp) DROP=0; COUNT=256; TRANSPORT=tcp;;
    *) printf '%s\n' 'Unknown test case' >&2; exit 2;;
esac
case "$TEST_BINARY" in /*) ;; *) printf '%s\n' 'The test binary must be an absolute path.' >&2; exit 2;; esac
[ -x "$TEST_BINARY" ]
[ ! -e "$RESULT_DIR" ] || { printf '%s\n' 'Result directory already exists.' >&2; exit 2; }
mkdir -p "$RESULT_DIR"
PREFIX="eft-$$"
CLIENT="$PREFIX-c"
LEFT="$PREFIX-l"
RIGHT="$PREFIX-r"
SERVER="$PREFIX-s"
CLIENT_PID=
SERVER_PID=
cleanup() {
    for task_pid in "$CLIENT_PID" "$SERVER_PID"; do
        if [ -n "$task_pid" ]; then kill "$task_pid" 2>/dev/null || true; fi
    done
    for space in "$CLIENT" "$LEFT" "$RIGHT" "$SERVER"; do
        for task_pid in $(ip netns pids "$space" 2>/dev/null); do
            kill "$task_pid" 2>/dev/null || true
        done
        ip netns delete "$space" 2>/dev/null || true
    done
}
trap cleanup EXIT HUP INT TERM
for space in "$CLIENT" "$LEFT" "$RIGHT" "$SERVER"; do
    ip netns add "$space"
    ip -n "$space" link set lo up
done
ip link add "${PREFIX}a" type veth peer name "${PREFIX}b"
ip link set "${PREFIX}a" netns "$CLIENT"
ip link set "${PREFIX}b" netns "$LEFT"
ip -n "$CLIENT" link set "${PREFIX}a" name eth0
ip -n "$LEFT" link set "${PREFIX}b" name lan
ip link add "${PREFIX}c" type veth peer name "${PREFIX}d"
ip link set "${PREFIX}c" netns "$LEFT"
ip link set "${PREFIX}d" netns "$RIGHT"
ip -n "$LEFT" link set "${PREFIX}c" name wan
ip -n "$RIGHT" link set "${PREFIX}d" name wan
ip link add "${PREFIX}e" type veth peer name "${PREFIX}f"
ip link set "${PREFIX}e" netns "$RIGHT"
ip link set "${PREFIX}f" netns "$SERVER"
ip -n "$RIGHT" link set "${PREFIX}e" name lan
ip -n "$SERVER" link set "${PREFIX}f" name eth0
ip -n "$CLIENT" addr add 10.233.1.2/24 dev eth0
ip -n "$LEFT" addr add 10.233.1.1/24 dev lan
ip -n "$LEFT" addr add 198.18.233.1/30 dev wan
ip -n "$RIGHT" addr add 198.18.233.2/30 dev wan
ip -n "$RIGHT" addr add 10.233.2.1/24 dev lan
ip -n "$SERVER" addr add 10.233.2.2/24 dev eth0
for space in "$CLIENT" "$SERVER"; do ip -n "$space" link set eth0 up; done
for space in "$LEFT" "$RIGHT"; do
    ip -n "$space" link set lan up
    ip -n "$space" link set wan up
    ip netns exec "$space" sysctl -q -w net.ipv4.ip_forward=1
    ip netns exec "$space" sysctl -q -w net.netfilter.nf_conntrack_tcp_be_liberal=0
    ip netns exec "$space" iptables -P FORWARD DROP
    ip netns exec "$space" iptables -A FORWARD -m conntrack --ctstate INVALID -j DROP
    ip netns exec "$space" iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip netns exec "$space" iptables -t nat -A POSTROUTING -o wan -j MASQUERADE
done
ip -n "$CLIENT" route add default via 10.233.1.1
ip -n "$SERVER" route add default via 10.233.2.1
ip netns exec "$LEFT" iptables -A FORWARD -i lan -o wan -p tcp --dport 43002 -m conntrack --ctstate NEW -j ACCEPT
ip netns exec "$RIGHT" iptables -t nat -A PREROUTING -i wan -p tcp --dport 43002 -j DNAT --to-destination 10.233.2.2:43002
ip netns exec "$RIGHT" iptables -A FORWARD -i wan -o lan -p tcp --dport 43002 -m conntrack --ctstate NEW -j ACCEPT
if [ "$DROP" -eq 1 ]; then
    ip netns exec "$LEFT" iptables -t mangle -A FORWARD -p tcp --dport 43002 -m string --algo bm --string ETFT_DROP_ONCE -j DROP
fi
# Every interface and firewall operation above is confined to these namespaces.
ip netns exec "$SERVER" env ET_FAKETCP_TEST_ROLE=listen ET_FAKETCP_TEST_BIND=0.0.0.0:43002 ET_FAKETCP_TEST_COUNT="$COUNT" ET_FAKETCP_TEST_DROPPED="$DROP" ET_FAKETCP_TEST_TRANSPORT="$TRANSPORT" \
    timeout 75s "$TEST_BINARY" --ignored --exact "$TEST_FILTER" --nocapture > "$RESULT_DIR/server.log" 2>&1 &
SERVER_PID=$!
# Readiness comes from the test only after capture and listen are ready.
ready=0
for attempt in $(seq 1 100); do
    if grep -q FAKETCP_TEST_READY "$RESULT_DIR/server.log"; then ready=1; break; fi
    if ! kill -0 "$SERVER_PID" 2>/dev/null; then break; fi
    sleep 0.1
done
if [ "$ready" -ne 1 ]; then
    printf '%s\n' 'Passive endpoint did not become ready.' >&2
    exit 1
fi
ip netns exec "$CLIENT" env ET_FAKETCP_TEST_ROLE=connect ET_FAKETCP_TEST_BIND=0.0.0.0:43001 ET_FAKETCP_TEST_REMOTE=198.18.233.2:43002 ET_FAKETCP_TEST_COUNT="$COUNT" ET_FAKETCP_TEST_INTERVAL_US=1000 ET_FAKETCP_TEST_TRANSPORT="$TRANSPORT" \
    timeout 60s "$TEST_BINARY" --ignored --exact "$TEST_FILTER" --nocapture > "$RESULT_DIR/client.log" 2>&1 &
CLIENT_PID=$!
client_status=0
wait "$CLIENT_PID" || client_status=$?
CLIENT_PID=
server_status=0
wait "$SERVER_PID" || server_status=$?
SERVER_PID=
for space in "$LEFT" "$RIGHT"; do
    ip netns exec "$space" iptables-save -c > "$RESULT_DIR/$space.iptables"
    ip netns exec "$space" sh -c 'if [ -r /proc/net/nf_conntrack ]; then grep tcp /proc/net/nf_conntrack; fi' > "$RESULT_DIR/$space.conntrack"
done
printf 'client_exit=%s\nserver_exit=%s\n' "$client_status" "$server_status" > "$RESULT_DIR/status.txt"
[ "$client_status" -eq 0 ] && [ "$server_status" -eq 0 ]
