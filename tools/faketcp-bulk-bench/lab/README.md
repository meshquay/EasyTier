# FakeTCP / EasyTier interop lab

A Linux network-namespace lab that runs real `easytier-core` binaries with Giga's
production settings behind NAT routers. It is the test bed for the FakeTCP plan
(`.local/owner-guide/FAKETCP-PORT-PLAN.md`, tests T2, T3, T7 and the Linux half of
T8): it proves a new EasyTier core (upstream 2.7.1 + Giga security + StreamTier
FakeTCP) against today's 2.6.3 nodes before anything reaches production.

Nothing here touches production, the Windows host's network, or the `Ubuntu` WSL
distro. Everything runs as root in the **GigaLab** WSL distro, inside namespaces named
`ftl-*`, and is removed after each run.

The Windows half (WinDivert, Moonlight, T4/T6) is planned in `WINDOWS-LAB.md`.

## Topology

```
  ftl-auth  11.1.0.10   authority/relay (public, no NAT), tcp://11.1.0.10:11011
  ftl-stun  11.1.0.20-23 two STUN servers (UDP+TCP, RFC 5780 change-request)
      │
  br0 in ftl-inet (11.1.0.0/24, "the internet")
      │
  ftl-natgw 11.1.0.101 ── 192.168.10.0/24 ── ftl-gw  gateway   overlay 10.88.0.2  (listens 11021 tcp+udp)
  ftl-nata  11.1.0.102 ── 192.168.20.0/24 ── ftl-a   client a  overlay 10.88.0.11
  ftl-natb  11.1.0.103 ── 192.168.30.0/24 ── ftl-b   client b  overlay 10.88.0.12
```

- **NAT boxes** behave like a home or office router: strict conntrack (INVALID
  dropped, `tcp_be_liberal=0`), no unsolicited inbound, unsolicited packets to the
  router itself dropped. Per box: `cone` (MASQUERADE: endpoint-independent mapping,
  port kept when free; STUN classifies it as port-restricted cone, TCP "NoPat") or
  `symmetric` (MASQUERADE `--random-fully`: a new random port per destination).
  Unsolicited packets to the router itself are dropped in INPUT, as on a home router.
  Without that, Linux confirms a conntrack entry for an early inbound punch packet and
  then maps the outbound flow from that port to another port, which breaks hole
  punching in a way real routers do not (seen in the first lab runs).
- **STUN**: EasyTier's compiled-in STUN host names (`stun.miwifi.com`,
  `stun.hot-chilli.net`, ...) resolve inside every namespace to the lab STUN servers
  (`/etc/netns/ftl-*/hosts`), so no STUN flag differs from production.
  `lib/stun_server.py` answers binding requests over UDP and TCP and honours
  CHANGE-REQUEST from a separate alternate address, as EasyTier's NAT detection needs.
- **Addresses**: the "internet" uses 11.1.0.0/24 on purpose. Hardening (plan H1)
  refuses FakeTCP/TCP punch targets that are not global unicast IPv4 (private, CGNAT,
  link-local, loopback, benchmark, documentation and reserved ranges, the overlay
  range). 11.0.0.0/8 is ordinary allocated unicast space, in no special-purpose range,
  so the NAT boxes' public addresses (11.1.0.101-103, which STUN reports and the punch
  code sends as mapped addresses) pass H1 with the exact release build. The sites'
  LANs (192.168.x) are only local addresses and never mapped ones. The 11.1.0.0/24
  segment exists only inside `<prefix>-inet`: `leakcheck.sh` proves it (section
  "Containment").

## Nodes and settings

| Node | Settings (from) |
|---|---|
| authority | Portal `deploy/canary-v2/easytier/authority.toml`: TCP listener 11011, `no_tun`, `latency_first`, aes-gcm, secure mode, `relay_all_peer_rpc=false`, inbound-deny bootstrap ACL, `credential_file`; RPC 127.0.0.1:15989. Log level and directory are passed on the command line (with only `[file_logger]` in the TOML, the 2.6.3 core wrote no file log in the lab) |
| gateway | `gateway-server-windows/src/v2_core.rs` `LaunchSpec::build`: credential via `ET_CREDENTIAL`, secure mode, aes-gcm, listeners `tcp://0.0.0.0:11021,udp://0.0.0.0:11021`, `--bind-device true`, `--default-protocol udp`, UDP+TCP hole punching on, `--need-p2p true`, `--latency-first true`. The bootstrap inbound-deny ACL is **not** applied (Portal would replace it with real ACLs; the lab tests transport) |
| clients | `proxy-client-windows/src-tauri/src/lib.rs` (schema 3, smart transport on): same, plus `--listeners tcp://0.0.0.0:0 udp://0.0.0.0:0`, `--use-smoltcp true`, `--p2p-only false`, `--disable-upnp false`, TUN `GigaEnergy` |
| all | `--mtu` when `MTU` (or `MTU_<ROLE>`) is set; `--enable-faketcp-hole-punching true` when the binary has the flag and `FAKETCP` (or `FAKETCP_<ROLE>`) is `auto`/`on` |

Flags a binary does not know are left out and listed as `INFO flags-<node>` in the
results, so one scenario file runs 2.6.3, 2.7.1, StreamTier and the final core.

**Credentials** are issued exactly like `proxy-server/src/postgres/credential_authority.rs`:
`easytier-cli ... credential generate --ttl --credential-id giga-v2-<uuid> --groups
easytier:direct-tcp,<group> --reusable false` on the authority. The gateway gets
`easytier:direct-tcp,giga:v2:<net>:node:<node>`, clients
`easytier:direct-tcp,giga:v2:stream-client`. With `ENTITLED_B=0` client b gets
`giga:v2:stream-client` only (test T3).

**Secrets** (network secret, credential secrets) are generated per run, kept only in
`/run/ftlab/secrets` (tmpfs, mode 700) and the processes' environment, never printed,
and deleted by `cleanup.sh`. The `secret-scan` check fails (and deletes the file) if a
secret appears anywhere in the result directory.

## Binaries

`/root/ft5/bin/<name>/{easytier-core,easytier-cli,VERSION}` in GigaLab. A scenario
names them (`BIN_AUTH`, `BIN_GW`, `BIN_A`, `BIN_B`); a value with a `/` is a path.

| Name | What | Build |
|---|---|---|
| `giga-263` | Giga's production core, vendor pin `1fd1befc` (2.6.3 + 12 Giga commits) | `build-binaries.sh giga-263` (Portal's feature list, no kcp/quic) |
| `giga-271` | WP1 base `5a29ef00` (upstream v2.7.1 + one Giga commit) | `build-binaries.sh giga-271` (upstream default features + aes-gcm) |
| `streamtier` | StreamTier (WP0's build) | `build-binaries.sh import streamtier <dir>` |
| `final` (or `--name`) | the final WP3 core (2.7.1 + Giga + FakeTCP) | `final-core.sh <dir>` imports it; or `build-binaries.sh gateway <name> <rev>` (the gateway's release feature list, no kcp/quic; see `FINAL-RUN.md`) |

`build-binaries.sh` clones the fork's git directory from the Windows side as a bare
repository (read only), builds with `flock /tmp/ft-gigalab-cargo.lock cargo ... -j 4`
so only one cargo runs in GigaLab at a time, and `build-binaries.sh clean` deletes
the large target directories afterwards. While the FakeTCP workers share the PC, a build
(not an import) starts only through the GigaLab build lane (one GigaLab build at a time,
only with at least 10 GB of commit free; separate from the Windows build slot), from Git
Bash on Windows:

```bash
bash <scratchpad>/tools/ft-slot-lab.sh ft5 -- \
  wsl -d GigaLab -u root -- bash -lc 'bash <lab>/build-binaries.sh commit final <rev>'
```

## Running

From Windows (PowerShell), with `$L = '/mnt/c/Users/Alvin/giga-portal-remote/.local/wt/ft5-super/labs/faketcp'`
(or wherever this folder is checked out):

```powershell
wsl -d GigaLab -u root -- bash $L/lab.sh list                 # scenarios and binaries
wsl -d GigaLab -u root -- bash $L/lab.sh run t7-cone          # one scenario: up, checks, down
wsl -d GigaLab -u root -- bash $L/matrix.sh t7-cone t7-sym    # several, one summary
wsl -d GigaLab -u root -- bash $L/matrix.sh --repeat 3 t7-sym WAIT_DIRECT=180   # repeats, overrides for every run
wsl -d GigaLab -u root -- bash $L/cleanup.sh                  # always safe
```

**Instances.** Several workers share GigaLab. `LAB_PREFIX` names a lab instance (default
`ftl`: namespaces `ftl-*`, state `/run/ftlab`; any other prefix: `<prefix>-*`,
`/run/ftlab-<prefix>`), and `cleanup.sh` removes only its own instance, so two labs can
run side by side. `lab.sh up/run`, `matrix.sh` (through `lab.sh`) and `final-core.sh`
hold `/run/lock/ftlab-<prefix>.lock`, so a second run of the same instance stops at once
instead of tearing the first one down. `LAB_WORK` (default `/root/ft5`) is the worker's
own directory for binaries (`bin/`), results (`lab-results/`) and build trees. Example:
`LAB_PREFIX=ftf LAB_WORK=/root/ftl bash $L/final-core.sh ...` (pass these from a `bash -lc`
command line; `wsl.exe` does not forward Windows environment variables).

**Containment.** `leakcheck.sh root|clean|lab` (read only) prints GigaLab's root-namespace
addresses, routes, policy rules and NAT rules and checks that none of them mentions
11.0.0.0/8, that no root interface is a lab port or a veth whose peer is in a lab
namespace, and (`clean`) that nothing of the instance is left; `lab` (while a lab is up)
also checks that every interface in the lab namespaces is a veth, bridge or TUN whose
peer stays in the lab, and that `<prefix>-inet` has no default route. Every lab run
records `leakcheck.sh lab` as the `containment` check; `final-core.sh` also saves the root
namespace before the set and after its cleanup (`leakcheck-root-before.txt`,
`leakcheck-root-after.txt`) and reports both in SUMMARY.md.

Any scenario variable can be overridden: `lab.sh run t7-cone MTU=1260 WAIT_DIRECT=150`.
`wsl.exe` re-splits arguments, so a value with spaces (`IPERF_CLIENTS="a b"`, `IMPAIR_A=...`)
belongs in a scenario file, not on the `wsl` command line.
Keep a lab up for manual work with `LAB_KEEP=1 lab.sh run ...` or `lab.sh up ...`, then
`lab.sh cli a peer list`, `lab.sh exec a ping 10.88.0.2`, `lab.sh check`, `lab.sh down`.

| Scenario | Command | What it shows |
|---|---|---|
| `baseline-263-cone` | `lab.sh run baseline-263-cone` | production today, cone NATs |
| `baseline-263-sym` | `lab.sh run baseline-263-sym` | production today, clients symmetric |
| `t7-cone` | `lab.sh run t7-cone` | T7 preview: authority 2.6.3, gateway 2.7.1, clients 2.6.3 + 2.7.1 |
| `t7-sym` | `lab.sh run t7-sym` | same, clients symmetric |
| `t7-auth271` | `lab.sh run t7-auth271` | authority 2.7.1 too (step R7) |
| `t7-portfwd` / `baseline-263-portfwd` | `lab.sh run t7-portfwd` | gateway port 11021 forwarded (direct connector), clients symmetric |
| `t3-admission-263` | `lab.sh run t3-admission-263` | production shape: a credential without `easytier:direct-tcp` is refused by the TCP-only 2.6.3 authority |
| `t3-entitlement-263` | `lab.sh run t3-entitlement-263` | client b without `easytier:direct-tcp`, relay leg over UDP, all 2.6.3 |
| `t3-entitlement-263-gw` | `lab.sh run t3-entitlement-263-gw` | 2.6.3 gateway enforces alone against a 2.7.1 client without gates |
| `t3-entitlement-271` | `lab.sh run t3-entitlement-271` | the same against the 2.7.1 gateway (fails until WP1 ports the gates) |
| `t2-streamtier-cone` / `-sym` / `-symsym` | `lab.sh run t2-streamtier-cone` | FakeTCP punching, cone/cone, cone/symmetric, symmetric/symmetric |
| `udp-throttle-263` | `lab.sh run udp-throttle-263` | Chinese-ISP-like UDP upload throttling on client a |
| `mtu-1260` | `lab.sh run mtu-1260` | `--mtu 1260` on gateway and clients |
| `final-*` | `final-core.sh <dir>` | the final-core must-pass set (next section) |

### Final core: one command

`final-core.sh` imports a Linux build of the final core and runs the must-pass set
against the 2.6.3 lab binary (`giga-263` must exist; nothing is built):

```powershell
wsl -d GigaLab -u root -- bash $L/final-core.sh /mnt/c/<path>/target/release           # import as "final", run all
wsl -d GigaLab -u root -- bash $L/final-core.sh /mnt/c/<path>/release --name wp3-abc1234 --repeat 2
wsl -d GigaLab -u root -- bash $L/final-core.sh --no-import --name final --only 'ent|mtu'
```

It prints a preflight (version, SHA-256 prefix, missing shared libraries, which
production flags the binary lacks), runs each scenario, and writes
`/root/ft5/lab-results/final-<time>-<name>/SUMMARY.md`: one row per run with the time
to the first direct link and its tunnel type per client, and the failed checks. The
exit code is 0 only when every must-pass scenario passed. One repeat took 21 minutes
in the dry run with the 2.7.1 base as "new"; with the final core expect 30-45 minutes,
because the FakeTCP and entitlement scenarios use their whole 150-210 s windows
(budget: 2 hours, so `--repeat 2` fits).

| Scenario | Tier | Nodes (auth / gw / a / b) | What must hold |
|---|---|---|---|
| `final-t7-cone` | must | 263 / new / 263 / new, cone, authority UDP listener on, new nodes peer tcp+udp | T7: routes, direct links for the old and the new client, pings, DF MTU |
| `final-t7-sym` | must | same, clients symmetric | same |
| `final-faketcp-udpblock` | must | 263 / new / new / new, UDP blocked on both client uplinks (STUN only), FakeTCP on, MTU 1260 | a `faketcp*` direct link forms for both clients; DF MTU over it |
| `final-faketcp-off` | must | 263 / new / new / new, `FAKETCP_A=off FAKETCP_B=off` (gateway on), b symmetric | direct links over UDP/TCP; no `faketcp*` link ever |
| `final-faketcp-offswitch` | must | 263 / new / new / new, `FAKETCP_A=off`, UDP blocked for a and b, the gateway also listens on `faketcp://` (port 11023, forwarded on its NAT) | the OFF switch (9650befd): a has no FakeTCP connection, log line or AF_PACKET socket and still carries data over another transport; b (FakeTCP on) gets a FakeTCP link; the socket probe sees the gateway's FakeTCP sockets |
| `final-faketcp-fallback` | must | 263 / new / new / new, FakeTCP on, TCP to peers blocked (`tcp_block=peers`) | direct link falls back to UDP (StreamTier waits up to 120 s) |
| `final-ent-tcp` | must | 263 / new / 263 / new, b without `easytier:direct-tcp`, TCP-only authority | b is refused at admission (no route); a works |
| `final-ent-udp` | must | 263 / new / new / new, b unentitled over `udp://` to the authority, FakeTCP on | no `tcp`/`faketcp*` link for b (a UDP link is allowed: plan 5.4) |
| `final-ent-faketcp` | must | as `final-ent-udp`, UDP to peers blocked for b (`udp_block=peers`) | FakeTCP is b's only way to a direct link and is refused: no direct link at all |
| `final-mtu-1260` | must | 263 / new / 263 / new, MTU 1260 on the new nodes, old client default | DF MTU checks with mixed MTUs, direct links |
| `final-t7-portfwd` | info | 263 / new / 263 / new, gateway 11021 forwarded, clients symmetric | direct connector path |
| `final-faketcp-udpblock-sym` | info | as `final-faketcp-udpblock`, clients symmetric | FakeTCP through symmetric NAT (spray/sweep are off in the first release) |
| `final-faketcp-udpblock-liberal` | info | as `final-faketcp-udpblock`, lenient routers (`NAT_LIBERAL=1`) | if only this one passes, FakeTCP trips over the routers' TCP state tracking |
| `final-auth-new` | info | new / new / 263 / new | the new core as authority; `cli-json` shows whether proxy-server can parse its credential output |
| `final-m1-relay-detour` | replaced | 263 / new / 263 / 263, gateway's peer traffic blocked except to the authority, a's authority link 100 ms slower | M1 (ft1e H8). **Replaced by M1b and its negative control (owner 12-09).** Kept, not deleted; `final-core.sh` runs it only when `--only` names it. With production credentials the detour never forms, so `detour-auth-a` always reports "precondition not met" |
| `final-m1b-relay-detour-allowrelay` | must | as M1, plus a LAB-ONLY DEVIATION: a's and b's credentials carry `--allow-relay` | M1b (H8 end to end). See "M1b" below. |
| `final-m1b-control-no-h8` | must | M1b with the gateway on `wp3a-09f5a9c8` (2.7.1 without the H8 fix af71913b), whatever core is under test | M1b's negative control: the detour forms and the relay session to a FAILS ("no working relay session"); the scenario PASSES only then (`control-relay-session-gw-a`) |
| `final-m2-late-pongs` | must | 263 / new / 263 / 263, then a's packets to the gateway delayed 2.5 s for 200 s with a UDP stream | M2 (ft1e B1): the direct link stays up, no ping-loss closes |
| `final-m3-secure` | must | 263 / new / 263 / 263, secure mode, 2.6.3-issued credentials | M3: every node routes to every other, direct links, pings, iperf |
| `final-m4-capability` | must | 263 / new / new / 263, UDP blocked for a, FakeTCP on | M4: a sees the gateway's FakeTCP bit before any direct link; FakeTCP punch logged; FakeTCP link carries traffic |
| `final-m5-udp-mixed`, `-rev` | info (re-tiered 15:58 by 5363cb2 on the all-2.6.3 baseline 20261209-154930-final-m5-udp-old; pending the judge's confirmation in the 12-10 packet) | 263 / new / 263+new, the clients join only through the gateway's forwarded listener, no path to the authority, TCP between them dropped | M5: a direct UDP link between the clients (ordinary hole punching relayed through the gateway), both version orders |
| `final-m5-udp-old` | info | as M5 with two 2.6.3 clients | the M5 time baseline |
| `final-h1-neg-cgnat`, `-private` | must | 263 / new / new / new, the lab internet renumbered to 100.64.1.0/24 or 172.31.1.0/24 | H1 negative: no punch packet toward the peers (capture), a refusal logged, no direct link |

The scenarios name the new binary as `${NEW:-final}`; `final-core.sh` sets `NEW`, and
`lab.sh run final-t7-cone NEW=<name>` runs one by hand.

### Scenario variables

| Variable | Default | Meaning |
|---|---|---|
| `BIN_AUTH`, `BIN_GW`, `BIN_A`, `BIN_B` | `giga-263` | binary per node |
| `NAT_GW`, `NAT_A`, `NAT_B` | `cone` | `cone` or `symmetric` |
| `GW_PORTFWD` | `0` | `1` forwards 11021 tcp+udp on the gateway's NAT (if the office router does) |
| `GW_FAKETCP_PORT` | empty | the gateway also listens on `faketcp://0.0.0.0:<port>` (with `GW_PORTFWD=1` that TCP port is forwarded too) |
| `OFFSWITCH` | empty | the OFF-switch checks for that node (FakeTCP off): `offswitch-advert/-tunnels/-log/-sockets-<node>` and `offswitch-probe-gw` |
| `NO_TUN_<ROLE>`, `MTU_PHASES` | empty | MTU matrix F1 cells: the node runs with `--no-tun true`; the cell phases to run (e.g. `pf`) |
| `NAT_LIBERAL` | `0` | `1`: lenient routers (`nf_conntrack_tcp_be_liberal=1`, INVALID packets not dropped) |
| `ENTITLED_A`, `ENTITLED_B` | `1` | `0` issues the credential without `easytier:direct-tcp` |
| `ENTITLEMENT_RULE` | `tcp` | `tcp`: an unentitled client may have a UDP direct link (the rule 2.6.3 and WP1 enforce); `all`: no direct link of any kind |
| `EXPECT_ROUTE_A/B` | `yes` | `no`: the client is expected to be refused everywhere (route check inverted, its ping/MTU checks skipped) |
| `IMPAIR_GW`, `IMPAIR_A`, `IMPAIR_B` | empty | uplink impairment, e.g. `"delay=30ms loss=1% udp_loss=20% udp_rate=2mbit udp_block=0 dir=up"` (`dir=both` also shapes the download; STUN is exempt from the UDP rules). `udp_block=1` drops all UDP but STUN; `udp_block=peers` keeps UDP to the authority; `tcp_block=peers` drops TCP (and so FakeTCP) except STUN and the authority |
| `FAKETCP`, `FAKETCP_<ROLE>` | `auto` | `auto`/`on`: pass `--enable-faketcp-hole-punching true` where supported; `off`. The per-node value wins |
| `MTU`, `MTU_<ROLE>` | empty | `--mtu` for gateway and clients; per node, `default` leaves the flag out |
| `WAIT_DIRECT`, `SETTLE` | `90`, `15` | how long to wait for direct links; how long to keep watching after them |
| `EXPECT_DIRECT_A/B` | `any` (`no` when not entitled and `ENTITLEMENT_RULE=all`) | `yes`/`no` turns `direct-*` into PASS/FAIL |
| `EXPECT_TUNNEL_A/B` | empty | substring that must appear among the tunnel types (e.g. `faketcp`) |
| `FORBID_TUNNEL_A/B` | empty | substring that must never appear among the tunnel types |
| `IPERF`, `IPERF_CLIENTS`, `IPERF_TIME`, `IPERF_UDP_RATE` | `1`, `a`, `8`, `20M` | throughput test over the overlay |
| `AUTH_UDP` | `0` | `1` adds `udp://0.0.0.0:11011` to the authority (`agent/ftr-udp-relay`; not yet live) |
| `PEERS_GW`, `PEERS_A`, `PEERS_B` | `tcp` | `udp` or `both`: the node's peer URL(s) to the authority (production: `tcp` only) |
| `EXTRA_ARGS_<ROLE>`, `ENV_<ROLE>` | empty | extra core flags or environment for one node |
| `IMPAIR_*` keys `slow=`, `drop_to=` | empty | `slow=<auth\|gw\|a\|b>@<delay>`: extra delay only between this site and that node's public address; `drop_to=auth,b/tcp`: drop this site's packets to those public addresses (optionally one protocol) |
| `IMPAIR_LATE_GW/A/B` | empty | an impairment added once the links are up (removed after `HOLD`) |
| `HOLD`, `HOLD_CLIENT`, `HOLD_RATE` | empty, `a`, `2M` | M2: keep a UDP stream on the client's link for `HOLD` seconds and poll that the direct link stays |
| `DETOUR`, `DETOUR_WAIT` | empty, `120` | M1: `a:b` starts the clients first and the gateway only once the authority's latency-first next hop to a is b |
| `CRED_ALLOW_RELAY` | empty | M1b: the roles (e.g. `a b`) whose credentials are issued with `--allow-relay`, a LAB-ONLY DEVIATION recorded in `scenario.txt` and `credentials.txt` |
| `EXPECT_FAIL`, `EXPECT_FAIL_MATCH`, `MAY_FAIL` | empty | negative controls: checks that must FAIL (with a detail matching the ERE, if set) and checks that may fail as a consequence. Both are relabelled `XFAIL`; `control-<check>` gives the verdict. Recorded as "NEGATIVE CONTROL" in `scenario.txt` |
| `H8_CONTROL_BIN` | `wp3a-09f5a9c8` | the gateway binary of `final-m1b-control-no-h8`; must be a 2.7.1 core without af71913b |
| `CHECK_CONVERGED` | `0` | M3: every node must have a route to every other |
| `CAP_WATCH`, `CAP_WAIT` | empty, `120` | M4: poll that client's view of the gateway from its start (`cap-watch.txt`): direct link yes/no and every FakeTCP-named field of the gateway's route (CLI `peer -v`, else the route dump) |
| `PAIR`, `EXPECT_PAIR_TUNNEL` | empty | M5: `a:b` also watches the client-to-client link (time from the later client start) |
| `PEERS_<C>=gw` | | M5: the client's only peer URL is the gateway's forwarded listener (needs `GW_PORTFWD=1`) |
| `WAN_NET` | `11.1.0` | the lab internet's /24 (first three octets); the H1 negative scenarios use `100.64.1` and `172.31.1` |
| `SNIFF` | `0` | `1`: capture every node's LAN interface from before the cores start (`pcap/`) |

## Checks

Each check prints one line, `PASS`, `FAIL`, `INFO` or `SKIP`, to the console and to
`<results>/checks.txt` (results under `/root/ft5/lab-results/<time>-<scenario>/`).

| Check | Pass when |
|---|---|
| `alive-<node>` | the core is still running at check time |
| `containment` | `leakcheck.sh lab`: the 11.1.0.0/24 segment and every lab interface stay inside the lab namespaces; nothing of the lab in the root namespace (`leakcheck-lab.txt`) |
| `route-<c>-to-gw` | client c has a route to the gateway (time since its start) |
| `direct-<c>-gw` | per `EXPECT_DIRECT`; the detail always gives the NAT pair, time to the first direct link, its tunnel type, every tunnel type seen, and the current cost (`p2p` or `relay(n)`) |
| `gw-view-<c>` | (info) the gateway's view of that client: cost, tunnel, the version the client reports |
| `tunnel-<c>-gw` | the wanted tunnel type was seen (`EXPECT_TUNNEL`) |
| `no-<type>-<c>-gw` | the forbidden tunnel type (`FORBID_TUNNEL`) never appeared |
| `entitlement-<c>` | (unentitled clients) no direct link of any kind formed during the whole wait; with `ENTITLEMENT_RULE=tcp` a UDP link is reported as INFO, not FAIL |
| `entitlement-tcp-<c>` | no `tcp`/`faketcp*` link formed (the rule 2.6.3 and WP1 enforce) |
| `entitlement-denials` | (info) refusals each node logged ("direct TCP entitlement denied" and the WP1 wording) |
| `ping-<x>-to-<y>` | at least 3 of 5 overlay pings answered, both directions per client |
| `mtu-<c>-gw` | a ping of TUN-MTU − 28 bytes with DF set gets through; on failure the largest passing size is reported |
| `iperf-*` | (info) TCP upload client → gateway, UDP stream gateway → client: rate, loss, jitter (raw JSON in `iperf-*.json`; on failure the detail gives iperf's error) |
| `no-panics` / `panic-*` | no `panicked` in any core log |
| `cli-json` | the authority CLI's `credential generate` output has exactly `credential_id`, `credential_secret`, and `credential revoke` exactly `success` (what `proxy-server` parses with `deny_unknown_fields`) |
| `secret-scan` | no lab secret in any result file |
| `flags-<node>`, `faketcp` | (info) flags a binary did not support; where FakeTCP was enabled |
| `detour-auth-<c>`, `detour-before-gw-<c>`, `relay-session-gw-<c>` | M1/M1b: precondition (the authority's latency-first path detours at check time, and it had detoured BEFORE the gateway started; otherwise the run is INVALID and is rerun), then a working relay session with no direct link |
| `control-<check>` | negative control (`EXPECT_FAIL`): that check FAILED, for the expected reason. The failures it expects, and the `MAY_FAIL` consequences, are listed as `XFAIL` and not counted |
| `offswitch-advert-<c>`, `offswitch-tunnels-<c>`, `offswitch-log-<c>`, `offswitch-sockets-<c>`, `offswitch-probe-gw` | OFF switch: c's log shows the gateway's `faketcp://` listener in a direct-connect IP list (the precondition); no FakeTCP connection of c to any peer at check time; no other line mentioning FakeTCP in c's logs (one exempt line, see "OFF switch" below); c's core holds no AF_PACKET socket (`/proc/<pid>/net/packet` against its fds; `ss -a -p -0` in `offswitch-ss-<role>.txt`); the same probe does see the gateway's FakeTCP sockets |
| `hold-delay-<c>`, `hold-<c>-gw` | M2: packets really were delayed; the direct link held for 180 s or more with no ping-loss close in either log |
| `routes-converged` | M3: every node routes to the other three |
| `m4-cap-<c>-sees-gw`, `m4-faketcp-punch`, `m4-faketcp-traffic` | M4 (a), (b), (c): the bit seen while there was no direct link; a FakeTCP punch round in the logs; the FakeTCP connection's byte counters after pings and iperf (at least 1 MB) |
| `pair-via-gw`, `pair-direct-a-b`, `pair-tunnel-a-b`, `pair-ping-*` | M5: precondition (first route between the clients goes through the gateway, no direct link to the authority); a direct link, its type, time and which side dialed; pings |
| `h1-no-punch-<node>`, `h1-refused`, `h1-direct-connect-<node>` | H1 negative: no punch packet toward another site's address (capture usable: packets to the authority seen); a refusal logged; (info) direct-connector packets to advertised listener ports |

Also saved: every node's file log and console output, `peer`/`route`/`connector`
views (`snap/`, JSON), command lines (`cmdline.*`, no secrets), credential ids and
groups (`credentials.txt`, no secrets) and `log-summary.txt` (ERROR/WARN counts and the
most frequent messages per log). Logs over 20 MB (`LOG_CAP_MB`) are cut to their first
2 MB and last 1 MB after they were counted (`logs/TRUNCATED.txt`): a 2.6.3 client can log
about 190 MB of "packet is already encrypted" warnings in one run.

## M1b: H8 end to end (lab-only deviation)

M1's precondition (the authority's latency-first next hop to a runs through b) cannot form with
production credentials: a 2.6.3 authority accepts a credential node's link reports only when that
credential has `allow_relay` (`peer_ospf_route.rs` lines 3563-3566 at 1fd1befc), and production
never issues it. M1b issues a's and b's credentials with `--allow-relay` (`CRED_ALLOW_RELAY="a b"`);
everything else is M1, and the gateway's credential stays as production issues it.

What it proves: with the 2.6.3 authority's latency-first next hop to client a running through
client b (not its direct link), the final core's relay session to a through that 2.6.3 hop
completes, and traffic flows end to end. That's H8 end to end with real binaries.

What it does NOT prove:
- That production can produce this topology. With allow_relay=false the 2.6.3 authority ignores
  clients' link reports, so its latency-first next hop to a client is always DIRECT. That's why M1
  without the deviation can't form the detour.
- Detours through non-client nodes.
- Anything beyond one topology and one latency split.

Negative control: `final-m1b-control-no-h8` runs the same scenario with the gateway on a 2.7.1
core without the H8 fix (af71913b, "peers: keep relay handshakes off a 2.6.3 hop's relay
layer"): `wp3a-09f5a9c8`, or `H8_CONTROL_BIN`. There `relay-session-gw-a` must FAIL with "no
working relay session" while the detour forms; otherwise the scenario does not exercise H8.

`detour-before-gw-a` enforces that precondition (integrator 12-09). The detour must form before
the gateway starts. Otherwise the gateway's relay session is set up on the direct route, and the
run is INVALID: for the control too, it is not a result. Rerun it. If the control comes out
INVALID 3 times in a row, stop and report, because a scenario that rarely forms the detour in time
is itself a finding.

Owner decision 12-09: M1b and its negative control replace `final-m1-relay-detour` in the
must-pass set (`final-core.sh` runs both, in M1's place). Any new core must pass M1b, and the
negative control must still FAIL its relay session, which makes the control scenario PASS. First
result, c04afd94 release build, 2026-12-09: M1b PASS twice. The control (09f5a9c8) failed the
relay session with pings 0/5, and the all-2.6.3 baseline passed.

## OFF switch: final-faketcp-offswitch

This scenario checks the off-switch fix 9650befd ("fix(faketcp): no FakeTCP socket or listener
while the switch is off"). Before that fix, a node with FakeTCP off still dialed a peer's
advertised `faketcp://` listener.

Setup:

- Client a has FakeTCP off and its UDP blocked, so without the switch FakeTCP would be its best
  path.
- The gateway (FakeTCP on) also listens on `faketcp://0.0.0.0:11023`. Its NAT forwards that port
  (`GW_FAKETCP_PORT`, `GW_PORTFWD=1`).
- Client b (FakeTCP on, UDP blocked) is the positive control and must get a FakeTCP link.

Checks on a (`OFFSWITCH=a`):

- `offswitch-advert-a`: a's log shows the gateway's `faketcp://` listener in a direct-connect IP
  list. That is the precondition. Without it the run proves nothing, so the check FAILs.
- `no-faketcp-a-gw` watches the whole wait. `offswitch-tunnels-a` polls a's connections to every
  peer at check time. Keep the check-time poll: on c04afd94 the FakeTCP link formed only after
  the wait, so the wait-time check alone passed.
- `offswitch-log-a`: no line in a's file log or console output mentions `faketcp`
  (case-insensitive), with one exemption.
- `offswitch-sockets-a`: a's core holds no AF_PACKET socket. FakeTCP on Linux is AF_PACKET + BPF.
  The check matches `/proc/<pid>/net/packet` against the core's fds. `ss -a -p -0` and
  `ss -a -p -w` are kept in `offswitch-ss-<role>.txt`.
- `offswitch-probe-gw`: the same probe sees the gateway's FakeTCP sockets, so it is not blind.

Data on a goes over another transport (pings, the MTU ping, iperf).

**The exempt log line.** Integrator ruling 12-09: the exemption was added after a result, so it
is narrow. `offswitch-log` exempts only lines that match this ERE (`OFFSWITCH_ADVERT_RE` in
`lib/checks.sh`, also printed as the `offswitch-rule` INFO line of every run):

```
^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z +INFO +easytier_core::connectivity::direct: got direct-connect IP list ip_list=GetIpListResponse [{]
```

That is an INFO event with target `easytier_core::connectivity::direct` and the message exactly
"got direct-connect IP list". The line quotes a peer's advertised listeners; it is not FakeTCP
activity. Every other line that mentions FakeTCP fails `offswitch-log`. That includes URLs, and
a skip line at any level (the fix's ERROR "faketcp peer skipped" too).

First results, 2026-12-09, before the ruling:

- 9650befd: a had tcp connections only, no AF_PACKET socket, and data over tcp. Its only line
  mentioning FakeTCP was the exempt IP-list line.
- c04afd94: FAIL. a held a `faketcp_linux_bpf` connection to the gateway and an AF_PACKET socket,
  and 4 "FakeTCP socket connecting/connected" lines.

Both are rerun under the ruling (see the run evidence). On a fixed core this scenario is part of
the gate set.

## Churn measurement

`churn.sh <gateway-bin>` measures the gateway core's CPU and memory while 50 churn peers
(2.6.3 cores with their own credentials) connect to its forwarded listener and disconnect
every few seconds (integrator condition g). `final-core.sh` runs it for the new core and
for giga-263 and compares them in SUMMARY.md; see `FINAL-RUN.md`.

## MTU matrix

`mtu-matrix.sh <bin>` (input to the 0.1.54 MTU/UPnP decision): for path MTU 1280, 1320 and 1400
on every link of the lab internet (`PATH_MTU`; the sites' LANs stay at 1500, so the NAT
routers are where packets meet the smaller MTU), overlay MTU 1260 and 1200, and transport
FakeTCP or UDP, one `mtu-cell` run each (plus a control row at path MTU 1500): bulk TCP
download and upload over the overlay (64 MiB; stall = no data in 20 s), a Moonlight-like
UDP stream (1400-byte datagrams, 20 Mbit/s, 30 s), packet counters on both outer
interfaces and both TUN devices (`lib/sniff.py stats`: DF bit, IP fragments, largest
packet, ICMP "fragmentation needed"), the namespaces' IP fragmentation counters and the
core logs. One table in `SUMMARY.md`, details in each cell's `mtu/cell.json`.

## Results

See `RESULTS.md` for the runs made so far.
