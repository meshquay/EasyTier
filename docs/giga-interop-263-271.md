# Giga interop: EasyTier 2.6.3 (Giga fork) and 2.7.1

Giga moves the .114 gateway and new Windows clients to EasyTier 2.7.1. The VPS
authority, clients 0.1.46-0.1.51 and the phones stay on Giga's 2.6.3 core for
months. Every mix must keep working, and the 2.6.3 side cannot be changed. This
page lists every wire-level difference between the two cores, says whether it is
safe, and records the guards that the 2.7.1 side carries for 2.6.3 peers.

- **Old** = Giga's 2.6.3 fork at `1fd1befc` (upstream base `4342c8d7`), paths
  under `easytier/src/`.
- **New** = this branch: upstream `v2.7.1` plus Giga's port, paths under
  `easytier-core/src/`. Line numbers for new are at the branch base `5a29ef00`
  (before the fixes below).
- Verdicts: **safe** (nothing to do), **needs guard** (works only under a
  condition, or misbehaves without breaking), **breaks** (a supported setup
  fails).

## How new recognises an old peer

Old always sends an empty `features` list, in the legacy `HandshakeRequest` and
in the Noise messages (old `peers/peer_conn.rs:530, 1228, 1848`). Every new
connection advertises `liveness-echo-v1` (new `peers/conn/peer_conn.rs:430`).
`peers/conn/interop.rs` uses that to classify a direct peer:
`is_legacy_263_peer(features)`, `PeerConn::remote_features`,
`Peer::is_legacy_263`. Every guard below concerns the connected peer
or the next hop, which are always direct peers, so no route-wide version
detection is needed.

## Summary

| Verdict | Count | Items |
|---|---|---|
| safe | 29 | every P, H, R and C item not listed below (P2 and P4 are safe because they are negotiated) |
| needs guard | 6 | H5, B1 (fixed); P6 (configuration rule), R5 and C5 (open, owned by other ports); R7 (credential misuse only) |
| breaks | 1 | H8 (fixed) |
| not peer wire | 1 | C7 |

The plan's lead "2.6.3 panics on unknown header flag bits" does not hold: old's
flag type declares `const _ = !0` (old `tunnel/packet_def.rs:109`), so
`from_bits(..)` accepts every byte and never returns `None`. Pinned by
`every_flags_byte_decodes_without_panic_in_263`.

## Packet and transport layer

| # | Item | Old | New | Verdict | Notes |
|---|---|---|---|---|---|
| P1 | Peer-manager header: 16 bytes, from/to peer id, type, flags, forward counter, reserved, len | `tunnel/packet_def.rs:113-124` | `packet/mod.rs:146-157` | safe | Identical layout. Test `header_layout_and_packet_types_match_263`. |
| P2 | Header flags: new bits `LIVENESS_PROBE` 0x20 and `LIVENESS_ECHO` 0x80, token in the reserved byte | `packet_def.rs:97-111` (`const _ = !0`) | `packet/mod.rs:130-145`; set in `peers/conn/peer_conn_liveness.rs:135-153` | safe (negotiated) | New sets them only on connections whose peer advertised `liveness-echo-v1` (`peer_conn_liveness.rs:41-43`) and strips them on receipt, so they never travel past one hop. Old ignores both bits; reading them cannot panic. Tests `every_flags_byte_decodes_without_panic_in_263`, `liveness_markers_do_not_change_what_263_reads`, `a_263_peer_never_receives_liveness_markers`. |
| P3 | Packet type numbers 0-21 | `packet_def.rs:68-95` | `packet/mod.rs:92-116` | safe | No new types. Test `header_layout_and_packet_types_match_263`. |
| P4 | UDP FEC envelope (high bits 0x40/0x80 of byte 8) | absent | `packet/mod.rs:118-128`, `peers/conn/fec/wire.rs` | safe (negotiated) | Only after both ends advertise `udp-fec-v1` and one requests it (`peers/conn/fec/mod.rs:178-201`). Old advertises nothing. Test `a_263_peer_never_receives_fec_frames`. |
| P5 | AEAD tail (16-byte tag + 12-byte nonce), `ENCRYPTED` bit, no associated data | `packet_def.rs:289-304` | `packet/mod.rs:353-367` | safe | Same crates (aes-gcm 0.10.3, ring 0.17.14). |
| P6 | Data compression tail: new algorithm id 2 = Lzo | knows only id 1 (`packet_def.rs:322-328`) | `packet/mod.rs:434-440` | **needs guard (config)** | Old drops Lzo-compressed data. New compresses only with the locally configured `data_compress_algo`, for every peer (`peers/peer_manager.rs:2439`). Giga sets no data compression. Rule: never configure `Lzo` while 2.6.3 peers exist (Zstd id 1 is shared). Test `compression_ids_shared_with_263`. |
| P7 | TCP framing: 4-byte LE length, 2000-byte frame limit | `tunnel/common.rs:102-125`, `tunnel/tcp.rs:14` | `tunnel/framed.rs:23, 61-87` | safe | Identical. |
| P8 | UDP tunnel: Syn/Sack magic, Data header, hole-punch packet (24 bytes, tid in conn_id) | `tunnel/udp.rs:63-98, 243-268` | `socket/udp/packet.rs:47-79`, `packet/hole_punch.rs:7-45` | safe | Byte-identical. New re-sends Syn every 200 ms until Sack; old makes one server tunnel per Syn (`tunnel/udp.rs:417-481`). The extras time out; in rare timing a connect attempt fails and is retried. |
| P9 | `V6HolePunchPacket` grew from 18 to 38 bytes | `packet_def.rs:44-49` | `packet/mod.rs:60-67` | safe | Sent only to the node's own UDP socket over loopback. |
| P10 | Foreign-network packet header | `packet_def.rs:249-287` | `packet/mod.rs:312-350` | safe | Identical. |

## Handshake, secure mode, sessions

| # | Item | Old | New | Verdict | Notes |
|---|---|---|---|---|---|
| H1 | Legacy `HandshakeRequest` (magic 0xd1e1a5e1, version 1, features, network name, 32-byte digest) | `peers/peer_conn.rs:65-66, 520-560` | `peers/conn/peer_conn.rs:66-67, 562-600` | safe | New now fills `features`; old only displays them. Neither side checks magic or version. |
| H2 | Noise `Noise_XX_25519_ChaChaPoly_SHA256`, prologue `easytier-peerconn-noise`, msg1/2/3 | `peer_conn.rs:794-796, 1051-1053`; proto `peer_rpc.proto:343-386` | `peer_conn.rs:815-817, 1045-1047`; proto `peer_rpc.proto:352-397` | safe | Only additions: `features` = 6 in msg1 and = 11 in msg2; prost skips them on old. Tests `noise_messages_with_features_decode_in_263`, `handshakes_from_263_classify_as_legacy`. |
| H3 | `secret_proof_32` (HMAC-SHA256, network secret, "easytier secret proof" + handshake hash), msg3 digest | `common/global_ctx.rs:475-482`, `peer_conn.rs:881-888` | `peers/context.rs:736-741, 895-918` | safe | Same input, same handshake points. |
| H4 | Responder names a foreign peer's network `fg-<name>` | `peer_conn.rs:1082, 1110, 1274` | `peer_conn.rs:1080-1089, 1117, 1276-1291` | safe | Old still files the connection as foreign. |
| H5 | Encryption algorithm names in Noise and relay handshakes | parses `xor`, `aes-gcm`, `aes-256-gcm`, `chacha20`; anything else, including empty, falls back to aes-gcm (`peers/encrypt/mod.rs:58-74`) | sends the raw configured string, aliases included (`peer_conn.rs:390, 1100`; `relay_peer_map.rs:414, 644`); refuses an unknown peer name (`tunnel/encrypt/mod.rs:297-317`) | **needs guard: fixed** | New now sends the canonical name and maps an empty or unknown peer name to aes-gcm, as old does (`interop::wire_encryption_algorithm`, `interop::peer_announced_encryption_algorithm`, applied in `PeerSessionStore`). Giga configures `aes-gcm`, so production saw no mismatch. Test `encryption_names_agree_with_263_in_both_directions`. |
| H6 | Data session (`PeerSession` / `SecureDatagram`): HKDF-SHA256, "et-traffic" + epoch + direction, 4+8-byte nonce, replay window 256, rekey rules, Join/Sync/Create | `peers/secure_datagram.rs`, `peers/peer_session.rs:88-232` | `tunnel/secure_datagram.rs`, `peers/conn/peer_session.rs:116-262` | safe | Same code. New keeps idle sessions 60 s and answers a reconnect with Sync, which old accepts. |
| H7 | Relay Noise `Noise_IK_25519_ChaChaPoly_SHA256`, prologue `easytier-relay-noise`, types 20/21, relay messages | `relay_peer_map.rs:21-25, 325-331, 526-532` | `relay_peer_map.rs:29-34, 390-396, 603-609` | safe | Identical. |
| H8 | Relay handshakes marked `LATENCY_FIRST` | old intermediate hop: a latency-first packet whose least-cost next hop is not the destination goes to the relay layer (`peers/peer_manager.rs:1620-1635`, from Giga `89537c2d`), which encrypts every not-yet-encrypted packet with the hop's own session (`relay_peer_map.rs:168-193`) | marks msg1/Ack latency-first (`relay_peer_map.rs:206-208, 565-571, 700-704`, upstream `86222771`); upstream fixed its own hop re-encryption in 2.7.0 (`3da349f4`) | **breaks: fixed** | A relay session from a new node through an old hop fails whenever that hop's least-cost path to the destination is not its direct link: the destination cannot read the Noise message. Fix: `PeerMapRelayRouteTransport::send_msg_to_next_hop` clears `LATENCY_FIRST` on types 20/21 when the next hop is an old peer and not the destination (`interop::guard_relay_handshake_for_next_hop`). Old hops then take their direct path, as between two old nodes. An old hop with no direct link to the destination still re-encrypts the handshake; that limit exists between old nodes too, and in Giga's star topology the authority, the usual relay, links directly to every node. Data and RPC keep the flag; they are already encrypted end to end and old's relay layer leaves them alone. Tests `relay_handshake_through_a_263_hop_keeps_its_direct_path`, `relay_handshake_guard_is_limited_to_263_intermediate_hops`. |
| H9 | `SecureAuthLevel`, `PeerIdentityType`, credential peer verification via trusted pubkeys | `peer_conn.rs:707-791` | `peer_conn.rs:740-812` | safe | Enums and checks match. Policy note for the security port: an old client without a network secret also requires a pinned server key in its trusted list (old `peer_conn.rs:732-741`); upstream new dropped that check. |
| H10 | Foreign-network admission (digest or secret proof, trusted credential, private mode, connection limit) | `peer_manager.rs:775-880` | `peer_manager.rs:2061-2175` | safe | Same rules. |

## Route sync (OSPF)

| # | Item | Old | New | Verdict | Notes |
|---|---|---|---|---|---|
| R1 | `RoutePeerInfo`, `SyncRouteInfoRequest`; new encodes from cached raw bytes | `peers/peer_ospf_route.rs:2903-2932` | `peers/route/route_peer_wire.rs:162-232`, `peer_ospf_route.rs:3445-3466` | safe | Standard protobuf; the credential patch replaces `proxy_cidrs` and `feature_flag` instead of appending. |
| R2 | `SyncRouteInfoResponse` gains `missing_peer_ids` = 4, `missing_conn_peer_ids` = 5 | `proto/peer_rpc.proto:128-132` | `peer_ospf_route.rs:2972-3071` | safe | Old ignores them; new returns early when they are empty. Mixed links keep old's convergence. Test `route_and_hole_punch_extensions_decode_in_263`. |
| R3 | `conn_bitmap` vs `conn_peer_list` | `peer_ospf_route.rs:2832-2858` | `peer_ospf_route.rs:3374-3400` | safe | Same rule; both always set `support_conn_list_sync`. |
| R4 | Versions, `last_update`, 3600/3660/90 s timers, `peer_route_id`, duplicate peer id | `peer_ospf_route.rs:79-89, 799-885` | `peer_ospf_route.rs:718-726, 1329-1408` | safe | Identical. |
| R5 | New answers `Stopped` to a non-initiator sync without a session | treats it as a generic error, sets `need_sync_initiator_info` (`peer_ospf_route.rs:2008`), which pins the session; retries up to every 5 s with ERROR logs | `peer_ospf_route.rs:4065-4076, 2232-2254` | **needs guard (open)** | Churn only, no route data lost: the link carries no sync by design and data reaches the new node through other sessions. Ends when an old cleanup tick lands mid-RPC, an initiator changes, or the link drops (minutes, no proven bound). New-to-new clears the flag instead. Recipe for the route-port owner (`peer_ospf_route.rs`, `route/mod.rs`, the `RouteInterface` impl in `peer_manager.rs`): for a peer whose connections lack `liveness-echo-v1`, start a session on a non-initiator sync and admit it by overwriting the remote state, as old does (old `peer_ospf_route.rs:3488, 3612`). |
| R6 | `credential_hmac`: HMAC-SHA256 (network secret) over "easytier credential proof" + `TrustedCredentialPubkey` bytes; `reusable` = 6 exists on both | `proto/peer_rpc.rs:43-91`, `peer_ospf_route.rs:503-518` | `easytier-proto/src/peer_rpc.rs:48-99`, `route_peer_wire.rs:234-255` | safe | Signers always encode the standard way, so old's re-encoding and new's raw bytes match. Authority lineage (Giga `6a582fcd`) is local credential state, never on the wire. |
| R7 | Owner of a non-reusable credential used by two peers at once | lowest active peer id; old removes and disconnects the others (`peer_ospf_route.rs:1265-1279`) | lowest reachable peer id; others suppressed, not removed (`peer_ospf_route.rs:1822-1832`) | needs guard (misuse only) | The two can pick different owners only during credential misuse. No action unless Giga issues `reusable=false` credentials. |
| R8 | Foreign-network route infos and summary, `PeerFeatureFlag` bits 1-11 | `peer_ospf_route.rs:955-1117`; `common.proto:218-230` | `peer_ospf_route.rs:1478-1640`; `common.proto:254-266` | safe | Identical. |
| R9 | Route selection (latency-first, cost, avoid-relay), `prefer_peer_relay` (new, default off), graceful-shutdown withdrawal (new) | `peer_ospf_route.rs:1370-1535` | `peer_ospf_route.rs:296-470, 2470-2694, 4339-4394` | safe | Same algorithm; the new behaviours degrade to fewer edges or an early withdrawal that old accepts. |

## Peer RPC

| # | Item | Old | New | Verdict | Notes |
|---|---|---|---|---|---|
| C1 | `RpcPacket` framing, 1300-byte pieces, transaction ids, timeouts, packet types 8/9, error encoding | `proto/rpc_impl/packet.rs:17-207`, `client.rs`, `server.rs` | `rpc/packet.rs:14-199`, `rpc/client.rs`, `rpc/dispatch.rs` | safe | Identical. New batches fragments only in its local queue. |
| C2 | RPC compression | compresses with the algorithm the peer accepted (`rpc_impl/client.rs:289`, `server.rs:284`) | advertises Zstd only if built in, else None (`rpc/packet.rs:16-37`) | safe | Lzo is never offered on RPC. |
| C3 | Service identity (service name, proto name, method index) for OspfRouteRpc, PublicIpv6AddrRpc, DirectConnectorRpc, UdpHolePunchRpc, TcpHolePunchRpc, PeerCenterRpc | `peer_rpc.proto` services | same | safe | Byte-identical service blocks; same generator rules. |
| C4 | New optional hole-punch fields: `connector_addrs`, `preferred_src_ipv6`, `transaction_id` | `peers/peer_rpc_service.rs:74-108`, `connector/udp_hole_punch/mod.rs:84-97` | `connectivity/direct/mod.rs:854-860, 1138-1155`, `connectivity/hole_punch/udp/client.rs:63-85` | safe | New still fills `connector_addr`; a missing echo is accepted; old callers fall back. Test `route_and_hole_punch_extensions_decode_in_263`. |
| C5 | Giga direct-TCP entitlement (`easytier:direct-tcp` group for credential peers) | servers deny `GetIpList`, `SendUdpHolePunchPacket` and `ExchangeMappedAddr` (`peers/peer_rpc_service.rs:47-54, 77-84`, `connector/tcp_hole_punch.rs:176-179`); callers pre-check (`connector/direct.rs:555-563, 641-649`, `tcp_hole_punch.rs:270-279, 482-485`) | absent upstream | **needs guard (open)** | A new credential client keeps calling old servers that deny it (direct every ~5 s, TCP punch with backoff to 8 s, no blacklist), and old credential clients get service from new servers that should deny. Owned by worker ft1b, which ports Giga `89537c2d` and extends the entitlement to every tunnel type (`connectivity/direct/*`, `connectivity/hole_punch/tcp.rs`, `peer_manager.rs`); this branch's base commit `5a29ef00` records the caller peer id it needs. |
| C6 | Peer center: election (lowest non-public-server peer id), report/digest | `peer_center/instance.rs:74-91`, `server.rs:137-159` | `peers/peer_center/instance.rs:68-85`, `server.rs:128-143` | safe | The digest is computed by the server and echoed by clients. |
| C7 | ACL patch receipts | local `PatchConfig` between the control plane and its own core (`instance/instance.rs:1476-1482`) | config-patch port (owner ft1c) | not peer wire | Covered by the config-patch port and the CLI/JSON checks. |

## Behaviour that differs only in mixed pairs

| # | Item | Old | New | Verdict | Notes |
|---|---|---|---|---|---|
| B1 | Closing a connection after failed pings | 5 consecutive failures, but any ingress resets the counter (`peers/peer_conn_ping.rs:324`) | 5 consecutive failures; ingress no longer resets (`peers/conn/peer_conn_ping.rs:332`, upstream `86222771`); a liveness echo on data traffic proves reachability instead, but only for peers that advertise it | **needs guard: fixed** | Against an old peer, new had neither rule: a busy link whose Pongs arrive later than 2 s for 5 rounds was closed, where two old nodes keep it. New now applies old's rule to peers without liveness echo. One-way failures are still detected by the side that receives nothing. Tests `ingress_traffic_keeps_a_263_peer_alive`, `ingress_traffic_does_not_mask_failed_round_trips`. |

## Not peer wire (checked, out of scope here)

- `common.Flags` fields 42-47 (`enable_udp_broadcast_relay`, `socket_mark`,
  `prefer_peer_relay`, `enable_udp_fec*`) and the removed `LimiterConfig`: local
  configuration only.
- `magic_dns.proto`: a TCP server on the same machine.
- `web.proto`, `api_manage.proto`, `api_instance.proto`, the CLI JSON: control
  plane and management. Their compatibility with Giga's runners and control plane
  belongs to the management and config-patch ports.

## What the lab must still prove

1. A 2.7.1 node relays through the 2.6.3 authority to a peer the authority reaches
   directly but whose least-cost path runs elsewhere (netem latency on the direct
   link): the relay session forms (H8).
2. A busy 2.6.3 client on a 2.7.1 gateway with delayed Pongs (netem delay above
   2 s on the client's egress) keeps its direct connection (B1).
3. Secure mode end to end: a 2.6.3 credential client, the 2.6.3 authority and the
   2.7.1 gateway, with credentials issued by the authority; routes converge and
   `proxy_cidrs` stay within `allowed_proxy_cidrs` (H2, H9, R6).
4. After an initiator change between a 2.7.1 node and a 2.6.3 node, the 2.6.3
   ERROR-log churn (R5) is bounded or absent, and no route is lost.
5. UDP and TCP hole punching between 2.6.3 and 2.7.1 clients (P8, C4), and the
   entitlement once ft1b's port lands (C5).
6. ACL patch receipts on the 2.7.1 gateway, driven by the Giga runner (C7).
