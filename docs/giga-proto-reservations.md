# Giga protobuf field reservations

Giga adds fields to EasyTier's protobuf messages. This file records every
number Giga uses or has retired, so that neither a Giga change nor an
upstream merge reuses one. Record a new number here in the same change that
adds it.

Rules:

- A new Giga field in a message that upstream EasyTier still extends takes a
  number of 1000 or more, far above upstream's numbers.
- A retired number stays reserved in the `.proto` file (`reserved`) and in
  this table. Never reuse it.
- Every row states what a 2.6.3 node does with the field, because Giga
  clients 0.1.46-0.1.50 run the 2.6.3 core and share networks with 2.7.1
  nodes.

## Peer wire

| Message | Number | Field | Status | Owner | Purpose | 2.6.3 interop |
| --- | --- | --- | --- | --- | --- | --- |
| `peer_rpc.RoutePeerInfo` | 1101 | `supports_faketcp_punch` | in use | Giga | The node punches FakeTCP. Peers offer FakeTCP rounds only to a node with this bit, and hold UDP punching back for 40 s only between two such nodes. | 2.6.3 ignores the field and relays it unchanged, for credential senders too: it keeps unknown top-level fields of every sender (2.6.3 test `sync_route_preserves_unknown_fields_for_credential_sender`, `peer_ospf_route.rs:6490`; replayed here by `giga_bits_survive_a_263_node_relaying_a_credential_peer` in `easytier-core/src/peers/route/route_peer_wire.rs`). 2.6.3 never sets it, so 2.7.1 nodes give 2.6.3 peers ordinary TCP and immediate UDP punching. |
| `peer_rpc.RoutePeerInfo` | 1102 | `drops_relay_data` | in use | Giga | Set with `disable_relay_data`: the node drops data it would forward. Route cost doubles its outgoing edges, so routes prefer a node that only avoids relaying (`feature_flag.avoid_relay_data`) and still forwards. | As for 1101. 2.6.3 does not read it: a 2.6.3 node routes as before, by `avoid_relay_data` alone. |
| `common.PeerFeatureFlag` | 12 | `drops_relay_data` (old) | reserved, unused | Giga | Old place of `RoutePeerInfo` 1102. | Moved because a 2.6.3 node relaying a credential sender's route info rebuilds `feature_flag` from its own schema (`patch_raw_from_info`, 1fd1befc `peer_ospf_route.rs:120-128`, called at :3468) and drops it. Test: `old_nested_giga_bits_were_lost_by_a_263_node`. Do not reuse. |
| `common.PeerFeatureFlag` | 1001 | `supports_faketcp_punch` (old) | reserved, unused | Giga | Old place of `RoutePeerInfo` 1101. | Lost through a 2.6.3 node in the same way as 12. Do not reuse. |
| `peer_rpc.TcpHolePunchRequest` | 2 | `faketcp_version` | in use | Giga | FakeTCP version the connector offers; absent or 0 means ordinary TCP. | The 2.6.3 request has field 1 only. A 2.6.3 responder ignores 2-4 and answers without a version, so the round runs as ordinary TCP. |
| `peer_rpc.TcpHolePunchRequest` | 3 | `previous_round_token` | in use | Giga | Cancels and drains the previous experimental round on a version-0 fallback. | As for 2. |
| `peer_rpc.TcpHolePunchRequest` | 4 | `sweep` | in use | Giga | FakeTCP only: asks a responder behind a symmetric NAT to dial from many fresh ports while the connector sprays SYNs. | As for 2. |
| `peer_rpc.TcpHolePunchResponse` | 2 | `faketcp_version` | in use | Giga | FakeTCP version the listener accepts; FakeTCP needs the same version on both sides. | The 2.6.3 response has field 1 only; a 2.6.3 initiator never asks for FakeTCP and ignores 2-3. |
| `peer_rpc.TcpHolePunchResponse` | 3 | `round_token` | in use | Giga | Random 128-bit handle for an experimental v1 round. | As for response 2. |

## Local configuration and API

These are not sent between peers.

| Message | Number | Field | Status | Owner | Purpose | 2.6.3 interop |
| --- | --- | --- | --- | --- | --- | --- |
| `common.Flags` | 48 | `enable_faketcp_hole_punching` | in use | Giga | FakeTCP hole punching on or off (default off). | 2.6.3's `Flags` ends at 41; a 2.6.3 node or tool reading such a config ignores 48-55 and does not punch FakeTCP. |
| `common.Flags` | 49 | `faketcp_fec` | in use | Giga | Reed-Solomon parity and loss reports on punched FakeTCP flows (default off). | As for 48. |
| `common.Flags` | 50 | `faketcp_pacer` | in use | Giga | Paces bursts on tunnels whose FakeTCP path reports loss (default off). | As for 48. |
| `common.Flags` | 51 | `faketcp_spray` | in use | Giga | Initiator: sprays SYNs toward a peer behind a symmetric TCP NAT and asks it to sweep (default off). | As for 48. |
| `common.Flags` | 52 | `faketcp_sweep` | in use | Giga | Responder: honours a sweep request by dialling from many fresh local ports (default off). | As for 48. |
| `common.Flags` | 53 | `faketcp_spray_ttl` | in use | Giga | Hop limit of the sprayed SYNs; 0 keeps the OS default. | As for 48. |
| `common.Flags` | 54 | `faketcp_tx_copies` | in use | Giga | Copies of each datagram sent over a punched FakeTCP link, 1-8 (default 1; the client passes 2 for its uplink). | As for 48. |
| `common.Flags` | 55 | `faketcp_tx_spacing_ms` | in use | Giga | Gap between those copies, at most 20 ms (default 2 ms). | As for 48. |
| `common.Flags` | 1001 | `faketcp_tx_copies_max_len` | in use | Giga | Largest datagram that gets those copies; larger ones go once (default 0: all). | As for 48: a 2.6.3 node ignores it. Sender-local: copied and single datagrams share the numbered envelope, so receivers of every FakeTCP version deliver each once. |
| `common.Flags` | 1002 | `faketcp_ack_every` | in use | Giga | Received FakeTCP segments one bare ACK may cover, 1-64 (default 1: every segment). | As for 48. Sender-local: receivers ignore bare ACKs. |
| `api_manage.NetworkConfig` | 81 | `enable_faketcp_hole_punching` | in use | Giga | Managed-config switch for FakeTCP hole punching. | 2.6.3's `NetworkConfig` ends at 65; a 2.6.3 node or web console ignores 81. |
| `core.peer.Route` | 1101 | `supports_faketcp_punch` | in use | Giga | Copy of `RoutePeerInfo` 1101 in the core's route list, read by the hole-punch candidates. | Local API only. |

Flags 48-55 and `NetworkConfig` 81 follow directly on upstream 2.7.1's last
numbers (47 and 80) and so break the first rule. A later upstream field
could take one of them: check both messages on every upstream merge.
