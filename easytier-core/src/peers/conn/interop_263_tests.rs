//! Encode with 2.7.1, decode with Giga's 2.6.3 rules.
//!
//! Giga's 2.6.3 core (fork commit 1fd1befc) cannot be updated quickly, so
//! these tests copy the minimal 2.6.3 decoding logic (message shapes, header
//! flag parsing, the forwarding decision) into `legacy_263` and feed it what
//! 2.7.1 produces. Line references point at 1fd1befc. The full matrix is in
//! `docs/giga-interop-263-271.md`.

use prost::Message as _;
use zerocopy::AsBytes as _;

use super::{
    fec::{FEATURE as FEC_FEATURE, PeerConnFec},
    interop::{
        WIRE_27_MARKER_FEATURE, guard_relay_handshake_for_next_hop, is_legacy_263_peer,
        peer_announced_encryption_algorithm, wire_encryption_algorithm,
    },
    peer_conn_liveness::PeerConnLiveness,
};
use crate::{
    packet::{CompressorAlgo, PEER_MANAGER_HEADER_SIZE, PacketType, ZCPacket},
    proto::{common, peer_rpc},
    tunnel::filter::TunnelFilter as _,
};

/// Minimal copies of 2.6.3 decoding rules.
mod legacy_263 {
    use crate::proto::common;

    // easytier/src/tunnel/packet_def.rs:97-111
    bitflags::bitflags! {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct PeerManagerHeaderFlags: u8 {
            const ENCRYPTED = 0b0000_0001;
            const LATENCY_FIRST = 0b0000_0010;
            const EXIT_NODE = 0b0000_0100;
            const NO_PROXY = 0b0000_1000;
            const COMPRESSED = 0b0001_0000;
            const NOT_SEND_TO_TUN = 0b0100_0000;

            const _ = !0;
        }
    }

    /// Every 2.6.3 header accessor is `from_bits(flags).unwrap().contains(..)`
    /// (packet_def.rs:127-246).
    pub fn flag(flags: u8, flag: PeerManagerHeaderFlags) -> bool {
        PeerManagerHeaderFlags::from_bits(flags)
            .unwrap()
            .contains(flag)
    }

    // packet_def.rs:68-95
    pub const PACKET_TYPES: [(&str, u8); 20] = [
        ("Invalid", 0),
        ("Data", 1),
        ("HandShake", 2),
        ("RoutePacket", 3),
        ("Ping", 4),
        ("Pong", 5),
        ("TaRpc", 6),
        ("Route", 7),
        ("RpcReq", 8),
        ("RpcResp", 9),
        ("ForeignNetworkPacket", 10),
        ("KcpSrc", 11),
        ("KcpDst", 12),
        ("NoiseHandshakeMsg1", 13),
        ("NoiseHandshakeMsg2", 14),
        ("NoiseHandshakeMsg3", 15),
        ("QuicSrc", 16),
        ("QuicDst", 17),
        ("DataWithKcpSrcModified", 18),
        ("DataWithQuicSrcModified", 19),
    ];

    /// packet_def.rs:321-328 (zstd built in): only algorithm 1 decompresses.
    pub fn compressor_algo_known(algo: u8) -> bool {
        algo == 1
    }

    /// 2.6.3 `common/config.rs` EncryptionAlgorithm (strum, ASCII case
    /// insensitive) plus the fallback in `peers/encrypt/mod.rs`
    /// `create_encryptor`: an unknown name uses the default, aes-gcm.
    pub fn cipher_for(name: &str) -> &'static str {
        match name.to_ascii_lowercase().as_str() {
            "xor" => "xor",
            "aes-gcm" => "aes-gcm",
            "aes-256-gcm" => "aes-256-gcm",
            "chacha20" => "chacha20",
            _ => "aes-gcm",
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum ForwardPath {
        /// `peers.send_msg_directly`: the packet leaves unchanged.
        Direct,
        /// `relay_peer_map.send_msg`: in secure mode the hop encrypts every
        /// packet that is not yet encrypted with its own session
        /// (relay_peer_map.rs:168-193, encrypt/aes_gcm.rs:94-98).
        RelayLayer,
    }

    /// How a 2.6.3 hop forwards a packet that is not addressed to it
    /// (peer_manager.rs:1611-1645, latency-first gateway from Giga 89537c2d).
    /// `least_cost_next_hop` is the hop's latency-first next hop toward `dst`,
    /// assumed to be a direct peer.
    pub fn forward_path(
        flags: u8,
        dst: u32,
        dst_is_direct_peer: bool,
        least_cost_next_hop: Option<u32>,
    ) -> ForwardPath {
        let latency_first = flag(flags, PeerManagerHeaderFlags::LATENCY_FIRST);
        let latency_first_gateway = if latency_first {
            least_cost_next_hop.filter(|gateway| *gateway != dst)
        } else {
            None
        };
        if latency_first_gateway.is_some() {
            ForwardPath::RelayLayer
        } else if dst_is_direct_peer {
            ForwardPath::Direct
        } else {
            ForwardPath::RelayLayer
        }
    }

    pub fn relay_layer_reencrypts(flags: u8) -> bool {
        !flag(flags, PeerManagerHeaderFlags::ENCRYPTED)
    }

    // easytier/src/proto/peer_rpc.proto, 2.6.3 shapes of messages that 2.7.1
    // extended. Sub-messages (UUID, SocketAddr) are unchanged and reused.

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct PeerConnNoiseMsg1Pb {
        #[prost(uint32, tag = "1")]
        pub version: u32,
        #[prost(string, tag = "2")]
        pub a_network_name: String,
        #[prost(uint32, optional, tag = "3")]
        pub a_session_generation: Option<u32>,
        #[prost(message, optional, tag = "4")]
        pub a_conn_id: Option<common::Uuid>,
        #[prost(string, tag = "5")]
        pub client_encryption_algorithm: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct PeerConnNoiseMsg2Pb {
        #[prost(string, tag = "1")]
        pub b_network_name: String,
        #[prost(uint32, tag = "2")]
        pub role_hint: u32,
        #[prost(int32, tag = "3")]
        pub action: i32,
        #[prost(uint32, tag = "4")]
        pub b_session_generation: u32,
        #[prost(bytes = "vec", optional, tag = "5")]
        pub root_key_32: Option<Vec<u8>>,
        #[prost(uint32, tag = "6")]
        pub initial_epoch: u32,
        #[prost(message, optional, tag = "7")]
        pub b_conn_id: Option<common::Uuid>,
        #[prost(message, optional, tag = "8")]
        pub a_conn_id_echo: Option<common::Uuid>,
        #[prost(bytes = "vec", optional, tag = "9")]
        pub secret_proof_32: Option<Vec<u8>>,
        #[prost(string, tag = "10")]
        pub server_encryption_algorithm: String,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SyncRouteInfoResponse {
        #[prost(bool, tag = "1")]
        pub is_initiator: bool,
        #[prost(uint64, tag = "2")]
        pub session_id: u64,
        #[prost(int32, optional, tag = "3")]
        pub error: Option<i32>,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SendUdpHolePunchPacketRequest {
        #[prost(message, optional, tag = "1")]
        pub connector_addr: Option<common::SocketAddr>,
        #[prost(uint32, tag = "2")]
        pub listener_port: u32,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SelectPunchListenerRequest {
        #[prost(bool, tag = "1")]
        pub force_new: bool,
        #[prost(bool, tag = "2")]
        pub prefer_port_mapping: bool,
    }

    #[derive(Clone, PartialEq, prost::Message)]
    pub struct SelectPunchListenerResponse {
        #[prost(message, optional, tag = "1")]
        pub listener_mapped_addr: Option<common::SocketAddr>,
    }
}

use legacy_263::{ForwardPath, PeerManagerHeaderFlags as LegacyFlags};

/// The raw peer-manager header bytes as they leave a 2.7.1 node.
fn header_bytes(packet: &ZCPacket) -> [u8; PEER_MANAGER_HEADER_SIZE] {
    packet
        .peer_manager_header()
        .unwrap()
        .as_bytes()
        .try_into()
        .unwrap()
}

const FLAGS_BYTE: usize = 9;
const RESERVED_BYTE: usize = 11;

#[test]
fn header_layout_and_packet_types_match_263() {
    assert_eq!(PEER_MANAGER_HEADER_SIZE, 16);
    let mut packet = ZCPacket::new_with_payload(b"x");
    packet.fill_peer_manager_hdr(0x0403_0201, 0x0807_0605, PacketType::RpcReq as u8);
    let bytes = header_bytes(&packet);
    assert_eq!(&bytes[0..4], &[1, 2, 3, 4], "from_peer_id");
    assert_eq!(&bytes[4..8], &[5, 6, 7, 8], "to_peer_id");
    assert_eq!(bytes[8], PacketType::RpcReq as u8, "packet_type");

    let new_types = [
        PacketType::Invalid,
        PacketType::Data,
        PacketType::HandShake,
        PacketType::RoutePacket,
        PacketType::Ping,
        PacketType::Pong,
        PacketType::TaRpc,
        PacketType::Route,
        PacketType::RpcReq,
        PacketType::RpcResp,
        PacketType::ForeignNetworkPacket,
        PacketType::KcpSrc,
        PacketType::KcpDst,
        PacketType::NoiseHandshakeMsg1,
        PacketType::NoiseHandshakeMsg2,
        PacketType::NoiseHandshakeMsg3,
        PacketType::QuicSrc,
        PacketType::QuicDst,
        PacketType::DataWithKcpSrcModified,
        PacketType::DataWithQuicSrcModified,
    ];
    for ((name, legacy_value), new_type) in legacy_263::PACKET_TYPES.iter().zip(new_types) {
        assert_eq!(*legacy_value, new_type as u8, "{name}");
    }
    // 2.6.3 also handles relay handshakes as 20/21 (packet_def.rs:89-90).
    assert_eq!(PacketType::RelayHandshake as u8, 20);
    assert_eq!(PacketType::RelayHandshakeAck as u8, 21);
}

#[test]
fn every_flags_byte_decodes_without_panic_in_263() {
    // The suspected panic on unknown bits cannot happen: `const _ = !0`
    // makes every bit known to 2.6.3's bitflags type.
    for flags in 0..=u8::MAX {
        assert_eq!(LegacyFlags::from_bits(flags).map(|f| f.bits()), Some(flags));
    }
}

#[test]
fn liveness_markers_do_not_change_what_263_reads() {
    for token in [0u8, 1, 0x7f, 0xff] {
        for marker in ["probe", "echo"] {
            let mut packet = ZCPacket::new_with_payload(b"data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            let header = packet.mut_peer_manager_header().unwrap();
            header.set_encrypted(true);
            header.set_latency_first(true);
            header.set_compressed(true);
            let before = header_bytes(&packet)[FLAGS_BYTE];

            let header = packet.mut_peer_manager_header().unwrap();
            if marker == "probe" {
                header.set_liveness_probe(token);
            } else {
                header.set_liveness_echo(token);
            }
            let after = header_bytes(&packet)[FLAGS_BYTE];
            assert_ne!(before, after);

            for flag in [
                LegacyFlags::ENCRYPTED,
                LegacyFlags::LATENCY_FIRST,
                LegacyFlags::EXIT_NODE,
                LegacyFlags::NO_PROXY,
                LegacyFlags::COMPRESSED,
                LegacyFlags::NOT_SEND_TO_TUN,
            ] {
                assert_eq!(
                    legacy_263::flag(before, flag),
                    legacy_263::flag(after, flag),
                    "{marker} token {token} changed {flag:?}"
                );
            }
        }
    }
}

#[test]
fn a_263_peer_never_receives_liveness_markers() {
    let liveness = PeerConnLiveness::new();
    liveness.set_remote_features(&[]);
    assert!(liveness.start_probe().is_none());

    let mut packet = ZCPacket::new_with_payload(b"data");
    packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
    let expected = header_bytes(&packet);
    let sent = liveness.before_send(packet).unwrap();
    let sent = header_bytes(&sent);
    assert_eq!(sent, expected);
    assert_eq!(sent[RESERVED_BYTE], 0);
}

#[test]
fn a_263_peer_never_receives_fec_frames() {
    let flags = common::Flags {
        enable_udp_fec: true,
        enable_udp_fec_kcp: true,
        enable_udp_fec_quic: true,
        ..Default::default()
    };
    let fec = PeerConnFec::new(&flags, None);
    fec.set_remote_features(&[]);
    assert!(!fec.stats().active, "FEC negotiated with a 2.6.3 peer");

    // Sanity: the same local policy activates against a 2.7 peer.
    let fec = PeerConnFec::new(&flags, None);
    fec.set_remote_features(&[FEC_FEATURE.to_owned()]);
    assert!(fec.stats().active);
}

#[test]
fn compression_ids_shared_with_263() {
    assert!(legacy_263::compressor_algo_known(
        CompressorAlgo::ZstdDefault as u8
    ));
    // Lzo is new in 2.7: a 2.6.3 peer drops Lzo-compressed data. It is only
    // used when `data_compress_algo = Lzo` is configured, which Giga must not
    // do while 2.6.3 peers exist (docs/giga-interop-263-271.md, P6).
    assert!(!legacy_263::compressor_algo_known(
        CompressorAlgo::Lzo as u8
    ));
}

fn local_27_features() -> Vec<String> {
    vec![WIRE_27_MARKER_FEATURE.to_owned(), FEC_FEATURE.to_owned()]
}

#[test]
fn noise_messages_with_features_decode_in_263() {
    let conn_id: common::Uuid = uuid::Uuid::new_v4().into();
    let msg1 = peer_rpc::PeerConnNoiseMsg1Pb {
        version: 1,
        a_network_name: "giga".to_owned(),
        a_session_generation: Some(7),
        a_conn_id: Some(conn_id),
        client_encryption_algorithm: wire_encryption_algorithm("aes-gcm"),
        features: local_27_features(),
    };
    let legacy = legacy_263::PeerConnNoiseMsg1Pb::decode(msg1.encode_to_vec().as_slice()).unwrap();
    assert_eq!(legacy.version, 1);
    assert_eq!(legacy.a_network_name, "giga");
    assert_eq!(legacy.a_session_generation, Some(7));
    assert_eq!(legacy.a_conn_id, Some(conn_id));
    assert_eq!(legacy.client_encryption_algorithm, "aes-gcm");

    let msg2 = peer_rpc::PeerConnNoiseMsg2Pb {
        b_network_name: "giga".to_owned(),
        role_hint: 1,
        action: peer_rpc::PeerConnSessionActionPb::Sync as i32,
        b_session_generation: 3,
        root_key_32: Some(vec![9; 32]),
        initial_epoch: 4,
        b_conn_id: Some(conn_id),
        a_conn_id_echo: Some(conn_id),
        secret_proof_32: Some(vec![5; 32]),
        server_encryption_algorithm: wire_encryption_algorithm("aes-gcm"),
        features: local_27_features(),
    };
    let legacy = legacy_263::PeerConnNoiseMsg2Pb::decode(msg2.encode_to_vec().as_slice()).unwrap();
    assert_eq!(legacy.b_network_name, "giga");
    assert_eq!(legacy.role_hint, 1);
    assert_eq!(
        legacy.action,
        peer_rpc::PeerConnSessionActionPb::Sync as i32
    );
    assert_eq!(legacy.b_session_generation, 3);
    assert_eq!(legacy.root_key_32, Some(vec![9; 32]));
    assert_eq!(legacy.initial_epoch, 4);
    assert_eq!(legacy.secret_proof_32, Some(vec![5; 32]));
    assert_eq!(legacy.server_encryption_algorithm, "aes-gcm");
}

#[test]
fn handshakes_from_263_classify_as_legacy() {
    let legacy = legacy_263::PeerConnNoiseMsg1Pb {
        version: 1,
        a_network_name: "giga".to_owned(),
        client_encryption_algorithm: "aes-gcm".to_owned(),
        ..Default::default()
    };
    let decoded = peer_rpc::PeerConnNoiseMsg1Pb::decode(legacy.encode_to_vec().as_slice()).unwrap();
    assert!(decoded.features.is_empty());
    assert!(is_legacy_263_peer(&decoded.features));

    // 2.6.3 sends `features: Vec::new()` in HandshakeRequest
    // (peers/peer_conn.rs:530, 1228, 1848).
    let request = peer_rpc::HandshakeRequest {
        magic: 0xd1e1a5e1,
        my_peer_id: 9,
        version: 1,
        features: Vec::new(),
        network_name: "giga".to_owned(),
        network_secret_digest: vec![0; 32],
    };
    let decoded = peer_rpc::HandshakeRequest::decode(request.encode_to_vec().as_slice()).unwrap();
    assert!(is_legacy_263_peer(&decoded.features));
    assert!(!is_legacy_263_peer(&local_27_features()));
}

#[test]
fn encryption_names_agree_with_263_in_both_directions() {
    // What a 2.7.1 node configured with `configured` sends, and the cipher it
    // uses itself, must be what a 2.6.3 peer derives from the name.
    for configured in [
        "aes-gcm",
        "AES-GCM",
        "openssl-aes-gcm",
        "aes-256-gcm",
        "openssl-aes-256-gcm",
        "chacha20",
        "chacha20-poly1305",
        "openssl-chacha20",
        "xor",
    ] {
        let sent = wire_encryption_algorithm(configured);
        assert_eq!(
            legacy_263::cipher_for(&sent),
            peer_announced_encryption_algorithm(configured),
            "{configured}"
        );
    }

    // A 2.6.3 peer with an empty or unknown name encrypts with aes-gcm; the
    // 2.7.1 side must decrypt with the same cipher.
    for announced in ["", "typo", "aes-gcm", "Aes-256-GCM", "chacha20", "xor"] {
        assert_eq!(
            peer_announced_encryption_algorithm(announced),
            legacy_263::cipher_for(announced),
            "{announced:?}"
        );
    }
}

#[test]
fn route_and_hole_punch_extensions_decode_in_263() {
    let response = peer_rpc::SyncRouteInfoResponse {
        is_initiator: true,
        session_id: 42,
        error: Some(peer_rpc::SyncRouteInfoError::Stopped as i32),
        missing_peer_ids: vec![1, 2],
        missing_conn_peer_ids: vec![3],
    };
    let legacy =
        legacy_263::SyncRouteInfoResponse::decode(response.encode_to_vec().as_slice()).unwrap();
    assert!(legacy.is_initiator);
    assert_eq!(legacy.session_id, 42);
    assert_eq!(
        legacy.error,
        Some(peer_rpc::SyncRouteInfoError::Stopped as i32)
    );

    // 2.7.1 fills connector_addr with the first candidate
    // (connectivity/direct/mod.rs), which is all 2.6.3 reads.
    let first: common::SocketAddr = "198.51.100.7:40000"
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .into();
    let second: common::SocketAddr = "[2001:db8::7]:40000"
        .parse::<std::net::SocketAddr>()
        .unwrap()
        .into();
    let request = peer_rpc::SendUdpHolePunchPacketRequest {
        connector_addr: Some(first),
        listener_port: 11021,
        preferred_src_ipv6: None,
        connector_addrs: vec![first, second],
    };
    let legacy =
        legacy_263::SendUdpHolePunchPacketRequest::decode(request.encode_to_vec().as_slice())
            .unwrap();
    assert_eq!(legacy.connector_addr, Some(first));
    assert_eq!(legacy.listener_port, 11021);

    let request = peer_rpc::SelectPunchListenerRequest {
        force_new: true,
        prefer_port_mapping: false,
        transaction_id: Some(77),
    };
    let legacy =
        legacy_263::SelectPunchListenerRequest::decode(request.encode_to_vec().as_slice()).unwrap();
    assert!(legacy.force_new);

    // A 2.6.3 server never echoes the transaction id; 2.7.1 must read that as
    // absent (connectivity/hole_punch/udp/client.rs accepts a missing echo).
    let legacy = legacy_263::SelectPunchListenerResponse {
        listener_mapped_addr: Some(first),
    };
    let decoded =
        peer_rpc::SelectPunchListenerResponse::decode(legacy.encode_to_vec().as_slice()).unwrap();
    assert_eq!(decoded.listener_mapped_addr, Some(first));
    assert_eq!(decoded.transaction_id, None);
}

/// A least-cost relay handshake as 2.7.1 sends it
/// (relay_peer_map.rs `send_handshake_packet`).
fn latency_first_relay_handshake(packet_type: PacketType) -> ZCPacket {
    let mut packet = ZCPacket::new_with_payload(b"noise handshake");
    packet.fill_peer_manager_hdr(1, 3, packet_type as u8);
    packet
        .mut_peer_manager_header()
        .unwrap()
        .set_latency_first(true);
    packet
}

#[test]
fn relay_handshake_through_a_263_hop_keeps_its_direct_path() {
    // Node 1 (2.7.1) relays a handshake to node 3 through node 2 (2.6.3).
    // Node 2 has a direct link to 3, but its latency-first next hop toward 3
    // is node 4.
    for packet_type in [PacketType::RelayHandshake, PacketType::RelayHandshakeAck] {
        let mut packet = latency_first_relay_handshake(packet_type);
        let flags = header_bytes(&packet)[FLAGS_BYTE];
        assert_eq!(
            legacy_263::forward_path(flags, 3, true, Some(4)),
            ForwardPath::RelayLayer,
            "unguarded, 2.6.3 hands the handshake to its relay layer"
        );
        assert!(
            legacy_263::relay_layer_reencrypts(flags),
            "and its relay layer would encrypt the Noise message with its own session"
        );

        assert!(guard_relay_handshake_for_next_hop(
            &mut packet,
            3,
            2,
            || true
        ));
        let flags = header_bytes(&packet)[FLAGS_BYTE];
        assert_eq!(
            legacy_263::forward_path(flags, 3, true, Some(4)),
            ForwardPath::Direct
        );
        assert_eq!(
            packet.peer_manager_header().unwrap().packet_type,
            packet_type as u8
        );
    }
}

#[test]
fn relay_handshake_guard_is_limited_to_263_intermediate_hops() {
    // A 2.7 next hop forwards without re-encrypting, so upstream's
    // latency-first handshake routing stays.
    let mut packet = latency_first_relay_handshake(PacketType::RelayHandshake);
    assert!(!guard_relay_handshake_for_next_hop(
        &mut packet,
        3,
        2,
        || false
    ));
    assert!(packet.peer_manager_header().unwrap().is_latency_first());

    // The destination itself is the next hop: nothing forwards the packet.
    let mut packet = latency_first_relay_handshake(PacketType::RelayHandshakeAck);
    assert!(!guard_relay_handshake_for_next_hop(
        &mut packet,
        3,
        3,
        || true
    ));
    assert!(packet.peer_manager_header().unwrap().is_latency_first());

    // Data and RPC keep latency-first routing through 2.6.3 hops: they are
    // already encrypted end to end, which 2.6.3's relay layer leaves alone.
    for packet_type in [PacketType::Data, PacketType::RpcReq] {
        let mut packet = ZCPacket::new_with_payload(b"payload");
        packet.fill_peer_manager_hdr(1, 3, packet_type as u8);
        let header = packet.mut_peer_manager_header().unwrap();
        header.set_latency_first(true);
        header.set_encrypted(true);
        assert!(!guard_relay_handshake_for_next_hop(
            &mut packet,
            3,
            2,
            || true
        ));
        let flags = header_bytes(&packet)[FLAGS_BYTE];
        assert!(legacy_263::flag(flags, LegacyFlags::LATENCY_FIRST));
        assert!(!legacy_263::relay_layer_reencrypts(flags));
    }
}
