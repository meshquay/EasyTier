//! Wire guards for peers that still run Giga's EasyTier 2.6.3 core.
//!
//! Giga keeps 2.6.3 nodes (the VPS authority, clients 0.1.46-0.1.51 and the
//! phones) in the same network as 2.7.1 nodes for months. 2.6.3 cannot be
//! updated quickly, so the 2.7.1 side must not send what 2.6.3 mishandles.
//! `docs/giga-interop-263-271.md` lists every wire difference and why each
//! guard exists.
//!
//! A 2.6.3 node is recognised by its peer-connection handshake: 2.6.3 always
//! sends an empty `features` list (legacy `HandshakeRequest` and Noise
//! messages alike), while every 2.7 connection advertises
//! `liveness-echo-v1`. Only direct peers can be classified this way, which is
//! enough: every guard below concerns the next hop or the connected peer.

use crate::{
    config::{EncryptionAlgorithm, PeerId},
    packet::{PacketType, ZCPacket},
};

use super::peer_conn_liveness::FEATURE as LIVENESS_ECHO_FEATURE;

/// The handshake feature that marks a peer as running the 2.7 wire. 2.6.3
/// never advertises any feature.
pub(crate) const WIRE_27_MARKER_FEATURE: &str = LIVENESS_ECHO_FEATURE;

/// True when a peer's handshake features identify a 2.6.3 (pre-2.7) node.
pub(crate) fn is_legacy_263_peer(remote_features: &[String]) -> bool {
    !remote_features
        .iter()
        .any(|feature| feature == WIRE_27_MARKER_FEATURE)
}

/// The algorithm name to put into Noise and relay handshakes.
///
/// 2.6.3 parses only the canonical names (`xor`, `aes-gcm`, `aes-256-gcm`,
/// `chacha20`) and silently uses `aes-gcm` for anything else, so an alias
/// such as `chacha20-poly1305` would make both ends pick different ciphers.
/// Unknown names are passed through unchanged; local configuration is
/// validated elsewhere.
pub(crate) fn wire_encryption_algorithm(configured: &str) -> String {
    configured
        .parse::<EncryptionAlgorithm>()
        .map(|algorithm| algorithm.to_string())
        .unwrap_or_else(|_| configured.to_owned())
}

/// The algorithm a peer actually uses for the name it announced.
///
/// 2.6.3 encrypts with `aes-gcm` when its own configured name is empty or
/// unknown (2.6.3 `peers/encrypt/mod.rs` `create_encryptor`), so decrypting
/// its traffic needs the same fallback. Known names, aliases included, map
/// to their canonical name.
pub(crate) fn peer_announced_encryption_algorithm(announced: &str) -> String {
    match announced.parse::<EncryptionAlgorithm>() {
        Ok(algorithm) => algorithm.to_string(),
        Err(_) => {
            tracing::warn!(
                announced,
                "peer announced an unknown encryption algorithm, using the 2.6.3 default aes-gcm"
            );
            EncryptionAlgorithm::AesGcm.to_string()
        }
    }
}

/// Clear LATENCY_FIRST on a relay handshake before it reaches a 2.6.3 hop.
///
/// 2.7 marks relay handshakes (packet types 20/21) as latency-first. A 2.6.3
/// hop that receives a latency-first packet whose least-cost next hop is not
/// the destination passes it to its relay layer, which encrypts every packet
/// not yet encrypted with the hop's own session (2.6.3
/// `peers/peer_manager.rs` `send_msg_internal`, `peers/relay_peer_map.rs`
/// `send_msg`). The destination then cannot read the Noise message and the
/// relay session never forms. Unmarked handshakes take 2.6.3's direct path
/// whenever the destination is a direct peer of that hop, as between two
/// 2.6.3 nodes.
///
/// `next_hop_is_legacy` is evaluated only for a latency-first relay handshake
/// that another node must forward, so ordinary traffic pays nothing.
/// Returns true when the flag was cleared.
pub(crate) fn guard_relay_handshake_for_next_hop(
    msg: &mut ZCPacket,
    dst_peer_id: PeerId,
    next_hop: PeerId,
    next_hop_is_legacy: impl FnOnce() -> bool,
) -> bool {
    if next_hop == dst_peer_id {
        return false;
    }
    let is_latency_first_relay_handshake = |packet: &ZCPacket| {
        packet.peer_manager_header().is_some_and(|header| {
            (header.packet_type == PacketType::RelayHandshake as u8
                || header.packet_type == PacketType::RelayHandshakeAck as u8)
                && header.is_latency_first()
        })
    };
    // Handshakes are never batched with other packets; check the first.
    if !is_latency_first_relay_handshake(msg) || !next_hop_is_legacy() {
        return false;
    }
    let mut cleared = false;
    msg.for_each_packet_mut(|packet| {
        if is_latency_first_relay_handshake(packet) {
            packet
                .mut_peer_manager_header()
                .unwrap()
                .set_latency_first(false);
            cleared = true;
        }
    });
    cleared
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_or_unmarked_features_are_legacy() {
        assert!(is_legacy_263_peer(&[]));
        assert!(is_legacy_263_peer(&["udp-fec-v1".to_owned()]));
        assert!(!is_legacy_263_peer(&[
            "udp-fec-v1".to_owned(),
            WIRE_27_MARKER_FEATURE.to_owned()
        ]));
    }

    #[test]
    fn wire_names_are_the_canonical_263_names() {
        for (configured, sent) in [
            ("aes-gcm", "aes-gcm"),
            ("AES-GCM", "aes-gcm"),
            ("openssl-aes-gcm", "aes-gcm"),
            ("aes-256-gcm", "aes-256-gcm"),
            ("openssl-aes-256-gcm", "aes-256-gcm"),
            ("chacha20", "chacha20"),
            ("chacha20-poly1305", "chacha20"),
            ("openssl-chacha20", "chacha20"),
            ("xor", "xor"),
        ] {
            assert_eq!(wire_encryption_algorithm(configured), sent, "{configured}");
        }
        assert_eq!(wire_encryption_algorithm("future-cipher"), "future-cipher");
    }

    #[test]
    fn unknown_or_empty_peer_names_follow_the_263_fallback() {
        assert_eq!(peer_announced_encryption_algorithm(""), "aes-gcm");
        assert_eq!(peer_announced_encryption_algorithm("typo"), "aes-gcm");
        assert_eq!(
            peer_announced_encryption_algorithm("chacha20-poly1305"),
            "chacha20"
        );
        assert_eq!(peer_announced_encryption_algorithm("xor"), "xor");
    }
}
