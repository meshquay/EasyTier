use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

use crate::{
    config::{P2pPolicyFlags, PeerId},
    proto::common::{NatType, PeerFeatureFlag},
};

use super::{
    super::{
        policy::{
            peer_supports_faketcp_punch, should_background_p2p_with_peer, should_try_p2p_with_peer,
        },
        tcp::is_symmetric_tcp_nat,
    },
    UdpNatType,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpPunchCandidate {
    pub peer_id: PeerId,
    pub udp_nat_type: NatType,
    pub tcp_nat_type: NatType,
    pub feature_flag: Option<PeerFeatureFlag>,
    pub has_direct_connection: bool,
    pub has_recent_traffic: bool,
}

/// How long a peer goes without a direct connection before UDP punching joins
/// FakeTCP punching: long enough for two FakeTCP rounds (15 s each) and the
/// backoff between them. Giga's release value; StreamTier waits 120 s.
pub const UDP_FALLBACK_AFTER: Duration = Duration::from_secs(40);

/// With FakeTCP punching on, UDP punching is the fallback, but only between
/// two nodes that both punch FakeTCP. The caller consults the gate only when
/// this node punches FakeTCP; the gate checks the peer's
/// `supports_faketcp_punch` bit. A peer without the bit (every client on the
/// 2.6.3 core) gets UDP punching at once, as before FakeTCP. A capable peer
/// gets it at once when both TCP NATs are symmetric, since no FakeTCP round
/// can start between them, and otherwise after `UDP_FALLBACK_AFTER` without a
/// direct connection. FakeTCP keeps punching meanwhile, and once it gets
/// through it carries the data while the UDP connection stays open as a
/// standby (see `Peer::select_conn`). A peer `udp_only` names gets UDP
/// punching at once, since FakeTCP never punches it.
#[derive(Debug, Default)]
pub struct UdpFallbackGate {
    relayed_since: Mutex<HashMap<PeerId, Instant>>,
}

impl UdpFallbackGate {
    pub fn admit(
        &self,
        now: Instant,
        my_tcp_nat_type: NatType,
        candidates: Vec<UdpPunchCandidate>,
        udp_only: impl Fn(PeerId) -> bool,
    ) -> Vec<UdpPunchCandidate> {
        let mut relayed_since = self.relayed_since.lock().unwrap();
        relayed_since.retain(|peer_id, _| {
            candidates
                .iter()
                .any(|candidate| candidate.peer_id == *peer_id && !candidate.has_direct_connection)
        });
        candidates
            .into_iter()
            .filter(|candidate| {
                if candidate.has_direct_connection {
                    return false;
                }
                let since = *relayed_since.entry(candidate.peer_id).or_insert(now);
                let faketcp_impossible =
                    !peer_supports_faketcp_punch(candidate.feature_flag.as_ref())
                        || (is_symmetric_tcp_nat(my_tcp_nat_type)
                            && is_symmetric_tcp_nat(candidate.tcp_nat_type));
                faketcp_impossible
                    || udp_only(candidate.peer_id)
                    || now.duration_since(since) >= UDP_FALLBACK_AFTER
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
pub struct UdpPunchTaskInfo {
    pub dst_peer_id: PeerId,
    pub dst_nat_type: UdpNatType,
    pub my_nat_type: UdpNatType,
}

pub fn collect_udp_punch_tasks<I, F>(
    my_peer_id: PeerId,
    my_nat_type: UdpNatType,
    policy: P2pPolicyFlags,
    candidates: I,
    is_blacklisted: F,
) -> Vec<UdpPunchTaskInfo>
where
    I: IntoIterator<Item = UdpPunchCandidate>,
    F: Fn(PeerId) -> bool,
{
    if my_nat_type.is_open() {
        return Vec::new();
    }

    candidates
        .into_iter()
        .filter_map(|candidate| {
            let static_allowed = should_background_p2p_with_peer(
                candidate.feature_flag.as_ref(),
                false,
                policy.lazy_p2p,
                policy.disable_p2p,
                policy.need_p2p,
            );
            let dynamic_allowed = should_try_p2p_with_peer(
                candidate.feature_flag.as_ref(),
                false,
                policy.disable_p2p,
                policy.need_p2p,
            ) && candidate.has_recent_traffic;
            if !static_allowed && !dynamic_allowed {
                return None;
            }

            let peer_id = candidate.peer_id;
            if is_blacklisted(peer_id) || candidate.has_direct_connection {
                return None;
            }

            let peer_nat_type = candidate.udp_nat_type.into();
            if !my_nat_type.can_punch_hole_as_client(
                peer_nat_type,
                my_peer_id,
                peer_id,
                policy.disable_sym_hole_punching,
            ) {
                return None;
            }

            Some(UdpPunchTaskInfo {
                dst_peer_id: peer_id,
                dst_nat_type: peer_nat_type,
                my_nat_type,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::common::PeerFeatureFlag;

    fn candidate(peer_id: PeerId, udp_nat_type: NatType) -> UdpPunchCandidate {
        UdpPunchCandidate {
            peer_id,
            udp_nat_type,
            tcp_nat_type: NatType::FullCone,
            feature_flag: Some(PeerFeatureFlag::default()),
            has_direct_connection: false,
            has_recent_traffic: false,
        }
    }

    fn collect(
        my_peer_id: PeerId,
        my_nat_type: NatType,
        policy: P2pPolicyFlags,
        candidates: Vec<UdpPunchCandidate>,
    ) -> Vec<UdpPunchTaskInfo> {
        collect_udp_punch_tasks(my_peer_id, my_nat_type.into(), policy, candidates, |_| {
            false
        })
    }

    #[test]
    fn open_nat_does_not_start_udp_punch_tasks() {
        let tasks = collect(
            1,
            NatType::OpenInternet,
            P2pPolicyFlags::default(),
            vec![candidate(2, NatType::PortRestricted)],
        );

        assert!(tasks.is_empty());
    }

    #[test]
    fn lazy_p2p_allows_recent_traffic_without_need_p2p_flag() {
        let mut idle = candidate(2, NatType::PortRestricted);
        idle.feature_flag = Some(PeerFeatureFlag {
            need_p2p: false,
            ..Default::default()
        });

        let mut active = idle.clone();
        active.peer_id = 3;
        active.has_recent_traffic = true;

        let tasks = collect(
            1,
            NatType::PortRestricted,
            P2pPolicyFlags {
                lazy_p2p: true,
                ..Default::default()
            },
            vec![idle, active],
        );

        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].dst_peer_id, 3);
    }

    #[test]
    fn skips_blacklisted_and_directly_connected_candidates() {
        let mut direct = candidate(2, NatType::PortRestricted);
        direct.has_direct_connection = true;

        let tasks = collect_udp_punch_tasks(
            1,
            NatType::PortRestricted.into(),
            P2pPolicyFlags::default(),
            vec![direct, candidate(3, NatType::PortRestricted)],
            |peer_id| peer_id == 3,
        );

        assert!(tasks.is_empty());
    }

    #[test]
    fn filters_candidates_by_udp_nat_method() {
        let tasks = collect(
            1,
            NatType::PortRestricted,
            P2pPolicyFlags::default(),
            vec![
                candidate(2, NatType::Symmetric),
                candidate(3, NatType::PortRestricted),
            ],
        );

        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].dst_peer_id, 3);
        assert_eq!(tasks[0].dst_nat_type, NatType::PortRestricted.into());
    }

    #[test]
    fn easy_symmetric_pair_uses_lower_peer_id_as_initiator() {
        let tasks = collect(
            1,
            NatType::SymmetricEasyInc,
            P2pPolicyFlags::default(),
            vec![candidate(2, NatType::SymmetricEasyDec)],
        );
        assert_eq!(tasks.len(), 1);

        let tasks = collect(
            2,
            NatType::SymmetricEasyInc,
            P2pPolicyFlags::default(),
            vec![candidate(1, NatType::SymmetricEasyDec)],
        );
        assert!(tasks.is_empty());
    }

    /// A peer that advertises FakeTCP punching, as a node with FakeTCP on does.
    fn capable(peer_id: PeerId, udp_nat_type: NatType) -> UdpPunchCandidate {
        UdpPunchCandidate {
            feature_flag: Some(PeerFeatureFlag {
                supports_faketcp_punch: true,
                ..Default::default()
            }),
            ..candidate(peer_id, udp_nat_type)
        }
    }

    fn admitted(
        gate: &UdpFallbackGate,
        now: Instant,
        my_tcp: NatType,
        candidates: Vec<UdpPunchCandidate>,
    ) -> Vec<PeerId> {
        gate.admit(now, my_tcp, candidates, |_| false)
            .into_iter()
            .map(|candidate| candidate.peer_id)
            .collect()
    }

    #[test]
    fn udp_waits_for_faketcp_while_a_faketcp_round_can_start() {
        let gate = UdpFallbackGate::default();
        let start = Instant::now();
        let mut symmetric_peer = capable(2, NatType::PortRestricted);
        symmetric_peer.tcp_nat_type = NatType::Symmetric;
        let cone_peer = capable(3, NatType::PortRestricted);
        let peers = || vec![symmetric_peer.clone(), cone_peer.clone()];

        assert!(admitted(&gate, start, NatType::FullCone, peers()).is_empty());
        let almost = start + UDP_FALLBACK_AFTER - Duration::from_secs(1);
        assert!(admitted(&gate, almost, NatType::FullCone, peers()).is_empty());
        assert_eq!(
            admitted(
                &gate,
                start + UDP_FALLBACK_AFTER,
                NatType::FullCone,
                peers()
            ),
            [2, 3]
        );
    }

    #[test]
    fn udp_starts_at_once_when_both_tcp_nats_are_symmetric() {
        let gate = UdpFallbackGate::default();
        let mut symmetric_peer = capable(2, NatType::PortRestricted);
        symmetric_peer.tcp_nat_type = NatType::Symmetric;
        let cone_peer = capable(3, NatType::PortRestricted);
        let unknown_peer = UdpPunchCandidate {
            tcp_nat_type: NatType::Unknown,
            ..capable(4, NatType::PortRestricted)
        };

        let now = Instant::now();
        assert_eq!(
            admitted(
                &gate,
                now,
                NatType::Symmetric,
                vec![symmetric_peer, cone_peer, unknown_peer]
            ),
            [2]
        );
    }

    #[test]
    fn a_direct_connection_restarts_the_wait() {
        let gate = UdpFallbackGate::default();
        let start = Instant::now();
        let relayed = capable(2, NatType::PortRestricted);
        let direct = UdpPunchCandidate {
            has_direct_connection: true,
            ..relayed.clone()
        };

        assert!(admitted(&gate, start, NatType::FullCone, vec![relayed.clone()]).is_empty());
        let later = start + UDP_FALLBACK_AFTER;
        assert!(admitted(&gate, later, NatType::FullCone, vec![direct]).is_empty());
        assert!(admitted(&gate, later, NatType::FullCone, vec![relayed.clone()]).is_empty());
        assert_eq!(
            admitted(
                &gate,
                later + UDP_FALLBACK_AFTER,
                NatType::FullCone,
                vec![relayed]
            ),
            [2]
        );
    }

    #[test]
    fn a_udp_only_peer_starts_at_once() {
        let gate = UdpFallbackGate::default();
        let peers = vec![
            capable(2, NatType::PortRestricted),
            capable(3, NatType::PortRestricted),
        ];

        let admitted: Vec<PeerId> = gate
            .admit(Instant::now(), NatType::FullCone, peers, |peer_id| {
                peer_id == 3
            })
            .into_iter()
            .map(|candidate| candidate.peer_id)
            .collect();
        assert_eq!(admitted, [3]);
    }

    #[test]
    fn udp_starts_at_once_for_a_peer_without_the_faketcp_bit() {
        // A FakeTCP node (the gateway) and a client on the 2.6.3 core, which
        // never sets the bit: UDP punching starts at once, as before FakeTCP,
        // while a capable peer in the same pass waits.
        let gate = UdpFallbackGate::default();
        let old_client = candidate(2, NatType::PortRestricted);
        let no_flags = UdpPunchCandidate {
            feature_flag: None,
            ..candidate(3, NatType::PortRestricted)
        };
        let capable_peer = capable(4, NatType::PortRestricted);
        let peers = || vec![old_client.clone(), no_flags.clone(), capable_peer.clone()];

        let start = Instant::now();
        assert_eq!(admitted(&gate, start, NatType::FullCone, peers()), [2, 3]);
        let almost = start + UDP_FALLBACK_AFTER - Duration::from_secs(1);
        assert_eq!(admitted(&gate, almost, NatType::FullCone, peers()), [2, 3]);
        assert_eq!(
            admitted(
                &gate,
                start + UDP_FALLBACK_AFTER,
                NatType::FullCone,
                peers()
            ),
            [2, 3, 4]
        );
    }

    #[test]
    fn udp_waits_only_while_the_peer_advertises_faketcp() {
        let gate = UdpFallbackGate::default();
        let start = Instant::now();
        let peer = capable(2, NatType::PortRestricted);
        assert!(admitted(&gate, start, NatType::FullCone, vec![peer.clone()]).is_empty());

        // The peer restarts without FakeTCP: its route now lacks the bit.
        let restarted = UdpPunchCandidate {
            feature_flag: Some(PeerFeatureFlag::default()),
            ..peer
        };
        assert_eq!(
            admitted(
                &gate,
                start + Duration::from_secs(1),
                NatType::FullCone,
                vec![restarted]
            ),
            [2]
        );
    }

    #[test]
    fn disabling_symmetric_hole_punch_keeps_sym_to_cone_as_cone_method() {
        let tasks = collect(
            1,
            NatType::Symmetric,
            P2pPolicyFlags {
                disable_sym_hole_punching: true,
                ..Default::default()
            },
            vec![candidate(2, NatType::PortRestricted)],
        );

        assert_eq!(tasks.len(), 1);
        assert_eq!(tasks[0].dst_peer_id, 2);
    }
}
