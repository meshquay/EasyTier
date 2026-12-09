use std::{
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
};

use async_trait::async_trait;
use quanta::Instant;

use crate::{
    config::{P2pPolicyFlags, PeerId},
    foundation::task::ExternalTaskSignal,
    peers::{PeerConnectionOrigin, peer_manager::PeerManagerCore},
    proto::{
        common::NatType,
        peer_rpc::{
            TcpHolePunchRpc, TcpHolePunchRpcClientFactory, UdpHolePunchRpc,
            UdpHolePunchRpcClientFactory,
        },
        rpc_types::{controller::BaseController, handler::Handler},
    },
    tunnel::Tunnel,
};

use super::{
    HolePunchRpcRegistry, HolePunchTunnelSink,
    tcp::{FakeTcpPunchOptions, TcpHolePunchPeerSource, TcpPunchCandidate},
    udp::{UdpHolePunchPeerSource, UdpHolePunchRpcSource, UdpPunchCandidate},
};

#[async_trait]
impl UdpHolePunchPeerSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn p2p_policy_flags(&self) -> P2pPolicyFlags {
        PeerManagerCore::p2p_policy_flags(self)
    }

    async fn candidates(&self) -> Vec<UdpPunchCandidate> {
        let now = Instant::now();
        let peer_map = self.get_peer_map();
        let candidates: Vec<UdpPunchCandidate> = self
            .list_route_snapshots()
            .await
            .into_iter()
            .filter_map(|route| {
                let udp_nat_type = route
                    .stun_info
                    .as_ref()
                    .map(|info| info.udp_nat_type)
                    .unwrap_or_default();
                let Ok(udp_nat_type) = crate::proto::common::NatType::try_from(udp_nat_type) else {
                    return None;
                };
                let tcp_nat_type = route
                    .stun_info
                    .as_ref()
                    .map(|info| info.tcp_nat_type)
                    .and_then(|nat_type| NatType::try_from(nat_type).ok())
                    .unwrap_or(NatType::Unknown);
                Some(UdpPunchCandidate {
                    peer_id: route.peer_id,
                    udp_nat_type,
                    tcp_nat_type,
                    feature_flag: route.feature_flag,
                    supports_faketcp_punch: route.supports_faketcp_punch,
                    has_direct_connection: peer_map.has_peer(route.peer_id),
                    has_recent_traffic: self.has_recent_traffic(route.peer_id, now),
                })
            })
            .collect();
        // Giga (S3): a peer's UDP punch RPCs refuse a caller without the
        // hole-punch entitlement (`hole_punch_caller_entitled`), so this node
        // does not start UDP punching toward such a peer either.
        let mut entitled = Vec::with_capacity(candidates.len());
        for candidate in candidates {
            if PeerManagerCore::check_hole_punch_entitlement(self, candidate.peer_id).await {
                entitled.push(candidate);
            }
        }
        entitled
    }

    /// The local half of the UDP fallback gate, the same test as the
    /// `supports_faketcp_punch` bit this node advertises: FakeTCP rounds run
    /// only while TCP hole punching runs.
    fn faketcp_hole_punching_enabled(&self) -> bool {
        PeerManagerCore::faketcp_hole_punching_enabled(self)
            && !PeerManagerCore::tcp_hole_punching_disabled(self)
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        PeerManagerCore::p2p_demand_notify(self)
    }

    fn is_local_virtual_ip(&self, ip: &IpAddr) -> bool {
        PeerManagerCore::is_local_virtual_ip(self, ip)
    }

    async fn is_easytier_managed_ipv6(&self, ip: &Ipv6Addr) -> bool {
        PeerManagerCore::is_easytier_managed_ipv6(self, ip).await
    }
}

#[async_trait]
impl UdpHolePunchRpcSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    async fn hole_punch_caller_entitled(&self, peer_id: PeerId) -> bool {
        PeerManagerCore::check_hole_punch_entitlement(self, peer_id).await
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn UdpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_client()
            .scoped_client::<UdpHolePunchRpcClientFactory<BaseController>>(
                PeerManagerCore::my_peer_id(self),
                dst_peer_id,
                PeerManagerCore::network_name(self).to_owned(),
            )
    }
}

#[async_trait]
impl HolePunchTunnelSink for PeerManagerCore {
    async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()> {
        self.add_client_tunnel_with_peer_id_hint(tunnel, origin, None)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }

    async fn add_server_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()> {
        self.add_tunnel_as_server_with_origin(tunnel, origin)
            .await
            .map(|_| ())
            .map_err(anyhow::Error::from)
    }
}

#[async_trait]
impl TcpHolePunchPeerSource for PeerManagerCore {
    fn local_peer_id(&self) -> PeerId {
        PeerManagerCore::my_peer_id(self)
    }

    fn p2p_policy_flags(&self) -> P2pPolicyFlags {
        PeerManagerCore::p2p_policy_flags(self)
    }

    fn tcp_hole_punching_disabled(&self) -> bool {
        PeerManagerCore::tcp_hole_punching_disabled(self)
    }

    fn faketcp_hole_punching_enabled(&self) -> bool {
        PeerManagerCore::faketcp_hole_punching_enabled(self)
    }

    fn faketcp_punch_options(&self) -> FakeTcpPunchOptions {
        PeerManagerCore::faketcp_punch_options(self)
    }

    fn overlay_ipv4(&self) -> Option<cidr::Ipv4Inet> {
        PeerManagerCore::virtual_ipv4(self)
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
        PeerManagerCore::p2p_demand_notify(self)
    }

    async fn candidates(&self) -> Vec<TcpPunchCandidate> {
        let now = Instant::now();
        let peer_map = self.get_peer_map();
        // A UDP punch is FakeTCP's fallback, so a peer reached only through
        // one is still FakeTCP's to punch. Only a peer that advertises FakeTCP
        // gets this; for any other peer a UDP punch ends TCP punching, as
        // before FakeTCP.
        let faketcp_first = PeerManagerCore::faketcp_hole_punching_enabled(self);
        let mut candidates = Vec::new();
        for route in self.list_route_snapshots().await {
            // Giga (S3): a peer without the direct-TCP entitlement is no
            // candidate for TCP or FakeTCP punching at all.
            if !PeerManagerCore::check_hole_punch_entitlement(self, route.peer_id).await {
                continue;
            }
            candidates.push(TcpPunchCandidate {
                peer_id: route.peer_id,
                tcp_nat_type: route
                    .stun_info
                    .as_ref()
                    .map(|info| info.tcp_nat_type)
                    .and_then(|nat_type| NatType::try_from(nat_type).ok())
                    .unwrap_or(NatType::Unknown),
                feature_flag: route.feature_flag,
                supports_faketcp_punch: route.supports_faketcp_punch,
                has_direct_connection: if faketcp_first && route.supports_faketcp_punch {
                    peer_map.has_peer_beyond_udp_punch(route.peer_id)
                } else {
                    peer_map.has_peer(route.peer_id)
                },
                has_recent_traffic: self.has_recent_traffic(route.peer_id, now),
            });
        }
        candidates
    }

    /// The hole-punch form of the check: unknown peer ids and this node's
    /// own id are refused too, since an RPC caller id is sender-written.
    async fn direct_tcp_entitled(&self, peer_id: PeerId) -> bool {
        PeerManagerCore::check_hole_punch_entitlement(self, peer_id).await
    }

    /// Reads the route info directly, whatever the candidate filters.
    async fn peer_supports_faketcp_punch(&self, peer_id: PeerId) -> bool {
        PeerManagerCore::peer_supports_faketcp_punch(self, peer_id).await
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_client()
            .scoped_client::<TcpHolePunchRpcClientFactory<BaseController>>(
                PeerManagerCore::my_peer_id(self),
                dst_peer_id,
                PeerManagerCore::network_name(self).to_owned(),
            )
    }
}

#[async_trait]
impl HolePunchRpcRegistry for PeerManagerCore {
    fn register_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>,
    {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_server()
            .registry()
            .register(service, PeerManagerCore::network_name(self));
    }

    fn unregister_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>,
    {
        PeerManagerCore::get_peer_rpc_mgr(self)
            .rpc_server()
            .registry()
            .unregister(service, PeerManagerCore::network_name(self));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::peers::peer_manager::{
        DIRECT_TCP_ENTITLEMENT_GROUP,
        direct_tcp_entitlement_tests::{connect, start_admin, start_credential_node, wait_until},
    };

    /// Giga (S3): A and B are admins; credential peers C (unentitled) and D
    /// (entitled) hang off B, and A knows both. Returns A, B, C and D.
    async fn admins_with_two_credential_peers(a_id: u8, b_id: u8) -> [Arc<PeerManagerCore>; 4] {
        let a = start_admin(a_id).await;
        let b = start_admin(b_id).await;
        let (unentitled, _) = start_credential_node(&b, &["ordinary"]).await;
        let (entitled, _) =
            start_credential_node(&b, &["ordinary", DIRECT_TCP_ENTITLEMENT_GROUP]).await;
        let (server, _) = connect(
            &a,
            PeerConnectionOrigin::Manual,
            &b,
            PeerConnectionOrigin::Listener,
            "udp",
        )
        .await;
        server.unwrap();
        // An unentitled credential cannot hold any gated link, so both
        // credential peers use ungated in-process attached links.
        for client in [&unentitled, &entitled] {
            let (server, _) = connect(
                client,
                PeerConnectionOrigin::Attached,
                &b,
                PeerConnectionOrigin::Attached,
                "ring",
            )
            .await;
            server.unwrap();
        }
        let (c_id, d_id) = (unentitled.my_peer_id(), entitled.my_peer_id());
        wait_until("A to learn both credential peers' groups", || {
            let a = a.clone();
            async move {
                a.check_hole_punch_entitlement(d_id).await
                    && a.get_route()
                        .get_peer_groups(c_id)
                        .iter()
                        .any(|group| group == "ordinary")
            }
        })
        .await;
        assert!(!a.check_hole_punch_entitlement(c_id).await);
        [a, b, unentitled, entitled]
    }

    /// A's TCP hole-punch candidates leave C out, so neither a TCP nor a
    /// FakeTCP round is ever planned toward it.
    #[tokio::test]
    async fn tcp_punch_candidates_drop_unentitled_credential_peers() {
        let [a, b, unentitled, entitled] = admins_with_two_credential_peers(41, 42).await;
        let (c_id, d_id) = (unentitled.my_peer_id(), entitled.my_peer_id());

        let candidates: Vec<PeerId> = TcpHolePunchPeerSource::candidates(&*a)
            .await
            .into_iter()
            .map(|candidate| candidate.peer_id)
            .collect();
        assert!(candidates.contains(&d_id), "{candidates:?}");
        assert!(candidates.contains(&b.my_peer_id()), "{candidates:?}");
        assert!(!candidates.contains(&c_id), "{candidates:?}");

        for core in [a, b, unentitled, entitled] {
            core.clear_resources().await;
        }
    }

    /// A's UDP hole-punch candidates leave C out too: C's UDP punch RPCs
    /// would refuse A's calls, and A never starts UDP punching toward it.
    #[tokio::test]
    async fn udp_punch_candidates_drop_unentitled_credential_peers() {
        let [a, b, unentitled, entitled] = admins_with_two_credential_peers(43, 44).await;
        let (c_id, d_id) = (unentitled.my_peer_id(), entitled.my_peer_id());

        let candidates: Vec<PeerId> = UdpHolePunchPeerSource::candidates(&*a)
            .await
            .into_iter()
            .map(|candidate| candidate.peer_id)
            .collect();
        assert!(candidates.contains(&d_id), "{candidates:?}");
        assert!(candidates.contains(&b.my_peer_id()), "{candidates:?}");
        assert!(!candidates.contains(&c_id), "{candidates:?}");

        for core in [a, b, unentitled, entitled] {
            core.clear_resources().await;
        }
    }
}
