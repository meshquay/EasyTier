//! Giga: the peer RPC path records the calling peer on the server
//! controller (`BaseController::source_peer_id`). The direct-TCP entitlement
//! checks of the direct connector and the TCP hole-punch responder rely on it
//! (FakeTCP port plan, trap T-a).

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::sync::mpsc;

use crate::{
    config::{
        CoreConfig, NetworkIdentity, NodeConfig, PeerId,
        peers::{HostRoutingPolicy, PeerRuntimeConfig},
    },
    host::packet::host_packet_channel,
    packet::ZCPacket,
    peers::{
        peer_manager::{PeerManagerCore, PortablePeerManagerConfig},
        peer_rpc::{PeerRpcManager, PeerRpcManagerTransport},
    },
    proto::{
        common::{PeerFeatureFlag, StunInfo},
        peer_rpc::{
            GetGlobalPeerMapRequest, GetGlobalPeerMapResponse, PeerCenterRpc,
            PeerCenterRpcClientFactory, PeerCenterRpcServer, ReportPeersRequest,
            ReportPeersResponse,
        },
        rpc_types::{controller::BaseController, error},
    },
    tunnel::ring::create_ring_tunnel_pair,
};

/// The (source, destination) peer ids one call's server controller carried.
type CallPeerIds = (Option<PeerId>, Option<PeerId>);

/// Records the peer ids each call's server controller carried.
#[derive(Clone, Default)]
struct RecordingService {
    calls: Arc<Mutex<Vec<CallPeerIds>>>,
}

impl RecordingService {
    fn calls(&self) -> Vec<CallPeerIds> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl PeerCenterRpc for RecordingService {
    type Controller = BaseController;

    async fn report_peers(
        &self,
        controller: BaseController,
        _request: ReportPeersRequest,
    ) -> error::Result<ReportPeersResponse> {
        self.calls.lock().unwrap().push((
            controller.source_peer_id(),
            controller.destination_peer_id(),
        ));
        Ok(ReportPeersResponse::default())
    }

    async fn get_global_peer_map(
        &self,
        _controller: BaseController,
        _request: GetGlobalPeerMapRequest,
    ) -> error::Result<GetGlobalPeerMapResponse> {
        Ok(GetGlobalPeerMapResponse::default())
    }
}

/// One end of an in-memory peer link carrying RPC packets.
struct ChannelTransport {
    my_peer_id: PeerId,
    remote_peer_id: PeerId,
    to_remote: mpsc::UnboundedSender<ZCPacket>,
    from_remote: tokio::sync::Mutex<mpsc::UnboundedReceiver<ZCPacket>>,
}

#[async_trait::async_trait]
impl PeerRpcManagerTransport for ChannelTransport {
    fn my_peer_id(&self) -> PeerId {
        self.my_peer_id
    }

    async fn send(&self, msg: ZCPacket, dst_peer_id: PeerId) -> anyhow::Result<()> {
        anyhow::ensure!(
            dst_peer_id == self.remote_peer_id,
            "no route to {dst_peer_id}"
        );
        self.to_remote
            .send(msg)
            .map_err(|_| anyhow::anyhow!("link closed"))
    }

    async fn recv(&self) -> anyhow::Result<ZCPacket> {
        self.from_remote
            .lock()
            .await
            .recv()
            .await
            .ok_or_else(|| anyhow::anyhow!("link closed"))
    }
}

fn rpc_manager_pair(a_id: PeerId, b_id: PeerId) -> (PeerRpcManager, PeerRpcManager) {
    let (a_to_b, b_from_a) = mpsc::unbounded_channel();
    let (b_to_a, a_from_b) = mpsc::unbounded_channel();
    let a = PeerRpcManager::new(ChannelTransport {
        my_peer_id: a_id,
        remote_peer_id: b_id,
        to_remote: a_to_b,
        from_remote: tokio::sync::Mutex::new(a_from_b),
    });
    let b = PeerRpcManager::new(ChannelTransport {
        my_peer_id: b_id,
        remote_peer_id: a_id,
        to_remote: b_to_a,
        from_remote: tokio::sync::Mutex::new(b_from_a),
    });
    a.run();
    b.run();
    (a, b)
}

fn report(peer_id: PeerId) -> ReportPeersRequest {
    ReportPeersRequest {
        my_peer_id: peer_id,
        ..Default::default()
    }
}

fn controller() -> BaseController {
    BaseController {
        timeout_ms: 5000,
        ..Default::default()
    }
}

#[tokio::test]
async fn peer_rpc_server_sees_the_calling_peer() {
    const A: PeerId = 101;
    const B: PeerId = 202;
    let (a, b) = rpc_manager_pair(A, B);
    let service = RecordingService::default();
    b.rpc_server()
        .registry()
        .register(PeerCenterRpcServer::new(service.clone()), "peer-ids");
    a.rpc_server()
        .registry()
        .register(PeerCenterRpcServer::new(service.clone()), "peer-ids");

    a.rpc_client()
        .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(A, B, "peer-ids".to_owned())
        .report_peers(controller(), report(A))
        .await
        .unwrap();
    assert_eq!(service.calls(), vec![(Some(A), Some(B))]);

    // And in the other direction, over the same link.
    b.rpc_client()
        .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(B, A, "peer-ids".to_owned())
        .report_peers(controller(), report(B))
        .await
        .unwrap();
    assert_eq!(
        service.calls(),
        vec![(Some(A), Some(B)), (Some(B), Some(A))]
    );

    a.stop().await;
    b.stop().await;
}

fn runtime(network_name: &str) -> PeerRuntimeConfig {
    PeerRuntimeConfig {
        core: CoreConfig {
            node: NodeConfig {
                peer_id: None,
                network_name: network_name.to_owned(),
                ..Default::default()
            },
            ..Default::default()
        },
        network_identity: NetworkIdentity {
            network_name: network_name.to_owned(),
            network_secret: Some("secret".to_owned()),
            network_secret_digest: None,
        },
        stun_info: StunInfo::default(),
        feature_flags: PeerFeatureFlag::default(),
        secure_mode: None,
        host_routing: HostRoutingPolicy::default(),
    }
}

async fn start_core(network_name: &str) -> PeerManagerCore {
    let (sender, _receiver) = host_packet_channel();
    let core = PeerManagerCore::new_portable_for_test(
        PortablePeerManagerConfig::new(runtime(network_name)),
        sender,
    )
    .unwrap();
    core.run().await.unwrap();
    core
}

#[tokio::test]
async fn peer_manager_rpc_server_sees_the_calling_peer() {
    const NETWORK: &str = "peer-ids-net";
    let a = start_core(NETWORK).await;
    let b = start_core(NETWORK).await;
    assert_ne!(a.my_peer_id(), b.my_peer_id());
    let (client, server) = create_ring_tunnel_pair();
    let (client, server) =
        tokio::join!(a.add_client_tunnel(client), b.add_tunnel_as_server(server));
    client.unwrap();
    server.unwrap();

    let service = RecordingService::default();
    b.get_peer_rpc_mgr()
        .rpc_server()
        .registry()
        .register(PeerCenterRpcServer::new(service.clone()), NETWORK);

    let rpc = a
        .get_peer_rpc_mgr()
        .rpc_client()
        .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(
            a.my_peer_id(),
            b.my_peer_id(),
            NETWORK.to_owned(),
        );
    tokio::time::timeout(Duration::from_secs(20), async {
        while rpc
            .report_peers(controller(), report(a.my_peer_id()))
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the peer RPC call must reach B");
    assert_eq!(
        service.calls().first().copied(),
        Some((Some(a.my_peer_id()), Some(b.my_peer_id())))
    );

    a.clear_resources().await;
    b.clear_resources().await;
}

/// Giga (ft3d): the (named caller, transport-authenticated sender) pairs the
/// server controllers carried.
type AuthCall = (Option<PeerId>, Option<PeerId>);

#[derive(Clone, Default)]
struct AuthRecordingService {
    calls: Arc<Mutex<Vec<AuthCall>>>,
}

impl AuthRecordingService {
    fn calls(&self) -> Vec<AuthCall> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl PeerCenterRpc for AuthRecordingService {
    type Controller = BaseController;

    async fn report_peers(
        &self,
        controller: BaseController,
        _request: ReportPeersRequest,
    ) -> error::Result<ReportPeersResponse> {
        self.calls.lock().unwrap().push((
            controller.source_peer_id(),
            controller.authenticated_peer_id(),
        ));
        Ok(ReportPeersResponse::default())
    }

    async fn get_global_peer_map(
        &self,
        _controller: BaseController,
        _request: GetGlobalPeerMapRequest,
    ) -> error::Result<GetGlobalPeerMapResponse> {
        Ok(GetGlobalPeerMapResponse::default())
    }
}

/// Giga (ft3d): a request split into fragments completes only from fragments
/// of one sender. A's request is cut into pieces; its last piece, delivered
/// as if sent (and authenticated) by another peer with the same body id and
/// transaction id, does not complete it. A's own last piece does, and the
/// handler sees A as the authenticated sender.
#[tokio::test]
async fn rpc_fragments_from_another_sender_do_not_complete_a_request() {
    use crate::proto::peer_rpc::{DirectConnectedPeerInfo, PeerInfoForGlobalMap};
    use prost::Message as _;

    const A: PeerId = 111;
    const B: PeerId = 222;
    const OTHER: PeerId = 333;
    let (a_to_b, mut captured) = mpsc::unbounded_channel();
    let (_a_feed, a_from_b) = mpsc::unbounded_channel();
    let a = PeerRpcManager::new(ChannelTransport {
        my_peer_id: A,
        remote_peer_id: B,
        to_remote: a_to_b,
        from_remote: tokio::sync::Mutex::new(a_from_b),
    });
    let (b_to_a, _b_responses) = mpsc::unbounded_channel();
    let (b_feed, b_from_a) = mpsc::unbounded_channel();
    let b = PeerRpcManager::new(ChannelTransport {
        my_peer_id: B,
        remote_peer_id: A,
        to_remote: b_to_a,
        from_remote: tokio::sync::Mutex::new(b_from_a),
    });
    a.run();
    b.run();
    let service = AuthRecordingService::default();
    b.rpc_server()
        .registry()
        .register(PeerCenterRpcServer::new(service.clone()), "peer-ids");

    // Large enough to need several fragments.
    let request = ReportPeersRequest {
        my_peer_id: A,
        peer_infos: Some(PeerInfoForGlobalMap {
            direct_peers: (0..2000)
                .map(|peer| (peer, DirectConnectedPeerInfo { latency_ms: 1 }))
                .collect(),
        }),
    };
    let client = a
        .rpc_client()
        .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(A, B, "peer-ids".to_owned());
    let call = tokio::spawn(async move {
        let _ = client
            .report_peers(
                BaseController {
                    timeout_ms: 2000,
                    ..Default::default()
                },
                request,
            )
            .await;
    });

    let mut pieces = Vec::new();
    while let Some(packet) = tokio::time::timeout(Duration::from_secs(5), captured.recv())
        .await
        .expect("A must send its request")
    {
        pieces.extend(packet.into_batch());
        let total = crate::proto::common::RpcPacket::decode(pieces[0].payload())
            .unwrap()
            .total_pieces as usize;
        if pieces.len() >= total {
            break;
        }
    }
    assert!(pieces.len() > 1, "the request must be fragmented");
    let mut last = pieces.pop().unwrap();
    let mut forged_last = last.clone();
    for mut piece in pieces {
        piece.authenticated_sender = Some(A);
        b_feed.send(piece).unwrap();
    }
    forged_last.authenticated_sender = Some(OTHER);
    b_feed.send(forged_last).unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(service.calls().is_empty(), "{:?}", service.calls());

    last.authenticated_sender = Some(A);
    b_feed.send(last).unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while service.calls().is_empty() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("A's own last fragment completes the request");
    assert_eq!(service.calls(), vec![(Some(A), Some(A))]);

    call.abort();
    a.stop().await;
    b.stop().await;
}

/// Giga (ft3d, FT-R nit): an `Attached`-origin link between secure-mode nodes
/// goes through the Noise handshake like any other link, so the "header
/// names the link peer" rule in `transport_authenticated_sender` rests on a
/// proven key there too: B holds A's static key for the link, and a call
/// over it arrives authenticated as A.
#[tokio::test]
async fn attached_secure_links_carry_a_noise_session() {
    use crate::peers::peer_manager::direct_tcp_entitlement_tests::start_admin;
    use x25519_dalek::{PublicKey, StaticSecret};

    let a = start_admin(94).await;
    let b = start_admin(95).await;
    let (client, server) = create_ring_tunnel_pair();
    let (a_side, b_side) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            a.add_attached_ring_client_tunnel(client),
            b.add_attached_ring_tunnel_as_server(server),
        )
    })
    .await
    .expect("attached admission must finish");
    let (a_id, b_id) = (a.my_peer_id(), b.my_peer_id());
    assert_eq!(a_side.unwrap().0, b_id);
    assert_eq!(b_side.unwrap().0, a_id);
    let a_key = PublicKey::from(&StaticSecret::from([94u8; 32]))
        .as_bytes()
        .to_vec();
    assert_eq!(b.get_peer_map().get_peer_public_key(a_id), Some(a_key));
    assert!(
        b.get_peer_map().has_direct_attached_peer(a_id),
        "the link to A must be the attached one"
    );

    let service = AuthRecordingService::default();
    let network = b.network_name().to_owned();
    b.get_peer_rpc_mgr()
        .rpc_server()
        .registry()
        .register(PeerCenterRpcServer::new(service.clone()), &network);
    let rpc = a
        .get_peer_rpc_mgr()
        .rpc_client()
        .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(a_id, b_id, network);
    tokio::time::timeout(Duration::from_secs(20), async {
        while rpc.report_peers(controller(), report(a_id)).await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("the call over the attached link must arrive");
    assert_eq!(
        service.calls().first().copied(),
        Some((Some(a_id), Some(a_id)))
    );

    a.clear_resources().await;
    b.clear_resources().await;
}

/// Giga (ft3d): over real secure-mode links A - B - C, the RPC server
/// controller carries the sender the transport proved:
/// - A calling B directly: A (the link session);
/// - A calling C through B: A (the end-to-end relay session);
/// - A sending, through B, a plaintext request that names another id: that
///   id as the caller, but no authenticated sender (served as on 2.6.3,
///   never trusted for FakeTCP);
/// - A naming relay B itself: B drops the packet instead of forwarding it
///   under its own link session, so C never takes it as authenticated by B.
/// Giga (RS-1, part 2a): honest secure-mode route sync still converges with
/// the sender check on (a sync whose body names another node than the sender
/// the link proves is refused): two nodes first, then a third behind the
/// second, which A learns through B.
#[tokio::test]
async fn honest_secure_route_sync_converges_on_two_and_three_nodes() {
    use crate::peers::{
        PeerConnectionOrigin,
        peer_manager::direct_tcp_entitlement_tests::{connect, start_admin, wait_until},
    };

    let a = start_admin(96).await;
    let b = start_admin(97).await;
    let (ab, _) = connect(
        &a,
        PeerConnectionOrigin::Manual,
        &b,
        PeerConnectionOrigin::Listener,
        "udp",
    )
    .await;
    ab.unwrap();
    let (a_id, b_id) = (a.my_peer_id(), b.my_peer_id());
    wait_until("A and B to hold each other's route info", || {
        let (a, b) = (a.clone(), b.clone());
        async move {
            a.get_route().get_peer_info(b_id).await.is_some()
                && b.get_route().get_peer_info(a_id).await.is_some()
        }
    })
    .await;

    let c = start_admin(98).await;
    let (bc, _) = connect(
        &b,
        PeerConnectionOrigin::Manual,
        &c,
        PeerConnectionOrigin::Listener,
        "udp",
    )
    .await;
    bc.unwrap();
    let c_id = c.my_peer_id();
    wait_until("A and C to know each other through B", || {
        let (a, c) = (a.clone(), c.clone());
        async move {
            a.get_route().get_next_hop(c_id).await == Some(b_id)
                && c.get_route().get_next_hop(a_id).await == Some(b_id)
                && a.get_route().get_peer_info(c_id).await.is_some()
                && c.get_route().get_peer_info(a_id).await.is_some()
        }
    })
    .await;
    for core in [a, b, c] {
        core.clear_resources().await;
    }
}

#[tokio::test]
async fn secure_peer_rpc_carries_the_transport_authenticated_sender() {
    use crate::peers::{
        PeerConnectionOrigin,
        peer_manager::direct_tcp_entitlement_tests::{connect, start_admin, wait_until},
    };

    let a = start_admin(91).await;
    let b = start_admin(92).await;
    let c = start_admin(93).await;
    let (ab, _) = connect(
        &a,
        PeerConnectionOrigin::Manual,
        &b,
        PeerConnectionOrigin::Listener,
        "udp",
    )
    .await;
    ab.unwrap();
    let (bc, _) = connect(
        &b,
        PeerConnectionOrigin::Manual,
        &c,
        PeerConnectionOrigin::Listener,
        "udp",
    )
    .await;
    bc.unwrap();
    let (a_id, b_id, c_id) = (a.my_peer_id(), b.my_peer_id(), c.my_peer_id());
    wait_until("A and C to know each other through B", || {
        let (a, c) = (a.clone(), c.clone());
        async move {
            a.get_route().get_next_hop(c_id).await == Some(b_id)
                && c.get_route().get_next_hop(a_id).await == Some(b_id)
                && a.get_route().get_peer_info(c_id).await.is_some()
                && c.get_route().get_peer_info(a_id).await.is_some()
        }
    })
    .await;
    let network = a.network_name().to_owned();
    let at_b = AuthRecordingService::default();
    let at_c = AuthRecordingService::default();
    b.get_peer_rpc_mgr()
        .rpc_server()
        .registry()
        .register(PeerCenterRpcServer::new(at_b.clone()), &network);
    c.get_peer_rpc_mgr()
        .rpc_server()
        .registry()
        .register(PeerCenterRpcServer::new(at_c.clone()), &network);
    let client = |from: PeerId, to: PeerId| {
        a.get_peer_rpc_mgr()
            .rpc_client()
            .scoped_client::<PeerCenterRpcClientFactory<BaseController>>(from, to, network.clone())
    };
    let short = || BaseController {
        timeout_ms: 500,
        ..Default::default()
    };

    // Forged first: their packets travel ahead of the honest calls below.
    let forged: PeerId = 0x5eed_beef;
    let _ = client(forged, c_id)
        .report_peers(short(), report(forged))
        .await;
    let _ = client(b_id, c_id).report_peers(short(), report(b_id)).await;

    for (to, service) in [(b_id, &at_b), (c_id, &at_c)] {
        let rpc = client(a_id, to);
        tokio::time::timeout(Duration::from_secs(20), async {
            while rpc.report_peers(short(), report(a_id)).await.is_err() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the honest call must arrive");
        assert!(
            service.calls().contains(&(Some(a_id), Some(a_id))),
            "{:?}",
            service.calls()
        );
    }
    tokio::time::sleep(Duration::from_millis(500)).await;

    let at_c_calls = at_c.calls();
    assert!(at_c_calls.contains(&(Some(forged), None)), "{at_c_calls:?}");
    assert!(
        at_c_calls.iter().all(|(named, _)| *named != Some(b_id)),
        "{at_c_calls:?}"
    );
    assert!(
        at_c_calls
            .iter()
            .all(|(named, authenticated)| authenticated.is_none() || named == authenticated),
        "{at_c_calls:?}"
    );

    for core in [a, b, c] {
        core.clear_resources().await;
    }
}
