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
