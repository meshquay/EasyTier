use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Mutex, RwLock},
    time::{Duration, Instant},
};

use async_trait::async_trait;

use crate::peers::PeerConnectionOrigin;
use crate::proto::rpc_types::{controller::BaseController, handler::Handler};
use crate::tunnel::Tunnel;

pub(crate) mod mapped_addr;
mod peer_adapters;
pub(crate) mod policy;
pub mod port_mapping;
pub(crate) mod round_limits;
pub(crate) mod tcp;
pub(crate) mod udp;

use crate::config::PeerId;

static UDP_ONLY_PEERS: RwLock<BTreeSet<PeerId>> = RwLock::new(BTreeSet::new());

/// Sets the peers this process reaches only through UDP punching. It neither
/// starts nor answers a TCP or FakeTCP punch with them, and starts UDP
/// punching to them without waiting for FakeTCP. Applies from the next punch
/// round on; connections that already exist stay up.
pub fn set_udp_only_peers(peers: BTreeSet<PeerId>) {
    *UDP_ONLY_PEERS.write().unwrap() = peers;
}

pub(crate) fn is_udp_only_peer(peer_id: PeerId) -> bool {
    UDP_ONLY_PEERS.read().unwrap().contains(&peer_id)
}

/// How long a request for extra punch rounds waits for its rounds to start.
/// The peer's punch task takes it up within six seconds.
const EXTRA_PUNCH_TTL: Duration = Duration::from_secs(30);

struct ExtraPunch {
    rounds: u32,
    asked: Instant,
    running: bool,
}

static EXTRA_PUNCHES: Mutex<BTreeMap<PeerId, ExtraPunch>> = Mutex::new(BTreeMap::new());

/// Asks for `rounds` FakeTCP punch rounds, run at once, to a peer this process
/// already reaches directly. Each round that connects adds a direct
/// connection: it takes ports of its own, so carriers may put it on another
/// route than the others. The request ends when its rounds do, or after
/// `EXTRA_PUNCH_TTL` when they could not start.
pub fn request_extra_punches(peer_id: PeerId, rounds: u32) {
    EXTRA_PUNCHES.lock().unwrap().insert(
        peer_id,
        ExtraPunch {
            rounds,
            asked: Instant::now(),
            running: false,
        },
    );
}

/// Whether requested extra punch rounds to the peer have not ended yet.
pub fn extra_punch_pending(peer_id: PeerId) -> bool {
    let mut requests = EXTRA_PUNCHES.lock().unwrap();
    requests.retain(|_, request| request.running || request.asked.elapsed() < EXTRA_PUNCH_TTL);
    requests.contains_key(&peer_id)
}

/// The rounds of a request that is under way. Dropping it ends the request.
pub(crate) struct ExtraPunchRun {
    peer_id: PeerId,
    pub(crate) rounds: u32,
}

impl Drop for ExtraPunchRun {
    fn drop(&mut self) {
        EXTRA_PUNCHES.lock().unwrap().remove(&self.peer_id);
    }
}

/// Takes up the peer's pending request, if it has one.
pub(crate) fn begin_extra_punch(peer_id: PeerId) -> Option<ExtraPunchRun> {
    if !extra_punch_pending(peer_id) {
        return None;
    }
    let mut requests = EXTRA_PUNCHES.lock().unwrap();
    let request = requests.get_mut(&peer_id)?;
    request.running = true;
    Some(ExtraPunchRun {
        peer_id,
        rounds: request.rounds,
    })
}

/// Registration seam for hole-punch RPC services.
///
/// The engines build the proto-generated server wrapper around their RPC
/// endpoint; the implementation owns the peer RPC registry and the network
/// domain the service is registered under. Implemented only by the sealed
/// peer adapter in `peer_adapters.rs`.
pub(crate) trait HolePunchRpcRegistry: Send + Sync + 'static {
    fn register_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>;

    fn unregister_rpc_service<H>(&self, service: H)
    where
        H: Handler<Controller = BaseController>;
}

#[async_trait]
pub(crate) trait HolePunchTunnelSink: Send + Sync + 'static {
    async fn add_client_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()>;

    async fn add_server_tunnel(
        &self,
        tunnel: Box<dyn Tunnel>,
        origin: PeerConnectionOrigin,
    ) -> anyhow::Result<()>;
}
