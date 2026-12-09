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

/// Giga (ft3d): the error text of a hole-punch RPC refused because the caller
/// id it names is not the sender the transport proved. Not
/// `InvalidServiceKey`, so the initiator does not blacklist this node.
pub(crate) const PUNCH_CALLER_ID_MISMATCH: &str =
    "hole punch caller id does not match the authenticated sender";

/// Giga (ft3d): lets a warning about one peer through at most once per
/// [`PeerWarnLimiter::INTERVAL`], so a member cannot fill the log with
/// refused requests. The refusals themselves are still counted.
#[derive(Default)]
pub(crate) struct PeerWarnLimiter {
    last: Mutex<BTreeMap<PeerId, Instant>>,
}

impl PeerWarnLimiter {
    pub(crate) const INTERVAL: Duration = Duration::from_secs(60);
    /// Peers remembered at most; past it, warnings wait for old entries.
    const MAX_PEERS: usize = 1024;

    /// Whether a warning about `peer_id` may be logged now.
    pub(crate) fn allow(&self, peer_id: PeerId) -> bool {
        self.allow_at(peer_id, Instant::now())
    }

    fn allow_at(&self, peer_id: PeerId, now: Instant) -> bool {
        let mut last = self.last.lock().unwrap();
        if let Some(at) = last.get(&peer_id)
            && now.saturating_duration_since(*at) < Self::INTERVAL
        {
            return false;
        }
        if last.len() >= Self::MAX_PEERS && !last.contains_key(&peer_id) {
            last.retain(|_, at| now.saturating_duration_since(*at) < Self::INTERVAL);
            if last.len() >= Self::MAX_PEERS {
                return false;
            }
        }
        last.insert(peer_id, now);
        true
    }
}

/// Giga (ft3d): the caller of a hole-punch RPC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PunchCaller {
    /// The id the request names (`RpcPacket.from_peer`), written by the sender.
    pub(crate) id: PeerId,
    /// Whether the secure-mode transport proved that `id` sent the request
    /// (`BaseController::authenticated_peer_id`): the direct link peer, or the
    /// peer whose end-to-end relay session decrypted it.
    pub(crate) authenticated: bool,
}

/// Giga (ft3d): why a hole-punch RPC caller was refused before any
/// entitlement check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PunchCallerRefusal {
    /// The request names no caller (not a peer RPC).
    Unknown,
    /// The transport proved a sender other than the id the request names.
    Mismatch {
        named: PeerId,
        authenticated: PeerId,
    },
}

/// Giga (ft3d): binds the caller id a hole-punch RPC names to the sender the
/// transport proved.
///
/// A proved sender that differs from the named id is a forged id: refused. A
/// request with no proved sender (a relayed plaintext packet, a network
/// without secure mode) keeps the named id, unauthenticated: plain TCP and UDP
/// punching serve it as 2.6.3 did, and FakeTCP does not.
pub(crate) fn punch_caller(controller: &BaseController) -> Result<PunchCaller, PunchCallerRefusal> {
    let Some(id) = controller.source_peer_id() else {
        return Err(PunchCallerRefusal::Unknown);
    };
    match controller.authenticated_peer_id() {
        Some(authenticated) if authenticated != id => Err(PunchCallerRefusal::Mismatch {
            named: id,
            authenticated,
        }),
        Some(_) => Ok(PunchCaller {
            id,
            authenticated: true,
        }),
        None => Ok(PunchCaller {
            id,
            authenticated: false,
        }),
    }
}

#[cfg(test)]
mod punch_caller_tests {
    use super::*;

    #[test]
    fn peer_warn_limiter_lets_one_warning_per_peer_through_per_interval() {
        let limiter = PeerWarnLimiter::default();
        let start = Instant::now();
        assert!(limiter.allow_at(7, start));
        assert!(!limiter.allow_at(7, start + Duration::from_secs(59)));
        assert!(limiter.allow_at(8, start + Duration::from_secs(1)));
        assert!(limiter.allow_at(7, start + PeerWarnLimiter::INTERVAL));

        // A flood of distinct ids is capped; old entries make room again.
        let flood = PeerWarnLimiter::default();
        for peer in 0..PeerWarnLimiter::MAX_PEERS as PeerId {
            assert!(flood.allow_at(peer, start));
        }
        assert!(!flood.allow_at(1_000_000, start));
        assert!(flood.allow_at(1_000_000, start + PeerWarnLimiter::INTERVAL));
    }

    fn controller(named: Option<PeerId>, authenticated: Option<PeerId>) -> BaseController {
        let mut controller = BaseController::default();
        if let Some(named) = named {
            controller.set_peer_ids(named, 1);
        }
        controller.set_authenticated_peer_id(authenticated);
        controller
    }

    #[test]
    fn punch_caller_binds_the_named_id_to_the_authenticated_sender() {
        assert_eq!(
            punch_caller(&controller(Some(7), Some(7))),
            Ok(PunchCaller {
                id: 7,
                authenticated: true
            })
        );
        assert_eq!(
            punch_caller(&controller(Some(7), None)),
            Ok(PunchCaller {
                id: 7,
                authenticated: false
            })
        );
        assert_eq!(
            punch_caller(&controller(Some(7), Some(8))),
            Err(PunchCallerRefusal::Mismatch {
                named: 7,
                authenticated: 8
            })
        );
        assert_eq!(
            punch_caller(&controller(None, Some(8))),
            Err(PunchCallerRefusal::Unknown)
        );
        assert_eq!(
            punch_caller(&controller(None, None)),
            Err(PunchCallerRefusal::Unknown)
        );
    }
}
