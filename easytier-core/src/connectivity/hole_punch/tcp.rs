#![cfg_attr(not(feature = "tcp-hole-punch"), allow(dead_code))]

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use anyhow::Context as _;
use async_trait::async_trait;
use dashmap::DashMap;
use quanta::Instant;
use rand::Rng as _;
use tokio::task::JoinSet;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};

use super::round_limits::{
    RESPONDER_FAKETCP_DIALS, RESPONDER_TCP_DIALS, ResponderRounds, TCP_ROUND_TIMEOUT,
};
use super::{PUNCH_CALLER_ID_MISMATCH, PunchCaller, PunchCallerRefusal};

use crate::{
    config::{P2pPolicyFlags, PeerId},
    connectivity::{
        hole_punch::{
            HolePunchRpcRegistry, HolePunchTunnelSink,
            policy::{should_background_p2p_with_peer, should_try_p2p_with_peer},
        },
        protocol::{ClientProtocolUpgrader, ServerProtocolUpgrade, ServerProtocolUpgrader},
        stun::{StunInfoProvider, TcpMappingHold},
        transport::ConnectedTransport,
    },
    foundation::task::{
        ExternalTaskSignal, PeerTaskLauncher, PeerTaskManager, reap_joinset_background,
    },
    peers::PeerConnectionOrigin,
    proto::{
        common::{NatType, PeerFeatureFlag},
        peer_rpc::{
            TcpHolePunchRequest, TcpHolePunchResponse, TcpHolePunchRpc, TcpHolePunchRpcServer,
        },
        rpc_types::{self, controller::BaseController},
    },
    socket::{
        IpVersion, SocketContext,
        tcp::{
            TcpBindOptions, TcpConnectOptions, TcpListenOptions, TcpListenPurpose,
            TcpSocketPurpose, VirtualTcpListener, VirtualTcpListenerFactory, VirtualTcpSocket,
            VirtualTcpSocketFactory,
        },
    },
};

pub trait TcpHolePunchHost: VirtualTcpListenerFactory + VirtualTcpSocketFactory {}

impl<T> TcpHolePunchHost for T where T: VirtualTcpListenerFactory + VirtualTcpSocketFactory {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpHolePunchAdmission {
    Client,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpPunchCandidate {
    pub peer_id: PeerId,
    pub tcp_nat_type: NatType,
    pub feature_flag: Option<PeerFeatureFlag>,
    /// Giga: the peer advertises FakeTCP punching (the top-level
    /// `RoutePeerInfo::supports_faketcp_punch`). A peer without it, such as
    /// every client on the 2.6.3 core, gets the punching it had before
    /// FakeTCP: UDP at once and ordinary TCP.
    pub supports_faketcp_punch: bool,
    pub has_direct_connection: bool,
    pub has_recent_traffic: bool,
}

/// The FakeTCP punch switches of this node, from its flags. All off by
/// default: without spray and sweep a peer behind a symmetric TCP NAT gets
/// ordinary FakeTCP rounds only, and UDP punching after the fallback delay.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FakeTcpPunchOptions {
    /// Initiator: spray SYNs toward a peer behind a symmetric TCP NAT and ask
    /// it to sweep (`faketcp_spray`).
    pub spray: bool,
    /// Responder: honour a sweep request by dialing from many fresh local
    /// ports (`faketcp_sweep`).
    pub sweep: bool,
    /// Hop limit of the sprayed SYNs (`faketcp_spray_ttl`, 1-255); `None`
    /// keeps the OS default.
    pub spray_ttl: Option<u8>,
}

impl FakeTcpPunchOptions {
    pub fn from_flags(flags: &crate::proto::common::Flags) -> Self {
        Self {
            spray: flags.faketcp_spray,
            sweep: flags.faketcp_sweep,
            spray_ttl: u8::try_from(flags.faketcp_spray_ttl)
                .ok()
                .filter(|ttl| *ttl != 0),
        }
    }
}

/// Narrow peer-graph view required by the TCP hole-punch engine.
///
/// Implemented only by the sealed peer adapter in `super::peer_adapters`.
#[async_trait]
pub trait TcpHolePunchPeerSource: Send + Sync + 'static {
    fn local_peer_id(&self) -> PeerId;

    fn p2p_policy_flags(&self) -> P2pPolicyFlags;

    fn tcp_hole_punching_disabled(&self) -> bool;

    fn faketcp_hole_punching_enabled(&self) -> bool {
        false
    }

    fn faketcp_punch_options(&self) -> FakeTcpPunchOptions {
        FakeTcpPunchOptions::default()
    }

    /// This node's virtual IPv4 address and network, which a punch round must
    /// not target (H1, `mapped_addr`).
    fn overlay_ipv4(&self) -> Option<cidr::Ipv4Inet> {
        None
    }

    fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal>;

    async fn candidates(&self) -> Vec<TcpPunchCandidate>;

    /// Giga: whether `peer_id` may take part in a TCP hole punch with this
    /// node (the direct-TCP entitlement; see `PeerManagerCore::
    /// check_direct_tcp_entitlement`).
    async fn direct_tcp_entitled(&self, peer_id: PeerId) -> bool;

    /// Giga: whether `peer_id`'s route info advertises FakeTCP punching (the
    /// top-level `RoutePeerInfo::supports_faketcp_punch`), for example for a
    /// responder checking its caller. By default the peer's candidate entry
    /// answers, so a peer missing from `candidates` reads false.
    async fn peer_supports_faketcp_punch(&self, peer_id: PeerId) -> bool {
        self.candidates()
            .await
            .iter()
            .any(|candidate| candidate.peer_id == peer_id && candidate.supports_faketcp_punch)
    }

    fn rpc_stub(
        &self,
        dst_peer_id: PeerId,
    ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static>;
}

#[derive(Debug, thiserror::Error)]
pub enum TcpHolePunchTransportError {
    #[error("TCP hole-punch protocol upgrade failed")]
    Upgrade(#[source] anyhow::Error),
    #[error("TCP hole-punch tunnel admission failed")]
    Admission(#[source] anyhow::Error),
}

#[async_trait]
pub trait TcpHolePunchTransportSink: Send + Sync + 'static {
    type ConnectedSocket;
    type AcceptedSocket;

    async fn add_connected_transport(
        &self,
        socket: Self::ConnectedSocket,
        requested_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError>;

    async fn add_accepted_transport(
        &self,
        socket: Self::AcceptedSocket,
        local_url: url::Url,
    ) -> Result<(), TcpHolePunchTransportError>;
}

pub struct ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T> {
    client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedSocket>>,
    server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedSocket>>,
    tunnel_sink: Arc<T>,
}

impl<ConnectedSocket, AcceptedSocket, T>
    ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T>
{
    pub fn new(
        client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedSocket>>,
        server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedSocket>>,
        tunnel_sink: Arc<T>,
    ) -> Self {
        Self {
            client_protocol,
            server_protocol,
            tunnel_sink,
        }
    }
}

#[async_trait]
impl<ConnectedSocket, AcceptedSocket, T> TcpHolePunchTransportSink
    for ProtocolTcpHolePunchTransportSink<ConnectedSocket, AcceptedSocket, T>
where
    ConnectedSocket: Send + 'static,
    AcceptedSocket: Send + 'static,
    T: HolePunchTunnelSink,
{
    type ConnectedSocket = ConnectedSocket;
    type AcceptedSocket = AcceptedSocket;

    async fn add_connected_transport(
        &self,
        socket: ConnectedSocket,
        requested_url: url::Url,
        admission: TcpHolePunchAdmission,
    ) -> Result<(), TcpHolePunchTransportError> {
        let tunnel = self
            .client_protocol
            .upgrade_client(ConnectedTransport::Tcp(socket), requested_url)
            .await
            .map_err(TcpHolePunchTransportError::Upgrade)?;
        match admission {
            TcpHolePunchAdmission::Client => {
                self.tunnel_sink
                    .add_client_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
            TcpHolePunchAdmission::Server => {
                self.tunnel_sink
                    .add_server_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
                    .await
            }
        }
        .map_err(TcpHolePunchTransportError::Admission)
    }

    async fn add_accepted_transport(
        &self,
        socket: AcceptedSocket,
        local_url: url::Url,
    ) -> Result<(), TcpHolePunchTransportError> {
        let upgrade = self
            .server_protocol
            .upgrade_tcp(socket, local_url)
            .await
            .map_err(TcpHolePunchTransportError::Upgrade)?;
        let ServerProtocolUpgrade::Tunnel(tunnel) = upgrade else {
            return Err(TcpHolePunchTransportError::Upgrade(anyhow::anyhow!(
                "TCP hole-punch protocol returned a tunnel acceptor"
            )));
        };
        self.tunnel_sink
            .add_server_tunnel(tunnel, PeerConnectionOrigin::TcpHolePunch)
            .await
            .map_err(TcpHolePunchTransportError::Admission)
    }
}

type ConnectedTcpSocket<H> = <H as VirtualTcpSocketFactory>::Socket;
type AcceptedTcpSocket<H> =
    <<H as VirtualTcpListenerFactory>::Listener as VirtualTcpListener>::Socket;

pub(super) type TcpHolePunchTransportSinkFor<H> = dyn TcpHolePunchTransportSink<
        ConnectedSocket = ConnectedTcpSocket<H>,
        AcceptedSocket = AcceptedTcpSocket<H>,
    >;

const FAKETCP_HOLE_PUNCH_VERSION: u32 = 1;
const FAKETCP_ROUND_TIMEOUT: Duration = Duration::from_secs(15);
/// How long a round's dial loop keeps starting dials.
const DIAL_WINDOW: Duration = Duration::from_secs(10);
/// The initiator's dial loop, before it falls back to listening. The responder starts dialing
/// when it answers the exchange, and a SYN that reaches it before its own has left is refused.
/// The refusal closes the initiator's NAT toward the responder again, so the responder's dials
/// no longer get through and a listener hears nothing: only another dial reopens the NAT, and
/// that one meets the responder dialing. A refused dial fails within a round trip, so the dials
/// are capped as well as the time.
const INITIATOR_DIAL_WINDOW: Duration = Duration::from_secs(5);
const INITIATOR_DIALS: u32 = 16;

// Spray round, used when the responder is behind a symmetric NAT. Its NAT gives every new flow a
// fresh random external port, so no single address can be exchanged in advance. The initiator
// sprays SYNs from its mapped port toward SPRAY_PORTS random ports of the responder's address,
// which opens that many entries in its own port-restricted NAT, and the responder dials from up to
// SWEEP_ATTEMPTS fresh local ports. A dial whose external port lands on a sprayed one passes:
// P = 1 - (1 - 256/64512)^1000 ≈ 98% per round.
// NATs that drop unsolicited SYNs leave every missed dial to time out, so SWEEP_PARALLEL dials
// per SWEEP_DIAL_TIMEOUT must reach SWEEP_ATTEMPTS within SWEEP_WINDOW. A dial that lands answers
// within one round trip.
const SPRAY_PORTS: usize = 256;
const SPRAY_FIRST_PORT: u16 = 1024;
const SWEEP_ATTEMPTS: u32 = 1000;
const SWEEP_PARALLEL: usize = 128;
/// Lets the initiator spray and bind its listener before the first dial arrives.
const SWEEP_START_DELAY: Duration = Duration::from_secs(2);
const SWEEP_WINDOW: Duration = Duration::from_secs(10);
const SWEEP_DIAL_TIMEOUT: Duration = Duration::from_secs(1);
/// Spacing of failed spray rounds, so the NATs in front of the initiator hold at most a couple of
/// rounds of sprayed entries.
const SPRAY_ROUND_INTERVAL: Duration = Duration::from_secs(60);
/// Minimum spacing of the NAT re-detections that failed rounds request.
const STUN_REDETECT_INTERVAL: Duration = Duration::from_secs(30);
/// Wait after this node's first failed round in a row with a peer; each further failure doubles
/// it up to PUNCH_BACKOFF_MAX. A peer that keeps failing still gets a round every
/// PUNCH_BACKOFF_MAX, and a success or a direct connection starts it over.
const PUNCH_BACKOFF_BASE: Duration = Duration::from_secs(2);
const PUNCH_BACKOFF_MAX: Duration = Duration::from_secs(120);

fn spray_targets(ip: IpAddr, count: usize) -> Vec<SocketAddr> {
    let span = usize::from(u16::MAX - SPRAY_FIRST_PORT) + 1;
    rand::seq::index::sample(&mut rand::thread_rng(), span, count.min(span))
        .into_iter()
        .map(|offset| SocketAddr::new(ip, SPRAY_FIRST_PORT + offset as u16))
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PunchMode {
    Tcp,
    FakeTcp,
}

impl PunchMode {
    fn negotiate(enabled: bool, host_supported: bool, offered_version: Option<u32>) -> Self {
        if enabled && host_supported && offered_version == Some(FAKETCP_HOLE_PUNCH_VERSION) {
            Self::FakeTcp
        } else {
            Self::Tcp
        }
    }

    fn from_response(offered_version: u32, response_version: Option<u32>) -> anyhow::Result<Self> {
        match response_version.unwrap_or_default() {
            0 => Ok(Self::Tcp),
            FAKETCP_HOLE_PUNCH_VERSION if offered_version == FAKETCP_HOLE_PUNCH_VERSION => {
                Ok(Self::FakeTcp)
            }
            version => anyhow::bail!("unexpected FakeTCP hole-punch response version {version}"),
        }
    }

    fn version(self) -> u32 {
        match self {
            Self::Tcp => 0,
            Self::FakeTcp => FAKETCP_HOLE_PUNCH_VERSION,
        }
    }

    fn url(self, addr: SocketAddr) -> url::Url {
        let scheme = match self {
            Self::Tcp => "tcp",
            Self::FakeTcp => "faketcp",
        };
        format!("{scheme}://{addr}")
            .parse()
            .expect("socket address URL")
    }

    fn connect_purpose(self) -> TcpSocketPurpose {
        match self {
            Self::Tcp => TcpSocketPurpose::HolePunch,
            Self::FakeTcp => TcpSocketPurpose::FakeTcpHolePunch,
        }
    }

    fn listen_purpose(self) -> TcpListenPurpose {
        match self {
            Self::Tcp => TcpListenPurpose::HolePunch,
            Self::FakeTcp => TcpListenPurpose::FakeTcpHolePunch,
        }
    }
}

/// H1: a mapped address must be global unicast IPv4 (`super::mapped_addr`).
/// The overlay check, which needs this node's address, is
/// `mapped_addr::check_peer_addr`, made before a round dials or sprays.
fn validate_mapped_addr(addr: SocketAddr, is_v6: bool) -> anyhow::Result<SocketAddr> {
    super::mapped_addr::validate(addr, is_v6)
}

fn decode_mapped_addr(addr: crate::proto::common::SocketAddr) -> anyhow::Result<SocketAddr> {
    // The generic proto conversion truncates ports and defaults missing IPs.
    anyhow::ensure!(
        addr.port > 0 && addr.port <= u16::MAX as u32 && addr.ip.is_some(),
        "malformed TCP hole-punch socket address"
    );
    let addr: SocketAddr = addr.into();
    validate_mapped_addr(addr, addr.is_ipv6())
}

fn bind_addr_for_port(port: u16, is_v6: bool) -> SocketAddr {
    if is_v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)
    }
}

pub async fn select_local_port<H>(
    host: &H,
    context: SocketContext,
    is_v6: bool,
) -> anyhow::Result<u16>
where
    H: VirtualTcpListenerFactory,
{
    let bind_addr = bind_addr_for_port(0, is_v6);
    tracing::trace!(?bind_addr, is_v6, "tcp hole punch select local port");
    let context = context.with_ip_version(if is_v6 { IpVersion::V6 } else { IpVersion::V4 });
    let listener = host
        .bind_tcp(
            TcpListenOptions::hole_punch(bind_addr).with_bind(
                TcpBindOptions::default()
                    .with_context(context)
                    .with_local_addr(Some(bind_addr)),
            ),
        )
        .await?;
    let port = listener.local_addr()?.port();
    tracing::debug!(?bind_addr, port, "tcp hole punch selected local port");
    Ok(port)
}

/// Giga: the dials an ordinary (not sweep) responder round makes at most.
fn responder_dial_limit(mode: PunchMode) -> u32 {
    if mode == PunchMode::FakeTcp {
        RESPONDER_FAKETCP_DIALS
    } else {
        RESPONDER_TCP_DIALS
    }
}

/// Giga: when a responder round ends at the latest, whatever it waits on.
fn responder_round_deadline(mode: PunchMode) -> Duration {
    if mode == PunchMode::FakeTcp {
        FAKETCP_ROUND_TIMEOUT
    } else {
        TCP_ROUND_TIMEOUT
    }
}

// TCP supports simultaneous connect, so both peers may dial from the mapped port.
#[allow(clippy::too_many_arguments)]
async fn try_connect_with_mode<H, AcceptedSocket>(
    host: Arc<H>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<ConnectedSocket = H::Socket, AcceptedSocket = AcceptedSocket>,
    >,
    remote_mapped_addr: SocketAddr,
    local_port: u16,
    context: SocketContext,
    admission: TcpHolePunchAdmission,
    max_attempts: u32,
    window: Duration,
    mode: PunchMode,
) -> anyhow::Result<()>
where
    H: VirtualTcpSocketFactory,
    AcceptedSocket: 'static,
{
    anyhow::ensure!(local_port != 0, "TCP hole-punch local port is required");
    validate_mapped_addr(remote_mapped_addr, remote_mapped_addr.is_ipv6())?;
    anyhow::ensure!(
        mode != PunchMode::FakeTcp || host.supports_faketcp_hole_punch(),
        "host does not support FakeTCP hole punching"
    );
    tracing::info!(
        ?remote_mapped_addr,
        local_port,
        ?mode,
        "tcp hole punch server start connect loop"
    );

    let bind_addr = bind_addr_for_port(local_port, remote_mapped_addr.is_ipv6());
    let context = context.with_ip_version(if remote_mapped_addr.is_ipv6() {
        IpVersion::V6
    } else {
        IpVersion::V4
    });
    let requested_url = mode.url(remote_mapped_addr);

    let start = crate::foundation::time::Instant::now();
    let mut attempts = 0_u32;
    let mut last_error = None;
    while start.elapsed() < window && attempts < max_attempts {
        attempts = attempts.wrapping_add(1);
        let bind = shared_port_bind(
            TcpBindOptions::default().with_context(context.clone()),
            bind_addr,
        );
        let options = TcpConnectOptions::hole_punch(remote_mapped_addr, Some(bind_addr))
            .with_bind(bind)
            .with_purpose(mode.connect_purpose());
        let connected =
            crate::foundation::time::timeout(Duration::from_secs(3), host.connect_tcp(options))
                .await;
        let socket = match connected {
            Ok(Ok(socket)) => Some(socket),
            Ok(Err(error)) if is_addr_in_use(&error) => {
                // Once the host reports the round's tuple in use, every further dial from the
                // round's port fails the same way until the round ends (Windows error 10048).
                tracing::warn!(
                    ?mode,
                    ?remote_mapped_addr,
                    local_port,
                    attempts,
                    "TCP hole-punch tuple is in use; ending the connect loop"
                );
                return Err(error);
            }
            Ok(Err(error)) => {
                tracing::debug!(
                    ?mode,
                    ?remote_mapped_addr,
                    ?error,
                    "TCP hole-punch host connect failed"
                );
                last_error = Some(error);
                None
            }
            Err(error) => {
                tracing::debug!(
                    ?mode,
                    ?remote_mapped_addr,
                    ?error,
                    "TCP hole-punch host connect timed out"
                );
                last_error = Some(error.into());
                None
            }
        };
        if let Some(socket) = socket {
            anyhow::ensure!(
                socket.local_addr()?.port() == local_port
                    && socket.local_addr()?.is_ipv6() == bind_addr.is_ipv6(),
                "TCP hole-punch host changed the mapped local bind"
            );
            let admission_result = transport_sink
                .add_connected_transport(socket, requested_url.clone(), admission)
                .await;
            match admission_result {
                Ok(()) => {}
                Err(TcpHolePunchTransportError::Upgrade(error)) => return Err(error),
                Err(TcpHolePunchTransportError::Admission(error)) => {
                    tracing::error!(
                        ?remote_mapped_addr,
                        local_port,
                        attempts,
                        ?error,
                        "tcp hole punch server connected and added client tunnel failed"
                    );
                    continue;
                }
            }

            tracing::info!(
                ?remote_mapped_addr,
                local_port,
                attempts,
                ?admission,
                "tcp hole punch server connected and added tunnel"
            );
            return Ok(());
        }
        tracing::trace!(
            ?remote_mapped_addr,
            local_port,
            attempts,
            "tcp hole punch server connect attempt failed"
        );
        let sleep_ms = rand::thread_rng().gen_range(10..100);
        crate::foundation::time::sleep(Duration::from_millis(sleep_ms)).await;
    }

    tracing::warn!(
        ?remote_mapped_addr,
        local_port,
        attempts,
        error = ?last_error,
        "tcp hole punch server connect loop timeout"
    );

    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("tcp hole punch server connect loop timeout")))
}

fn is_addr_in_use(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|error| error.kind() == std::io::ErrorKind::AddrInUse)
    })
}

/// Responder side of a spray round: dials the initiator's mapped address from fresh local ports
/// until one dial passes the initiator's NAT, then admits that connection.
async fn sweep_connect<H, AcceptedSocket>(
    host: Arc<H>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<ConnectedSocket = H::Socket, AcceptedSocket = AcceptedSocket>,
    >,
    remote_mapped_addr: SocketAddr,
    context: SocketContext,
) -> anyhow::Result<()>
where
    H: TcpHolePunchHost,
    AcceptedSocket: 'static,
{
    validate_mapped_addr(remote_mapped_addr, remote_mapped_addr.is_ipv6())?;
    anyhow::ensure!(
        host.supports_faketcp_hole_punch(),
        "host does not support FakeTCP hole punching"
    );
    let is_v6 = remote_mapped_addr.is_ipv6();
    let context = context.with_ip_version(if is_v6 { IpVersion::V6 } else { IpVersion::V4 });
    crate::foundation::time::sleep(SWEEP_START_DELAY).await;
    tracing::info!(?remote_mapped_addr, "FakeTCP sweep start");

    let start = crate::foundation::time::Instant::now();
    let mut dials = JoinSet::new();
    let mut attempts = 0_u32;
    let mut last_error = None;
    loop {
        while dials.len() < SWEEP_PARALLEL
            && attempts < SWEEP_ATTEMPTS
            && start.elapsed() < SWEEP_WINDOW
        {
            attempts += 1;
            let host = host.clone();
            let context = context.clone();
            dials.spawn(async move {
                let local_port = select_local_port(host.as_ref(), context.clone(), is_v6).await?;
                let bind_addr = bind_addr_for_port(local_port, is_v6);
                let options = TcpConnectOptions::hole_punch(remote_mapped_addr, Some(bind_addr))
                    .with_bind(
                        TcpBindOptions::default()
                            .with_context(context)
                            .with_local_addr(Some(bind_addr))
                            .with_only_v6(true),
                    )
                    .with_purpose(TcpSocketPurpose::FakeTcpHolePunch);
                let socket =
                    crate::foundation::time::timeout(SWEEP_DIAL_TIMEOUT, host.connect_tcp(options))
                        .await??;
                anyhow::ensure!(
                    socket.local_addr()?.port() == local_port,
                    "TCP hole-punch host changed the mapped local bind"
                );
                anyhow::Ok(socket)
            });
        }
        let Some(joined) = dials.join_next().await else {
            break;
        };
        match joined {
            Ok(Ok(socket)) => {
                dials.abort_all();
                transport_sink
                    .add_connected_transport(
                        socket,
                        PunchMode::FakeTcp.url(remote_mapped_addr),
                        TcpHolePunchAdmission::Client,
                    )
                    .await
                    .map_err(|error| match error {
                        TcpHolePunchTransportError::Upgrade(error)
                        | TcpHolePunchTransportError::Admission(error) => error,
                    })?;
                tracing::info!(
                    ?remote_mapped_addr,
                    attempts,
                    "FakeTCP sweep connected and added tunnel"
                );
                return Ok(());
            }
            Ok(Err(error)) => last_error = Some(error),
            Err(error) => last_error = Some(error.into()),
        }
    }

    tracing::warn!(
        ?remote_mapped_addr,
        attempts,
        ?last_error,
        "FakeTCP sweep found no open port"
    );
    Err(last_error.unwrap_or_else(|| anyhow::anyhow!("FakeTCP sweep found no open port")))
}

async fn accept_with_mode<L, ConnectedSocket>(
    listener: Arc<L>,
    transport_sink: Arc<
        dyn TcpHolePunchTransportSink<ConnectedSocket = ConnectedSocket, AcceptedSocket = L::Socket>,
    >,
    dst_peer_id: PeerId,
    mode: PunchMode,
) -> anyhow::Result<()>
where
    L: VirtualTcpListener,
    ConnectedSocket: 'static,
{
    loop {
        match listener.accept().await {
            Ok((socket, _)) => {
                let local_addr = listener.local_addr()?;
                anyhow::ensure!(
                    socket.local_addr()?.port() == local_addr.port()
                        && socket.local_addr()?.is_ipv6() == local_addr.is_ipv6(),
                    "TCP hole-punch accepted socket changed the mapped local bind"
                );
                let local_url = mode.url(local_addr);
                if let Err(error) = transport_sink
                    .add_accepted_transport(socket, local_url)
                    .await
                {
                    tracing::error!(?error, ?mode, "tcp hole punch transport admission error");
                    if mode == PunchMode::FakeTcp {
                        return Err(error.into());
                    }
                    continue;
                }

                tracing::info!(
                    dst_peer_id,
                    "tcp hole punch initiator accepted and added server tunnel"
                );
                return Ok(());
            }
            Err(error) => {
                tracing::error!(?error, ?mode, "tcp hole punch accept error");
                return Err(error.into());
            }
        }
    }
}

const BLACKLIST_TIMEOUT: Duration = Duration::from_secs(3600);

fn fallback_listener_options(
    socket_context: SocketContext,
    bind_addr: SocketAddr,
    mode: PunchMode,
) -> TcpListenOptions {
    let bind = shared_port_bind(
        TcpBindOptions::default().with_context(socket_context.with_ip_version(
            if bind_addr.is_ipv6() {
                IpVersion::V6
            } else {
                IpVersion::V4
            },
        )),
        bind_addr,
    );
    TcpListenOptions {
        bind,
        purpose: mode.listen_purpose(),
    }
}

/// A bind on a round's punch port. The STUN connection that holds the port's
/// mapping stays open through the round, so the port is shared with it.
fn shared_port_bind(bind: TcpBindOptions, bind_addr: SocketAddr) -> TcpBindOptions {
    bind.with_local_addr(Some(bind_addr))
        .with_reuse_addr(true)
        .with_reuse_port(true)
        .with_only_v6(true)
}

struct TcpHolePunchBlacklist {
    entries: DashMap<PeerId, Instant>,
}

impl TcpHolePunchBlacklist {
    fn new() -> Self {
        Self {
            entries: DashMap::new(),
        }
    }

    fn insert(&self, peer_id: PeerId) {
        self.entries.insert(peer_id, Instant::now());
    }

    fn contains(&self, peer_id: PeerId) -> bool {
        let active = self
            .entries
            .get(&peer_id)
            .is_some_and(|inserted_at| inserted_at.elapsed() < BLACKLIST_TIMEOUT);
        if !active {
            self.entries.remove(&peer_id);
        }
        active
    }

    fn cleanup(&self) {
        self.entries
            .retain(|_, inserted_at| inserted_at.elapsed() < BLACKLIST_TIMEOUT);
    }
}

/// This node's own failed initiator rounds in a row per peer, and when its next round with the
/// peer may start.
///
/// Giga: only rounds this node started count. A responder round names its peer by the RPC
/// caller id, which the sender writes, so the responder records nothing here and never declines
/// a caller for backoff: otherwise anyone could name a real peer and hold off this node's rounds
/// with it. The responder bounds its work with the in-flight limits of `round_limits` instead.
#[derive(Default)]
struct PunchBackoff {
    entries: DashMap<PeerId, (u32, crate::foundation::time::Instant)>,
}

impl PunchBackoff {
    fn delay(failures: u32) -> Duration {
        PUNCH_BACKOFF_BASE
            .saturating_mul(1 << failures.saturating_sub(1).min(16))
            .min(PUNCH_BACKOFF_MAX)
    }

    /// Records a failed round. Spray rounds pass SPRAY_ROUND_INTERVAL as `floor`.
    fn failed(&self, peer_id: PeerId, floor: Duration, role: &'static str) {
        let now = crate::foundation::time::Instant::now();
        let mut entry = self.entries.entry(peer_id).or_insert((0, now));
        let failures = entry.0.saturating_add(1);
        let wait = Self::delay(failures).max(floor);
        *entry = (failures, now + wait);
        drop(entry);
        tracing::info!(peer_id, role, failures, ?wait, "TCP hole-punch backing off");
    }

    fn reset(&self, peer_id: PeerId) {
        self.entries.remove(&peer_id);
    }

    /// Time until the next round with the peer may start, less `slack`.
    fn remaining(&self, peer_id: PeerId, slack: Duration) -> Duration {
        self.entries.get(&peer_id).map_or(Duration::ZERO, |entry| {
            entry
                .1
                .saturating_duration_since(crate::foundation::time::Instant::now())
                .saturating_sub(slack)
        })
    }
}

/// Giga: the error text a responder returns when it refuses a TCP hole punch
/// for lack of the direct-TCP entitlement.
const DIRECT_TCP_ENTITLEMENT_DENIED: &str = "direct TCP entitlement denied";

fn handle_rpc_result<T>(
    result: Result<T, rpc_types::error::Error>,
    dst_peer_id: PeerId,
    blacklist: &TcpHolePunchBlacklist,
) -> Result<T, rpc_types::error::Error> {
    match result {
        Ok(result) => Ok(result),
        Err(error) => {
            // Giga: an entitlement refusal (DIRECT_TCP_ENTITLEMENT_DENIED) does
            // not blacklist the peer. It fails this node's round like any other
            // error, so the peer's backoff spaces the retries (up to
            // PUNCH_BACKOFF_MAX), and a refusal relayed or made up by a third
            // node cannot shut the peer out for BLACKLIST_TIMEOUT.
            if matches!(error, rpc_types::error::Error::InvalidServiceKey(_, _)) {
                blacklist.insert(dst_peer_id);
            }
            Err(error)
        }
    }
}

pub(crate) fn is_symmetric_tcp_nat(nat_type: NatType) -> bool {
    matches!(
        nat_type,
        NatType::Symmetric | NatType::SymmetricEasyInc | NatType::SymmetricEasyDec
    )
}

type RoundToken = [u8; 16];

fn decode_round_token(token: Vec<u8>) -> anyhow::Result<RoundToken> {
    token
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid FakeTCP round token length"))
}

#[derive(Clone)]
struct ActiveRound {
    cancel: CancellationToken,
    completed: CancellationToken,
    /// Giga (G6): the caller id that started the round, as it passed the
    /// caller gate. Only a fallback request from the same id may cancel it.
    caller: PeerId,
}

struct RoundCompletion {
    token: RoundToken,
    rounds: Arc<DashMap<RoundToken, ActiveRound>>,
    completed: CancellationToken,
}

impl Drop for RoundCompletion {
    fn drop(&mut self) {
        self.rounds.remove(&self.token);
        self.completed.cancel();
    }
}

struct TcpHolePunchServer<H>
where
    H: TcpHolePunchHost,
{
    host: Arc<H>,
    stun: Arc<dyn StunInfoProvider>,
    socket_context: SocketContext,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    /// Giga: decides the caller's direct-TCP entitlement. Weak because the
    /// peer source owns the RPC registry that holds this server.
    peer_source: Weak<dyn TcpHolePunchPeerSource>,
    /// Giga (ft3d): requests refused because the transport proved a sender
    /// other than the caller id they name.
    caller_id_mismatches: AtomicU64,
    /// Giga (ft3d): FakeTCP offers answered with a plain TCP round because
    /// the transport did not prove the caller id, or the caller's route info
    /// does not advertise FakeTCP punching.
    faketcp_downgrades: AtomicU64,
    /// Giga (ft3d): at most one refusal or downgrade warning per peer and
    /// minute.
    warn_limiter: super::PeerWarnLimiter,
    tasks: Arc<Mutex<JoinSet<()>>>,
    reaper: Mutex<Option<AbortOnDropHandle<()>>>,
    stopping: AtomicBool,
    faketcp_enabled: bool,
    /// Whether a sweep request is honoured (`faketcp_sweep`). Off: the round
    /// runs as an ordinary FakeTCP round from the one mapped port.
    faketcp_sweep: AtomicBool,
    active_rounds: Arc<DashMap<RoundToken, ActiveRound>>,
    /// Giga: the responder rounds in flight, in total and per caller.
    responder_rounds: ResponderRounds,
    /// Giga (G6): fallback requests whose `previous_round_token` named a
    /// round of another caller and were not allowed to cancel it.
    ignored_round_cancels: AtomicU64,
}

impl<H> TcpHolePunchServer<H>
where
    H: TcpHolePunchHost,
{
    fn new(
        host: Arc<H>,
        stun: Arc<dyn StunInfoProvider>,
        socket_context: SocketContext,
        transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
        faketcp_enabled: bool,
        peer_source: Weak<dyn TcpHolePunchPeerSource>,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            stun,
            socket_context,
            transport_sink,
            peer_source,
            caller_id_mismatches: AtomicU64::new(0),
            faketcp_downgrades: AtomicU64::new(0),
            warn_limiter: super::PeerWarnLimiter::default(),
            tasks: Arc::new(Mutex::new(JoinSet::new())),
            reaper: Mutex::new(None),
            stopping: AtomicBool::new(true),
            faketcp_enabled,
            faketcp_sweep: AtomicBool::new(false),
            active_rounds: Arc::new(DashMap::new()),
            responder_rounds: ResponderRounds::default(),
            ignored_round_cancels: AtomicU64::new(0),
        })
    }

    fn start(&self) {
        let mut reaper = self.reaper.lock().unwrap();
        if reaper.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        {
            let _tasks = self.tasks.lock().unwrap();
            self.stopping.store(false, Ordering::Release);
        }
        reaper.replace(AbortOnDropHandle::new(tokio::spawn(
            reap_joinset_background(Arc::downgrade(&self.tasks), "tcp hole punch"),
        )));
    }

    fn set_faketcp_sweep(&self, enabled: bool) {
        self.faketcp_sweep.store(enabled, Ordering::Relaxed);
    }

    fn begin_stop(&self) {
        self.stopping.store(true, Ordering::Release);
    }

    /// Giga: the caller of `exchange_mapped_addr` must be known and entitled
    /// to direct TCP. A missing caller id (trap T-a) or a peer source that is
    /// gone denies the punch. With the peer manager as the peer source, an id
    /// that has no route entry and no direct link is denied too
    /// (`check_hole_punch_entitlement`).
    ///
    /// Trust (ft3d): the caller id is `RpcPacket.from_peer`, written by the
    /// sender. It is bound to the sender the secure-mode transport proved,
    /// when there is one (`super::punch_caller`): a different proved sender
    /// is refused and counted. A relayed plaintext request has no proved
    /// sender and keeps the named id, as on 2.6.3; such a caller gets no
    /// FakeTCP round (`faketcp_for_caller`). Link admission
    /// (`ensure_direct_tcp_admission`, bound to the Noise key) still decides
    /// any link that follows.
    async fn ensure_caller_entitled(
        &self,
        controller: &BaseController,
    ) -> rpc_types::error::Result<PunchCaller> {
        let caller = match super::punch_caller(controller) {
            Ok(caller) => caller,
            Err(PunchCallerRefusal::Unknown) => {
                tracing::warn!("tcp hole punch rpc refused: caller peer id unknown");
                return Err(
                    anyhow::anyhow!("{DIRECT_TCP_ENTITLEMENT_DENIED}: caller unknown").into(),
                );
            }
            Err(PunchCallerRefusal::Mismatch {
                named,
                authenticated,
            }) => {
                let refused = self.caller_id_mismatches.fetch_add(1, Ordering::Relaxed) + 1;
                if self.warn_limiter.allow(authenticated) {
                    tracing::warn!(
                        named,
                        authenticated,
                        refused,
                        "tcp hole punch rpc refused: caller id is not the authenticated sender"
                    );
                }
                return Err(anyhow::anyhow!(PUNCH_CALLER_ID_MISMATCH).into());
            }
        };
        let entitled = match self.peer_source.upgrade() {
            Some(peer_source) => peer_source.direct_tcp_entitled(caller.id).await,
            None => false,
        };
        if !entitled {
            tracing::warn!(
                caller = caller.id,
                "tcp hole punch rpc refused: caller unknown or lacks direct TCP entitlement"
            );
            return Err(anyhow::anyhow!(DIRECT_TCP_ENTITLEMENT_DENIED).into());
        }
        Ok(caller)
    }

    /// Giga (ft3d): a FakeTCP round only for a caller the transport proved
    /// and whose route info advertises FakeTCP punching (a 2.6.3 node that
    /// forwards a forged request sealed under its own id does not). Any other
    /// negotiated FakeTCP round is answered as plain TCP, which the initiator
    /// runs as its fallback, under the same round caps.
    async fn faketcp_for_caller(&self, mode: PunchMode, caller: PunchCaller) -> PunchMode {
        if mode != PunchMode::FakeTcp {
            return mode;
        }
        let reason = if !caller.authenticated {
            "the transport did not authenticate the caller"
        } else {
            let advertised = match self.peer_source.upgrade() {
                Some(peer_source) => peer_source.peer_supports_faketcp_punch(caller.id).await,
                None => false,
            };
            if advertised {
                return mode;
            }
            "the caller's route info does not advertise FakeTCP punching"
        };
        let downgraded = self.faketcp_downgrades.fetch_add(1, Ordering::Relaxed) + 1;
        if self.warn_limiter.allow(caller.id) {
            tracing::warn!(
                caller = caller.id,
                downgraded,
                reason,
                "FakeTCP offer answered with a plain TCP round"
            );
        }
        PunchMode::Tcp
    }

    async fn stop(&self) {
        let reaper = self.reaper.lock().unwrap().take();
        if let Some(reaper) = reaper {
            reaper.abort();
            let _ = reaper.await;
        }
        let mut tasks = {
            let mut task_slot = self.tasks.lock().unwrap();
            std::mem::replace(&mut *task_slot, JoinSet::new())
        };
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
}

#[async_trait]
impl<H> TcpHolePunchRpc for TcpHolePunchServer<H>
where
    H: TcpHolePunchHost,
{
    type Controller = BaseController;

    #[tracing::instrument(skip(self), fields(a_mapped_addr = ?input.connector_mapped_addr), err)]
    async fn exchange_mapped_addr(
        &self,
        controller: Self::Controller,
        input: TcpHolePunchRequest,
    ) -> rpc_types::error::Result<TcpHolePunchResponse> {
        // Giga (S1): the caller's direct-TCP entitlement comes first, before
        // the UDP-only and backoff answers and before this node chooses a
        // port, holds a STUN mapping, opens a FakeTCP driver handle or dials
        // back. This RPC is the only one that starts a TCP or FakeTCP round,
        // the re-coordination with `previous_round_token` included. A caller
        // without a peer id is refused there too.
        let punch_caller = self.ensure_caller_entitled(&controller).await?;
        let caller = punch_caller.id;
        let from_peer_id = Some(caller);
        if from_peer_id.is_some_and(super::is_udp_only_peer) {
            // The initiator takes this answer as "no TCP punching here",
            // blacklists this node and stops punching it.
            tracing::info!(?from_peer_id, "tcp hole punch rpc declined (UDP-only peer)");
            return Err(rpc_types::error::Error::InvalidServiceKey(
                "TcpHolePunchRpc".to_owned(),
                "UDP-only peer".to_owned(),
            ));
        }
        // Giga: the round's place, taken in one step before any port, mapping
        // or dial, in total and for this caller (see `round_limits`). No
        // per-caller backoff here (see PunchBackoff). The permit moves into
        // the round task and is freed when the round ends, on every path; an
        // early return below frees it at once. The decline is not
        // `InvalidServiceKey`, so the initiator does not blacklist this node.
        let permit = self.responder_rounds.admit(caller)?;
        let local_nat_type =
            NatType::try_from(self.stun.get_stun_info().tcp_nat_type).unwrap_or(NatType::Unknown);
        tracing::debug!(?local_nat_type, "tcp hole punch rpc received");
        if local_nat_type == NatType::Unknown {
            tracing::warn!(?local_nat_type, "tcp hole punch rpc rejected (unknown)");
            return Err(anyhow::anyhow!("tcp nat type unknown not supported").into());
        }

        let remote_mapped_addr = input
            .connector_mapped_addr
            .ok_or_else(|| anyhow::anyhow!("connector_mapped_addr is required"))?;
        let remote_mapped_addr = decode_mapped_addr(remote_mapped_addr)?;
        if let Some(token) = input.previous_round_token {
            if input.faketcp_version.unwrap_or_default() != 0 {
                return Err(anyhow::anyhow!(
                    "a previous round token is only valid for TCP fallback"
                )
                .into());
            }
            let token = decode_round_token(token)?;
            let previous = self.active_rounds.get(&token).map(|round| round.clone());
            match previous {
                Some(previous) if previous.caller == caller => {
                    // Drop the old connect/upgrade future and all its resources
                    // before preparing or returning any replacement TCP mapping.
                    previous.cancel.cancel();
                    previous.completed.cancelled().await;
                }
                Some(previous) => {
                    // Giga (G6): the token belongs to another caller's round.
                    // The cancel is ignored and counted; the request goes on
                    // as an ordinary TCP round of its own.
                    let ignored = self.ignored_round_cancels.fetch_add(1, Ordering::Relaxed) + 1;
                    tracing::warn!(
                        caller,
                        owner = previous.caller,
                        ignored,
                        "tcp hole punch fallback names another caller's round; cancel ignored"
                    );
                }
                None => {}
            }
        }
        let mode = PunchMode::negotiate(
            self.faketcp_enabled,
            self.host.supports_faketcp_hole_punch(),
            input.faketcp_version,
        );
        let mode = self.faketcp_for_caller(mode, punch_caller).await;
        let sweep_requested = mode == PunchMode::FakeTcp && input.sweep == Some(true);
        let sweep = sweep_requested && self.faketcp_sweep.load(Ordering::Relaxed);
        if sweep_requested && !sweep {
            tracing::info!(
                ?from_peer_id,
                "FakeTCP sweep request declined (faketcp_sweep is off); running an ordinary round"
            );
        }

        // H1: the caller's address, checked before any port, mapping or dial.
        super::mapped_addr::check_peer_addr(
            from_peer_id,
            remote_mapped_addr,
            self.peer_source
                .upgrade()
                .and_then(|source| source.overlay_ipv4()),
        )?;
        let local_port = select_local_port(
            self.host.as_ref(),
            self.socket_context.clone(),
            remote_mapped_addr.is_ipv6(),
        )
        .await?;
        let (local_mapped_addr, mapping_hold) = self
            .stun
            .hold_tcp_port_mapping(local_port)
            .await
            .context("failed to get tcp port mapping")?;
        validate_mapped_addr(local_mapped_addr, remote_mapped_addr.is_ipv6())?;

        tracing::info!(
            ?mode,
            sweep,
            ?remote_mapped_addr,
            local_port,
            ?local_mapped_addr,
            "tcp hole punch rpc responding with listener mapped addr and start connecting"
        );

        let host = self.host.clone();
        let socket_context = self.socket_context.clone();
        let transport_sink = self.transport_sink.clone();
        let mut tasks = self.tasks.lock().unwrap();
        if self.stopping.load(Ordering::Acquire) {
            return Err(rpc_types::error::Error::Shutdown);
        }
        let cancel = CancellationToken::new();
        let (round_token, completion) = if mode == PunchMode::FakeTcp {
            let token: RoundToken = loop {
                let token = rand::random();
                if !self.active_rounds.contains_key(&token) {
                    break token;
                }
            };
            let completed = CancellationToken::new();
            self.active_rounds.insert(
                token,
                ActiveRound {
                    cancel: cancel.clone(),
                    completed: completed.clone(),
                    caller,
                },
            );
            (
                Some(token.to_vec()),
                Some(RoundCompletion {
                    token,
                    rounds: self.active_rounds.clone(),
                    completed,
                }),
            )
        } else {
            (None, None)
        };
        tasks.spawn(async move {
            let _completion = completion;
            let _mapping_hold = mapping_hold;
            let _permit = permit;
            // Giga: the outcome is only logged. It is not recorded against the
            // caller id (see PunchBackoff).
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    tracing::debug!(?remote_mapped_addr, "FakeTCP hole-punch round cancelled");
                }
                _ = crate::foundation::time::sleep(responder_round_deadline(mode)) => {
                    tracing::warn!(?mode, ?remote_mapped_addr, "hole-punch responder round deadline expired");
                }
                result = async {
                    if sweep {
                        sweep_connect(host, transport_sink, remote_mapped_addr, socket_context).await
                    } else {
                        try_connect_with_mode(
                            host, transport_sink, remote_mapped_addr, local_port,
                            socket_context, TcpHolePunchAdmission::Client,
                            responder_dial_limit(mode),
                            DIAL_WINDOW, mode,
                        ).await
                    }
                } => {
                    if let Err(error) = &result {
                        tracing::warn!(?mode, ?remote_mapped_addr, ?error,
                            "TCP hole-punch responder round failed; initiator must re-coordinate");
                    }
                }
            }
        });

        Ok(TcpHolePunchResponse {
            listener_mapped_addr: Some(local_mapped_addr.into()),
            faketcp_version: Some(mode.version()),
            round_token,
        })
    }
}

struct TcpHolePunchConnectorData<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    host: Arc<H>,
    stun: Arc<dyn StunInfoProvider>,
    socket_context: SocketContext,
    peer_source: Arc<P>,
    transport_sink: Arc<TcpHolePunchTransportSinkFor<H>>,
    blacklist: TcpHolePunchBlacklist,
    last_stun_redetect: std::sync::Mutex<Option<Instant>>,
    /// Shared with the responder.
    backoff: Arc<PunchBackoff>,
}

/// What an initiator round came to, before it counts toward the peer's backoff.
enum RoundOutcome {
    /// This node's NAT rules out initiating.
    Skipped,
    /// Giga: the peer lacks the direct-TCP entitlement, so the round was not
    /// coordinated. Not a punch failure: the peer's backoff is left alone.
    NotEntitled,
    Connected,
    /// The peer's next round waits at least `floor`.
    Failed {
        err: anyhow::Error,
        floor: Duration,
    },
}

impl<H, P> TcpHolePunchConnectorData<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    async fn punch_as_initiator(self: Arc<Self>, dst_peer_id: PeerId) -> anyhow::Result<()> {
        crate::foundation::time::sleep(Duration::from_secs(1)).await;
        loop {
            // Giga (S2): stop before waiting out a backoff or taking an
            // extra-punch request for a peer that is not entitled.
            if !self.peer_source.direct_tcp_entitled(dst_peer_id).await {
                tracing::info!(
                    dst_peer_id,
                    "tcp hole punch initiator stopped (no direct TCP entitlement)"
                );
                break;
            }
            let wait = self.backoff.remaining(dst_peer_id, Duration::ZERO);
            if !wait.is_zero() {
                crate::foundation::time::sleep(wait).await;
                continue;
            }
            if super::is_udp_only_peer(dst_peer_id) {
                break;
            }
            if let Some(extra) = super::begin_extra_punch(dst_peer_id) {
                // Requested extra rounds run once, whatever they give.
                self.punch_extra_rounds(dst_peer_id, extra.rounds).await;
                break;
            }
            if self.do_punch_as_initiator(dst_peer_id).await.is_ok() {
                break;
            }

            if self.blacklist.contains(dst_peer_id) {
                tracing::warn!(
                    dst_peer_id,
                    "tcp hole punch initiator skipped (blacklisted)"
                );
                break;
            }
        }

        Ok(())
    }

    #[tracing::instrument(skip(self), fields(dst_peer_id), err)]
    async fn do_punch_as_initiator(&self, dst_peer_id: PeerId) -> anyhow::Result<()> {
        match self.initiator_round(dst_peer_id).await {
            RoundOutcome::Skipped => Ok(()),
            RoundOutcome::NotEntitled => {
                anyhow::bail!("peer {dst_peer_id} is not entitled for direct TCP")
            }
            RoundOutcome::Connected => {
                self.backoff.reset(dst_peer_id);
                Ok(())
            }
            RoundOutcome::Failed { err, floor } => {
                self.backoff.failed(dst_peer_id, floor, "initiator");
                Err(err)
            }
        }
    }

    /// Runs the rounds of an extra-punch request at once. Each round coordinates mapped ports of
    /// its own, so each connection may land on another route. The rounds count once toward the
    /// peer's backoff: one connection clears it, none adds a single failure.
    async fn punch_extra_rounds(&self, dst_peer_id: PeerId, rounds: u32) {
        // A spray round already opens many ports on both NATs, so it runs alone.
        let rounds = if self.offered_round(dst_peer_id).await.1 {
            1
        } else {
            rounds
        };
        let outcomes =
            futures::future::join_all((0..rounds).map(|_| self.initiator_round(dst_peer_id))).await;
        let connected = outcomes
            .iter()
            .filter(|outcome| matches!(outcome, RoundOutcome::Connected))
            .count();
        tracing::info!(
            dst_peer_id,
            rounds,
            connected,
            "extra TCP hole-punch rounds ended"
        );
        if connected > 0 {
            self.backoff.reset(dst_peer_id);
            return;
        }
        let floor = outcomes
            .iter()
            .filter_map(|outcome| match outcome {
                RoundOutcome::Failed { floor, .. } => Some(*floor),
                _ => None,
            })
            .max();
        if let Some(floor) = floor {
            self.backoff.failed(dst_peer_id, floor, "initiator");
        }
    }

    /// The mode this node offers the peer for a round, and whether the round sprays.
    /// FakeTCP is offered only to a peer that advertises `supports_faketcp_punch`;
    /// any other peer (every client on the 2.6.3 core) gets an ordinary TCP round.
    async fn offered_round(&self, dst_peer_id: PeerId) -> (PunchMode, bool) {
        let peer = self
            .peer_source
            .candidates()
            .await
            .into_iter()
            .find(|candidate| candidate.peer_id == dst_peer_id);
        let peer_capable = peer
            .as_ref()
            .is_some_and(|candidate| candidate.supports_faketcp_punch);
        let offered_mode = PunchMode::negotiate(
            self.peer_source.faketcp_hole_punching_enabled() && peer_capable,
            self.host.supports_faketcp_hole_punch(),
            Some(FAKETCP_HOLE_PUNCH_VERSION),
        );
        let peer_symmetric =
            peer.is_some_and(|candidate| is_symmetric_tcp_nat(candidate.tcp_nat_type));
        (
            offered_mode,
            offered_mode == PunchMode::FakeTcp
                && peer_symmetric
                && self.peer_source.faketcp_punch_options().spray,
        )
    }

    /// One initiator round, not yet counted toward the peer's backoff.
    async fn initiator_round(&self, dst_peer_id: PeerId) -> RoundOutcome {
        // Giga (S2): every round checks the destination first, before this
        // node chooses a port, holds a STUN mapping, sprays, or sends the
        // coordination RPC. Ordinary and extra rounds (`punch_extra_rounds`)
        // all come through here, and the check runs again per round, so a
        // credential revoked between rounds stops the next one.
        if !self.peer_source.direct_tcp_entitled(dst_peer_id).await {
            tracing::info!(
                dst_peer_id,
                "tcp hole punch round skipped (no direct TCP entitlement)"
            );
            return RoundOutcome::NotEntitled;
        }
        let local_nat_type =
            NatType::try_from(self.stun.get_stun_info().tcp_nat_type).unwrap_or(NatType::Unknown);
        tracing::debug!(?local_nat_type, "tcp hole punch initiator start");
        if is_symmetric_tcp_nat(local_nat_type) || local_nat_type == NatType::Unknown {
            tracing::debug!("tcp hole punch initiator skipped (symmetric)");
            return RoundOutcome::Skipped;
        }

        let (offered_mode, offered_sweep) = self.offered_round(dst_peer_id).await;
        let (local_port, remote_addr, mode, _, mapping_hold) = match self
            .coordinate_round(dst_peer_id, offered_mode, offered_sweep, None)
            .await
        {
            Ok(round) => round,
            Err(err) => {
                return RoundOutcome::Failed {
                    err,
                    floor: Duration::ZERO,
                };
            }
        };
        let sweep = offered_sweep && mode == PunchMode::FakeTcp;
        let round = async {
            if sweep {
                self.run_spray_round(dst_peer_id, local_port, remote_addr)
                    .await
            } else {
                self.run_round(dst_peer_id, local_port, remote_addr, mode)
                    .await
            }
        };
        let result = if mode == PunchMode::FakeTcp {
            crate::foundation::time::timeout(FAKETCP_ROUND_TIMEOUT, round)
                .await
                .context("FakeTCP hole-punch round deadline expired")
                .and_then(|result| result)
        } else {
            round.await
        };
        drop(mapping_hold);
        match result {
            Ok(()) => RoundOutcome::Connected,
            Err(err) => {
                // The next round, after the peer's backoff, coordinates a fresh FakeTCP round; a
                // failed FakeTCP round never degrades the path to ordinary TCP.
                tracing::warn!(
                    dst_peer_id,
                    ?mode,
                    sweep,
                    ?err,
                    "TCP hole-punch round failed"
                );
                self.request_stun_redetect();
                let floor = if sweep {
                    SPRAY_ROUND_INTERVAL
                } else {
                    Duration::ZERO
                };
                RoundOutcome::Failed { err, floor }
            }
        }
    }

    /// The NAT classification picks the round mode, and the collector re-detects it only every
    /// 10 minutes. After the host moves to another network a stale classification makes every
    /// round use the wrong mode (a symmetric NAT taken for a cone NAT never gets a spray round),
    /// so a failed round asks for a fresh detection.
    fn request_stun_redetect(&self) {
        let mut last = self.last_stun_redetect.lock().unwrap();
        if last.is_some_and(|at| at.elapsed() < STUN_REDETECT_INTERVAL) {
            return;
        }
        *last = Some(Instant::now());
        tracing::info!("requesting NAT re-detection after a failed TCP hole-punch round");
        self.stun.update_stun_info();
    }

    async fn coordinate_round(
        &self,
        dst_peer_id: PeerId,
        offered_mode: PunchMode,
        sweep: bool,
        previous_round: Option<(u16, Vec<u8>)>,
    ) -> anyhow::Result<(u16, SocketAddr, PunchMode, Option<Vec<u8>>, TcpMappingHold)> {
        let excluded_port = previous_round.as_ref().map(|(port, _)| *port);
        let mut local_port = 0;
        for _ in 0..8 {
            let candidate =
                select_local_port(self.host.as_ref(), self.socket_context.clone(), false).await?;
            if candidate != 0 && Some(candidate) != excluded_port {
                local_port = candidate;
                break;
            }
        }
        anyhow::ensure!(
            local_port != 0,
            "failed to allocate a fresh TCP hole-punch port"
        );
        let (local_mapped_addr, mapping_hold) = self
            .stun
            .hold_tcp_port_mapping(local_port)
            .await
            .context("failed to get tcp port mapping")?;
        // Initiation currently maps an IPv4 local bind. Do not silently rebind
        // it to another family based on untrusted RPC/STUN input.
        validate_mapped_addr(local_mapped_addr, false)?;
        let response = self
            .peer_source
            .rpc_stub(dst_peer_id)
            .exchange_mapped_addr(
                BaseController {
                    timeout_ms: 6000,
                    ..Default::default()
                },
                TcpHolePunchRequest {
                    connector_mapped_addr: Some(local_mapped_addr.into()),
                    faketcp_version: Some(offered_mode.version()),
                    previous_round_token: previous_round.map(|(_, token)| token),
                    sweep: sweep.then_some(true),
                },
            )
            .await;
        let response = handle_rpc_result(response, dst_peer_id, &self.blacklist)?;
        let mode = PunchMode::from_response(offered_mode.version(), response.faketcp_version)?;
        if mode == PunchMode::FakeTcp {
            // Experimental v1 peers must support cancellation before we create
            // a data socket; missing/invalid handles cannot safely fall back.
            decode_round_token(
                response
                    .round_token
                    .clone()
                    .context("missing FakeTCP round token")?,
            )?;
        }
        let remote_addr = decode_mapped_addr(
            response
                .listener_mapped_addr
                .ok_or_else(|| anyhow::anyhow!("listener_mapped_addr is required"))?,
        )?;
        validate_mapped_addr(remote_addr, local_mapped_addr.is_ipv6())?;
        // H1: the responder's address, checked before any dial, spray or listen.
        super::mapped_addr::check_peer_addr(
            Some(dst_peer_id),
            remote_addr,
            self.peer_source.overlay_ipv4(),
        )?;
        tracing::info!(
            dst_peer_id,
            local_port,
            ?local_mapped_addr,
            ?remote_addr,
            ?mode,
            "TCP hole-punch round coordinated"
        );
        Ok((
            local_port,
            remote_addr,
            mode,
            response.round_token,
            mapping_hold,
        ))
    }

    async fn run_round(
        &self,
        dst_peer_id: PeerId,
        local_port: u16,
        remote_mapped_addr: SocketAddr,
        mode: PunchMode,
    ) -> anyhow::Result<()> {
        if try_connect_with_mode(
            self.host.clone(),
            self.transport_sink.clone(),
            remote_mapped_addr,
            local_port,
            self.socket_context.clone(),
            TcpHolePunchAdmission::Server,
            INITIATOR_DIALS,
            INITIATOR_DIAL_WINDOW,
            mode,
        )
        .await
        .is_ok()
        {
            return Ok(());
        }

        let bind_addr = bind_addr_for_port(local_port, remote_mapped_addr.is_ipv6());
        let listener = self
            .host
            .bind_tcp(fallback_listener_options(
                self.socket_context.clone(),
                bind_addr,
                mode,
            ))
            .await?;
        anyhow::ensure!(
            listener.local_addr()? == bind_addr,
            "TCP hole-punch listener changed the mapped local bind"
        );
        tracing::info!(
            dst_peer_id,
            ?bind_addr,
            ?mode,
            "TCP hole-punch initiator listening"
        );
        crate::foundation::time::timeout(
            Duration::from_secs(10),
            accept_with_mode(listener, self.transport_sink.clone(), dst_peer_id, mode),
        )
        .await??;
        Ok(())
    }

    /// Initiator side of a spray round: opens its NAT toward many ports of the responder's
    /// address, then listens on the mapped port for the responder's sweep.
    async fn run_spray_round(
        &self,
        dst_peer_id: PeerId,
        local_port: u16,
        remote_mapped_addr: SocketAddr,
    ) -> anyhow::Result<()> {
        let bind_addr = bind_addr_for_port(local_port, remote_mapped_addr.is_ipv6());
        let sent = self
            .host
            .spray_tcp_syn(
                bind_addr,
                spray_targets(remote_mapped_addr.ip(), SPRAY_PORTS),
                self.peer_source.faketcp_punch_options().spray_ttl,
            )
            .await
            .context("FakeTCP spray failed")?;
        let listener = self
            .host
            .bind_tcp(fallback_listener_options(
                self.socket_context.clone(),
                bind_addr,
                PunchMode::FakeTcp,
            ))
            .await?;
        anyhow::ensure!(
            listener.local_addr()? == bind_addr,
            "TCP hole-punch listener changed the mapped local bind"
        );
        tracing::info!(
            dst_peer_id,
            ?bind_addr,
            sent,
            remote_ip = %remote_mapped_addr.ip(),
            "FakeTCP spray sent, initiator listening"
        );
        crate::foundation::time::timeout(
            SWEEP_START_DELAY + SWEEP_WINDOW + SWEEP_DIAL_TIMEOUT,
            accept_with_mode(
                listener,
                self.transport_sink.clone(),
                dst_peer_id,
                PunchMode::FakeTcp,
            ),
        )
        .await??;
        Ok(())
    }

    async fn collect_peers_need_task(&self) -> Vec<PeerId> {
        let local_nat_type =
            NatType::try_from(self.stun.get_stun_info().tcp_nat_type).unwrap_or(NatType::Unknown);
        if is_symmetric_tcp_nat(local_nat_type) || local_nat_type == NatType::Unknown {
            tracing::trace!(
                ?local_nat_type,
                "tcp hole punch task collect skipped (symmetric)"
            );
            return Vec::new();
        }

        self.blacklist.cleanup();
        let policy = self.peer_source.p2p_policy_flags();
        let local_peer_id = self.peer_source.local_peer_id();
        let mut peers_to_connect = Vec::new();
        for candidate in self.peer_source.candidates().await {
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
                continue;
            }

            let peer_id = candidate.peer_id;
            if peer_id == local_peer_id {
                tracing::trace!(peer_id, "tcp hole punch task collect skip self");
                continue;
            }
            if self.blacklist.contains(peer_id) {
                tracing::debug!(peer_id, "tcp hole punch task collect skip blacklisted");
                continue;
            }
            if candidate.has_direct_connection && !super::extra_punch_pending(peer_id) {
                tracing::trace!(peer_id, "tcp hole punch task collect skip already has peer");
                self.backoff.reset(peer_id);
                continue;
            }
            if super::is_udp_only_peer(peer_id) {
                tracing::trace!(peer_id, "tcp hole punch task collect skip UDP-only peer");
                continue;
            }

            let peer_nat_type = candidate.tcp_nat_type;
            if peer_nat_type == NatType::Unknown {
                tracing::debug!(
                    peer_id,
                    ?peer_nat_type,
                    "tcp hole punch task collect skip peer unknown"
                );
                continue;
            }
            // Giga (S2/S3): the peer adapter's candidates already leave
            // unentitled peers out; checked again for any other peer source.
            if !self.peer_source.direct_tcp_entitled(peer_id).await {
                tracing::debug!(
                    peer_id,
                    "tcp hole punch task collect skip peer without direct TCP entitlement"
                );
                continue;
            }

            tracing::info!(
                peer_id,
                local_peer_id,
                ?local_nat_type,
                ?peer_nat_type,
                "tcp hole punch task collect add peer"
            );
            peers_to_connect.push(peer_id);
        }
        peers_to_connect
    }
}

struct TcpHolePunchPeerTaskLauncher<H, P>(Arc<TcpHolePunchConnectorData<H, P>>)
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource;

impl<H, P> Clone for TcpHolePunchPeerTaskLauncher<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

#[async_trait]
impl<H, P> PeerTaskLauncher for TcpHolePunchPeerTaskLauncher<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource,
{
    type CollectPeerItem = PeerId;
    type TaskRet = ();

    async fn collect_peers_need_task(&self) -> Vec<PeerId> {
        self.0.collect_peers_need_task().await
    }

    async fn launch_task(
        &self,
        dst_peer_id: PeerId,
    ) -> tokio::task::JoinHandle<anyhow::Result<()>> {
        let data = self.0.clone();
        tokio::spawn(async move { data.punch_as_initiator(dst_peer_id).await })
    }

    fn loop_interval_ms(&self) -> u64 {
        5000
    }
}

pub struct TcpHolePunchConnector<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource + HolePunchTunnelSink + HolePunchRpcRegistry,
{
    server: Arc<TcpHolePunchServer<H>>,
    client: PeerTaskManager<TcpHolePunchPeerTaskLauncher<H, P>>,
    peer_source: Arc<P>,
}

impl<H, P> TcpHolePunchConnector<H, P>
where
    H: TcpHolePunchHost,
    P: TcpHolePunchPeerSource + HolePunchTunnelSink + HolePunchRpcRegistry,
{
    pub fn new(
        peer_source: Arc<P>,
        host: Arc<H>,
        stun: Arc<dyn StunInfoProvider>,
        socket_context: SocketContext,
        client_protocol: Arc<dyn ClientProtocolUpgrader<ConnectedTcpSocket<H>>>,
        server_protocol: Arc<dyn ServerProtocolUpgrader<AcceptedTcpSocket<H>>>,
    ) -> Self {
        let transport_sink: Arc<TcpHolePunchTransportSinkFor<H>> =
            Arc::new(ProtocolTcpHolePunchTransportSink::new(
                client_protocol,
                server_protocol,
                peer_source.clone(),
            ));
        let entitlement_source: Weak<P> = Arc::downgrade(&peer_source);
        let server = TcpHolePunchServer::new(
            host.clone(),
            stun.clone(),
            socket_context.clone(),
            transport_sink.clone(),
            peer_source.faketcp_hole_punching_enabled(),
            entitlement_source,
        );
        server.set_faketcp_sweep(peer_source.faketcp_punch_options().sweep);
        let data = Arc::new(TcpHolePunchConnectorData {
            host,
            stun,
            socket_context,
            peer_source: peer_source.clone(),
            transport_sink,
            blacklist: TcpHolePunchBlacklist::new(),
            last_stun_redetect: Default::default(),
            backoff: Arc::default(),
        });
        Self {
            server,
            client: PeerTaskManager::new_with_external_signal(
                TcpHolePunchPeerTaskLauncher(data),
                Some(peer_source.p2p_demand_notify()),
            ),
            peer_source,
        }
    }

    pub fn run(&self) {
        if self.peer_source.tcp_hole_punching_disabled() {
            tracing::debug!("tcp hole punch disabled by runtime configuration");
            return;
        }
        self.server.start();
        self.peer_source
            .register_rpc_service(TcpHolePunchRpcServer::new_arc(self.server.clone()));
        self.client.start();
    }

    pub async fn stop(&self) {
        self.client.stop().await;
        self.server.begin_stop();
        self.peer_source
            .unregister_rpc_service(TcpHolePunchRpcServer::new_arc(self.server.clone()));
        self.server.stop().await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use super::*;
    use crate::tunnel::Tunnel;

    #[derive(Default)]
    struct MockProtocols {
        client_upgrades: AtomicUsize,
        server_upgrades: AtomicUsize,
        fail_client_upgrade: AtomicBool,
    }

    #[async_trait]
    impl ClientProtocolUpgrader<()> for MockProtocols {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "tcp"
        }

        async fn upgrade_client(
            &self,
            connected: ConnectedTransport<()>,
            _requested_url: url::Url,
        ) -> anyhow::Result<Box<dyn Tunnel>> {
            let ConnectedTransport::Tcp(()) = connected else {
                anyhow::bail!("expected TCP transport");
            };
            if self.fail_client_upgrade.load(Ordering::Relaxed) {
                anyhow::bail!("mock client upgrade failure");
            }
            self.client_upgrades.fetch_add(1, Ordering::Relaxed);
            Ok(crate::tunnel::ring::create_ring_tunnel_pair().0)
        }
    }

    #[async_trait]
    impl ServerProtocolUpgrader<()> for MockProtocols {
        fn supports_scheme(&self, scheme: &str) -> bool {
            scheme == "tcp"
        }

        async fn upgrade_tcp(
            &self,
            _socket: (),
            _local_url: url::Url,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            self.server_upgrades.fetch_add(1, Ordering::Relaxed);
            Ok(ServerProtocolUpgrade::Tunnel(
                crate::tunnel::ring::create_ring_tunnel_pair().0,
            ))
        }

        async fn upgrade_udp(
            &self,
            _session: crate::socket::udp::UdpSession,
            _local_url: url::Url,
            _admission: Option<crate::connectivity::protocol::ServerProtocolAdmission>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("unexpected UDP transport")
        }

        async fn upgrade_byte_stream(
            &self,
            _socket: (),
            _local_url: url::Url,
            _remote_url: Option<url::Url>,
        ) -> anyhow::Result<ServerProtocolUpgrade> {
            anyhow::bail!("unexpected byte stream")
        }
    }

    #[derive(Default)]
    struct MockTunnelSink {
        clients: AtomicUsize,
        servers: AtomicUsize,
        fail_client_admission: AtomicBool,
    }

    #[async_trait]
    impl HolePunchTunnelSink for MockTunnelSink {
        async fn add_client_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::TcpHolePunch);
            if self.fail_client_admission.load(Ordering::Relaxed) {
                anyhow::bail!("mock client admission failure");
            }
            self.clients.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn add_server_tunnel(
            &self,
            _tunnel: Box<dyn Tunnel>,
            origin: PeerConnectionOrigin,
        ) -> anyhow::Result<()> {
            assert_eq!(origin, PeerConnectionOrigin::TcpHolePunch);
            self.servers.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    #[tokio::test]
    async fn protocol_sink_upgrades_before_tcp_hole_punch_admission() {
        let protocols = Arc::new(MockProtocols::default());
        let tunnel_sink = Arc::new(MockTunnelSink::default());
        let sink = ProtocolTcpHolePunchTransportSink::new(
            protocols.clone(),
            protocols.clone(),
            tunnel_sink.clone(),
        );
        let url = url::Url::parse("tcp://198.51.100.1:11010").unwrap();

        sink.add_connected_transport((), url.clone(), TcpHolePunchAdmission::Client)
            .await
            .unwrap();
        sink.add_connected_transport((), url.clone(), TcpHolePunchAdmission::Server)
            .await
            .unwrap();
        sink.add_accepted_transport((), url).await.unwrap();

        assert_eq!(protocols.client_upgrades.load(Ordering::Relaxed), 2);
        assert_eq!(protocols.server_upgrades.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel_sink.clients.load(Ordering::Relaxed), 1);
        assert_eq!(tunnel_sink.servers.load(Ordering::Relaxed), 2);

        protocols.fail_client_upgrade.store(true, Ordering::Relaxed);
        assert!(matches!(
            sink.add_connected_transport(
                (),
                url::Url::parse("tcp://198.51.100.1:11010").unwrap(),
                TcpHolePunchAdmission::Client,
            )
            .await,
            Err(TcpHolePunchTransportError::Upgrade(_))
        ));
        protocols
            .fail_client_upgrade
            .store(false, Ordering::Relaxed);
        tunnel_sink
            .fail_client_admission
            .store(true, Ordering::Relaxed);
        assert!(matches!(
            sink.add_connected_transport(
                (),
                url::Url::parse("tcp://198.51.100.1:11010").unwrap(),
                TcpHolePunchAdmission::Client,
            )
            .await,
            Err(TcpHolePunchTransportError::Admission(_))
        ));
    }

    // These doubles exercise Core coordination only; they do not establish a
    // native FakeTCP session or prove that any NAT permits direct connectivity.
    #[derive(Debug, Clone, PartialEq)]
    enum Event {
        Bind(TcpListenOptions),
        Connect(TcpConnectOptions),
        Exchange(TcpHolePunchRequest),
        Mapping(u16),
        Connected(url::Url),
        Accepted(url::Url, SocketAddr),
        DropListener(SocketAddr),
        DropConnect(SocketAddr),
        Spray(SocketAddr, Vec<SocketAddr>),
        StunRedetect,
    }

    type Events = Arc<Mutex<Vec<Event>>>;

    struct TestSocket {
        local: SocketAddr,
        peer: SocketAddr,
        fake: bool,
    }

    impl tokio::io::AsyncRead for TestSocket {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            _: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Pending
        }
    }

    impl tokio::io::AsyncWrite for TestSocket {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            bytes: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::task::Poll::Ready(Ok(bytes.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl VirtualTcpSocket for TestSocket {
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok(self.local)
        }
        fn peer_addr(&self) -> std::io::Result<SocketAddr> {
            Ok(self.peer)
        }
        fn transport_label(&self) -> Option<&str> {
            self.fake.then_some("faketcp_test")
        }
    }

    type TestAcceptSender =
        Arc<Mutex<Option<tokio::sync::mpsc::UnboundedSender<(TestSocket, SocketAddr)>>>>;

    struct TestListener {
        addr: SocketAddr,
        fake: bool,
        fail_accept: bool,
        queued_accept: Option<
            tokio::sync::Mutex<tokio::sync::mpsc::UnboundedReceiver<(TestSocket, SocketAddr)>>,
        >,
        events: Events,
    }

    impl Drop for TestListener {
        fn drop(&mut self) {
            self.events
                .lock()
                .unwrap()
                .push(Event::DropListener(self.addr));
        }
    }

    #[async_trait]
    impl VirtualTcpListener for TestListener {
        type Socket = TestSocket;
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok(self.addr)
        }
        async fn accept(&self) -> std::io::Result<(TestSocket, SocketAddr)> {
            if self.fail_accept {
                return Err(std::io::Error::other("mock capture/accept failure"));
            }
            if let Some(queued_accept) = &self.queued_accept {
                return queued_accept.lock().await.recv().await.ok_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "mock listener closed")
                });
            }
            // Symmetric responder uses a different source port from its mapping.
            let peer = if self.addr.is_ipv6() {
                "[2001:db8::2]:39999"
            } else {
                "198.51.100.2:39999"
            }
            .parse()
            .unwrap();
            Ok((
                TestSocket {
                    local: self.addr,
                    peer,
                    fake: self.fake,
                },
                peer,
            ))
        }
    }

    struct TestConnectGuard(SocketAddr, Events);

    impl Drop for TestConnectGuard {
        fn drop(&mut self) {
            self.1.lock().unwrap().push(Event::DropConnect(self.0));
        }
    }

    struct TestHost {
        capable: bool,
        hold_fake_connect: bool,
        fail_fake_connect: bool,
        fail_fake_listen: bool,
        fail_fake_accept: bool,
        refuse_connect: bool,
        addr_in_use: bool,
        refuse_fake_connects: usize,
        fake_connects: AtomicUsize,
        passive_listener: Option<TestAcceptSender>,
        next_port: AtomicUsize,
        events: Events,
        spray_ttls: std::sync::Mutex<Vec<Option<u8>>>,
    }

    impl TestHost {
        fn new(capable: bool, events: Events) -> Self {
            Self {
                capable,
                hold_fake_connect: false,
                fail_fake_connect: false,
                fail_fake_listen: false,
                fail_fake_accept: false,
                refuse_connect: false,
                addr_in_use: false,
                refuse_fake_connects: 0,
                fake_connects: AtomicUsize::new(0),
                passive_listener: None,
                next_port: AtomicUsize::new(21000),
                events,
                spray_ttls: Default::default(),
            }
        }
    }

    #[async_trait]
    impl VirtualTcpSocketFactory for TestHost {
        type Socket = TestSocket;
        fn supports_faketcp_hole_punch(&self) -> bool {
            self.capable
        }
        async fn connect_tcp(&self, options: TcpConnectOptions) -> anyhow::Result<TestSocket> {
            self.events
                .lock()
                .unwrap()
                .push(Event::Connect(options.clone()));
            let fake = options.purpose == TcpSocketPurpose::FakeTcpHolePunch;
            if fake && self.hold_fake_connect {
                let _resource =
                    TestConnectGuard(options.bind.local_addr.unwrap(), self.events.clone());
                std::future::pending::<()>().await;
            }
            if fake && self.fail_fake_connect {
                anyhow::bail!("mock raw handshake failed");
            }
            if self.addr_in_use {
                return Err(std::io::Error::from(std::io::ErrorKind::AddrInUse).into());
            }
            if self.refuse_connect
                || (fake
                    && self.fake_connects.fetch_add(1, Ordering::Relaxed)
                        < self.refuse_fake_connects)
            {
                return Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into());
            }
            if let Some(passive_listener) = self.passive_listener.as_ref().filter(|_| fake) {
                let listener = passive_listener.lock().unwrap();
                let Some(sender) = listener.as_ref() else {
                    return Err(std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into());
                };
                let peer = options.bind.local_addr.unwrap();
                sender
                    .send((
                        TestSocket {
                            local: bind_addr_for_port(
                                options.remote_addr.port(),
                                options.remote_addr.is_ipv6(),
                            ),
                            peer,
                            fake,
                        },
                        peer,
                    ))
                    .map_err(|_| anyhow::anyhow!("mock passive listener closed"))?;
            }
            Ok(TestSocket {
                local: options.bind.local_addr.unwrap(),
                peer: options.remote_addr,
                fake,
            })
        }
        async fn spray_tcp_syn(
            &self,
            local: SocketAddr,
            targets: Vec<SocketAddr>,
            ttl: Option<u8>,
        ) -> anyhow::Result<usize> {
            self.spray_ttls.lock().unwrap().push(ttl);
            let sent = targets.len();
            self.events
                .lock()
                .unwrap()
                .push(Event::Spray(local, targets));
            Ok(sent)
        }
    }

    #[async_trait]
    impl VirtualTcpListenerFactory for TestHost {
        type Listener = TestListener;
        async fn bind_tcp(&self, options: TcpListenOptions) -> anyhow::Result<Arc<TestListener>> {
            self.events
                .lock()
                .unwrap()
                .push(Event::Bind(options.clone()));
            let fake = options.purpose == TcpListenPurpose::FakeTcpHolePunch;
            if fake && self.fail_fake_listen {
                anyhow::bail!("mock raw listener failed");
            }
            let mut addr = options.bind.local_addr.unwrap();
            if addr.port() == 0 {
                addr.set_port(self.next_port.fetch_add(1, Ordering::Relaxed) as u16);
            }
            let queued_accept =
                if let Some(passive_listener) = self.passive_listener.as_ref().filter(|_| fake) {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
                    *passive_listener.lock().unwrap() = Some(sender);
                    Some(tokio::sync::Mutex::new(receiver))
                } else {
                    None
                };
            Ok(Arc::new(TestListener {
                addr,
                fake,
                fail_accept: fake && self.fail_fake_accept,
                queued_accept,
                events: self.events.clone(),
            }))
        }
    }

    struct TestStun(Events);

    #[async_trait]
    impl StunInfoProvider for TestStun {
        fn get_stun_info(&self) -> crate::proto::common::StunInfo {
            crate::proto::common::StunInfo {
                tcp_nat_type: NatType::PortRestricted as i32,
                ..Default::default()
            }
        }
        async fn get_tcp_port_mapping(&self, port: u16) -> anyhow::Result<SocketAddr> {
            self.0.lock().unwrap().push(Event::Mapping(port));
            Ok(SocketAddr::new("192.0.2.1".parse().unwrap(), port))
        }
        async fn get_udp_port_mapping(&self, _: u16) -> anyhow::Result<SocketAddr> {
            anyhow::bail!("unexpected UDP mapping")
        }
        fn update_stun_info(&self) {
            self.0.lock().unwrap().push(Event::StunRedetect);
        }
    }

    struct TestRpc {
        events: Events,
        // None emulates an old responder; otherwise echo 1 only if offered 1.
        supported_version: Option<u32>,
        responder: Option<Arc<TcpHolePunchServer<TestHost>>>,
    }

    #[async_trait]
    impl TcpHolePunchRpc for TestRpc {
        type Controller = BaseController;
        async fn exchange_mapped_addr(
            &self,
            _: BaseController,
            input: TcpHolePunchRequest,
        ) -> rpc_types::error::Result<TcpHolePunchResponse> {
            if let Some(responder) = &self.responder {
                self.events
                    .lock()
                    .unwrap()
                    .push(Event::Exchange(input.clone()));
                // Giga: the request comes from this test's local peer, 1.
                return responder.exchange_mapped_addr(from_peer(1), input).await;
            }
            let version = self.supported_version.map(|v| {
                if input.faketcp_version == Some(v) {
                    v
                } else {
                    0
                }
            });
            self.events.lock().unwrap().push(Event::Exchange(input));
            Ok(TcpHolePunchResponse {
                listener_mapped_addr: Some(
                    "198.51.100.2:31000".parse::<SocketAddr>().unwrap().into(),
                ),
                faketcp_version: version,
                round_token: (version == Some(1)).then(|| vec![0x42; 16]),
            })
        }
    }

    struct TestPeers {
        enabled: bool,
        /// The imported spray tests run with spray on; the defaults are off.
        punch: FakeTcpPunchOptions,
        events: Events,
        supported_version: Option<u32>,
        responder: Option<Arc<TcpHolePunchServer<TestHost>>>,
        peer_nat_type: NatType,
    }

    #[async_trait]
    impl TcpHolePunchPeerSource for TestPeers {
        fn local_peer_id(&self) -> PeerId {
            1
        }
        fn p2p_policy_flags(&self) -> P2pPolicyFlags {
            P2pPolicyFlags::default()
        }
        fn tcp_hole_punching_disabled(&self) -> bool {
            false
        }
        fn faketcp_hole_punching_enabled(&self) -> bool {
            self.enabled
        }
        fn faketcp_punch_options(&self) -> FakeTcpPunchOptions {
            self.punch
        }
        fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
            Arc::new(ExternalTaskSignal::new())
        }
        async fn candidates(&self) -> Vec<TcpPunchCandidate> {
            // Peer 2, and 4242, the extra-punch test's peer of its own: FakeTCP
            // is offered only to a peer with route info that carries the bit.
            [2, 4242]
                .into_iter()
                .map(|peer_id| TcpPunchCandidate {
                    peer_id,
                    tcp_nat_type: self.peer_nat_type,
                    // A peer that answers with a FakeTCP version is a FakeTCP node
                    // and advertises the bit; `supported_version: None` emulates a
                    // node without FakeTCP (the 2.6.3 clients), which has neither.
                    feature_flag: None,
                    supports_faketcp_punch: self.supported_version.is_some(),
                    has_direct_connection: false,
                    has_recent_traffic: true,
                })
                .collect()
        }
        async fn direct_tcp_entitled(&self, _: PeerId) -> bool {
            true
        }
        fn rpc_stub(
            &self,
            _: PeerId,
        ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync> {
            Box::new(TestRpc {
                events: self.events.clone(),
                supported_version: self.supported_version,
                responder: self.responder.clone(),
            })
        }
    }

    /// Giga: the responder's entitlement source in the tests that are not
    /// about the entitlement; every caller they use is entitled.
    static ENTITLED_CALLERS: std::sync::LazyLock<Arc<EntitlementPeerSource>> =
        std::sync::LazyLock::new(|| {
            Arc::new(EntitlementPeerSource {
                entitled: (1..=9).chain([4242]).collect(),
                ..Default::default()
            })
        });

    fn entitled_callers() -> Weak<dyn TcpHolePunchPeerSource> {
        let source: Weak<EntitlementPeerSource> = Arc::downgrade(&*ENTITLED_CALLERS);
        source
    }

    struct TestTransportSink {
        events: Events,
        fail_fake_upgrade: bool,
    }

    #[async_trait]
    impl TcpHolePunchTransportSink for TestTransportSink {
        type ConnectedSocket = TestSocket;
        type AcceptedSocket = TestSocket;
        async fn add_connected_transport(
            &self,
            socket: TestSocket,
            url: url::Url,
            _: TcpHolePunchAdmission,
        ) -> Result<(), TcpHolePunchTransportError> {
            assert_eq!(url.scheme() == "faketcp", socket.fake);
            self.events.lock().unwrap().push(Event::Connected(url));
            if socket.fake && self.fail_fake_upgrade {
                return Err(TcpHolePunchTransportError::Upgrade(anyhow::anyhow!(
                    "mock upgrade failed"
                )));
            }
            Ok(())
        }
        async fn add_accepted_transport(
            &self,
            socket: TestSocket,
            url: url::Url,
        ) -> Result<(), TcpHolePunchTransportError> {
            assert_eq!(url.scheme() == "faketcp", socket.fake);
            self.events
                .lock()
                .unwrap()
                .push(Event::Accepted(url, socket.peer));
            if socket.fake && self.fail_fake_upgrade {
                return Err(TcpHolePunchTransportError::Upgrade(anyhow::anyhow!(
                    "mock upgrade failed"
                )));
            }
            Ok(())
        }
    }

    const SPRAY_ON: FakeTcpPunchOptions = FakeTcpPunchOptions {
        spray: true,
        sweep: true,
        spray_ttl: Some(9),
    };

    fn test_connector(
        host: TestHost,
        enabled: bool,
        supported_version: Option<u32>,
        fail_fake_upgrade: bool,
    ) -> TcpHolePunchConnectorData<TestHost, TestPeers> {
        let events = host.events.clone();
        TcpHolePunchConnectorData {
            host: Arc::new(host),
            stun: Arc::new(TestStun(events.clone())),
            socket_context: SocketContext::default()
                .with_socket_mark(Some(7))
                .with_netns(Some(crate::socket::NetNamespace::new("test-ns"))),
            peer_source: Arc::new(TestPeers {
                enabled,
                punch: SPRAY_ON,
                events: events.clone(),
                supported_version,
                responder: None,
                peer_nat_type: NatType::PortRestricted,
            }),
            transport_sink: Arc::new(TestTransportSink {
                events,
                fail_fake_upgrade,
            }),
            blacklist: TcpHolePunchBlacklist::new(),
            last_stun_redetect: Default::default(),
            backoff: Arc::default(),
        }
    }

    #[test]
    fn faketcp_negotiation_requires_both_flags_host_and_matching_version() {
        for enabled in [false, true] {
            for capable in [false, true] {
                for version in [None, Some(0), Some(1), Some(2), Some(u32::MAX)] {
                    let mode = PunchMode::negotiate(enabled, capable, version);
                    assert_eq!(
                        mode == PunchMode::FakeTcp,
                        enabled && capable && version == Some(1)
                    );
                }
            }
        }
        for response in [None, Some(0)] {
            assert_eq!(
                PunchMode::from_response(1, response).unwrap(),
                PunchMode::Tcp
            );
        }
        assert!(PunchMode::from_response(0, Some(1)).is_err());
        assert!(PunchMode::from_response(1, Some(2)).is_err());
    }

    #[test]
    fn faketcp_rpc_decodes_old_wire_messages_as_tcp() {
        use prost::Message as _;
        // Empty response and request contain no experimental field, as in v2.7.0.
        let response = TcpHolePunchResponse::decode(&[][..]).unwrap();
        assert_eq!(
            PunchMode::from_response(1, response.faketcp_version).unwrap(),
            PunchMode::Tcp
        );
        let request = TcpHolePunchRequest::decode(&[][..]).unwrap();
        assert_eq!(
            PunchMode::negotiate(true, true, request.faketcp_version),
            PunchMode::Tcp
        );
        assert_eq!(request.previous_round_token, None);
        assert_eq!(response.round_token, None);
        let new = TcpHolePunchRequest {
            connector_mapped_addr: None,
            faketcp_version: Some(1),
            previous_round_token: None,
            sweep: None,
        };
        assert_eq!(new.encode_to_vec(), vec![0x10, 0x01]);
    }

    #[tokio::test]
    async fn faketcp_responder_negotiates_before_selecting_socket_purpose() {
        for enabled in [false, true] {
            for capable in [false, true] {
                for version in [None, Some(0), Some(1), Some(2)] {
                    let events = Events::default();
                    let host = Arc::new(TestHost::new(capable, events.clone()));
                    let server = TcpHolePunchServer::new(
                        host,
                        Arc::new(TestStun(events.clone())),
                        SocketContext::default(),
                        Arc::new(TestTransportSink {
                            events: events.clone(),
                            fail_fake_upgrade: false,
                        }),
                        enabled,
                        entitled_callers(),
                    );
                    server.stopping.store(false, Ordering::Release);
                    let response = server
                        .exchange_mapped_addr(
                            from_peer(2),
                            TcpHolePunchRequest {
                                connector_mapped_addr: Some(
                                    "198.51.100.2:31000".parse::<SocketAddr>().unwrap().into(),
                                ),
                                faketcp_version: version,
                                previous_round_token: None,
                                sweep: None,
                            },
                        )
                        .await
                        .unwrap();
                    let expected = PunchMode::negotiate(enabled, capable, version);
                    assert_eq!(response.faketcp_version, Some(expected.version()));
                    assert_eq!(
                        response.round_token.as_ref().map(Vec::len),
                        (expected == PunchMode::FakeTcp).then_some(16)
                    );
                    let mut tasks =
                        std::mem::replace(&mut *server.tasks.lock().unwrap(), JoinSet::new());
                    while let Some(result) = tasks.join_next().await {
                        result.unwrap();
                    }
                    assert!(server.active_rounds.is_empty());
                    let events = events.lock().unwrap();
                    assert!(
                        events
                            .iter()
                            .any(|event| matches!(event, Event::Connect(options)
                        if options.purpose == expected.connect_purpose()))
                    );
                    assert!(events.iter().any(|event| matches!(event, Event::Connected(url)
                        if url.scheme() == expected.url("198.51.100.2:31000".parse().unwrap()).scheme())));
                }
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn faketcp_responder_retry_spans_active_timeout_and_delayed_listener() {
        let initiator_events = Events::default();
        let responder_events = Events::default();
        let passive_listener = TestAcceptSender::default();
        let mut responder_host = TestHost::new(true, responder_events.clone());
        responder_host.next_port = AtomicUsize::new(31000);
        responder_host.passive_listener = Some(passive_listener.clone());
        let server = TcpHolePunchServer::new(
            Arc::new(responder_host),
            Arc::new(TestStun(responder_events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events: responder_events.clone(),
                fail_fake_upgrade: false,
            }),
            true,
            entitled_callers(),
        );
        server.stopping.store(false, Ordering::Release);
        let mut initiator_host = TestHost::new(true, initiator_events.clone());
        initiator_host.hold_fake_connect = true;
        initiator_host.passive_listener = Some(passive_listener);
        let mut data = test_connector(initiator_host, true, Some(1), false);
        data.peer_source = Arc::new(TestPeers {
            enabled: true,
            punch: SPRAY_ON,
            events: initiator_events.clone(),
            supported_version: Some(1),
            responder: Some(server.clone()),
            peer_nat_type: NatType::PortRestricted,
        });

        let start = tokio::time::Instant::now();
        tokio::time::timeout(Duration::from_secs(20), data.do_punch_as_initiator(2))
            .await
            .unwrap()
            .unwrap();
        let mut tasks = std::mem::replace(&mut *server.tasks.lock().unwrap(), JoinSet::new());
        assert_eq!(tasks.len(), 1);
        tokio::time::timeout(Duration::from_secs(1), async {
            tasks.join_next().await.unwrap().unwrap();
        })
        .await
        .unwrap();
        assert!(tasks.is_empty());
        assert!(server.active_rounds.is_empty());

        let responder_events = responder_events.lock().unwrap();
        let responder_connects: Vec<_> = responder_events
            .iter()
            .filter_map(|event| match event {
                Event::Connect(options) => Some(options),
                _ => None,
            })
            .collect();
        assert!(responder_connects.len() > 5);
        assert!(
            responder_connects
                .iter()
                .all(|options| options.purpose == TcpSocketPurpose::FakeTcpHolePunch)
        );
        assert_eq!(
            responder_events
                .iter()
                .filter(|event| matches!(event, Event::Connected(url) if url.scheme() == "faketcp"))
                .count(),
            1
        );
        assert!(
            !responder_events
                .iter()
                .any(|event| matches!(event, Event::Accepted(..)))
        );

        let initiator_events = initiator_events.lock().unwrap();
        let requests: Vec<_> = initiator_events
            .iter()
            .filter_map(|event| match event {
                Event::Exchange(request) => Some(request),
                _ => None,
            })
            .collect();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].faketcp_version, Some(1));
        assert_eq!(requests[0].previous_round_token, None);
        let connects: Vec<_> = initiator_events
            .iter()
            .filter_map(|event| match event {
                Event::Connect(options) => Some(options),
                _ => None,
            })
            .collect();
        assert_eq!(connects.len(), 2);
        assert!(
            connects
                .iter()
                .all(|options| options.purpose == TcpSocketPurpose::FakeTcpHolePunch)
        );
        assert!(
            initiator_events
                .iter()
                .any(|event| matches!(event, Event::DropConnect(_)))
        );
        assert_eq!(
            initiator_events
                .iter()
                .filter(|event| matches!(event, Event::Accepted(url, peer)
                if url.scheme() == "faketcp" && peer.port() == 31000))
                .count(),
            1
        );
        assert!(
            !initiator_events
                .iter()
                .any(|event| matches!(event, Event::Connected(_)))
        );
        // Each unanswered dial times out after 3s, and the second ends the dial window; the
        // passive bind takes another 1s.
        assert!(start.elapsed() >= Duration::from_secs(7));
        assert!(start.elapsed() < Duration::from_secs(8));
    }

    #[tokio::test(start_paused = true)]
    async fn faketcp_initiator_dials_again_after_a_refused_dial() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_fake_connects = 2;
        let data = test_connector(host, true, Some(1), false);
        let start = tokio::time::Instant::now();
        data.do_punch_as_initiator(2).await.unwrap();
        // A refused dial returns at once; the next follows after the loop's short pause.
        assert!(start.elapsed() < Duration::from_secs(1));

        let events = events.lock().unwrap();
        let dials: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::Connect(options) => Some(options.bind.local_addr.unwrap().port()),
                _ => None,
            })
            .collect();
        assert_eq!(dials, [21000; 3]);
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Event::Connected(url) if url.scheme() == "faketcp"))
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Accepted(..)))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn faketcp_initiator_listens_once_its_dials_are_used_up() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_fake_connects = usize::MAX;
        let data = test_connector(host, true, Some(1), false);
        data.do_punch_as_initiator(2).await.unwrap();

        let events = events.lock().unwrap();
        let dials = events
            .iter()
            .filter(|event| matches!(event, Event::Connect(_)))
            .count();
        assert_eq!(dials, INITIATOR_DIALS as usize);
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Event::Accepted(..)))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn faketcp_responder_retry_preserves_five_attempt_tcp_limit() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_connect = true;
        let server = TcpHolePunchServer::new(
            Arc::new(host),
            Arc::new(TestStun(events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events: events.clone(),
                fail_fake_upgrade: false,
            }),
            true,
            entitled_callers(),
        );
        server.stopping.store(false, Ordering::Release);
        let start = tokio::time::Instant::now();
        let response = server
            .exchange_mapped_addr(
                from_peer(2),
                TcpHolePunchRequest {
                    connector_mapped_addr: Some(
                        "198.51.100.2:31000".parse::<SocketAddr>().unwrap().into(),
                    ),
                    faketcp_version: Some(0),
                    previous_round_token: None,
                    sweep: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(response.faketcp_version, Some(0));
        assert_eq!(response.round_token, None);
        let mut tasks = std::mem::replace(&mut *server.tasks.lock().unwrap(), JoinSet::new());
        assert_eq!(tasks.len(), 1);
        tokio::time::timeout(Duration::from_secs(1), async {
            tasks.join_next().await.unwrap().unwrap();
        })
        .await
        .unwrap();
        assert!(tasks.is_empty());
        assert!(server.active_rounds.is_empty());
        assert!(start.elapsed() < Duration::from_secs(1));
        let events = events.lock().unwrap();
        let connects: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::Connect(options) => Some(options),
                _ => None,
            })
            .collect();
        assert_eq!(connects.len(), 5);
        assert!(
            connects
                .iter()
                .all(|options| options.purpose == TcpSocketPurpose::HolePunch)
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Connected(_) | Event::Accepted(..)))
        );
    }

    #[tokio::test]
    async fn faketcp_round_is_drained_before_tcp_fallback_and_on_stop() {
        for fallback in [false, true] {
            let events = Events::default();
            let mut host = TestHost::new(true, events.clone());
            host.hold_fake_connect = true;
            let server = TcpHolePunchServer::new(
                Arc::new(host),
                Arc::new(TestStun(events.clone())),
                SocketContext::default(),
                Arc::new(TestTransportSink {
                    events: events.clone(),
                    fail_fake_upgrade: false,
                }),
                true,
                entitled_callers(),
            );
            server.stopping.store(false, Ordering::Release);
            let response = server
                .exchange_mapped_addr(
                    from_peer(2),
                    TcpHolePunchRequest {
                        connector_mapped_addr: Some(
                            "198.51.100.2:31000".parse::<SocketAddr>().unwrap().into(),
                        ),
                        faketcp_version: Some(1),
                        previous_round_token: None,
                        sweep: None,
                    },
                )
                .await
                .unwrap();
            tokio::time::timeout(Duration::from_secs(1), async {
                loop {
                    if events
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|event| matches!(event, Event::Connect(_)))
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(server.active_rounds.len(), 1);
            if fallback {
                let response = server
                    .exchange_mapped_addr(
                        from_peer(2),
                        TcpHolePunchRequest {
                            connector_mapped_addr: Some(
                                "198.51.100.2:31001".parse::<SocketAddr>().unwrap().into(),
                            ),
                            faketcp_version: Some(0),
                            previous_round_token: response.round_token,
                            sweep: None,
                        },
                    )
                    .await
                    .unwrap();
                assert_eq!(response.faketcp_version, Some(0));
                assert_eq!(response.round_token, None);
            }
            server.begin_stop();
            server.stop().await;
            assert!(server.active_rounds.is_empty());
            let events = events.lock().unwrap();
            let dropped = events
                .iter()
                .position(|event| matches!(event, Event::DropConnect(_)))
                .unwrap();
            if fallback {
                let mapping = events
                    .iter()
                    .position(|event| matches!(event, Event::Mapping(21001)))
                    .unwrap();
                assert!(
                    dropped < mapping,
                    "old FakeTCP future must drop before mapping TCP"
                );
            }
            assert!(
                !events.iter().any(
                    |event| matches!(event, Event::Connected(url) if url.scheme() == "faketcp")
                )
            );
        }
        assert!(decode_round_token(vec![0; 15]).is_err());
    }

    #[tokio::test]
    async fn faketcp_initiator_keeps_old_disabled_and_unsupported_peers_on_tcp() {
        for (enabled, capable, response, fake) in [
            (false, true, Some(1), false),
            (true, false, Some(1), false),
            (true, true, None, false),
            (true, true, Some(0), false),
            (true, true, Some(2), false),
            (true, true, Some(1), true),
        ] {
            let events = Events::default();
            let data = test_connector(
                TestHost::new(capable, events.clone()),
                enabled,
                response,
                false,
            );
            data.do_punch_as_initiator(2).await.unwrap();
            let events = events.lock().unwrap();
            let connect = events
                .iter()
                .find_map(|event| match event {
                    Event::Connect(options) => Some(options),
                    _ => None,
                })
                .unwrap();
            assert_eq!(connect.purpose == TcpSocketPurpose::FakeTcpHolePunch, fake);
            assert_eq!(connect.bind.local_addr.unwrap().port(), 21000);
            assert_eq!(connect.bind.context.socket_mark, Some(7));
            assert_eq!(
                connect.bind.context.netns.as_ref().unwrap().token(),
                "test-ns"
            );
            assert!(connect.bind.need_protect);
            assert!(connect.bind.only_v6);
        }
    }

    #[tokio::test]
    async fn faketcp_is_offered_only_to_a_peer_with_the_bit() {
        // FakeTCP on and a capable host here; only the peer's bit differs.
        for (peer_version, offered) in [(None, 0), (Some(1), FAKETCP_HOLE_PUNCH_VERSION)] {
            let events = Events::default();
            let data = test_connector(
                TestHost::new(true, events.clone()),
                true,
                peer_version,
                false,
            );
            assert_eq!(
                data.offered_round(2).await,
                (
                    if offered == 0 {
                        PunchMode::Tcp
                    } else {
                        PunchMode::FakeTcp
                    },
                    false
                )
            );
            data.do_punch_as_initiator(2).await.unwrap();
            {
                let events = events.lock().unwrap();
                let offers: Vec<_> = events
                    .iter()
                    .filter_map(|event| match event {
                        Event::Exchange(input) => Some(input.faketcp_version),
                        _ => None,
                    })
                    .collect();
                assert_eq!(offers, [Some(offered)], "{peer_version:?}");
                let fake_connect = events.iter().any(|event| {
                    matches!(event, Event::Connect(options)
                    if options.purpose == TcpSocketPurpose::FakeTcpHolePunch)
                });
                assert_eq!(fake_connect, offered != 0, "{peer_version:?}");
            }

            // The by-id accessor reads the same bit; an unlisted peer has none.
            assert_eq!(
                data.peer_source.peer_supports_faketcp_punch(2).await,
                offered != 0
            );
            assert!(!data.peer_source.peer_supports_faketcp_punch(3).await);
        }
    }

    #[tokio::test]
    async fn faketcp_passive_path_uses_same_mode_and_allows_symmetric_source_port() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.fail_fake_connect = true;
        let data = test_connector(host, true, Some(1), false);
        data.do_punch_as_initiator(2).await.unwrap();
        let events = events.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Event::Bind(options)
            if options.purpose == TcpListenPurpose::FakeTcpHolePunch
            && options.bind.local_addr.unwrap().port() == 21000
            && options.bind.context.socket_mark == Some(7)))
        );
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Event::Accepted(url, peer)
            if url.as_str() == "faketcp://0.0.0.0:21000" && peer.port() == 39999))
        );
        assert_eq!(
            events
                .iter()
                .filter(|event| matches!(event, Event::Exchange(_)))
                .count(),
            1
        );
    }

    struct StalledFakeSink(TestTransportSink);

    #[async_trait]
    impl TcpHolePunchTransportSink for StalledFakeSink {
        type ConnectedSocket = TestSocket;
        type AcceptedSocket = TestSocket;
        async fn add_connected_transport(
            &self,
            socket: TestSocket,
            url: url::Url,
            admission: TcpHolePunchAdmission,
        ) -> Result<(), TcpHolePunchTransportError> {
            if socket.fake {
                std::future::pending::<()>().await;
            }
            self.0.add_connected_transport(socket, url, admission).await
        }
        async fn add_accepted_transport(
            &self,
            socket: TestSocket,
            url: url::Url,
        ) -> Result<(), TcpHolePunchTransportError> {
            if socket.fake {
                std::future::pending::<()>().await;
            }
            self.0.add_accepted_transport(socket, url).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn faketcp_upgrade_timeout_fails_round_instead_of_hanging() {
        let events = Events::default();
        let mut data = test_connector(TestHost::new(true, events.clone()), true, Some(1), false);
        data.transport_sink = Arc::new(StalledFakeSink(TestTransportSink {
            events: events.clone(),
            fail_fake_upgrade: false,
        }));
        let start = tokio::time::Instant::now();
        assert!(data.do_punch_as_initiator(2).await.is_err());
        assert!(start.elapsed() >= FAKETCP_ROUND_TIMEOUT);
        assert_no_tcp_fallback(&events.lock().unwrap());
    }

    #[tokio::test]
    async fn faketcp_failures_release_listener_without_tcp_fallback() {
        // Raw setup, passive accept, and protocol-upgrade failures all end the round.
        for failure in 0..3 {
            let events = Events::default();
            let mut host = TestHost::new(true, events.clone());
            host.fail_fake_connect = failure != 2;
            host.fail_fake_listen = failure == 0;
            host.fail_fake_accept = failure == 1;
            let data = test_connector(host, true, Some(1), failure == 2);
            assert!(data.do_punch_as_initiator(2).await.is_err());
            let events = events.lock().unwrap();
            assert_no_tcp_fallback(&events);
            if failure != 0 {
                assert!(events.iter().any(
                    |event| matches!(event, Event::DropListener(addr) if addr.port() == 21000)
                ));
            }
        }
    }

    #[tokio::test]
    async fn failed_rounds_request_one_nat_redetect_per_interval() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.fail_fake_connect = true;
        host.fail_fake_listen = true;
        let data = test_connector(host, true, Some(1), false);
        for _ in 0..3 {
            assert!(data.do_punch_as_initiator(2).await.is_err());
        }
        let redetects = events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, Event::StunRedetect))
            .count();
        assert_eq!(redetects, 1);
    }

    fn assert_no_tcp_fallback(events: &[Event]) {
        let requests: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::Exchange(request) => Some(request),
                _ => None,
            })
            .collect();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].faketcp_version, Some(1));
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Connect(options)
            if options.purpose == TcpSocketPurpose::HolePunch))
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Connected(url)
            if url.scheme() == "tcp"))
        );
    }

    #[test]
    fn faketcp_rejects_malformed_mappings_and_preserves_ipv6_passive_options() {
        for text in ["0.0.0.0:1234", "224.0.0.1:1234", "192.0.2.1:0"] {
            assert!(decode_mapped_addr(text.parse::<SocketAddr>().unwrap().into()).is_err());
        }
        let mut malformed: crate::proto::common::SocketAddr =
            "192.0.2.1:1234".parse::<SocketAddr>().unwrap().into();
        malformed.port = 65537;
        assert!(decode_mapped_addr(malformed).is_err());
        assert!(validate_mapped_addr("[2001:db8::1]:1234".parse().unwrap(), false).is_err());
        let addr = "[::]:2345".parse().unwrap();
        let options = fallback_listener_options(SocketContext::default(), addr, PunchMode::FakeTcp);
        assert_eq!(options.bind.local_addr, Some(addr));
        assert_eq!(options.bind.context.ip_version, IpVersion::V6);
        assert_eq!(options.purpose, TcpListenPurpose::FakeTcpHolePunch);
        assert_eq!(PunchMode::FakeTcp.url(addr).as_str(), "faketcp://[::]:2345");
    }

    /// Giga: counts STUN mapping requests; reports a punchable NAT.
    #[derive(Default)]
    struct CountingStun {
        tcp_mappings: AtomicUsize,
    }

    #[async_trait]
    impl StunInfoProvider for CountingStun {
        fn get_stun_info(&self) -> crate::proto::common::StunInfo {
            crate::proto::common::StunInfo {
                tcp_nat_type: NatType::PortRestricted as i32,
                ..Default::default()
            }
        }

        async fn get_udp_port_mapping(&self, _local_port: u16) -> anyhow::Result<SocketAddr> {
            anyhow::bail!("not used")
        }

        async fn get_tcp_port_mapping(&self, local_port: u16) -> anyhow::Result<SocketAddr> {
            self.tcp_mappings.fetch_add(1, Ordering::Relaxed);
            Ok(SocketAddr::new("198.51.100.2".parse().unwrap(), local_port))
        }

        fn update_stun_info(&self) {}
    }

    #[derive(Default)]
    struct CountingTransportSink {
        transports: AtomicUsize,
    }

    #[async_trait]
    impl TcpHolePunchTransportSink for CountingTransportSink {
        type ConnectedSocket = crate::host::testkit::TestTcpSocket;
        type AcceptedSocket = crate::host::testkit::TestTcpSocket;

        async fn add_connected_transport(
            &self,
            _socket: Self::ConnectedSocket,
            _requested_url: url::Url,
            _admission: TcpHolePunchAdmission,
        ) -> Result<(), TcpHolePunchTransportError> {
            self.transports.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }

        async fn add_accepted_transport(
            &self,
            _socket: Self::AcceptedSocket,
            _local_url: url::Url,
        ) -> Result<(), TcpHolePunchTransportError> {
            self.transports.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }

    /// Giga: a peer source whose direct-TCP entitlement is a fixed list.
    #[derive(Default)]
    struct EntitlementPeerSource {
        entitled: Vec<PeerId>,
        /// Giga (ft3d): peers whose route info lacks the FakeTCP bit.
        no_faketcp_advert: Vec<PeerId>,
        candidates: Vec<TcpPunchCandidate>,
        rpc_stubs: AtomicUsize,
        faketcp: bool,
        punch: FakeTcpPunchOptions,
    }

    #[async_trait]
    impl TcpHolePunchPeerSource for EntitlementPeerSource {
        fn local_peer_id(&self) -> PeerId {
            1
        }

        fn p2p_policy_flags(&self) -> P2pPolicyFlags {
            P2pPolicyFlags::default()
        }

        fn tcp_hole_punching_disabled(&self) -> bool {
            false
        }

        fn faketcp_hole_punching_enabled(&self) -> bool {
            self.faketcp
        }

        fn faketcp_punch_options(&self) -> FakeTcpPunchOptions {
            self.punch
        }

        fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
            Arc::new(ExternalTaskSignal::new())
        }

        async fn candidates(&self) -> Vec<TcpPunchCandidate> {
            self.candidates.clone()
        }

        async fn direct_tcp_entitled(&self, peer_id: PeerId) -> bool {
            self.entitled.contains(&peer_id)
        }

        async fn peer_supports_faketcp_punch(&self, peer_id: PeerId) -> bool {
            !self.no_faketcp_advert.contains(&peer_id)
        }

        fn rpc_stub(
            &self,
            _dst_peer_id: PeerId,
        ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
            self.rpc_stubs.fetch_add(1, Ordering::Relaxed);
            panic!("the RPC stub must not be used in these tests")
        }
    }

    /// Giga: the shared test host; counts the ports it binds.
    type KitHost = crate::host::testkit::TestHost;

    struct PunchFixture {
        host: Arc<KitHost>,
        stun: Arc<CountingStun>,
        sink: Arc<CountingTransportSink>,
        peer_source: Arc<EntitlementPeerSource>,
    }

    impl PunchFixture {
        fn new(peer_source: EntitlementPeerSource) -> Self {
            Self {
                host: Arc::new(KitHost::default()),
                stun: Arc::new(CountingStun::default()),
                sink: Arc::new(CountingTransportSink::default()),
                peer_source: Arc::new(peer_source),
            }
        }

        fn server(&self) -> Arc<TcpHolePunchServer<KitHost>> {
            let peer_source: Weak<EntitlementPeerSource> = Arc::downgrade(&self.peer_source);
            TcpHolePunchServer::new(
                self.host.clone(),
                self.stun.clone(),
                SocketContext::default(),
                self.sink.clone(),
                false,
                peer_source,
            )
        }

        fn initiator(&self) -> TcpHolePunchConnectorData<KitHost, EntitlementPeerSource> {
            TcpHolePunchConnectorData {
                host: self.host.clone(),
                stun: self.stun.clone(),
                socket_context: SocketContext::default(),
                peer_source: self.peer_source.clone(),
                transport_sink: self.sink.clone(),
                blacklist: TcpHolePunchBlacklist::new(),
                last_stun_redetect: Default::default(),
                backoff: Arc::default(),
            }
        }

        /// Ports chosen, STUN mappings held, transports admitted.
        fn work_done(&self) -> (usize, usize, usize) {
            (
                self.host.tcp_binds.load(Ordering::Relaxed),
                self.stun.tcp_mappings.load(Ordering::Relaxed),
                self.sink.transports.load(Ordering::Relaxed),
            )
        }
    }

    fn punch_request() -> TcpHolePunchRequest {
        TcpHolePunchRequest {
            connector_mapped_addr: Some("198.51.100.1:40000".parse::<SocketAddr>().unwrap().into()),
            ..Default::default()
        }
    }

    /// A caller the transport authenticated as `peer_id` (ft3d).
    fn controller_from(peer_id: Option<PeerId>) -> BaseController {
        let mut controller = BaseController::default();
        if let Some(peer_id) = peer_id {
            controller.set_peer_ids(peer_id, 1);
            controller.set_authenticated_peer_id(Some(peer_id));
        }
        controller
    }

    #[tokio::test]
    async fn exchange_mapped_addr_refuses_unknown_caller_before_any_work() {
        let fixture = PunchFixture::new(EntitlementPeerSource {
            entitled: vec![7],
            ..Default::default()
        });
        let error = fixture
            .server()
            .exchange_mapped_addr(controller_from(None), punch_request())
            .await
            .unwrap_err();
        assert!(error.to_string().contains(DIRECT_TCP_ENTITLEMENT_DENIED));
        assert_eq!(fixture.work_done(), (0, 0, 0));
    }

    #[tokio::test]
    async fn exchange_mapped_addr_refuses_unentitled_caller_before_any_work() {
        let fixture = PunchFixture::new(EntitlementPeerSource {
            entitled: vec![7],
            ..Default::default()
        });
        let error = fixture
            .server()
            .exchange_mapped_addr(controller_from(Some(8)), punch_request())
            .await
            .unwrap_err();
        assert!(error.to_string().contains(DIRECT_TCP_ENTITLEMENT_DENIED));
        assert_eq!(fixture.work_done(), (0, 0, 0));
    }

    #[tokio::test]
    async fn exchange_mapped_addr_refuses_when_peer_source_is_gone() {
        let fixture = PunchFixture::new(EntitlementPeerSource {
            entitled: vec![7],
            ..Default::default()
        });
        let server = fixture.server();
        drop(fixture.peer_source);
        let error = server
            .exchange_mapped_addr(controller_from(Some(7)), punch_request())
            .await
            .unwrap_err();
        assert!(error.to_string().contains(DIRECT_TCP_ENTITLEMENT_DENIED));
        assert_eq!(fixture.host.tcp_binds.load(Ordering::Relaxed), 0);
        assert_eq!(fixture.stun.tcp_mappings.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn exchange_mapped_addr_serves_entitled_caller() {
        let fixture = PunchFixture::new(EntitlementPeerSource {
            entitled: vec![7],
            ..Default::default()
        });
        // The server is not started, so it stops right after taking the
        // mapping, before dialing back.
        let error = fixture
            .server()
            .exchange_mapped_addr(controller_from(Some(7)), punch_request())
            .await
            .unwrap_err();
        assert!(matches!(error, rpc_types::error::Error::Shutdown));
        assert_eq!(fixture.work_done(), (1, 1, 0));
    }

    #[tokio::test]
    async fn initiator_refuses_unentitled_peer_before_any_work() {
        let fixture = PunchFixture::new(EntitlementPeerSource {
            entitled: vec![7],
            ..Default::default()
        });
        let initiator = fixture.initiator();
        assert!(initiator.do_punch_as_initiator(8).await.is_err());
        assert_eq!(fixture.work_done(), (0, 0, 0));
        assert_eq!(fixture.peer_source.rpc_stubs.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn task_collection_skips_unentitled_peers() {
        let candidate = |peer_id| TcpPunchCandidate {
            peer_id,
            tcp_nat_type: NatType::PortRestricted,
            feature_flag: None,
            supports_faketcp_punch: false,
            has_direct_connection: false,
            has_recent_traffic: true,
        };
        let fixture = PunchFixture::new(EntitlementPeerSource {
            entitled: vec![7],
            candidates: vec![candidate(7), candidate(8)],
            ..Default::default()
        });
        assert_eq!(fixture.initiator().collect_peers_need_task().await, vec![7]);
    }

    /// FakeTCP port: WP3a's test peers with a direct-TCP entitlement that
    /// can be revoked while the punch task runs.
    struct RevocablePeers {
        inner: TestPeers,
        entitled: AtomicBool,
    }

    #[async_trait]
    impl TcpHolePunchPeerSource for RevocablePeers {
        fn local_peer_id(&self) -> PeerId {
            self.inner.local_peer_id()
        }
        fn p2p_policy_flags(&self) -> P2pPolicyFlags {
            self.inner.p2p_policy_flags()
        }
        fn tcp_hole_punching_disabled(&self) -> bool {
            self.inner.tcp_hole_punching_disabled()
        }
        fn faketcp_hole_punching_enabled(&self) -> bool {
            self.inner.faketcp_hole_punching_enabled()
        }
        fn faketcp_punch_options(&self) -> FakeTcpPunchOptions {
            self.inner.faketcp_punch_options()
        }
        fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
            self.inner.p2p_demand_notify()
        }
        async fn candidates(&self) -> Vec<TcpPunchCandidate> {
            self.inner.candidates().await
        }
        async fn direct_tcp_entitled(&self, _: PeerId) -> bool {
            self.entitled.load(Ordering::Relaxed)
        }
        fn rpc_stub(
            &self,
            dst_peer_id: PeerId,
        ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync> {
            self.inner.rpc_stub(dst_peer_id)
        }
    }

    /// An initiator on WP3a's recording test host with the given peer source.
    fn initiator_with<P: TcpHolePunchPeerSource>(
        host: TestHost,
        peer_source: Arc<P>,
    ) -> TcpHolePunchConnectorData<TestHost, P> {
        let events = host.events.clone();
        TcpHolePunchConnectorData {
            host: Arc::new(host),
            stun: Arc::new(TestStun(events.clone())),
            socket_context: SocketContext::default(),
            peer_source,
            transport_sink: Arc::new(TestTransportSink {
                events,
                fail_fake_upgrade: false,
            }),
            blacklist: TcpHolePunchBlacklist::new(),
            last_stun_redetect: Default::default(),
            backoff: Arc::default(),
        }
    }

    fn recorded(events: &Events) -> Vec<Event> {
        events.lock().unwrap().clone()
    }

    /// FakeTCP port, S1: a caller without the direct-TCP entitlement (or
    /// without a caller id) that asks for a FakeTCP round, a sweep, or a
    /// re-coordination gets an RPC error before the responder binds a port,
    /// takes a STUN mapping, opens a FakeTCP socket (the WinDivert handle) or
    /// dials. The test host records every bind, mapping, spray and dial.
    #[tokio::test]
    async fn faketcp_round_from_unentitled_caller_is_refused_before_any_socket() {
        let events = Events::default();
        let peer_source = Arc::new(EntitlementPeerSource {
            entitled: vec![7],
            ..Default::default()
        });
        let entitlement: Weak<EntitlementPeerSource> = Arc::downgrade(&peer_source);
        let server = TcpHolePunchServer::new(
            Arc::new(TestHost::new(true, events.clone())),
            Arc::new(TestStun(events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events: events.clone(),
                fail_fake_upgrade: false,
            }),
            true,
            entitlement,
        );
        server.set_faketcp_sweep(true);
        server.stopping.store(false, Ordering::Release);

        let requests = [
            faketcp_request(),
            TcpHolePunchRequest {
                sweep: Some(true),
                ..faketcp_request()
            },
            TcpHolePunchRequest {
                faketcp_version: Some(0),
                previous_round_token: Some(vec![0x42; 16]),
                ..faketcp_request()
            },
        ];
        for request in requests {
            for controller in [from_peer(8), BaseController::default()] {
                let error = server
                    .exchange_mapped_addr(controller, request.clone())
                    .await
                    .unwrap_err();
                assert!(
                    error.to_string().contains(DIRECT_TCP_ENTITLEMENT_DENIED),
                    "{error}"
                );
            }
        }
        let seen = recorded(&events);
        assert!(seen.is_empty(), "{seen:?}");
        assert!(server.active_rounds.is_empty());
        assert!(server.tasks.lock().unwrap().is_empty());

        // The same server runs an entitled caller's FakeTCP round, so the
        // recording above would have shown the work.
        let response = server
            .exchange_mapped_addr(from_peer(7), faketcp_request())
            .await
            .unwrap();
        assert_eq!(response.faketcp_version, Some(1));
        drain_rounds(&server).await;
        let seen = recorded(&events);
        assert!(
            seen.iter().any(|event| matches!(event, Event::Mapping(_))),
            "{seen:?}"
        );
        assert!(
            seen.iter()
                .any(|event| matches!(event, Event::Connect(options)
                if options.purpose == TcpSocketPurpose::FakeTcpHolePunch)),
            "{seen:?}"
        );
    }

    /// Giga (ft3d): a TCP or FakeTCP punch request that names entitled peer 7
    /// but that the transport proved came from peer 8 (also entitled) is
    /// refused and counted before any port, mapping or dial, and takes no
    /// round place. The refusal is not `InvalidServiceKey`. The same server
    /// then runs peer 7's own authenticated FakeTCP round.
    #[tokio::test]
    async fn punch_rpc_refuses_a_caller_id_that_is_not_the_authenticated_sender() {
        let events = Events::default();
        let peer_source = Arc::new(EntitlementPeerSource {
            entitled: vec![7, 8],
            ..Default::default()
        });
        let entitlement: Weak<EntitlementPeerSource> = Arc::downgrade(&peer_source);
        let server = TcpHolePunchServer::new(
            Arc::new(TestHost::new(true, events.clone())),
            Arc::new(TestStun(events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events: events.clone(),
                fail_fake_upgrade: false,
            }),
            true,
            entitlement,
        );
        server.stopping.store(false, Ordering::Release);
        let plain_tcp = TcpHolePunchRequest {
            faketcp_version: None,
            ..faketcp_request()
        };

        for request in [faketcp_request(), plain_tcp] {
            let error = server
                .exchange_mapped_addr(named_by(7, Some(8)), request)
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains(PUNCH_CALLER_ID_MISMATCH),
                "{error}"
            );
            assert!(!matches!(
                error,
                rpc_types::error::Error::InvalidServiceKey(..)
            ));
        }
        assert_eq!(server.caller_id_mismatches.load(Ordering::Relaxed), 2);
        let seen = recorded(&events);
        assert!(seen.is_empty(), "{seen:?}");
        assert!(server.active_rounds.is_empty());
        assert_eq!(server.responder_rounds.running(), 0);

        let response = server
            .exchange_mapped_addr(named_by(7, Some(7)), faketcp_request())
            .await
            .unwrap();
        assert_eq!(response.faketcp_version, Some(1));
        assert!(response.round_token.is_some());
        assert_eq!(server.caller_id_mismatches.load(Ordering::Relaxed), 2);
        drain_rounds(&server).await;
        let seen = recorded(&events);
        assert!(
            seen.iter()
                .any(|event| matches!(event, Event::Connect(options)
                if options.purpose == TcpSocketPurpose::FakeTcpHolePunch)),
            "{seen:?}"
        );
    }

    /// Giga (ft3d): a request with no transport-authenticated sender (a
    /// relayed plaintext packet, as a 2.6.3 initiator's may arrive) is served
    /// as on 2.6.3 for plain TCP. A FakeTCP offer (sweep included) from such
    /// a caller gets a plain TCP round instead: version 0, no round token, a
    /// plain hole-punch dial, which the initiator runs as its fallback.
    #[tokio::test]
    async fn unauthenticated_caller_gets_plain_tcp_instead_of_faketcp() {
        let events = Events::default();
        let host = TestHost::new(true, events.clone());
        let server = test_server(host);
        let plain_tcp = TcpHolePunchRequest {
            faketcp_version: None,
            ..faketcp_request()
        };
        let sweep = TcpHolePunchRequest {
            sweep: Some(true),
            ..faketcp_request()
        };

        let response = server
            .exchange_mapped_addr(named_by(2, None), plain_tcp)
            .await
            .unwrap();
        assert_eq!(response.faketcp_version, Some(0));
        assert_eq!(server.faketcp_downgrades.load(Ordering::Relaxed), 0);

        for request in [faketcp_request(), sweep] {
            let response = server
                .exchange_mapped_addr(named_by(2, None), request)
                .await
                .unwrap();
            assert_eq!(response.faketcp_version, Some(0));
            assert!(response.round_token.is_none());
            assert_eq!(
                PunchMode::from_response(FAKETCP_HOLE_PUNCH_VERSION, response.faketcp_version)
                    .unwrap(),
                PunchMode::Tcp
            );
        }
        assert_eq!(server.faketcp_downgrades.load(Ordering::Relaxed), 2);
        assert!(server.active_rounds.is_empty());
        drain_rounds(&server).await;
        let seen = recorded(&events);
        let connects: Vec<_> = seen
            .iter()
            .filter_map(|event| match event {
                Event::Connect(options) => Some(options.purpose),
                _ => None,
            })
            .collect();
        assert!(!connects.is_empty(), "{seen:?}");
        assert!(
            connects
                .iter()
                .all(|purpose| *purpose == TcpSocketPurpose::HolePunch),
            "{seen:?}"
        );
        assert!(
            !seen.iter().any(|event| matches!(event, Event::Spray(..))),
            "{seen:?}"
        );
        assert_eq!(server.caller_id_mismatches.load(Ordering::Relaxed), 0);
    }

    /// Giga (ft3d, FT-R blocker): a 2.6.3 node R does not drop a packet that
    /// names R as its sender, so it forwards a member's forged request sealed
    /// under its own id, and the request arrives authenticated as R with body
    /// id R. R (an admin) is entitled, but its route info never advertises
    /// FakeTCP punching, so the FakeTCP offer gets a plain TCP round, counted.
    /// A caller that advertises the bit gets its FakeTCP round.
    #[tokio::test]
    async fn faketcp_needs_the_callers_route_info_to_advertise_faketcp() {
        let events = Events::default();
        let peer_source = Arc::new(EntitlementPeerSource {
            entitled: vec![7, 9],
            no_faketcp_advert: vec![9],
            ..Default::default()
        });
        let entitlement: Weak<EntitlementPeerSource> = Arc::downgrade(&peer_source);
        let server = TcpHolePunchServer::new(
            Arc::new(TestHost::new(true, events.clone())),
            Arc::new(TestStun(events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events: events.clone(),
                fail_fake_upgrade: false,
            }),
            true,
            entitlement,
        );
        server.set_faketcp_sweep(true);
        server.stopping.store(false, Ordering::Release);

        // The laundered request: authenticated as 9, naming 9.
        for request in [
            faketcp_request(),
            TcpHolePunchRequest {
                sweep: Some(true),
                ..faketcp_request()
            },
        ] {
            let response = server
                .exchange_mapped_addr(named_by(9, Some(9)), request)
                .await
                .unwrap();
            assert_eq!(response.faketcp_version, Some(0));
            assert!(response.round_token.is_none());
        }
        assert_eq!(server.faketcp_downgrades.load(Ordering::Relaxed), 2);
        assert!(server.active_rounds.is_empty());
        drain_rounds(&server).await;
        let seen = recorded(&events);
        assert!(
            !seen
                .iter()
                .any(|event| matches!(event, Event::Connect(options)
                if options.purpose == TcpSocketPurpose::FakeTcpHolePunch)),
            "{seen:?}"
        );
        assert!(
            !seen.iter().any(|event| matches!(event, Event::Spray(..))),
            "{seen:?}"
        );

        let response = server
            .exchange_mapped_addr(named_by(7, Some(7)), faketcp_request())
            .await
            .unwrap();
        assert_eq!(response.faketcp_version, Some(1));
        assert_eq!(server.faketcp_downgrades.load(Ordering::Relaxed), 2);
        drain_rounds(&server).await;
    }

    /// Giga (ft3d-on-b3): the FakeTCP bit comes from the caller's real route
    /// info. Peer B runs with default flags, so its route info (which A has)
    /// lacks `supports_faketcp_punch`, as a 2.6.3 node's does. A request that
    /// arrives authenticated as B and names B, as one a 2.6.3 B launders for
    /// a member, gets a plain TCP round from a responder backed by A. Peer C
    /// runs with FakeTCP punching on, so the same request from C gets a
    /// FakeTCP round.
    #[tokio::test]
    async fn responder_reads_the_faketcp_bit_from_the_callers_route_info() {
        use crate::peers::{
            PeerConnectionOrigin,
            peer_manager::direct_tcp_entitlement_tests::{
                connect, start_admin, start_faketcp_admin, wait_until,
            },
        };

        let a = start_admin(65).await;
        let b = start_admin(66).await;
        let c = start_faketcp_admin(67).await;
        for peer in [&b, &c] {
            let (linked, _) = connect(
                &a,
                PeerConnectionOrigin::Manual,
                peer,
                PeerConnectionOrigin::Listener,
                "udp",
            )
            .await;
            linked.unwrap();
        }
        let b_id = b.my_peer_id();
        let c_id = c.my_peer_id();
        wait_until("A to have B's and C's route info", || {
            let a = a.clone();
            async move {
                a.get_route().get_peer_info(b_id).await.is_some()
                    && a.peer_supports_faketcp_punch(c_id).await
            }
        })
        .await;
        assert!(a.check_hole_punch_entitlement(b_id).await);
        assert!(a.check_hole_punch_entitlement(c_id).await);
        assert!(!a.peer_supports_faketcp_punch(b_id).await);

        let events = Events::default();
        let peer_source: Weak<crate::peers::peer_manager::PeerManagerCore> = Arc::downgrade(&a);
        let server = TcpHolePunchServer::new(
            Arc::new(TestHost::new(true, events.clone())),
            Arc::new(TestStun(events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events: events.clone(),
                fail_fake_upgrade: false,
            }),
            true,
            peer_source,
        );
        server.stopping.store(false, Ordering::Release);
        let response = server
            .exchange_mapped_addr(named_by(b_id, Some(b_id)), faketcp_request())
            .await
            .unwrap();
        assert_eq!(response.faketcp_version, Some(0));
        assert!(response.round_token.is_none());
        assert_eq!(server.faketcp_downgrades.load(Ordering::Relaxed), 1);

        let response = server
            .exchange_mapped_addr(named_by(c_id, Some(c_id)), faketcp_request())
            .await
            .unwrap();
        assert_eq!(response.faketcp_version, Some(1));
        assert!(response.round_token.is_some());
        assert_eq!(server.faketcp_downgrades.load(Ordering::Relaxed), 1);
        server.stop().await;
        for core in [a, b, c] {
            core.clear_resources().await;
        }
    }

    /// FakeTCP port, S2: with FakeTCP, spray and sweep on and the peer behind
    /// a symmetric NAT (the round that sprays 256 SYNs), the initiator never
    /// coordinates with an unentitled peer: not a single round, not extra
    /// rounds, not the punch task. No port, mapping, spray, dial or RPC stub.
    #[tokio::test(start_paused = true)]
    async fn initiator_never_coordinates_a_faketcp_round_with_an_unentitled_peer() {
        let events = Events::default();
        let peer_source = Arc::new(EntitlementPeerSource {
            entitled: vec![7],
            candidates: vec![TcpPunchCandidate {
                peer_id: 8,
                tcp_nat_type: NatType::Symmetric,
                feature_flag: None,
                // Capable, so only the missing entitlement stops FakeTCP.
                supports_faketcp_punch: true,
                has_direct_connection: false,
                has_recent_traffic: true,
            }],
            faketcp: true,
            punch: SPRAY_ON,
            ..Default::default()
        });
        let data = Arc::new(initiator_with(
            TestHost::new(true, events.clone()),
            peer_source.clone(),
        ));
        // Entitled, this peer would get a spraying FakeTCP round.
        assert_eq!(data.offered_round(8).await, (PunchMode::FakeTcp, true));

        let error = data.do_punch_as_initiator(8).await.unwrap_err();
        assert!(
            error.to_string().contains("not entitled for direct TCP"),
            "{error:#}"
        );
        data.punch_extra_rounds(8, 4).await;
        tokio::time::timeout(Duration::from_secs(5), data.clone().punch_as_initiator(8))
            .await
            .expect("the punch task ends at once")
            .unwrap();

        let seen = recorded(&events);
        assert!(seen.is_empty(), "{seen:?}");
        assert_eq!(peer_source.rpc_stubs.load(Ordering::Relaxed), 0);
        // Not counted as a punch failure either.
        assert_eq!(data.backoff.remaining(8, Duration::ZERO), Duration::ZERO);
    }

    /// FakeTCP port, S2: the check runs again before every later round, so a
    /// credential revoked after a failed FakeTCP round gets no further round.
    #[tokio::test(start_paused = true)]
    async fn initiator_stops_coordinating_rounds_once_the_peer_is_revoked() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.fail_fake_connect = true;
        host.fail_fake_listen = true;
        let peers = Arc::new(RevocablePeers {
            inner: TestPeers {
                enabled: true,
                punch: FakeTcpPunchOptions::default(),
                events: events.clone(),
                supported_version: Some(1),
                responder: None,
                peer_nat_type: NatType::PortRestricted,
            },
            entitled: AtomicBool::new(true),
        });
        let data = Arc::new(initiator_with(host, peers.clone()));
        let exchanges = |events: &Events| {
            events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| {
                    matches!(event, Event::Exchange(request)
                    if request.faketcp_version == Some(1))
                })
                .count()
        };

        let task = tokio::spawn(data.clone().punch_as_initiator(2));
        while exchanges(&events) == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Revoked while the first round fails or its backoff runs.
        peers.entitled.store(false, Ordering::Relaxed);
        tokio::time::timeout(Duration::from_secs(600), task)
            .await
            .expect("the punch task ends after the revocation")
            .unwrap()
            .unwrap();
        assert_eq!(exchanges(&events), 1);

        // Extra rounds requested for a revoked peer coordinate nothing.
        data.punch_extra_rounds(2, 4).await;
        assert_eq!(exchanges(&events), 1);
    }

    /// FakeTCP port review: an entitlement refusal no longer blacklists the
    /// peer that answered with it (or that a third node claims answered).
    /// Only `InvalidServiceKey` blacklists, as upstream.
    #[test]
    fn entitlement_refusal_does_not_blacklist_the_responder() {
        let blacklist = TcpHolePunchBlacklist::new();
        let refused: Result<(), _> = Err(rpc_types::error::Error::ExecutionError(anyhow::anyhow!(
            "remote: {DIRECT_TCP_ENTITLEMENT_DENIED}"
        )));
        assert!(handle_rpc_result(refused, 9, &blacklist).is_err());
        assert!(!blacklist.contains(9));
        let other: Result<(), _> = Err(rpc_types::error::Error::ExecutionError(anyhow::anyhow!(
            "tcp nat type unknown not supported"
        )));
        assert!(handle_rpc_result(other, 10, &blacklist).is_err());
        assert!(!blacklist.contains(10));
        let no_service: Result<(), _> = Err(rpc_types::error::Error::InvalidServiceKey(
            "TcpHolePunchRpc".to_owned(),
            "UDP-only peer".to_owned(),
        ));
        assert!(handle_rpc_result(no_service, 11, &blacklist).is_err());
        assert!(blacklist.contains(11));
    }

    #[test]
    fn bind_address_tracks_requested_family_and_port() {
        assert_eq!(
            bind_addr_for_port(1234, false),
            "0.0.0.0:1234".parse().unwrap()
        );
        assert_eq!(bind_addr_for_port(4321, true), "[::]:4321".parse().unwrap());
    }

    #[test]
    fn spray_targets_are_distinct_unprivileged_ports_of_the_peer() {
        let ip: IpAddr = "198.51.100.2".parse().unwrap();
        let targets = spray_targets(ip, SPRAY_PORTS);
        assert_eq!(targets.len(), SPRAY_PORTS);
        assert!(
            targets
                .iter()
                .all(|target| target.ip() == ip && target.port() >= SPRAY_FIRST_PORT)
        );
        let ports: std::collections::HashSet<_> = targets.iter().map(SocketAddr::port).collect();
        assert_eq!(ports.len(), SPRAY_PORTS);
    }

    fn test_server(host: TestHost) -> Arc<TcpHolePunchServer<TestHost>> {
        let events = host.events.clone();
        let server = TcpHolePunchServer::new(
            Arc::new(host),
            Arc::new(TestStun(events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events,
                fail_fake_upgrade: false,
            }),
            true,
            entitled_callers(),
        );
        server.set_faketcp_sweep(true);
        server.stopping.store(false, Ordering::Release);
        server
    }

    async fn run_sweep_round(server: &TcpHolePunchServer<TestHost>) {
        let response = server
            .exchange_mapped_addr(
                from_peer(2),
                TcpHolePunchRequest {
                    connector_mapped_addr: Some(
                        "198.51.100.2:31000".parse::<SocketAddr>().unwrap().into(),
                    ),
                    faketcp_version: Some(1),
                    previous_round_token: None,
                    sweep: Some(true),
                },
            )
            .await
            .unwrap();
        assert_eq!(response.faketcp_version, Some(1));
        let mut tasks = std::mem::replace(&mut *server.tasks.lock().unwrap(), JoinSet::new());
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    }

    fn sweep_dial_ports(events: &[Event]) -> Vec<u16> {
        events
            .iter()
            .filter_map(|event| match event {
                Event::Connect(options) => {
                    assert_eq!(options.purpose, TcpSocketPurpose::FakeTcpHolePunch);
                    assert_eq!(options.remote_addr, "198.51.100.2:31000".parse().unwrap());
                    Some(options.bind.local_addr.unwrap().port())
                }
                _ => None,
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn faketcp_sweep_dials_fresh_ports_until_one_passes() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_fake_connects = 100;
        let server = test_server(host);
        let start = tokio::time::Instant::now();
        run_sweep_round(&server).await;
        assert!(start.elapsed() >= SWEEP_START_DELAY);

        let events = events.lock().unwrap();
        let ports = sweep_dial_ports(&events);
        assert!(ports.len() > 100);
        let distinct: std::collections::HashSet<_> = ports.iter().collect();
        assert_eq!(distinct.len(), ports.len());
        let connected: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                Event::Connected(url) => Some(url.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(connected, ["faketcp://198.51.100.2:31000"]);
    }

    #[tokio::test(start_paused = true)]
    async fn faketcp_sweep_reaches_attempt_cap_when_dials_go_unanswered() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.hold_fake_connect = true;
        run_sweep_round(&test_server(host)).await;

        assert_eq!(
            sweep_dial_ports(&events.lock().unwrap()).len(),
            SWEEP_ATTEMPTS as usize
        );
    }

    #[tokio::test(start_paused = true)]
    async fn faketcp_sweep_stops_at_attempt_cap() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_fake_connects = usize::MAX;
        run_sweep_round(&test_server(host)).await;

        let events = events.lock().unwrap();
        assert_eq!(sweep_dial_ports(&events).len(), SWEEP_ATTEMPTS as usize);
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::Connected(_)))
        );
    }

    #[tokio::test]
    async fn faketcp_initiator_sprays_before_listening_only_for_a_symmetric_peer() {
        for peer_nat_type in [NatType::Symmetric, NatType::PortRestricted] {
            let symmetric = peer_nat_type == NatType::Symmetric;
            let events = Events::default();
            let mut data =
                test_connector(TestHost::new(true, events.clone()), true, Some(1), false);
            data.peer_source = Arc::new(TestPeers {
                enabled: true,
                punch: SPRAY_ON,
                events: events.clone(),
                supported_version: Some(1),
                responder: None,
                peer_nat_type,
            });
            data.do_punch_as_initiator(2).await.unwrap();

            let events = events.lock().unwrap();
            let request = events
                .iter()
                .find_map(|event| match event {
                    Event::Exchange(request) => Some(request),
                    _ => None,
                })
                .unwrap();
            assert_eq!(request.sweep, symmetric.then_some(true));
            let peer_ip: IpAddr = "198.51.100.2".parse().unwrap();
            let spray = events.iter().position(|event| {
                matches!(event, Event::Spray(local, targets)
                    if *local == "0.0.0.0:21000".parse().unwrap()
                    && targets.len() == SPRAY_PORTS
                    && targets.iter().all(|target| target.ip() == peer_ip))
            });
            assert_eq!(spray.is_some(), symmetric);
            if let Some(spray) = spray {
                let listen = events
                    .iter()
                    .position(|event| {
                        matches!(event, Event::Bind(options)
                            if options.purpose == TcpListenPurpose::FakeTcpHolePunch
                            && options.bind.local_addr.unwrap().port() == 21000)
                    })
                    .unwrap();
                assert!(spray < listen);
                assert!(
                    !events
                        .iter()
                        .any(|event| matches!(event, Event::Connect(options)
                    if options.purpose == TcpSocketPurpose::FakeTcpHolePunch))
                );
                assert!(
                    events
                        .iter()
                        .any(|event| matches!(event, Event::Accepted(url, _)
                    if url.as_str() == "faketcp://0.0.0.0:21000"))
                );
            }
        }
    }

    #[tokio::test]
    async fn faketcp_spray_off_runs_an_ordinary_round_against_a_symmetric_peer() {
        let events = Events::default();
        let mut data = test_connector(TestHost::new(true, events.clone()), true, Some(1), false);
        data.peer_source = Arc::new(TestPeers {
            enabled: true,
            punch: FakeTcpPunchOptions::default(),
            events: events.clone(),
            supported_version: Some(1),
            responder: None,
            peer_nat_type: NatType::Symmetric,
        });
        data.do_punch_as_initiator(2).await.unwrap();

        assert!(data.host.spray_ttls.lock().unwrap().is_empty());
        let events = events.lock().unwrap();
        let request = events
            .iter()
            .find_map(|event| match event {
                Event::Exchange(request) => Some(request),
                _ => None,
            })
            .unwrap();
        assert_eq!(request.faketcp_version, Some(1));
        assert_eq!(request.sweep, None);
        assert!(!events.iter().any(|event| matches!(event, Event::Spray(..))));
    }

    #[tokio::test]
    async fn faketcp_spray_passes_the_configured_ttl_to_the_host() {
        let events = Events::default();
        let mut data = test_connector(TestHost::new(true, events.clone()), true, Some(1), false);
        data.peer_source = Arc::new(TestPeers {
            enabled: true,
            punch: SPRAY_ON,
            events: events.clone(),
            supported_version: Some(1),
            responder: None,
            peer_nat_type: NatType::Symmetric,
        });
        data.do_punch_as_initiator(2).await.unwrap();
        assert_eq!(*data.host.spray_ttls.lock().unwrap(), [Some(9)]);
    }

    #[tokio::test(start_paused = true)]
    async fn faketcp_sweep_off_answers_a_sweep_request_with_an_ordinary_round() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_fake_connects = 3;
        let server = test_server(host);
        server.set_faketcp_sweep(false);
        run_sweep_round(&server).await;

        let events = events.lock().unwrap();
        // A sweep would dial each retry from a fresh port; the ordinary round
        // keeps dialing from its one mapped port.
        let ports = sweep_dial_ports(&events);
        assert_eq!(ports.len(), 4, "{ports:?}");
        assert!(ports.iter().all(|port| *port == ports[0]), "{ports:?}");
    }

    #[test]
    fn faketcp_punch_options_come_from_the_flags_and_default_off() {
        let defaults = crate::proto::common::Flags::defaults();
        assert_eq!(
            FakeTcpPunchOptions::from_flags(&defaults),
            FakeTcpPunchOptions::default()
        );
        for (ttl, expected) in [
            (0, None),
            (1, Some(1)),
            (64, Some(64)),
            (255, Some(255)),
            (256, None),
        ] {
            let flags = crate::proto::common::Flags {
                faketcp_spray: true,
                faketcp_sweep: true,
                faketcp_spray_ttl: ttl,
                ..defaults.clone()
            };
            assert_eq!(
                FakeTcpPunchOptions::from_flags(&flags),
                FakeTcpPunchOptions {
                    spray: true,
                    sweep: true,
                    spray_ttl: expected,
                }
            );
        }
    }

    #[test]
    fn symmetric_tcp_nat_variants_are_ineligible_initiators() {
        assert!(is_symmetric_tcp_nat(NatType::Symmetric));
        assert!(is_symmetric_tcp_nat(NatType::SymmetricEasyInc));
        assert!(is_symmetric_tcp_nat(NatType::SymmetricEasyDec));
        assert!(!is_symmetric_tcp_nat(NatType::PortRestricted));
        assert!(!is_symmetric_tcp_nat(NatType::Unknown));
    }

    fn faketcp_request() -> TcpHolePunchRequest {
        TcpHolePunchRequest {
            connector_mapped_addr: Some("198.51.100.2:31000".parse::<SocketAddr>().unwrap().into()),
            faketcp_version: Some(1),
            previous_round_token: None,
            sweep: None,
        }
    }

    /// A caller the transport authenticated as `peer_id` (ft3d).
    fn from_peer(peer_id: PeerId) -> BaseController {
        let mut controller = BaseController::default();
        controller.set_peer_ids(peer_id, 0);
        controller.set_authenticated_peer_id(Some(peer_id));
        controller
    }

    /// Giga (ft3d): a caller named `named` whose request the transport proved
    /// came from `authenticated` (`None`: relayed plaintext, nothing proved).
    fn named_by(named: PeerId, authenticated: Option<PeerId>) -> BaseController {
        let mut controller = BaseController::default();
        controller.set_peer_ids(named, 0);
        controller.set_authenticated_peer_id(authenticated);
        controller
    }

    async fn drain_rounds(server: &TcpHolePunchServer<TestHost>) {
        let mut tasks = std::mem::replace(&mut *server.tasks.lock().unwrap(), JoinSet::new());
        while let Some(result) = tasks.join_next().await {
            result.unwrap();
        }
    }

    fn dials(events: &Events) -> usize {
        events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, Event::Connect(_)))
            .count()
    }

    #[tokio::test(start_paused = true)]
    async fn punch_backoff_doubles_to_its_cap_and_resets() {
        let delays: Vec<_> = (1..=9).map(|n| PunchBackoff::delay(n).as_secs()).collect();
        assert_eq!(delays, [2, 4, 8, 16, 32, 64, 120, 120, 120]);
        assert_eq!(PunchBackoff::delay(u32::MAX), PUNCH_BACKOFF_MAX);

        let backoff = PunchBackoff::default();
        assert_eq!(backoff.remaining(2, Duration::ZERO), Duration::ZERO);
        for _ in 0..3 {
            backoff.failed(2, Duration::ZERO, "initiator");
        }
        assert_eq!(backoff.remaining(2, Duration::ZERO), Duration::from_secs(8));
        assert_eq!(
            backoff.remaining(2, Duration::from_secs(5)),
            Duration::from_secs(3)
        );
        assert_eq!(backoff.remaining(3, Duration::ZERO), Duration::ZERO);
        tokio::time::advance(Duration::from_secs(8)).await;
        assert_eq!(backoff.remaining(2, Duration::ZERO), Duration::ZERO);
        backoff.failed(2, SPRAY_ROUND_INTERVAL, "initiator");
        assert_eq!(backoff.remaining(2, Duration::ZERO), SPRAY_ROUND_INTERVAL);
        backoff.reset(2);
        assert_eq!(backoff.remaining(2, Duration::ZERO), Duration::ZERO);
    }

    #[tokio::test(start_paused = true)]
    async fn failed_initiator_rounds_space_out_by_the_peer_backoff() {
        // Ordinary rounds follow the doubling schedule; spray rounds stay a spray interval apart.
        for (peer_nat_type, run_for, expected_rounds) in [
            (NatType::PortRestricted, Duration::from_secs(60), 5), // t = 1, 3, 7, 15, 31 s
            (NatType::Symmetric, Duration::from_secs(130), 3),     // t = 1, 61, 121 s
        ] {
            let events = Events::default();
            let mut host = TestHost::new(true, events.clone());
            host.fail_fake_connect = true;
            host.fail_fake_listen = true;
            let mut data = test_connector(host, true, Some(1), false);
            data.peer_source = Arc::new(TestPeers {
                enabled: true,
                punch: SPRAY_ON,
                events: events.clone(),
                supported_version: Some(1),
                responder: None,
                peer_nat_type,
            });
            let data = Arc::new(data);
            assert!(
                tokio::time::timeout(run_for, data.clone().punch_as_initiator(2))
                    .await
                    .is_err()
            );
            let rounds = events
                .lock()
                .unwrap()
                .iter()
                .filter(|event| matches!(event, Event::Exchange(_)))
                .count();
            assert_eq!(rounds, expected_rounds, "{peer_nat_type:?}");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn requested_extra_rounds_run_once_and_count_as_one_failure() {
        // A peer of its own: the request is process-wide.
        const PEER: PeerId = 4242;
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.fail_fake_connect = true;
        host.fail_fake_listen = true;
        let data = Arc::new(test_connector(host, true, Some(1), false));

        crate::connectivity::hole_punch::request_extra_punches(PEER, 8);
        assert!(crate::connectivity::hole_punch::extra_punch_pending(PEER));
        tokio::time::timeout(
            Duration::from_secs(60),
            data.clone().punch_as_initiator(PEER),
        )
        .await
        .expect("the failed rounds are not retried")
        .unwrap();
        let rounds = events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, Event::Exchange(_)))
            .count();
        assert_eq!(rounds, 8);
        assert_eq!(
            data.backoff.remaining(PEER, Duration::ZERO),
            PUNCH_BACKOFF_BASE
        );
        assert!(!crate::connectivity::hole_punch::extra_punch_pending(PEER));
    }

    #[tokio::test(start_paused = true)]
    async fn an_extra_spray_round_runs_alone() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.fail_fake_connect = true;
        host.fail_fake_listen = true;
        let mut data = test_connector(host, true, Some(1), false);
        data.peer_source = Arc::new(TestPeers {
            enabled: true,
            punch: SPRAY_ON,
            events: events.clone(),
            supported_version: Some(1),
            responder: None,
            peer_nat_type: NatType::Symmetric,
        });

        // The test peer source lists peer 2, here behind a symmetric NAT.
        tokio::time::timeout(Duration::from_secs(60), data.punch_extra_rounds(2, 8))
            .await
            .unwrap();
        let rounds = events
            .lock()
            .unwrap()
            .iter()
            .filter(|event| matches!(event, Event::Exchange(_)))
            .count();
        assert_eq!(rounds, 1);
    }

    /// FakeTCP port review (a): with the peer manager as the peer source, as
    /// in production, the TCP/FakeTCP punch RPC refuses a caller id that no
    /// route entry and no link knows, before any port, mapping or dial. To
    /// ft1b's `check_direct_tcp_entitlement` such an id is "not a credential
    /// peer" and passes; the hole-punch check refuses it, and this node's own
    /// id too. A known admin peer is served on the same server.
    #[tokio::test]
    async fn tcp_punch_rpc_denies_an_unknown_caller_id() {
        use crate::peers::{
            PeerConnectionOrigin,
            peer_manager::direct_tcp_entitlement_tests::{connect, start_admin, wait_until},
        };

        let a = start_admin(61).await;
        let b = start_admin(62).await;
        let (linked, _) = connect(
            &a,
            PeerConnectionOrigin::Manual,
            &b,
            PeerConnectionOrigin::Listener,
            "udp",
        )
        .await;
        linked.unwrap();
        let b_id = b.my_peer_id();
        wait_until("A to know B", || {
            let a = a.clone();
            async move { a.check_hole_punch_entitlement(b_id).await }
        })
        .await;
        let unknown: PeerId = 0x5eed_beef;
        assert!(a.check_direct_tcp_entitlement(unknown).await);
        assert!(!a.check_hole_punch_entitlement(unknown).await);

        let events = Events::default();
        let peer_source: Weak<crate::peers::peer_manager::PeerManagerCore> = Arc::downgrade(&a);
        let server = TcpHolePunchServer::new(
            Arc::new(TestHost::new(true, events.clone())),
            Arc::new(TestStun(events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events: events.clone(),
                fail_fake_upgrade: false,
            }),
            true,
            peer_source,
        );
        server.stopping.store(false, Ordering::Release);
        let plain_tcp = TcpHolePunchRequest {
            faketcp_version: None,
            ..faketcp_request()
        };
        for caller in [unknown, a.my_peer_id()] {
            for request in [faketcp_request(), plain_tcp.clone()] {
                let error = server
                    .exchange_mapped_addr(from_peer(caller), request)
                    .await
                    .unwrap_err();
                assert!(
                    error.to_string().contains(DIRECT_TCP_ENTITLEMENT_DENIED),
                    "{error}"
                );
            }
        }
        let seen = recorded(&events);
        assert!(seen.is_empty(), "{seen:?}");
        assert!(server.active_rounds.is_empty());
        assert!(server.tasks.lock().unwrap().is_empty());

        server
            .exchange_mapped_addr(from_peer(b_id), faketcp_request())
            .await
            .unwrap();
        let seen = recorded(&events);
        assert!(
            seen.iter().any(|event| matches!(event, Event::Mapping(_))),
            "{seen:?}"
        );
        server.stop().await;
        for core in [a, b] {
            core.clear_resources().await;
        }
    }

    /// FakeTCP port review (c): backoff and blacklist hold only this node's
    /// own rounds toward a peer. Requests that name real peer 2 as their
    /// caller (the sender writes that id, so anyone can name 2) record
    /// nothing, whether this node serves them and the rounds fail or refuses
    /// them: the responder keeps no per-caller state, and 2's next request is
    /// served at once. A refusal that comes back from 2 for this node's own
    /// round does not blacklist 2 either; it is one failed round of this
    /// node's (2 s), not BLACKLIST_TIMEOUT and not PUNCH_BACKOFF_MAX.
    #[tokio::test(start_paused = true)]
    async fn requests_and_denials_naming_a_peer_never_back_it_off_or_blacklist_it() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_connect = true;
        let server = test_server(host);
        // Eight rounds named by peer 2 that fail (the old responder backoff
        // would now hold 2 off for PUNCH_BACKOFF_MAX).
        for _ in 0..8 {
            server
                .exchange_mapped_addr(from_peer(2), faketcp_request())
                .await
                .unwrap();
            drain_rounds(&server).await;
        }
        // Requests this node refuses: 10 is not entitled here, the other id
        // belongs to no peer.
        for caller in [10, 0x5eed_beef] {
            let error = server
                .exchange_mapped_addr(from_peer(caller), faketcp_request())
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains(DIRECT_TCP_ENTITLEMENT_DENIED),
                "{error}"
            );
        }
        let before = dials(&events);
        server
            .exchange_mapped_addr(from_peer(2), faketcp_request())
            .await
            .unwrap();
        drain_rounds(&server).await;
        assert!(dials(&events) > before);

        // This node's own round toward 2, which 2 refuses.
        let refusing = Arc::new(EntitlementPeerSource::default());
        let refusing_source: Weak<EntitlementPeerSource> = Arc::downgrade(&refusing);
        let remote_events = Events::default();
        let responder = TcpHolePunchServer::new(
            Arc::new(TestHost::new(true, remote_events.clone())),
            Arc::new(TestStun(remote_events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events: remote_events,
                fail_fake_upgrade: false,
            }),
            true,
            refusing_source,
        );
        responder.stopping.store(false, Ordering::Release);
        let local_events = Events::default();
        let mut data = test_connector(
            TestHost::new(true, local_events.clone()),
            true,
            Some(1),
            false,
        );
        data.peer_source = Arc::new(TestPeers {
            enabled: true,
            punch: SPRAY_ON,
            events: local_events,
            supported_version: Some(1),
            responder: Some(responder),
            peer_nat_type: NatType::PortRestricted,
        });
        let error = data.do_punch_as_initiator(2).await.unwrap_err();
        assert!(
            format!("{error:#}").contains(DIRECT_TCP_ENTITLEMENT_DENIED),
            "{error:#}"
        );
        assert!(!data.blacklist.contains(2));
        assert_eq!(
            data.backoff.remaining(2, Duration::ZERO),
            PunchBackoff::delay(1)
        );
    }

    /// A STUN provider whose TCP mappings take a second, so that requests
    /// arriving together are all in flight at once.
    struct StallingStun(Events);

    #[async_trait]
    impl StunInfoProvider for StallingStun {
        fn get_stun_info(&self) -> crate::proto::common::StunInfo {
            crate::proto::common::StunInfo {
                tcp_nat_type: NatType::PortRestricted as i32,
                ..Default::default()
            }
        }
        async fn get_tcp_port_mapping(&self, port: u16) -> anyhow::Result<SocketAddr> {
            tokio::time::sleep(Duration::from_secs(1)).await;
            self.0.lock().unwrap().push(Event::Mapping(port));
            Ok(SocketAddr::new("192.0.2.1".parse().unwrap(), port))
        }
        async fn get_udp_port_mapping(&self, _: u16) -> anyhow::Result<SocketAddr> {
            anyhow::bail!("unexpected UDP mapping")
        }
        fn update_stun_info(&self) {}
    }

    /// A transport sink whose tunnel handshake never ends.
    struct HangingSink;

    #[async_trait]
    impl TcpHolePunchTransportSink for HangingSink {
        type ConnectedSocket = TestSocket;
        type AcceptedSocket = TestSocket;
        async fn add_connected_transport(
            &self,
            socket: TestSocket,
            _: url::Url,
            _: TcpHolePunchAdmission,
        ) -> Result<(), TcpHolePunchTransportError> {
            let _socket = socket;
            std::future::pending().await
        }
        async fn add_accepted_transport(
            &self,
            socket: TestSocket,
            _: url::Url,
        ) -> Result<(), TcpHolePunchTransportError> {
            let _socket = socket;
            std::future::pending().await
        }
    }

    fn server_with(
        host: TestHost,
        stun: Arc<dyn StunInfoProvider>,
        sink: Arc<TcpHolePunchTransportSinkFor<TestHost>>,
    ) -> Arc<TcpHolePunchServer<TestHost>> {
        let server = TcpHolePunchServer::new(
            Arc::new(host),
            stun,
            SocketContext::default(),
            sink,
            true,
            entitled_callers(),
        );
        server.stopping.store(false, Ordering::Release);
        server
    }

    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }

    fn count_events(events: &Events, matches: fn(&Event) -> bool) -> usize {
        recorded(events)
            .iter()
            .filter(|event| matches(event))
            .count()
    }

    fn is_bind(event: &Event) -> bool {
        matches!(event, Event::Bind(_))
    }

    fn is_mapping(event: &Event) -> bool {
        matches!(event, Event::Mapping(_))
    }

    /// FakeTCP port review (R2, global cap): a burst of simultaneous requests
    /// from several callers, RESPONDER_ROUNDS_TOTAL + 8 of them, arriving
    /// while the admitted ones still wait on their STUN mapping. Exactly
    /// RESPONDER_ROUNDS_TOTAL get a place; the rest are refused before any
    /// port choice or mapping. A finished round frees its place.
    #[tokio::test(start_paused = true)]
    async fn a_burst_of_simultaneous_requests_keeps_at_most_the_cap_in_flight() {
        use super::super::round_limits::RESPONDER_ROUNDS_TOTAL;
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.hold_fake_connect = true;
        let server = server_with(
            host,
            Arc::new(StallingStun(events.clone())),
            Arc::new(TestTransportSink {
                events: events.clone(),
                fail_fake_upgrade: false,
            }),
        );
        // Callers 1..=9, at most three requests each: only the total limits.
        let burst = RESPONDER_ROUNDS_TOTAL + 8;
        let results = futures::future::join_all((0..burst).map(|request| {
            server.exchange_mapped_addr(from_peer(1 + (request % 9) as PeerId), faketcp_request())
        }))
        .await;
        let admitted = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(admitted, RESPONDER_ROUNDS_TOTAL);
        for result in results.iter().filter(|result| result.is_err()) {
            let error = result.as_ref().unwrap_err();
            assert!(
                error.to_string().contains("too many rounds running"),
                "{error}"
            );
            assert!(!matches!(
                error,
                rpc_types::error::Error::InvalidServiceKey(..)
            ));
        }
        assert_eq!(count_events(&events, is_bind), RESPONDER_ROUNDS_TOTAL);
        assert_eq!(count_events(&events, is_mapping), RESPONDER_ROUNDS_TOTAL);
        assert_eq!(server.responder_rounds.running(), RESPONDER_ROUNDS_TOTAL);

        drain_rounds(&server).await;
        assert_eq!(server.responder_rounds.running(), 0);
        assert!(server.active_rounds.is_empty());
        server
            .exchange_mapped_addr(from_peer(2), faketcp_request())
            .await
            .unwrap();
        drain_rounds(&server).await;
    }

    /// FakeTCP port review (R2, per-caller cap): the same for one caller. A
    /// burst of RESPONDER_ROUNDS_PER_PEER + 3 simultaneous requests from peer
    /// 2 leaves RESPONDER_ROUNDS_PER_PEER in flight and refuses the rest
    /// before any port choice or mapping; another caller still gets a place.
    #[tokio::test(start_paused = true)]
    async fn a_burst_from_one_caller_keeps_at_most_the_per_peer_cap_in_flight() {
        use super::super::round_limits::RESPONDER_ROUNDS_PER_PEER;
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.hold_fake_connect = true;
        let server = server_with(
            host,
            Arc::new(StallingStun(events.clone())),
            Arc::new(TestTransportSink {
                events: events.clone(),
                fail_fake_upgrade: false,
            }),
        );
        let results = futures::future::join_all(
            (0..RESPONDER_ROUNDS_PER_PEER + 3)
                .map(|_| server.exchange_mapped_addr(from_peer(2), faketcp_request())),
        )
        .await;
        let admitted = results.iter().filter(|result| result.is_ok()).count();
        assert_eq!(admitted, RESPONDER_ROUNDS_PER_PEER);
        for result in results.iter().filter(|result| result.is_err()) {
            let error = result.as_ref().unwrap_err();
            assert!(error.to_string().contains("with this peer"), "{error}");
        }
        assert_eq!(count_events(&events, is_bind), RESPONDER_ROUNDS_PER_PEER);
        assert_eq!(count_events(&events, is_mapping), RESPONDER_ROUNDS_PER_PEER);

        // Peer 2's rounds are still in flight: 2 is refused, 3 is not.
        assert!(
            server
                .exchange_mapped_addr(from_peer(2), faketcp_request())
                .await
                .is_err()
        );
        server
            .exchange_mapped_addr(from_peer(3), faketcp_request())
            .await
            .unwrap();
        assert_eq!(
            server.responder_rounds.running(),
            RESPONDER_ROUNDS_PER_PEER + 1
        );
        drain_rounds(&server).await;
        assert_eq!(server.responder_rounds.running(), 0);
    }

    /// FakeTCP port review (R2, bounded dials): an ordinary FakeTCP responder
    /// round dials at most RESPONDER_FAKETCP_DIALS times (it was `u32::MAX`)
    /// and an ordinary TCP round RESPONDER_TCP_DIALS times. With an unlimited
    /// window the cap alone ends the dial loop; a server round whose dials
    /// are all refused stays within it.
    #[tokio::test(start_paused = true)]
    async fn faketcp_responder_dials_never_exceed_the_dial_cap() {
        assert_eq!(
            responder_dial_limit(PunchMode::FakeTcp),
            RESPONDER_FAKETCP_DIALS
        );
        assert_eq!(responder_dial_limit(PunchMode::Tcp), RESPONDER_TCP_DIALS);

        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_fake_connects = usize::MAX;
        let result = try_connect_with_mode(
            Arc::new(host),
            Arc::new(TestTransportSink {
                events: events.clone(),
                fail_fake_upgrade: false,
            }),
            "1.1.1.1:31000".parse().unwrap(),
            21000,
            SocketContext::default(),
            TcpHolePunchAdmission::Client,
            responder_dial_limit(PunchMode::FakeTcp),
            Duration::from_secs(24 * 3600),
            PunchMode::FakeTcp,
        )
        .await;
        assert!(result.is_err());
        assert_eq!(dials(&events), RESPONDER_FAKETCP_DIALS as usize);

        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_fake_connects = usize::MAX;
        let server = test_server(host);
        server
            .exchange_mapped_addr(from_peer(2), faketcp_request())
            .await
            .unwrap();
        drain_rounds(&server).await;
        let made = dials(&events);
        assert!(
            made > RESPONDER_TCP_DIALS as usize && made <= RESPONDER_FAKETCP_DIALS as usize,
            "{made}"
        );
        assert_eq!(server.responder_rounds.running(), 0);
    }

    /// FakeTCP port review (R2, release): a responder round frees its permit,
    /// its active-round entry and its task on every way it ends: an error
    /// after admission (a bad request, a stopping server), failed dials, the
    /// FakeTCP and TCP deadlines, cancellation by a fallback request, and
    /// server stop.
    #[tokio::test(start_paused = true)]
    async fn responder_permits_are_released_after_error_cancel_and_timeout() {
        fn tcp_request() -> TcpHolePunchRequest {
            TcpHolePunchRequest {
                faketcp_version: None,
                ..faketcp_request()
            }
        }

        // Errors after admission.
        let events = Events::default();
        let server = test_server(TestHost::new(true, events.clone()));
        let error = server
            .exchange_mapped_addr(
                from_peer(2),
                TcpHolePunchRequest {
                    connector_mapped_addr: None,
                    ..faketcp_request()
                },
            )
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("connector_mapped_addr"),
            "{error}"
        );
        assert_eq!(server.responder_rounds.running(), 0);
        server.stopping.store(true, Ordering::Release);
        assert!(matches!(
            server
                .exchange_mapped_addr(from_peer(2), faketcp_request())
                .await,
            Err(rpc_types::error::Error::Shutdown)
        ));
        assert_eq!(server.responder_rounds.running(), 0);
        assert_eq!(dials(&events), 0);

        // Failed dials.
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.refuse_connect = true;
        let server = test_server(host);
        server
            .exchange_mapped_addr(from_peer(2), tcp_request())
            .await
            .unwrap();
        assert_eq!(server.responder_rounds.running(), 1);
        drain_rounds(&server).await;
        assert_eq!(dials(&events), RESPONDER_TCP_DIALS as usize);
        assert_eq!(server.responder_rounds.running(), 0);

        // Deadlines: a tunnel handshake that never ends.
        for (request, deadline) in [
            (faketcp_request(), FAKETCP_ROUND_TIMEOUT),
            (tcp_request(), TCP_ROUND_TIMEOUT),
        ] {
            let events = Events::default();
            let server = server_with(
                TestHost::new(true, events.clone()),
                Arc::new(TestStun(events.clone())),
                Arc::new(HangingSink),
            );
            let start = tokio::time::Instant::now();
            server
                .exchange_mapped_addr(from_peer(2), request)
                .await
                .unwrap();
            assert_eq!(server.responder_rounds.running(), 1);
            drain_rounds(&server).await;
            let elapsed = start.elapsed();
            assert!(
                elapsed >= deadline && elapsed < deadline + Duration::from_secs(1),
                "{elapsed:?}"
            );
            assert_eq!(server.responder_rounds.running(), 0);
            assert!(server.active_rounds.is_empty());
        }

        // Cancellation: a fallback request ends the FakeTCP round it replaces.
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.hold_fake_connect = true;
        let server = test_server(host);
        let response = server
            .exchange_mapped_addr(from_peer(2), faketcp_request())
            .await
            .unwrap();
        settle().await;
        assert_eq!(server.responder_rounds.running(), 1);
        server
            .exchange_mapped_addr(
                from_peer(2),
                TcpHolePunchRequest {
                    previous_round_token: response.round_token,
                    ..tcp_request()
                },
            )
            .await
            .unwrap();
        // Only the fallback round holds a place now.
        assert_eq!(server.responder_rounds.running(), 1);
        assert!(server.active_rounds.is_empty());
        drain_rounds(&server).await;
        assert_eq!(server.responder_rounds.running(), 0);

        // Server stop aborts the round.
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.hold_fake_connect = true;
        let server = test_server(host);
        server
            .exchange_mapped_addr(from_peer(2), faketcp_request())
            .await
            .unwrap();
        settle().await;
        assert_eq!(server.responder_rounds.running(), 1);
        server.stop().await;
        assert_eq!(server.responder_rounds.running(), 0);
        assert!(server.active_rounds.is_empty());
    }

    /// Integrator review G6: a fallback request's `previous_round_token`
    /// cancels only a round that the same caller id started. Caller B (3)
    /// naming caller A's (2) token is ignored and counted, and A's FakeTCP
    /// round runs on; B's request goes on as its own TCP round. A itself can
    /// still cancel the round with the token.
    #[tokio::test(start_paused = true)]
    async fn caller_b_cannot_cancel_caller_a_round_with_its_token() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.hold_fake_connect = true;
        let server = test_server(host);
        let response = server
            .exchange_mapped_addr(from_peer(2), faketcp_request())
            .await
            .unwrap();
        settle().await;
        let fallback = TcpHolePunchRequest {
            faketcp_version: None,
            previous_round_token: response.round_token,
            ..faketcp_request()
        };

        server
            .exchange_mapped_addr(from_peer(3), fallback.clone())
            .await
            .unwrap();
        assert_eq!(server.ignored_round_cancels.load(Ordering::Relaxed), 1);
        assert_eq!(server.active_rounds.len(), 1);
        assert!(
            server
                .active_rounds
                .iter()
                .all(|round| round.caller == 2 && !round.cancel.is_cancelled())
        );
        assert_eq!(server.responder_rounds.running(), 2);

        server
            .exchange_mapped_addr(from_peer(2), fallback)
            .await
            .unwrap();
        assert!(server.active_rounds.is_empty());
        assert_eq!(server.ignored_round_cancels.load(Ordering::Relaxed), 1);
        drain_rounds(&server).await;
        assert_eq!(server.responder_rounds.running(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn responder_ends_the_connect_loop_when_the_tuple_is_in_use() {
        let events = Events::default();
        let mut host = TestHost::new(true, events.clone());
        host.addr_in_use = true;
        let server = test_server(host);
        let start = tokio::time::Instant::now();
        server
            .exchange_mapped_addr(from_peer(2), faketcp_request())
            .await
            .unwrap();
        drain_rounds(&server).await;
        assert_eq!(dials(&events), 1);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn blacklist_tracks_and_cleans_entries() {
        let blacklist = TcpHolePunchBlacklist::new();
        assert!(!blacklist.contains(7));
        blacklist.insert(7);
        assert!(blacklist.contains(7));
        blacklist.cleanup();
        assert!(blacklist.contains(7));
    }

    #[test]
    fn fallback_listener_normalizes_context_to_ipv4() {
        let bind_addr = "0.0.0.0:23333".parse().unwrap();
        let context = SocketContext::default()
            .with_socket_mark(Some(0))
            .with_netns(Some(crate::socket::NetNamespace::new("test-netns")));

        let options = fallback_listener_options(context, bind_addr, PunchMode::Tcp);

        assert_eq!(
            options.purpose,
            crate::socket::tcp::TcpListenPurpose::HolePunch
        );
        assert_eq!(options.bind.local_addr, Some(bind_addr));
        assert_eq!(options.bind.context.ip_version, IpVersion::V4);
        assert_eq!(options.bind.context.socket_mark, Some(0));
        assert_eq!(
            options
                .bind
                .context
                .netns
                .as_ref()
                .map(|netns| netns.token()),
            Some("test-netns")
        );
        assert!(options.bind.only_v6);
        assert_eq!(options.bind.reuse_addr, Some(true));
        assert!(options.bind.reuse_port);
    }

    /// H1: entitled callers with this node's overlay set to a public range,
    /// so only the overlay check can refuse an address in it.
    struct OverlayCallers;

    const H1_OVERLAY: &str = "1.2.3.4/24";

    #[async_trait]
    impl TcpHolePunchPeerSource for OverlayCallers {
        fn local_peer_id(&self) -> PeerId {
            1
        }
        fn p2p_policy_flags(&self) -> P2pPolicyFlags {
            P2pPolicyFlags::default()
        }
        fn tcp_hole_punching_disabled(&self) -> bool {
            false
        }
        fn overlay_ipv4(&self) -> Option<cidr::Ipv4Inet> {
            Some(H1_OVERLAY.parse().unwrap())
        }
        fn p2p_demand_notify(&self) -> Arc<ExternalTaskSignal> {
            Arc::new(ExternalTaskSignal::new())
        }
        async fn candidates(&self) -> Vec<TcpPunchCandidate> {
            Vec::new()
        }
        async fn direct_tcp_entitled(&self, _: PeerId) -> bool {
            true
        }
        // Callers advertise FakeTCP in their route info, so the H1 refusals
        // are exercised on FakeTCP rounds as well as plain TCP ones.
        async fn peer_supports_faketcp_punch(&self, _: PeerId) -> bool {
            true
        }
        fn rpc_stub(
            &self,
            _: PeerId,
        ) -> Box<dyn TcpHolePunchRpc<Controller = BaseController> + Send + Sync + 'static> {
            panic!("the responder tests do not call out")
        }
    }

    static OVERLAY_CALLERS: std::sync::LazyLock<Arc<OverlayCallers>> =
        std::sync::LazyLock::new(|| Arc::new(OverlayCallers));

    /// `test_server` with `OverlayCallers` as the peer source.
    fn h1_server(host: TestHost) -> Arc<TcpHolePunchServer<TestHost>> {
        let events = host.events.clone();
        let peer_source: Weak<OverlayCallers> = Arc::downgrade(&*OVERLAY_CALLERS);
        let server = TcpHolePunchServer::new(
            Arc::new(host),
            Arc::new(TestStun(events.clone())),
            SocketContext::default(),
            Arc::new(TestTransportSink {
                events,
                fail_fake_upgrade: false,
            }),
            true,
            peer_source,
        );
        server.set_faketcp_sweep(true);
        server.stopping.store(false, Ordering::Release);
        server
    }

    /// H1: a responder refuses a mapped address before it opens a socket,
    /// holds a mapping or dials.
    #[tokio::test]
    async fn h1_responder_refuses_a_mapped_addr_before_any_socket_or_dial() {
        let _release = super::super::mapped_addr::release_rules::on();
        for (text, faketcp) in [
            ("10.0.0.5:31000", true),
            ("172.16.0.5:31000", false),
            ("192.168.1.5:31000", true),
            ("100.64.0.5:31000", true),
            ("198.51.100.2:31000", true),
            ("198.18.0.1:31000", false),
            ("127.0.0.1:31000", true),
            ("169.254.1.1:31000", true),
            ("0.1.2.3:31000", true),
            ("255.255.255.255:31000", true),
            ("240.0.0.1:31000", true),
            ("224.0.0.1:31000", false),
            ("1.1.1.1:0", true),
            // This node's overlay (`H1_OVERLAY`), a public range here.
            ("1.2.3.9:31000", true),
            ("1.2.3.9:31000", false),
            // IPv6 targets are refused in FakeTCP and ordinary TCP rounds.
            ("[2001:4860::1]:31000", true),
            ("[2001:4860::1]:31000", false),
            ("[::1]:31000", false),
            ("[fe80::1]:31000", false),
            ("[fd00::1]:31000", false),
            ("[::ffff:127.0.0.1]:31000", false),
            ("[::ffff:10.0.0.5]:31000", false),
        ] {
            let events = Events::default();
            let server = h1_server(TestHost::new(true, events.clone()));
            let mut request = faketcp_request();
            request.connector_mapped_addr = Some(text.parse::<SocketAddr>().unwrap().into());
            request.faketcp_version = faketcp.then_some(1);
            request.sweep = faketcp.then_some(true);
            assert!(
                server
                    .exchange_mapped_addr(from_peer(2), request)
                    .await
                    .is_err(),
                "{text}"
            );
            drain_rounds(&server).await;
            let events = events.lock().unwrap();
            assert!(events.is_empty(), "{text}: {events:?}");
        }

        // A global unicast address outside the overlay runs the round.
        let events = Events::default();
        let server = h1_server(TestHost::new(true, events.clone()));
        let mut request = faketcp_request();
        request.connector_mapped_addr = Some("1.2.4.9:31000".parse::<SocketAddr>().unwrap().into());
        let response = server
            .exchange_mapped_addr(from_peer(2), request)
            .await
            .unwrap();
        assert_eq!(response.faketcp_version, Some(1));
        drain_rounds(&server).await;
        let events = events.lock().unwrap();
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Event::Connected(url)
                if url.as_str() == "faketcp://1.2.4.9:31000")),
            "{events:?}"
        );
    }

    /// H1: an initiator refuses the responder's mapped address before it dials,
    /// sprays or listens for it.
    #[tokio::test]
    async fn h1_initiator_refuses_a_mapped_addr_before_any_dial_or_spray() {
        // Release rules refuse the stub responder's 198.51.100.2.
        let _release = super::super::mapped_addr::release_rules::on();
        for peer_nat_type in [NatType::Symmetric, NatType::PortRestricted] {
            let events = Events::default();
            let mut data =
                test_connector(TestHost::new(true, events.clone()), true, Some(1), false);
            data.peer_source = Arc::new(TestPeers {
                enabled: true,
                punch: SPRAY_ON,
                events: events.clone(),
                supported_version: Some(1),
                responder: None,
                peer_nat_type,
            });
            let error = data.do_punch_as_initiator(2).await.unwrap_err();
            assert!(error.to_string().contains("refused"), "{error}");

            let events = events.lock().unwrap();
            assert!(
                events
                    .iter()
                    .any(|event| matches!(event, Event::Exchange(_)))
            );
            assert!(
                !events.iter().any(|event| matches!(
                    event,
                    Event::Connect(_)
                        | Event::Spray(..)
                        | Event::Connected(_)
                        | Event::Accepted(..)
                )),
                "{events:?}"
            );
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, Event::Bind(options)
                    if options.purpose == TcpListenPurpose::FakeTcpHolePunch)),
                "{events:?}"
            );
        }
    }
}
