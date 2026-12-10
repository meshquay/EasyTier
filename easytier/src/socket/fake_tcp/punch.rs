//! Kernel handshake capture for fixed-port FakeTCP. The kernel stream is only
//! a decoy: after handoff all application I/O uses `stack::Socket` and the raw
//! driver. Missing handshake evidence is an error, never a TCP stream fallback.
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::{
        Arc, LazyLock, Mutex, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::{Bytes, BytesMut};
use easytier_core::socket::{
    IpVersion,
    tcp::{TcpBindOptions, TcpConnectOptions},
};
use network_interface::NetworkInterfaceConfig;
use tokio::{net::TcpStream, sync::watch};
use tokio_util::task::AbortOnDropHandle;

use super::{FakeTcpSocket, faketcp_transport_label, packet::*, stack};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(3);
const PENDING_LIFETIME: Duration = Duration::from_secs(10);
const MAX_PENDING: usize = 128;
/// Data frames one unclaimed passive flow may buffer. Anyone who can spoof a
/// SYN opens a pending flow; a real peer's flow is claimed by accept within
/// milliseconds of its handshake and buffers without this cap from then on.
const MAX_PENDING_FLOW_FRAMES: usize = 16;
/// Bytes all unclaimed passive flows of the process may buffer together.
const MAX_PENDING_BYTES: usize = 4 << 20;
/// After the handshake an inbound RST or FIN closes the flow only when its
/// sequence number lies within this distance of the peer's next sequence
/// number, or where the peer's kernel decoy sends its FIN or RST (RFC 5961:
/// an off-path spoofer has to guess it). Only data that starts inside this
/// distance ahead moves the peer's next sequence number on.
const CLOSE_WINDOW: u32 = 256 * 1024;

/// Accounts for the frames that unclaimed passive flows buffer, across every
/// capture of the process. Frames over a cap are dropped and counted.
struct PendingBudget {
    limit: usize,
    bytes: AtomicUsize,
    dropped: AtomicU64,
    reported_dropped: AtomicU64,
    #[cfg(test)]
    peak: AtomicUsize,
}

impl PendingBudget {
    fn new(limit: usize) -> Self {
        Self {
            limit,
            bytes: AtomicUsize::new(0),
            dropped: AtomicU64::new(0),
            reported_dropped: AtomicU64::new(0),
            #[cfg(test)]
            peak: AtomicUsize::new(0),
        }
    }

    fn global() -> Arc<Self> {
        static GLOBAL: LazyLock<Arc<PendingBudget>> =
            LazyLock::new(|| Arc::new(PendingBudget::new(MAX_PENDING_BYTES)));
        GLOBAL.clone()
    }

    fn try_reserve(&self, length: usize) -> bool {
        let reserved = self
            .bytes
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |bytes| {
                bytes
                    .checked_add(length)
                    .filter(|total| *total <= self.limit)
            });
        #[cfg(test)]
        if let Ok(previous) = reserved {
            self.peak.fetch_max(previous + length, Ordering::AcqRel);
        }
        reserved.is_ok()
    }

    fn release(&self, length: usize) {
        self.bytes.fetch_sub(length, Ordering::AcqRel);
    }

    /// Warns when frames were dropped since the last report.
    fn report_drop_growth(&self) {
        let total = self.dropped.load(Ordering::Relaxed);
        let previous = self.reported_dropped.swap(total, Ordering::Relaxed);
        if total > previous {
            tracing::warn!(
                pending_cap_drops = total,
                new_pending_cap_drops = total - previous,
                "FakeTCP unclaimed flows dropped frames over the pending buffer caps"
            );
        }
    }
}

/// What one unclaimed passive flow holds of the [`PendingBudget`]. Claiming
/// the flow or dropping it returns the bytes.
struct PendingCharge {
    budget: Arc<PendingBudget>,
    frames: usize,
    bytes: usize,
}

impl PendingCharge {
    fn new(budget: Arc<PendingBudget>) -> Self {
        Self {
            budget,
            frames: 0,
            bytes: 0,
        }
    }

    fn try_add(&mut self, length: usize) -> bool {
        if self.frames >= MAX_PENDING_FLOW_FRAMES || !self.budget.try_reserve(length) {
            self.budget.dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.frames += 1;
        self.bytes += length;
        true
    }

    fn remove(&mut self, length: usize) {
        self.frames -= 1;
        self.bytes -= length;
        self.budget.release(length);
    }
}

impl Drop for PendingCharge {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// Linux BPF and Windows WinDivert only: the macOS punch driver is not part
/// of Giga's import (see `netfilter::create_punch_tun`).
pub(crate) fn supported() -> bool {
    cfg!(any(
        target_os = "linux",
        all(windows, any(target_arch = "x86_64", target_arch = "x86"))
    ))
}

fn unsupported(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

pub(super) fn validate_bind(bind: &TcpBindOptions) -> io::Result<SocketAddr> {
    if !supported() {
        return Err(unsupported(
            "FakeTCP hole punching requires the Linux BPF or Windows WinDivert raw driver",
        ));
    }
    let local = bind.local_addr.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "FakeTCP punch requires a fixed local port",
        )
    })?;
    if local.port() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FakeTCP punch requires a nonzero local port",
        ));
    }
    // Raw interface injection bypasses SO_MARK and VPN socket protection. Do
    // not claim those policies were applied just because the decoy has them.
    if bind.context.socket_mark.is_some() {
        return Err(unsupported(
            "FakeTCP raw injection cannot honor a socket mark",
        ));
    }
    if bind.need_protect && crate::socket_protector::native_socket_protection_available() {
        return Err(unsupported(
            "FakeTCP raw injection cannot honor VPN socket protection",
        ));
    }
    // NetNS::run currently panics for invalid tokens and restores /proc/self
    // rather than the current thread namespace. Reject until that host seam
    // can guarantee that decoy and capture are created in the same namespace.
    if bind.context.netns.is_some() {
        return Err(unsupported(
            "FakeTCP punch namespace selection is not supported",
        ));
    }
    if matches!(local, SocketAddr::V6(addr) if addr.scope_id() != 0 || addr.ip().is_unicast_link_local())
    {
        return Err(unsupported(
            "FakeTCP punch does not support scoped IPv6 addresses",
        ));
    }
    if (bind.context.ip_version == IpVersion::V4 && local.is_ipv6())
        || (bind.context.ip_version == IpVersion::V6 && local.is_ipv4())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FakeTCP bind address family mismatch",
        ));
    }
    Ok(local)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InitialSequence {
    seq: u32,
    ack: u32,
    remote_mac: MacAddr,
}

#[derive(Clone, Copy, Debug, Default)]
struct Handshake {
    local_syn: Option<u32>,
    peer_syn: Option<u32>,
    // (peer next sequence, acknowledgement, source MAC). Retain evidence
    // across scheduling differences between inbound/outbound capture delivery.
    peer_ack: Option<(u32, u32, MacAddr)>,
    initial: Option<InitialSequence>,
    failed: bool,
}

impl Handshake {
    fn observe(&mut self, packet: &Bytes, outbound: bool) {
        let Some((remote_mac, _, _, tcp)) = parse_ip_packet(packet) else {
            return;
        };
        if tcp.rst() || tcp.fin() {
            self.failed = true;
            return;
        }
        // The raw writer is exposed only after this snapshot is complete.
        // Self-injected data/ACKs cannot supply missing handshake evidence.
        if self.failed || self.initial.is_some() {
            return;
        }
        let seq = tcp.seq_number().0 as u32;
        if tcp.syn() {
            if !tcp.payload().is_empty() {
                self.failed = true; // TCP Fast Open is not implemented.
                return;
            }
            let previous = if outbound {
                &mut self.local_syn
            } else {
                &mut self.peer_syn
            };
            if previous.is_some_and(|previous| previous != seq) {
                self.failed = true;
                return;
            }
            *previous = Some(seq);
        }
        if !outbound && tcp.ack() && self.peer_syn.is_some() {
            self.peer_ack = Some((
                seq.wrapping_add(u32::from(tcp.syn())),
                tcp.ack_number().0 as u32,
                remote_mac,
            ));
        }
        if let (Some(local), Some(peer), Some((seq, ack, remote_mac))) =
            (self.local_syn, self.peer_syn, self.peer_ack)
            && seq == peer.wrapping_add(1)
            && ack == local.wrapping_add(1)
        {
            self.initial = Some(InitialSequence {
                seq: ack,
                ack: seq,
                remote_mac,
            });
        }
    }
}

struct Flow {
    handshake: watch::Sender<Handshake>,
    socket: Mutex<Option<stack::Socket>>,
    sender: Mutex<Option<flume::Sender<Bytes>>>,
    /// Data packets discarded because the per-flow receive queue was full.
    queue_full_drops: AtomicU64,
    reported_queue_full_drops: AtomicU64,
    /// Set while the flow is an unclaimed passive flow.
    pending: Mutex<Option<PendingCharge>>,
    /// Data packets discarded over the pending buffer caps.
    pending_cap_drops: AtomicU64,
    /// The peer's next sequence number, as far as in-window data shows. Set
    /// from the handshake on the first segment after it.
    receive_next: Mutex<Option<u32>>,
    /// Inbound RST or FIN segments ignored as outside [`CLOSE_WINDOW`].
    ignored_closes: AtomicU64,
    local: SocketAddr,
    remote: SocketAddr,
    created: Instant,
}

impl Flow {
    fn new(
        tun: Arc<dyn stack::Tun>,
        local: SocketAddr,
        remote: SocketAddr,
        mac: Option<MacAddr>,
    ) -> Arc<Self> {
        Self::with_charge(tun, local, remote, mac, None)
    }

    /// A passive flow that waits for accept to claim it.
    fn unclaimed(
        tun: Arc<dyn stack::Tun>,
        local: SocketAddr,
        remote: SocketAddr,
        mac: Option<MacAddr>,
        budget: Arc<PendingBudget>,
    ) -> Arc<Self> {
        Self::with_charge(tun, local, remote, mac, Some(PendingCharge::new(budget)))
    }

    fn with_charge(
        tun: Arc<dyn stack::Tun>,
        local: SocketAddr,
        remote: SocketAddr,
        mac: Option<MacAddr>,
        charge: Option<PendingCharge>,
    ) -> Arc<Self> {
        let (socket, sender) = stack::Socket::capturing(tun, local, remote, mac);
        Arc::new(Self {
            handshake: watch::channel(Handshake::default()).0,
            socket: Mutex::new(Some(socket)),
            sender: Mutex::new(Some(sender)),
            queue_full_drops: AtomicU64::new(0),
            reported_queue_full_drops: AtomicU64::new(0),
            pending: Mutex::new(charge),
            pending_cap_drops: AtomicU64::new(0),
            receive_next: Mutex::new(None),
            ignored_closes: AtomicU64::new(0),
            local,
            remote,
            created: Instant::now(),
        })
    }

    /// Accept owns the flow from now on: its frames stop counting against
    /// the pending caps.
    fn release_pending(&self) {
        self.pending.lock().unwrap().take();
    }

    /// Warns when the receive queue discarded packets since the last report.
    fn report_queue_full_growth(&self) {
        let total = self.queue_full_drops.load(Ordering::Relaxed);
        let previous = self
            .reported_queue_full_drops
            .swap(total, Ordering::Relaxed);
        if total > previous {
            tracing::warn!(
                local_addr = %self.local,
                remote_addr = %self.remote,
                flow_queue_full_drops = total,
                new_flow_queue_full = total - previous,
                "FakeTCP flow receive queue full"
            );
        }
    }

    fn fail(&self) {
        self.handshake.send_modify(|state| state.failed = true);
        self.sender.lock().unwrap().take();
    }

    /// Moves the peer's next sequence number on with in-window data and says
    /// whether an inbound segment goes on. Before the handshake completes
    /// every segment does, and any RST or FIN fails it.
    fn accept_inbound(&self, packet: &Bytes) -> bool {
        let Some(initial) = self.handshake.borrow().initial else {
            return true;
        };
        let Some((_, _, _, tcp)) = parse_ip_packet(packet) else {
            return true;
        };
        let seq = tcp.seq_number().0 as u32;
        let mut next = self.receive_next.lock().unwrap();
        let next = next.get_or_insert(initial.ack);
        if tcp.rst() || tcp.fin() {
            // The kernel decoy never sends data: its FIN carries the
            // sequence number right after its SYN, a RST after that FIN one
            // more.
            let decoy = seq.wrapping_sub(initial.ack) < 2;
            let near = (seq.wrapping_sub(*next) as i32).unsigned_abs() < CLOSE_WINDOW;
            if !decoy && !near {
                self.ignored_closes.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            return true;
        }
        let length = tcp.payload().len() as u32;
        if !tcp.syn() && length != 0 && seq.wrapping_sub(*next) < CLOSE_WINDOW {
            *next = seq.wrapping_add(length);
        }
        true
    }

    fn receive(&self, packet: Bytes, outbound: bool) {
        if !outbound && !self.accept_inbound(&packet) {
            return;
        }
        self.handshake
            .send_modify(|state| state.observe(&packet, outbound));
        if self.handshake.borrow().failed {
            self.sender.lock().unwrap().take();
            return;
        }
        // Queue only data and terminal packets. This retains the first business
        // datagram even when it arrives with the final handshake ACK.
        let Some((_, _, _, tcp)) = parse_ip_packet(&packet) else {
            return;
        };
        if outbound || tcp.syn() || tcp.payload().is_empty() {
            return;
        }
        let sender = self.sender.lock().unwrap();
        let Some(sender) = sender.as_ref() else {
            return;
        };
        let length = packet.len();
        let mut pending = self.pending.lock().unwrap();
        if let Some(charge) = pending.as_mut()
            && !charge.try_add(length)
        {
            self.pending_cap_drops.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if let Err(error) = sender.try_send(packet) {
            if matches!(error, flume::TrySendError::Full(_)) {
                self.queue_full_drops.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(charge) = pending.as_mut() {
                charge.remove(length);
            }
        }
    }

    async fn established(&self) -> io::Result<stack::Socket> {
        let mut receiver = self.handshake.subscribe();
        tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            loop {
                let state = *receiver.borrow_and_update();
                if state.failed {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "FakeTCP handshake capture failed or peer closed",
                    ));
                }
                if let Some(initial) = state.initial {
                    let socket = self.socket.lock().unwrap().take().ok_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "FakeTCP flow already accepted",
                        )
                    })?;
                    socket.finish_capture(initial.seq, initial.ack, initial.remote_mac);
                    return Ok(socket);
                }
                receiver.changed().await.map_err(|_| {
                    io::Error::new(io::ErrorKind::BrokenPipe, "FakeTCP capture stopped")
                })?;
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "FakeTCP handshake was not captured",
            )
        })?
    }
}

impl Drop for Flow {
    fn drop(&mut self) {
        tracing::info!(
            local_addr = %self.local,
            remote_addr = %self.remote,
            flow_queue_full_drops = self.queue_full_drops.load(Ordering::Relaxed),
            flow_pending_cap_drops = self.pending_cap_drops.load(Ordering::Relaxed),
            flow_ignored_closes = self.ignored_closes.load(Ordering::Relaxed),
            "FakeTCP flow receive stats"
        );
    }
}

#[derive(Default)]
struct CaptureState {
    flows: HashMap<SocketAddr, Weak<Flow>>,
    pending: HashMap<SocketAddr, Arc<Flow>>,
    closed: bool,
}

struct Capture {
    local: SocketAddr,
    tun: Arc<dyn stack::Tun>,
    state: Arc<Mutex<CaptureState>>,
    _reader: AbortOnDropHandle<()>,
}

impl std::fmt::Debug for Capture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeTcpPunchCapture")
            .field("local", &self.local)
            .finish()
    }
}

impl Capture {
    fn new(
        tun: Arc<dyn stack::Tun>,
        local: SocketAddr,
        mac: Option<MacAddr>,
        remote: Option<SocketAddr>,
    ) -> (Arc<Self>, Option<Arc<Flow>>) {
        Self::with_budget(tun, local, mac, remote, PendingBudget::global())
    }

    fn with_budget(
        tun: Arc<dyn stack::Tun>,
        local: SocketAddr,
        mac: Option<MacAddr>,
        remote: Option<SocketAddr>,
        budget: Arc<PendingBudget>,
    ) -> (Arc<Self>, Option<Arc<Flow>>) {
        let active = remote.map(|remote| Flow::new(tun.clone(), local, remote, mac));
        let state = Arc::new(Mutex::new(CaptureState::default()));
        if let (Some(remote), Some(flow)) = (remote, active.as_ref()) {
            state
                .lock()
                .unwrap()
                .flows
                .insert(remote, Arc::downgrade(flow));
        }
        let reader_state = state.clone();
        let reader_tun = tun.clone();
        let reader = tokio::spawn(async move {
            let mut last_stats = Instant::now();
            loop {
                let mut buf = BytesMut::new();
                if reader_tun.recv(&mut buf).await.is_err() {
                    let mut state = reader_state.lock().unwrap();
                    state.closed = true;
                    for flow in state.flows.values().filter_map(Weak::upgrade) {
                        flow.fail();
                    }
                    state.pending.clear();
                    break;
                }
                if last_stats.elapsed() >= Duration::from_secs(1) {
                    for flow in reader_state
                        .lock()
                        .unwrap()
                        .flows
                        .values()
                        .filter_map(Weak::upgrade)
                    {
                        flow.report_queue_full_growth();
                    }
                    budget.report_drop_growth();
                    last_stats = Instant::now();
                }
                let packet = buf.freeze();
                let Some((_, _, ip, tcp)) = parse_ip_packet(&packet) else {
                    continue;
                };
                let outbound = ip.get_source() == local.ip() && tcp.src_port() == local.port();
                if !outbound
                    && (ip.get_destination() != local.ip() || tcp.dst_port() != local.port())
                {
                    continue;
                }
                let peer = if outbound {
                    SocketAddr::new(ip.get_destination(), tcp.dst_port())
                } else {
                    SocketAddr::new(ip.get_source(), tcp.src_port())
                };
                if remote.is_some_and(|remote| remote != peer) {
                    continue;
                }
                let flow = {
                    let mut state = reader_state.lock().unwrap();
                    state
                        .pending
                        .retain(|_, flow| flow.created.elapsed() < PENDING_LIFETIME);
                    state.flows.retain(|_, flow| flow.strong_count() != 0);
                    // Retry may reuse the same peer port with a fresh ISN.
                    // Replace only an unclaimed failed/incomplete epoch;
                    // never reset a flow already handed to an accepted socket.
                    if remote.is_none() && !outbound && tcp.syn() && !tcp.ack() {
                        let replace = state.pending.get(&peer).is_some_and(|flow| {
                            let previous = flow.handshake.borrow();
                            previous.failed
                                || (previous.initial.is_none()
                                    && previous
                                        .peer_syn
                                        .is_some_and(|seq| seq != tcp.seq_number().0 as u32))
                        });
                        if replace {
                            state.pending.remove(&peer);
                            state.flows.remove(&peer);
                        }
                    }
                    if let Some(flow) = state.flows.get(&peer).and_then(Weak::upgrade) {
                        Some(flow)
                    } else if remote.is_none()
                        && !outbound
                        && tcp.syn()
                        && !tcp.ack()
                        && state.pending.len() < MAX_PENDING
                    {
                        let flow =
                            Flow::unclaimed(reader_tun.clone(), local, peer, mac, budget.clone());
                        state.flows.insert(peer, Arc::downgrade(&flow));
                        state.pending.insert(peer, flow.clone());
                        Some(flow)
                    } else {
                        None
                    }
                };
                if let Some(flow) = flow {
                    flow.receive(packet, outbound);
                }
            }
        });
        (
            Arc::new(Self {
                local,
                tun,
                state,
                _reader: AbortOnDropHandle::new(reader),
            }),
            active,
        )
    }

    fn claim(&self, remote: SocketAddr) -> io::Result<Arc<Flow>> {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "FakeTCP capture closed",
            ));
        }
        let flow = state.pending.remove(&remote).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "FakeTCP accept has no captured SYN",
            )
        })?;
        flow.release_pending();
        Ok(flow)
    }
}

// Creating this list and opening every raw driver happens before listen().
// A wildcard listener must capture each concrete local IP; filtering 0.0.0.0
// would silently miss every SYN. Newly added addresses require a fresh attempt.
async fn local_interfaces(
    bind: &TcpBindOptions,
    local: SocketAddr,
) -> io::Result<Vec<(String, SocketAddr, Option<MacAddr>)>> {
    // GetAdaptersAddresses blocks for milliseconds; keep it off the workers.
    let interfaces = tokio::task::spawn_blocking(network_interface::NetworkInterface::show)
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?;
    let mut result = Vec::new();
    for interface in interfaces {
        if bind
            .bind_device
            .as_ref()
            .is_some_and(|name| !name.is_empty() && *name != interface.name)
        {
            continue;
        }
        for address in &interface.addr {
            let ip = address.ip();
            if ip.is_ipv4() != local.is_ipv4() || (!local.ip().is_unspecified() && ip != local.ip())
            {
                continue;
            }
            if matches!(ip, std::net::IpAddr::V6(ip) if ip.is_unicast_link_local()) {
                continue;
            }
            result.push((
                interface.name.clone(),
                SocketAddr::new(ip, local.port()),
                interface
                    .mac_addr
                    .as_deref()
                    .and_then(super::parse_mac_addr),
            ));
        }
    }
    if result.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "FakeTCP local address/interface does not exist",
        ));
    }
    Ok(result)
}

async fn open_capture(
    interface: String,
    local: SocketAddr,
    mac: Option<MacAddr>,
    remote: Option<SocketAddr>,
) -> io::Result<(Arc<Capture>, Option<Arc<Flow>>)> {
    let tun = tokio::task::spawn_blocking(move || {
        super::netfilter::create_punch_tun(&interface, remote, local)
    })
    .await
    .map_err(io::Error::other)??;
    Ok(Capture::new(tun, local, mac, remote))
}

fn wrap_socket(
    socket: stack::Socket,
    stream: TcpStream,
    capture: Arc<Capture>,
    flow: Arc<Flow>,
) -> FakeTcpSocket {
    let label = faketcp_transport_label(capture.tun.driver_type());
    tracing::info!(local_addr = %socket.local_addr(), remote_addr = %socket.remote_addr(), transport = %label, "FakeTCP punch raw socket established");
    // Installed only after the kernel decoy connection completed.
    let kernel_drop =
        super::netfilter::suppress_kernel_inbound(socket.local_addr(), socket.remote_addr());
    let mut wrapped = FakeTcpSocket::new(socket, label, ());
    let raw = Arc::downgrade(&wrapped.socket);
    let reader = AbortOnDropHandle::new(tokio::spawn(async move {
        use tokio::io::AsyncReadExt;
        let mut stream = stream;
        let mut discard = [0; 4096];
        // No kernel writes: all business data uses the raw socket.
        while let Ok(length) = stream.read(&mut discard).await {
            if length == 0 {
                break;
            }
        }
        if let Some(raw) = raw.upgrade() {
            raw.close();
        }
    }));
    wrapped._lifetime_guard = Box::new((reader, capture, flow, kernel_drop));
    wrapped
}

pub(crate) async fn connect(options: TcpConnectOptions) -> anyhow::Result<FakeTcpSocket> {
    let local = validate_bind(&options.bind)?;
    let remote = options.remote_addr;
    if local.is_ipv4() != remote.is_ipv4() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "FakeTCP local/remote address family mismatch",
        )
        .into());
    }
    if matches!(remote, SocketAddr::V6(addr) if addr.scope_id() != 0 || addr.ip().is_unicast_link_local())
    {
        return Err(unsupported("FakeTCP punch does not support scoped IPv6 peers").into());
    }
    let interfaces = local_interfaces(&options.bind, local).await?;
    let route_ip = super::get_local_ip_for_destination(remote.ip());
    let (_, local, _) = interfaces
        .iter()
        .find(|(_, addr, _)| Some(addr.ip()) == route_ip)
        .or_else(|| {
            (!local.ip().is_unspecified()
                || options
                    .bind
                    .bind_device
                    .as_ref()
                    .is_some_and(|name| !name.is_empty()))
            .then(|| &interfaces[0])
        })
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "FakeTCP route has no matching local interface",
            )
        })?;
    let local = *local;
    let (interface, _, mac) = interfaces
        .into_iter()
        .find(|(_, address, _)| *address == local)
        .unwrap();
    let mut bind = options.bind;
    bind.local_addr = Some(local);
    let decoy = crate::socket::tcp::create_tcp_socket(remote, &bind).await?;
    if decoy.local_addr()? != local {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            "FakeTCP decoy changed the requested source port/address",
        )
        .into());
    }
    let (capture, flow) = open_capture(interface, local, mac, Some(remote)).await?;
    let flow = flow.unwrap();
    // Capture and the active tuple exist before the first kernel SYN.
    let stream = decoy.connect(remote).await?;
    let socket = flow.established().await?;
    Ok(wrap_socket(socket, stream, capture, flow))
}

#[derive(Debug)]
pub(crate) struct PunchListener {
    listener: tokio::net::TcpListener,
    captures: Vec<Arc<Capture>>,
    need_protect: bool,
}

impl PunchListener {
    pub(crate) async fn bind(bind: TcpBindOptions) -> anyhow::Result<Self> {
        let local = validate_bind(&bind)?;
        // A dual-stack wildcard would accept IPv4 children without an IPv4
        // capture. Require one explicit family per punch listener.
        if local.is_ipv6() && !bind.only_v6 {
            return Err(unsupported("FakeTCP IPv6 punch listeners require only_v6").into());
        }
        let decoy = crate::socket::tcp::create_tcp_socket(local, &bind).await?;
        let mut captures = Vec::new();
        for (interface, address, mac) in local_interfaces(&bind, local).await? {
            captures.push(open_capture(interface, address, mac, None).await?.0);
        }
        let listener = decoy.listen(128)?;
        Ok(Self {
            listener,
            captures,
            need_protect: bind.need_protect,
        })
    }

    pub(crate) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    pub(crate) async fn accept(&self) -> io::Result<(FakeTcpSocket, SocketAddr)> {
        let (stream, remote) = self.listener.accept().await?;
        crate::socket_protector::protect_native_socket(
            &socket2::SockRef::from(&stream),
            self.need_protect,
        )
        .await?;
        let local = stream.local_addr()?;
        let capture = self
            .captures
            .iter()
            .find(|capture| capture.local == local)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "FakeTCP accepted address was not captured",
                )
            })?
            .clone();
        // Kernel accept can complete before our reader is scheduled. Wait for
        // the SYN record without discarding packets or guessing initial state.
        let flow = tokio::time::timeout(HANDSHAKE_TIMEOUT, async {
            loop {
                match capture.claim(remote) {
                    Ok(flow) => break Ok(flow),
                    Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                        tokio::time::sleep(Duration::from_millis(1)).await
                    }
                    Err(error) => break Err(error),
                }
            }
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "FakeTCP accept did not capture the peer SYN",
            )
        })??;
        let socket = flow.established().await?;
        Ok((wrap_socket(socket, stream, capture, flow), remote))
    }
}

#[cfg(all(test, unix))]
mod e2e;

#[cfg(test)]
mod tests {
    use futures::FutureExt;

    use super::super::fec;
    use super::*;

    fn packet(seq: u32, ack: u32, flags: u8, payload: Option<&[u8]>) -> Bytes {
        build_tcp_packet(
            MacAddr::default(),
            MacAddr::default(),
            "192.0.2.1:10000".parse().unwrap(),
            "192.0.2.2:20000".parse().unwrap(),
            seq,
            ack,
            flags,
            payload,
        )
    }

    #[test]
    fn handshake_active_and_simultaneous_open_preserve_initial_sequences() {
        for simultaneous in [false, true] {
            let mut state = Handshake::default();
            state.observe(&packet(1233, 0, TCP_FLAG_SYN, None), true);
            if simultaneous {
                state.observe(&packet(u32::MAX, 0, TCP_FLAG_SYN, None), false);
            }
            state.observe(
                &packet(u32::MAX, 1234, TCP_FLAG_SYN | TCP_FLAG_ACK, None),
                false,
            );
            assert_eq!(state.initial.unwrap().seq, 1234);
            assert_eq!(state.initial.unwrap().ack, 0);
            state.observe(&packet(999, 999, TCP_FLAG_SYN | TCP_FLAG_ACK, None), false);
            assert_eq!(state.initial.unwrap().seq, 1234);
            assert_eq!(state.initial.unwrap().ack, 0);
        }
        let mut state = Handshake::default();
        state.observe(&packet(86, 0, TCP_FLAG_SYN, None), true);
        state.observe(&packet(44, 0, TCP_FLAG_SYN, None), false);
        state.observe(&packet(45, 87, TCP_FLAG_ACK, None), false);
        assert_eq!(state.initial.unwrap().seq, 87);
        assert_eq!(state.initial.unwrap().ack, 45);
    }

    #[test]
    fn handshake_passive_requires_syn_and_matching_final_ack() {
        let mut state = Handshake::default();
        state.observe(&packet(11, 90, TCP_FLAG_ACK, None), false);
        assert!(state.initial.is_none());
        state.observe(&packet(10, 0, TCP_FLAG_SYN, None), false);
        state.observe(&packet(10, 0, TCP_FLAG_SYN, None), false);
        state.observe(&packet(89, 11, TCP_FLAG_SYN | TCP_FLAG_ACK, None), true);
        state.observe(&packet(12, 90, TCP_FLAG_ACK, None), false);
        assert!(state.initial.is_none());
        state.observe(&packet(11, 90, TCP_FLAG_ACK, Some(b"first")), false);
        assert_eq!(state.initial.unwrap().seq, 90);
        assert_eq!(state.initial.unwrap().ack, 11);
    }

    #[test]
    fn handshake_reset_and_conflicting_syn_fail_closed() {
        for flags in [TCP_FLAG_RST, TCP_FLAG_FIN] {
            let mut state = Handshake::default();
            state.observe(&packet(10, 0, flags, None), false);
            state.observe(&packet(10, 20, TCP_FLAG_SYN | TCP_FLAG_ACK, None), false);
            assert!(state.failed);
            assert!(state.initial.is_none());
        }
        let mut state = Handshake::default();
        state.observe(&packet(10, 0, TCP_FLAG_SYN, None), false);
        state.observe(&packet(11, 0, TCP_FLAG_SYN, None), false);
        assert!(state.failed);
    }

    #[test]
    fn stale_synack_cannot_initialize_a_new_kernel_isn() {
        let mut state = Handshake::default();
        state.observe(&packet(800, 0, TCP_FLAG_SYN, None), true);
        state.observe(&packet(20, 701, TCP_FLAG_SYN | TCP_FLAG_ACK, None), false);
        assert!(state.initial.is_none());
        state.observe(&packet(20, 801, TCP_FLAG_SYN | TCP_FLAG_ACK, None), false);
        assert_eq!(state.initial.unwrap().seq, 801);
        let mut missing_local_syn = Handshake::default();
        missing_local_syn.observe(&packet(20, 801, TCP_FLAG_SYN | TCP_FLAG_ACK, None), false);
        assert!(missing_local_syn.initial.is_none());
    }

    struct MockTun {
        receive: flume::Receiver<Bytes>,
        sent: Mutex<Vec<Bytes>>,
        /// Calls to recv: the reader handled every earlier packet once it
        /// asks for the next.
        recvs: AtomicUsize,
    }

    impl MockTun {
        fn new() -> (Arc<Self>, flume::Sender<Bytes>) {
            let (send, receive) = flume::unbounded();
            (
                Arc::new(Self {
                    receive,
                    sent: Mutex::new(Vec::new()),
                    recvs: AtomicUsize::new(0),
                }),
                send,
            )
        }

        /// Waits until the capture reader handled `packets` packets.
        async fn handled(&self, packets: usize) {
            tokio::time::timeout(Duration::from_secs(10), async {
                while self.recvs.load(Ordering::Acquire) <= packets {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
    }

    #[async_trait::async_trait]
    impl stack::Tun for MockTun {
        async fn recv(&self, output: &mut BytesMut) -> io::Result<usize> {
            self.recvs.fetch_add(1, Ordering::AcqRel);
            let packet = self
                .receive
                .recv_async()
                .await
                .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))?;
            output.extend_from_slice(&packet);
            Ok(packet.len())
        }
        fn try_send(&self, packet: &Bytes) -> io::Result<()> {
            self.sent.lock().unwrap().push(packet.clone());
            Ok(())
        }
        fn driver_type(&self) -> &'static str {
            "mock"
        }
    }

    fn outgoing(seq: u32, ack: u32, flags: u8) -> Bytes {
        build_tcp_packet(
            MacAddr::default(),
            MacAddr::default(),
            "192.0.2.2:20000".parse().unwrap(),
            "192.0.2.1:10000".parse().unwrap(),
            seq,
            ack,
            flags,
            None,
        )
    }

    fn envelope(payload: &[u8]) -> Vec<u8> {
        let mut framed = b"ETFP\x01\0\0\0".to_vec();
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(payload);
        framed
    }

    #[tokio::test]
    async fn passive_capture_preserves_final_ack_data_and_backlog() {
        let (tun, send) = MockTun::new();
        let local = "192.0.2.2:20000".parse().unwrap();
        let remote = "192.0.2.1:10000".parse().unwrap();
        let (capture, _) = Capture::new(tun, local, None, None);
        send.send(packet(10, 0, TCP_FLAG_SYN, None)).unwrap();
        send.send(outgoing(89, 11, TCP_FLAG_SYN | TCP_FLAG_ACK))
            .unwrap();
        send.send(packet(11, 90, TCP_FLAG_ACK, Some(&envelope(b"first"))))
            .unwrap();
        send.send(packet(28, 90, TCP_FLAG_ACK, Some(&envelope(b"second"))))
            .unwrap();
        let flow = tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if let Ok(flow) = capture.claim(remote) {
                    break flow;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let socket = flow.established().await.unwrap();
        assert_eq!(socket.local_addr().port(), 20000);
        let mut data = BytesMut::new();
        assert_eq!(socket.recv(&mut data).await, Some(5));
        assert_eq!(&data[..], b"first");
        data.clear();
        assert_eq!(socket.recv(&mut data).await, Some(6));
        assert_eq!(&data[..], b"second");
    }

    #[tokio::test]
    async fn passive_same_port_retry_replaces_only_unclaimed_failed_epoch() {
        let (tun, send) = MockTun::new();
        let remote = "192.0.2.1:10000".parse().unwrap();
        let (capture, _) = Capture::new(tun, "192.0.2.2:20000".parse().unwrap(), None, None);
        send.send(packet(10, 0, TCP_FLAG_SYN, None)).unwrap();
        send.send(packet(11, 0, TCP_FLAG_RST, None)).unwrap();
        send.send(packet(100, 0, TCP_FLAG_SYN, None)).unwrap();
        send.send(outgoing(199, 101, TCP_FLAG_SYN | TCP_FLAG_ACK))
            .unwrap();
        send.send(packet(101, 200, TCP_FLAG_ACK, Some(&envelope(b"retry"))))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let ready = capture
                    .state
                    .lock()
                    .unwrap()
                    .pending
                    .get(&remote)
                    .is_some_and(|flow| flow.handshake.borrow().initial.is_some());
                if ready {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let flow = capture.claim(remote).unwrap();
        let socket = flow.established().await.unwrap();
        let mut data = BytesMut::new();
        assert_eq!(socket.recv(&mut data).await, Some(5));
        assert_eq!(&data[..], b"retry");
        // A new SYN cannot replace or reinitialize a claimed connection.
        send.send(packet(999, 0, TCP_FLAG_SYN, None)).unwrap();
        tokio::task::yield_now().await;
        assert!(capture.claim(remote).is_err());
        socket.try_send(b"response").unwrap();
    }

    fn packet_from(peer: SocketAddr, seq: u32, flags: u8, payload: Option<&[u8]>) -> Bytes {
        build_tcp_packet(
            MacAddr::default(),
            MacAddr::default(),
            peer,
            "192.0.2.2:20000".parse().unwrap(),
            seq,
            0,
            flags,
            payload,
        )
    }

    #[tokio::test]
    async fn spoofed_syn_flood_stays_within_the_pending_buffer_caps() {
        let (tun, send) = MockTun::new();
        let limit = 64 * 1024;
        let budget = Arc::new(PendingBudget::new(limit));
        let (capture, _) = Capture::with_budget(
            tun.clone(),
            "192.0.2.2:20000".parse().unwrap(),
            None,
            None,
            budget.clone(),
        );
        let payload = vec![0x5a; 1200];
        let frame_len = packet_from("198.51.100.7:1".parse().unwrap(), 0, 0, Some(&payload)).len();
        let frames_per_flow = 4 * MAX_PENDING_FLOW_FRAMES;
        let peers = (0..MAX_PENDING + 8)
            .map(|index| SocketAddr::new("198.51.100.7".parse().unwrap(), 30_000 + index as u16))
            .collect::<Vec<_>>();
        let mut sent = 0;
        for &peer in &peers {
            send.send(packet_from(peer, 1000, TCP_FLAG_SYN, None))
                .unwrap();
            for frame in 0..frames_per_flow as u32 {
                let seq = 1001 + frame * payload.len() as u32;
                send.send(packet_from(peer, seq, TCP_FLAG_ACK, Some(&payload)))
                    .unwrap();
            }
            sent += 1 + frames_per_flow;
        }
        tun.handled(sent).await;

        let first = {
            let state = capture.state.lock().unwrap();
            // SYNs over MAX_PENDING open nothing, so their frames are ignored.
            assert_eq!(state.pending.len(), MAX_PENDING);
            let mut admitted = 0;
            let mut charged = 0;
            for flow in state.pending.values() {
                let charge = flow.pending.lock().unwrap();
                let charge = charge.as_ref().unwrap();
                let queued = flow.sender.lock().unwrap().as_ref().unwrap().len();
                assert!(charge.frames <= MAX_PENDING_FLOW_FRAMES);
                assert_eq!(queued, charge.frames);
                assert_eq!(charge.bytes, charge.frames * frame_len);
                admitted += charge.frames;
                charged += charge.bytes;
            }
            let bytes = budget.bytes.load(Ordering::Acquire);
            assert_eq!(bytes, charged);
            assert!(bytes <= limit);
            assert!(budget.peak.load(Ordering::Acquire) <= limit);
            // The byte cap, not the flow count, bounds what was buffered.
            assert_eq!(admitted, limit / frame_len);
            let dropped = budget.dropped.load(Ordering::Acquire);
            assert_eq!(dropped as usize, MAX_PENDING * frames_per_flow - admitted);
            let flow_drops: u64 = state
                .pending
                .values()
                .map(|flow| flow.pending_cap_drops.load(Ordering::Acquire))
                .sum();
            assert_eq!(flow_drops, dropped);
            // The first flow filled up to the per-flow cap and no further.
            let first = &state.pending[&peers[0]];
            assert_eq!(
                first.pending.lock().unwrap().as_ref().unwrap().frames,
                MAX_PENDING_FLOW_FRAMES
            );
            first.pending_cap_drops.load(Ordering::Acquire)
        };
        assert_eq!(first as usize, frames_per_flow - MAX_PENDING_FLOW_FRAMES);

        // Accept claims the flow: its bytes go back to the budget and it
        // buffers past the pending cap from then on.
        let before = budget.bytes.load(Ordering::Acquire);
        let claimed = capture.claim(peers[0]).unwrap();
        assert!(claimed.pending.lock().unwrap().is_none());
        assert_eq!(
            budget.bytes.load(Ordering::Acquire),
            before - MAX_PENDING_FLOW_FRAMES * frame_len
        );
        for frame in 0..frames_per_flow as u32 {
            let seq = 100_000 + frame * payload.len() as u32;
            send.send(packet_from(peers[0], seq, TCP_FLAG_ACK, Some(&payload)))
                .unwrap();
        }
        sent += frames_per_flow;
        tun.handled(sent).await;
        assert_eq!(
            claimed.sender.lock().unwrap().as_ref().unwrap().len(),
            MAX_PENDING_FLOW_FRAMES + frames_per_flow
        );
        // Unclaimed flows return their bytes when they go.
        capture.state.lock().unwrap().pending.clear();
        assert_eq!(budget.bytes.load(Ordering::Acquire), 0);
    }

    #[test]
    fn the_process_pending_budget_uses_the_byte_cap() {
        assert_eq!(PendingBudget::global().limit, MAX_PENDING_BYTES);
        assert!(Arc::ptr_eq(
            &PendingBudget::global(),
            &PendingBudget::global()
        ));
    }

    #[tokio::test]
    async fn punch_raw_loss_reordering_filler_and_duplicate_handshake() {
        let (tun, send) = MockTun::new();
        let (capture, flow) = Capture::new(
            tun.clone(),
            "192.0.2.2:20000".parse().unwrap(),
            None,
            Some("192.0.2.1:10000".parse().unwrap()),
        );
        let flow = flow.unwrap();
        send.send(outgoing(89, 0, TCP_FLAG_SYN)).unwrap();
        send.send(packet(10, 90, TCP_FLAG_SYN | TCP_FLAG_ACK, None))
            .unwrap();
        let socket = flow.established().await.unwrap();
        socket.try_send(b"outbound").unwrap();
        let first = tun.sent.lock().unwrap()[0].clone();
        let (_, _, ip, tcp) = parse_ip_packet(&first).unwrap();
        assert_eq!(tcp.src_port(), 20000);
        assert_eq!(
            ip.get_source(),
            "192.0.2.2".parse::<std::net::IpAddr>().unwrap()
        );
        assert_eq!(tcp.seq_number().0 as u32, 90);
        assert_eq!(tcp.payload(), envelope(b"outbound"));
        // Missing packet at seq 11 never blocks seq 1000; legacy zero filler
        // and out-of-order old ACK/SYNACK cannot corrupt delivery or rewind seq.
        for length in [1, 4, 1400] {
            send.send(packet(11, 90, TCP_FLAG_ACK, Some(&vec![0; length])))
                .unwrap();
        }
        send.send(packet(10, 90, TCP_FLAG_SYN | TCP_FLAG_ACK, None))
            .unwrap();
        send.send(packet(1000, 90, TCP_FLAG_ACK, Some(&envelope(b"later"))))
            .unwrap();
        send.send(packet(900, 90, TCP_FLAG_ACK, Some(&envelope(&[0; 4]))))
            .unwrap();
        let mut data = BytesMut::new();
        assert_eq!(socket.recv(&mut data).await, Some(5));
        assert_eq!(&data[..], b"later");
        data.clear();
        assert_eq!(socket.recv(&mut data).await, Some(4));
        assert_eq!(&data[..], &[0; 4]);
        socket.try_send(b"next").unwrap();
        let last = tun.sent.lock().unwrap().last().unwrap().clone();
        let (_, _, _, tcp) = parse_ip_packet(&last).unwrap();
        assert_eq!(tcp.seq_number().0 as u32, 90 + 12 + 8);
        assert_eq!(tcp.ack_number().0 as u32, 1000 + 12 + 5);
        drop(socket);
        drop(flow);
        drop(capture);
    }

    #[tokio::test]
    async fn captured_socket_gro_and_close_wakeup() {
        let (tun, _send) = MockTun::new();
        let (socket, incoming) = stack::Socket::capturing(
            tun,
            "192.0.2.2:20000".parse().unwrap(),
            "192.0.2.1:10000".parse().unwrap(),
            None,
        );
        socket.finish_capture(90, 11, MacAddr::default());
        let mut sack = packet(11, 1, TCP_FLAG_ACK, None).to_vec();
        sack.extend_from_slice(&[1, 1, 5, 10, 0, 0, 0, 11, 0, 0, 0, 60]);
        sack[46] = 0x80; // TCP header is now 32 bytes.
        sack[16..18].copy_from_slice(&52_u16.to_be_bytes());
        assert_eq!(
            parse_ip_packet(&Bytes::from(sack.clone()))
                .unwrap()
                .3
                .options()
                .len(),
            12
        );
        incoming.send(Bytes::from(sack)).unwrap();
        let mut combined = envelope(b"first");
        combined.extend(envelope(b"second"));
        incoming
            .send(packet(11, 90, TCP_FLAG_ACK, Some(&combined)))
            .unwrap();
        let mut data = BytesMut::new();
        assert_eq!(socket.recv(&mut data).await, Some(5));
        assert_eq!(&data[..], b"first");
        let mut data = BytesMut::new();
        assert_eq!(socket.recv(&mut data).await, Some(6));
        assert_eq!(&data[..], b"second");
        let waiting = socket.recv(&mut data);
        tokio::pin!(waiting);
        assert!(futures::poll!(&mut waiting).is_pending());
        socket.close();
        assert_eq!(waiting.await, None);
        assert!(socket.validate_write(1).is_err());
    }

    fn redundant_envelope(id: u32, payload: &[u8]) -> Vec<u8> {
        let mut framed = b"ETFP\x02\0\0\0".to_vec();
        framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        framed.extend_from_slice(&id.to_be_bytes());
        framed.extend_from_slice(payload);
        framed
    }

    #[tokio::test]
    async fn redundant_send_spaces_copies_in_fresh_sequence_space() {
        let (tun, _send) = MockTun::new();
        let (mut socket, _incoming) = stack::Socket::capturing(
            tun.clone(),
            "192.0.2.2:20000".parse().unwrap(),
            "192.0.2.1:10000".parse().unwrap(),
            None,
        );
        socket.set_tx_redundancy(stack::TxRedundancy::new(2, Duration::from_millis(20)));
        socket.finish_capture(90, 11, MacAddr::default());
        socket.try_send(b"input").unwrap();
        socket.try_send(b"next").unwrap();
        // Originals leave at once; copies follow after the spacing.
        assert_eq!(tun.sent.lock().unwrap().len(), 2);
        tokio::time::sleep(Duration::from_millis(60)).await;
        let sent = tun.sent.lock().unwrap().clone();
        assert_eq!(sent.len(), 4);
        let segments = sent
            .iter()
            .map(|raw| {
                let (_, _, _, tcp) = parse_ip_packet(raw).unwrap();
                (tcp.seq_number().0 as u32, tcp.payload().to_vec())
            })
            .collect::<Vec<_>>();
        let first = redundant_envelope(0, b"input");
        let second = redundant_envelope(1, b"next");
        let first_len = first.len() as u32;
        let second_len = second.len() as u32;
        assert_eq!(segments[0], (90, first.clone()));
        assert_eq!(segments[1], (90 + 2 * first_len, second.clone()));
        assert!(segments[2..].contains(&(90 + first_len, first)));
        assert!(segments[2..].contains(&(90 + 2 * first_len + second_len, second)));
    }

    #[tokio::test]
    async fn copies_skip_datagrams_over_the_size_limit() {
        let (tun, _send) = MockTun::new();
        let (mut socket, _incoming) = stack::Socket::capturing(
            tun.clone(),
            "192.0.2.2:20000".parse().unwrap(),
            "192.0.2.1:10000".parse().unwrap(),
            None,
        );
        socket.set_tx_redundancy(stack::TxRedundancy::new(2, Duration::ZERO).with_max_len(16));
        socket.finish_capture(90, 11, MacAddr::default());
        let bulk = [7u8; 1200];
        socket.try_send(b"input").unwrap();
        socket.try_send(&bulk).unwrap();
        socket.try_send(b"ack").unwrap();
        // Small datagrams keep both copies; the bulk-sized one goes once, still
        // numbered so a receiver of either version delivers each id once.
        assert_eq!(
            data_payloads(&tun),
            [
                redundant_envelope(0, b"input"),
                redundant_envelope(0, b"input"),
                redundant_envelope(1, &bulk),
                redundant_envelope(2, b"ack"),
                redundant_envelope(2, b"ack"),
            ]
        );
    }

    fn bare_acks(tun: &MockTun) -> Vec<u32> {
        tun.sent
            .lock()
            .unwrap()
            .iter()
            .map(|raw| parse_ip_packet(raw).unwrap().3)
            .filter(|tcp| tcp.ack() && tcp.payload().is_empty())
            .map(|tcp| tcp.ack_number().0 as u32)
            .collect()
    }

    #[tokio::test]
    async fn a_bare_ack_covers_several_segments_and_data_carries_it() {
        let (tun, _send) = MockTun::new();
        let (mut socket, incoming) = stack::Socket::capturing(
            tun.clone(),
            "192.0.2.2:20000".parse().unwrap(),
            "192.0.2.1:10000".parse().unwrap(),
            None,
        );
        socket.set_ack_every(4);
        socket.finish_capture(90, 11, MacAddr::default());
        let payload = envelope(b"data");
        let len = payload.len() as u32;
        let mut seq = 11;
        let mut receive = async |count: usize| {
            for _ in 0..count {
                incoming
                    .send(packet(seq, 90, TCP_FLAG_ACK, Some(&payload)))
                    .unwrap();
                seq += len;
                let mut data = BytesMut::new();
                assert_eq!(socket.recv(&mut data).await, Some(4));
            }
        };
        receive(8).await;
        assert_eq!(bare_acks(&tun), [11 + 4 * len, 11 + 8 * len]);
        // Outgoing data carries the ACK, so the next three segments need none.
        socket.try_send(b"reply").unwrap();
        receive(3).await;
        assert_eq!(bare_acks(&tun).len(), 2);
        // A quiet spell longer than the ACK delay: the next segment is acked.
        tokio::time::sleep(Duration::from_millis(30)).await;
        receive(1).await;
        assert_eq!(bare_acks(&tun).last(), Some(&(11 + 12 * len)));
    }

    #[tokio::test]
    async fn redundant_receive_delivers_each_datagram_once() {
        let (tun, _send) = MockTun::new();
        let (socket, incoming) = stack::Socket::capturing(
            tun,
            "192.0.2.2:20000".parse().unwrap(),
            "192.0.2.1:10000".parse().unwrap(),
            None,
        );
        socket.finish_capture(90, 11, MacAddr::default());
        let a = redundant_envelope(7, b"a");
        let b = redundant_envelope(8, b"b");
        let mut coalesced = b.clone();
        coalesced.extend(redundant_envelope(9, b"c"));
        coalesced.extend(envelope(b"plain"));
        let mut seq = 11;
        // Copy of 7, the original 8 lost and its copy coalesced with 9 and a
        // v1 datagram, then a late duplicate of 7 and of 9.
        for payload in [a.clone(), a, coalesced, b, redundant_envelope(9, b"c")] {
            incoming
                .send(packet(seq, 90, TCP_FLAG_ACK, Some(&payload)))
                .unwrap();
            seq += payload.len() as u32;
        }
        for expected in [&b"a"[..], b"b", b"c", b"plain"] {
            let mut data = BytesMut::new();
            assert_eq!(socket.recv(&mut data).await, Some(expected.len()));
            assert_eq!(&data[..], expected);
        }
        let mut data = BytesMut::new();
        let waiting = socket.recv(&mut data);
        tokio::pin!(waiting);
        assert!(futures::poll!(&mut waiting).is_pending());
    }

    /// A segment from a peer that advertises the FEC window.
    fn capable_packet(seq: u32, payload: Option<&[u8]>) -> Bytes {
        build_tcp_packet_with_window(
            MacAddr::default(),
            MacAddr::default(),
            "192.0.2.1:10000".parse().unwrap(),
            "192.0.2.2:20000".parse().unwrap(),
            seq,
            90,
            TCP_FLAG_ACK,
            0xfffe,
            payload,
        )
    }

    fn report_envelope(first: u32, ids: u32, wire_lost: u32, residual: u32, run: u32) -> Vec<u8> {
        let mut framed = b"ETFP\x04\0\0\0".to_vec();
        framed.extend_from_slice(&20_u32.to_be_bytes());
        for field in [first, ids, wire_lost, residual, run] {
            framed.extend_from_slice(&field.to_be_bytes());
        }
        framed
    }

    fn datagram_id(payload: &[u8]) -> Option<u32> {
        payload
            .starts_with(b"ETFP\x02\0\0\0")
            .then(|| u32::from_be_bytes(payload[12..16].try_into().unwrap()))
    }

    /// Payloads of the segments sent, pure ACKs left out.
    fn data_payloads(tun: &MockTun) -> Vec<Vec<u8>> {
        tun.sent
            .lock()
            .unwrap()
            .iter()
            .map(|raw| parse_ip_packet(raw).unwrap().3.payload().to_vec())
            .filter(|payload| !payload.is_empty())
            .collect()
    }

    /// (first id, k, m, shard index) of every parity segment sent.
    fn parity_sent(tun: &MockTun) -> Vec<(u32, u8, u8, u8)> {
        data_payloads(tun)
            .iter()
            .filter(|payload| payload.starts_with(b"ETFP\x03\0\0\0"))
            .map(|payload| {
                assert_eq!(payload[8..12], (payload.len() as u32 - 12).to_be_bytes());
                (
                    u32::from_be_bytes(payload[12..16].try_into().unwrap()),
                    payload[16],
                    payload[17],
                    payload[18],
                )
            })
            .collect()
    }

    /// (first id, ids, never arrived, still missing, longest run) of every
    /// report segment sent.
    fn reports_sent(tun: &MockTun) -> Vec<[u32; 5]> {
        data_payloads(tun)
            .iter()
            .filter(|payload| payload.starts_with(b"ETFP\x04\0\0\0"))
            .map(|payload| {
                assert_eq!(payload.len(), 32);
                assert_eq!(payload[8..12], 20_u32.to_be_bytes());
                std::array::from_fn(|field| {
                    u32::from_be_bytes(payload[12 + field * 4..16 + field * 4].try_into().unwrap())
                })
            })
            .collect()
    }

    /// One end of a punched connection. The test carries its segments to the
    /// other end by hand and decides which of them the path loses.
    struct End {
        socket: Arc<stack::Socket>,
        tun: Arc<MockTun>,
        incoming: flume::Sender<Bytes>,
        /// Segments of `tun.sent` already carried to the other end.
        carried: usize,
        _timer: Option<AbortOnDropHandle<()>>,
    }

    impl End {
        fn new(local: &str, remote: &str, redundancy: stack::TxRedundancy) -> Self {
            Self::with_fec(local, remote, redundancy, true)
        }

        /// FEC is off by default (`faketcp_fec`); the FEC tests turn it on per
        /// socket so they never touch the process-wide switch.
        fn with_fec(local: &str, remote: &str, redundancy: stack::TxRedundancy, fec: bool) -> Self {
            let (tun, _) = MockTun::new();
            let (mut socket, incoming) = stack::Socket::capturing(
                tun.clone(),
                local.parse().unwrap(),
                remote.parse().unwrap(),
                None,
            );
            socket.set_tx_redundancy(redundancy);
            socket.set_fec(fec);
            socket.finish_capture(90, 11, MacAddr::default());
            let socket = Arc::new(socket);
            Self {
                _timer: socket.spawn_fec_timer(),
                socket,
                tun,
                incoming,
                carried: 0,
            }
        }

        fn local(redundancy: stack::TxRedundancy) -> Self {
            Self::new("192.0.2.2:20000", "192.0.2.1:10000", redundancy)
        }

        fn peer() -> Self {
            Self::new(
                "192.0.2.1:10000",
                "192.0.2.2:20000",
                stack::TxRedundancy::SINGLE,
            )
        }

        /// The datagrams that come out of what has arrived.
        fn drain(&self) -> Vec<Vec<u8>> {
            let mut datagrams = Vec::new();
            loop {
                let mut datagram = BytesMut::new();
                match self.socket.recv(&mut datagram).now_or_never() {
                    Some(received) => {
                        received.expect("the connection stays up");
                        datagrams.push(datagram.to_vec());
                    }
                    None => return datagrams,
                }
            }
        }

        /// Carries over what `from` sent since the last call, except the
        /// segments `lose` picks by payload.
        fn take(&mut self, from: &mut End, mut lose: impl FnMut(&[u8]) -> bool) -> Vec<Vec<u8>> {
            let sent = from.tun.sent.lock().unwrap()[from.carried..].to_vec();
            from.carried += sent.len();
            for segment in sent {
                if !lose(parse_ip_packet(&segment).unwrap().3.payload()) {
                    self.incoming.send(segment).unwrap();
                }
            }
            self.drain()
        }

        /// Keeps carrying until `count` datagrams came out: parity leaves on
        /// timers.
        async fn take_all(
            &mut self,
            from: &mut End,
            count: usize,
            mut lose: impl FnMut(&[u8]) -> bool,
        ) -> Vec<Vec<u8>> {
            let started = Instant::now();
            let mut datagrams = self.take(from, &mut lose);
            while datagrams.len() < count {
                assert!(started.elapsed() < Duration::from_secs(1));
                tokio::time::sleep(Duration::from_millis(1)).await;
                datagrams.extend(self.take(from, &mut lose));
            }
            datagrams
        }

        /// Receives one segment of a capable peer.
        fn hear(&self, payload: &[u8]) -> Vec<Vec<u8>> {
            self.incoming
                .send(capable_packet(11, Some(payload)))
                .unwrap();
            self.drain()
        }
    }

    fn numbered(range: std::ops::Range<u32>) -> Vec<Vec<u8>> {
        range
            .map(|n| format!("datagram {n}").into_bytes())
            .collect()
    }

    #[tokio::test]
    async fn fec_capability_is_negotiated_by_the_window() {
        let mut a = End::local(stack::TxRedundancy::SINGLE);
        let mut b = End::peer();
        // A peer that has not shown its window yet gets the envelope every
        // version reads.
        a.socket.try_send(b"first").unwrap();
        assert_eq!(b.take(&mut a, |_| false), [b"first".to_vec()]);
        // B saw the window on that segment, A sees it on the reply.
        b.socket.try_send(b"reply").unwrap();
        assert_eq!(a.take(&mut b, |_| false), [b"reply".to_vec()]);
        a.socket.try_send(b"second").unwrap();
        assert_eq!(
            data_payloads(&a.tun),
            [envelope(b"first"), redundant_envelope(0, b"second")]
        );
        assert_eq!(data_payloads(&b.tun), [redundant_envelope(0, b"reply")]);
        for tun in [&a.tun, &b.tun] {
            for raw in tun.sent.lock().unwrap().iter() {
                assert_eq!(parse_ip_packet(raw).unwrap().3.window_len(), 0xfffe);
            }
        }
    }

    #[tokio::test]
    async fn fec_off_advertises_no_capability_and_ignores_a_capable_peer() {
        // The process-wide default: a punched socket created without the
        // faketcp_fec flag.
        let (tun, _) = MockTun::new();
        let (socket, incoming) = stack::Socket::capturing(
            tun.clone(),
            "192.0.2.2:20000".parse().unwrap(),
            "192.0.2.1:10000".parse().unwrap(),
            None,
        );
        socket.finish_capture(90, 11, MacAddr::default());
        let socket = Arc::new(socket);
        assert!(socket.spawn_fec_timer().is_none());
        let end = End {
            socket,
            tun,
            incoming,
            carried: 0,
            _timer: None,
        };
        end.socket.try_send(b"before").unwrap();
        // A capable peer's datagram still arrives, but turns nothing on.
        assert_eq!(end.hear(&envelope(b"one")), [b"one".to_vec()]);
        end.socket.try_send(b"after").unwrap();
        assert_eq!(
            data_payloads(&end.tun),
            [envelope(b"before"), envelope(b"after")]
        );
        for raw in end.tun.sent.lock().unwrap().iter() {
            assert_eq!(parse_ip_packet(raw).unwrap().3.window_len(), 0xffff);
        }
    }

    #[tokio::test]
    async fn fec_off_sockets_keep_plain_envelopes_with_a_fec_peer() {
        let mut a = End::with_fec(
            "192.0.2.2:20000",
            "192.0.2.1:10000",
            stack::TxRedundancy::SINGLE,
            false,
        );
        let mut b = End::peer();
        a.socket.try_send(b"first").unwrap();
        assert_eq!(b.take(&mut a, |_| false), [b"first".to_vec()]);
        b.socket.try_send(b"reply").unwrap();
        assert_eq!(a.take(&mut b, |_| false), [b"reply".to_vec()]);
        a.socket.try_send(b"second").unwrap();
        b.socket.try_send(b"again").unwrap();
        // Neither side saw the other offer FEC, so both keep the v1 envelope.
        assert_eq!(
            data_payloads(&a.tun),
            [envelope(b"first"), envelope(b"second")]
        );
        assert_eq!(
            data_payloads(&b.tun),
            [envelope(b"reply"), envelope(b"again")]
        );
    }

    #[tokio::test]
    async fn fec_capability_takes_a_segment_with_payload() {
        let end = End::local(stack::TxRedundancy::SINGLE);
        // A bare ACK can come from the peer's kernel, and a kernel may well
        // advertise this window.
        end.incoming.send(capable_packet(11, None)).unwrap();
        assert!(end.drain().is_empty());
        end.socket.try_send(b"before").unwrap();
        assert_eq!(end.hear(&envelope(b"one")), [b"one".to_vec()]);
        end.socket.try_send(b"after").unwrap();
        assert_eq!(
            data_payloads(&end.tun),
            [envelope(b"before"), redundant_envelope(0, b"after")]
        );
    }

    #[tokio::test]
    async fn fec_starts_on_reported_loss_and_rebuilds_lost_datagrams() {
        let mut a = End::local(stack::TxRedundancy::SINGLE);
        let mut b = End::peer();
        a.socket.try_send(b"hello").unwrap();
        b.take(&mut a, |_| false);
        b.socket.try_send(b"hello").unwrap();
        a.take(&mut b, |_| false);
        let send = |end: &End, range: std::ops::Range<u32>| {
            for datagram in numbered(range) {
                end.socket.try_send(&datagram).unwrap();
            }
        };
        let every = |step: u32, at: u32| {
            move |payload: &[u8]| datagram_id(payload).is_some_and(|id| id % step == at)
        };
        // Nobody has reported on the path yet: it carries no parity, and what
        // it drops stays lost.
        send(&a, 0..100);
        let mut delivered = b.take(&mut a, every(10, 5));
        tokio::time::sleep(Duration::from_millis(120)).await;
        send(&a, 100..101);
        delivered.extend(b.take(&mut a, |_| false));
        assert!(!reports_sent(&b.tun).is_empty());
        assert!(parity_sent(&a.tun).is_empty());
        a.take(&mut b, |_| false);
        // With the loss reported every group carries parity, and a datagram
        // lost from one is rebuilt.
        send(&a, 101..165);
        delivered.extend(b.take_all(&mut a, 64, every(16, 7)).await);
        assert!(parity_sent(&a.tun).len() >= 4);
        // Later reports reach past those ids.
        send(&a, 165..205);
        delivered.extend(b.take_all(&mut a, 40, |_| false).await);
        tokio::time::sleep(Duration::from_millis(120)).await;
        send(&a, 205..206);
        delivered.extend(b.take(&mut a, |_| false));
        let lost_for_good = numbered(5..100).into_iter().step_by(10).collect::<Vec<_>>();
        let mut expected = numbered(0..206);
        expected.retain(|datagram| !lost_for_good.contains(datagram));
        delivered.sort();
        expected.sort();
        assert_eq!(delivered, expected);
        // Ten ids never arrived and stayed missing; four more never arrived
        // and were rebuilt.
        let reports = reports_sent(&b.tun);
        let total = |field: usize| reports.iter().map(|report| report[field]).sum::<u32>();
        assert_eq!(reports[0][0], 0);
        assert_eq!((total(1), total(2), total(3)), (174, 14, 10));
        assert_eq!(reports.iter().map(|report| report[4]).max(), Some(1));
    }

    #[tokio::test]
    async fn peer_without_the_window_gets_no_fec_envelopes() {
        for copies in [1, 2] {
            let end = End::local(stack::TxRedundancy::new(copies, Duration::ZERO));
            // A peer of the version before numbers its datagrams when it
            // sends copies. Here it loses every tenth, for longer than a
            // report interval.
            let mut seq = 11;
            let mut delivered = 0;
            for round in 0..2 {
                for id in (round * 100..round * 100 + 100).filter(|id| id % 10 != 5) {
                    let payload = redundant_envelope(id, b"old");
                    end.incoming
                        .send(packet(seq, 90, TCP_FLAG_ACK, Some(&payload)))
                        .unwrap();
                    seq += payload.len() as u32;
                }
                end.incoming
                    .send(packet(seq, 90, TCP_FLAG_ACK, None))
                    .unwrap();
                delivered += end.drain().len();
                tokio::time::sleep(Duration::from_millis(120)).await;
            }
            assert_eq!(delivered, 180);
            let datagrams = numbered(0..20);
            for datagram in &datagrams {
                end.socket.try_send(datagram).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
            let expected = (0..)
                .zip(&datagrams)
                .flat_map(|(id, datagram)| match copies {
                    1 => vec![envelope(datagram)],
                    _ => vec![redundant_envelope(id, datagram); 2],
                })
                .collect::<Vec<_>>();
            assert_eq!(data_payloads(&end.tun), expected);
        }
    }

    #[tokio::test]
    async fn fec_timer_closes_groups_short_of_full() {
        let mut a = End::local(stack::TxRedundancy::SINGLE);
        let mut b = End::peer();
        a.hear(&report_envelope(0, 100, 10, 10, 1));
        // Nothing follows a lone datagram, so only the timer can close its
        // group, and its parity leaves 2 ms behind it.
        let sent = Instant::now();
        a.socket.try_send(b"lone").unwrap();
        assert!(parity_sent(&a.tun).is_empty());
        while parity_sent(&a.tun).is_empty() {
            assert!(sent.elapsed() < Duration::from_secs(1));
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(sent.elapsed() >= Duration::from_millis(2));
        assert_eq!(parity_sent(&a.tun), [(0, 1, 1, 0)]);
        assert_eq!(b.take(&mut a, |_| false), [b"lone".to_vec()]);
        // A burst short of a full group loses a datagram: its parity follows
        // without another send and rebuilds it.
        let burst = numbered(0..5);
        for datagram in &burst {
            a.socket.try_send(datagram).unwrap();
        }
        let lose = |payload: &[u8]| datagram_id(payload) == Some(3);
        let mut delivered = b.take_all(&mut a, 5, lose).await;
        delivered.sort();
        assert_eq!(delivered, burst);
        tokio::time::sleep(Duration::from_millis(10)).await;
        // A trickle never pauses long enough to end a group and is too short
        // to fill one. Its first group still closes 4 ms after it opened.
        let before = parity_sent(&a.tun).len();
        for _ in 0..14 {
            a.socket.try_send(b"trickle").unwrap();
            let gap = Instant::now();
            while gap.elapsed() < Duration::from_micros(500) {
                std::hint::spin_loop();
            }
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        let mut groups = parity_sent(&a.tun)[before..]
            .iter()
            .map(|&(first, _, _, _)| first)
            .collect::<Vec<_>>();
        groups.dedup();
        assert!(groups.len() >= 2);
    }

    #[tokio::test]
    async fn fec_envelopes_parse_inside_coalesced_segments() {
        let end = End::local(stack::TxRedundancy::SINGLE);
        let group = fec::Group {
            first: 10,
            datagrams: vec![
                Bytes::from_static(b"alpha"),
                Bytes::from_static(b"bravo, the longest"),
                Bytes::from_static(b"c"),
            ],
            parity: 2,
        };
        let parity = group.parity_envelopes();
        // Datagram, parity, report and datagram in one segment. The parity
        // rebuilds 11 once 12 leaves it the only one missing, and 12 goes on
        // behind it.
        let mut coalesced = redundant_envelope(10, b"alpha");
        coalesced.extend_from_slice(&parity[1]);
        coalesced.extend(report_envelope(0, 100, 10, 10, 3));
        coalesced.extend(redundant_envelope(12, b"c"));
        assert_eq!(
            end.hear(&coalesced),
            [
                b"alpha".to_vec(),
                b"bravo, the longest".to_vec(),
                b"c".to_vec()
            ]
        );
        // The other shard of a group that is whole again changes nothing.
        assert!(end.hear(&parity[0]).is_empty());
        // A FEC envelope that makes no sense costs only itself.
        let mut odd = b"ETFP\x03\0\0\0".to_vec();
        odd.extend_from_slice(&4_u32.to_be_bytes());
        odd.extend_from_slice(&[0; 4]);
        odd.extend_from_slice(b"ETFP\x04\0\0\0");
        odd.extend_from_slice(&3_u32.to_be_bytes());
        odd.extend_from_slice(&[0; 3]);
        odd.extend(redundant_envelope(13, b"kept"));
        assert_eq!(end.hear(&odd), [b"kept".to_vec()]);
        // One whose length runs past the segment hides what follows it, and
        // the connection stays up.
        let mut cut = redundant_envelope(14, b"whole");
        cut.extend_from_slice(b"ETFP\x03\0\0\0");
        cut.extend_from_slice(&1000_u32.to_be_bytes());
        cut.extend_from_slice(&[0; 20]);
        assert_eq!(end.hear(&cut), [b"whole".to_vec()]);
        assert_eq!(
            end.hear(&redundant_envelope(15, b"later")),
            [b"later".to_vec()]
        );
        // The report inside the segment sizes the parity of what this end
        // sends. A full group closes at once, and its shards still wait for
        // the burst to pass and then leave together.
        let sent = Instant::now();
        for datagram in numbered(0..16) {
            end.socket.try_send(&datagram).unwrap();
        }
        assert!(parity_sent(&end.tun).is_empty());
        while parity_sent(&end.tun).is_empty() {
            assert!(sent.elapsed() < Duration::from_secs(1));
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(sent.elapsed() >= Duration::from_millis(2));
        assert_eq!(
            parity_sent(&end.tun),
            [(0, 16, 3, 0), (0, 16, 3, 1), (0, 16, 3, 2)]
        );
    }

    #[tokio::test]
    async fn fec_and_redundant_copies_deliver_each_datagram_once() {
        let mut a = End::local(stack::TxRedundancy::new(2, Duration::ZERO));
        let mut b = End::peer();
        a.hear(&report_envelope(0, 100, 10, 10, 1));
        let datagrams = numbered(0..16);
        for datagram in &datagrams {
            a.socket.try_send(datagram).unwrap();
        }
        // Both copies of 4 are lost and parity rebuilds it; 9 loses one copy
        // and arrives by the other.
        let mut nines = 0;
        let lose = |payload: &[u8]| match datagram_id(payload) {
            Some(4) => true,
            Some(9) => {
                nines += 1;
                nines == 1
            }
            _ => false,
        };
        let mut delivered = b.take_all(&mut a, 16, lose).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
        delivered.extend(b.take(&mut a, |_| false));
        delivered.sort();
        let mut expected = datagrams;
        expected.sort();
        assert_eq!(delivered, expected);
    }

    #[tokio::test]
    async fn capture_cleanup_with_full_queues_and_rst() {
        let (tun, send) = MockTun::new();
        let (capture, flow) = Capture::new(
            tun.clone(),
            "192.0.2.2:20000".parse().unwrap(),
            None,
            Some("192.0.2.1:10000".parse().unwrap()),
        );
        let flow = flow.unwrap();
        send.send(outgoing(89, 0, TCP_FLAG_SYN)).unwrap();
        send.send(packet(10, 90, TCP_FLAG_SYN | TCP_FLAG_ACK, None))
            .unwrap();
        let socket = flow.established().await.unwrap();
        assert_eq!(flow.queue_full_drops.load(Ordering::Relaxed), 0);
        for _ in 0..stack::MPMC_BUFFER_LEN + 688 {
            send.send(packet(11, 90, TCP_FLAG_ACK, Some(&envelope(b"queued"))))
                .unwrap();
        }
        send.send(packet(11, 90, TCP_FLAG_RST, None)).unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if flow.handshake.borrow().failed {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("full data queue must not block RST dispatch");
        assert_eq!(flow.queue_full_drops.load(Ordering::Relaxed), 688);
        flow.receive(
            packet(11, 90, TCP_FLAG_ACK, Some(&envelope(b"closed"))),
            false,
        );
        flow.fail();
        assert_eq!(flow.queue_full_drops.load(Ordering::Relaxed), 688);
        assert!(socket.validate_write(1).is_err());
        drop(socket);
        drop(flow);
        let weak = Arc::downgrade(&tun);
        drop(tun);
        drop(capture);
        tokio::time::timeout(Duration::from_secs(1), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("capture cancellation must release driver");
    }

    /// An established active flow. The peer's next sequence number is 11.
    async fn established_flow() -> (
        Arc<MockTun>,
        flume::Sender<Bytes>,
        Arc<Capture>,
        Arc<Flow>,
        stack::Socket,
    ) {
        let (tun, send) = MockTun::new();
        let (capture, flow) = Capture::new(
            tun.clone(),
            "192.0.2.2:20000".parse().unwrap(),
            None,
            Some("192.0.2.1:10000".parse().unwrap()),
        );
        let flow = flow.unwrap();
        send.send(outgoing(89, 0, TCP_FLAG_SYN)).unwrap();
        send.send(packet(10, 90, TCP_FLAG_SYN | TCP_FLAG_ACK, None))
            .unwrap();
        let socket = flow.established().await.unwrap();
        (tun, send, capture, flow, socket)
    }

    #[tokio::test]
    async fn established_flow_ignores_out_of_window_rst_and_fin() {
        let (tun, send, _capture, flow, socket) = established_flow().await;
        let first = envelope(b"first");
        send.send(packet(11, 90, TCP_FLAG_ACK, Some(&first)))
            .unwrap();
        let next = 11 + first.len() as u32;
        // Spoofed with guessed sequence numbers: far ahead, far behind, just
        // outside the window, and data far ahead followed by a RST that
        // would only fit if that data had carried the window along.
        let far = next.wrapping_add(0x4000_0000);
        let spoofed = envelope(b"spoofed");
        for segment in [
            packet(far, 90, TCP_FLAG_RST, None),
            packet(
                next.wrapping_sub(0x4000_0000),
                90,
                TCP_FLAG_FIN | TCP_FLAG_ACK,
                None,
            ),
            packet(next.wrapping_add(CLOSE_WINDOW), 90, TCP_FLAG_RST, None),
            packet(far, 90, TCP_FLAG_ACK, Some(&spoofed)),
            packet(
                far.wrapping_add(spoofed.len() as u32),
                90,
                TCP_FLAG_RST,
                None,
            ),
        ] {
            send.send(segment).unwrap();
        }
        tun.handled(8).await;
        assert!(!flow.handshake.borrow().failed);
        assert!(socket.validate_write(1).is_ok());
        assert_eq!(flow.ignored_closes.load(Ordering::Relaxed), 4);
        assert_eq!(*flow.receive_next.lock().unwrap(), Some(next));

        // The peer's own RST carries its next sequence number.
        send.send(packet(next, 90, TCP_FLAG_RST, None)).unwrap();
        tun.handled(9).await;
        assert!(flow.handshake.borrow().failed);
        assert!(flow.sender.lock().unwrap().is_none());
        assert!(socket.validate_write(1).is_err());
    }

    #[tokio::test]
    async fn decoy_fin_closes_after_data_moved_the_window_on() {
        let (tun, send, _capture, flow, socket) = established_flow().await;
        let large = envelope(&[7; 60_000]);
        let mut seq = 11_u32;
        for _ in 0..6 {
            send.send(packet(seq, 90, TCP_FLAG_ACK, Some(&large)))
                .unwrap();
            seq += large.len() as u32;
        }
        tun.handled(8).await;
        assert_eq!(*flow.receive_next.lock().unwrap(), Some(seq));
        assert!(seq - 11 > CLOSE_WINDOW);
        assert!(socket.validate_write(1).is_ok());
        // The peer's kernel decoy never sends data, so its FIN sits right
        // after its SYN, far behind the raw data.
        send.send(packet(11, 90, TCP_FLAG_FIN | TCP_FLAG_ACK, None))
            .unwrap();
        tun.handled(9).await;
        assert!(flow.handshake.borrow().failed);
        assert!(socket.validate_write(1).is_err());
    }

    #[test]
    fn receive_queue_disconnect_and_cleanup_do_not_count_as_full() {
        let (tun, _send) = MockTun::new();
        let flow = Flow::new(
            tun,
            "192.0.2.2:20000".parse().unwrap(),
            "192.0.2.1:10000".parse().unwrap(),
            None,
        );
        let data = packet(11, 90, TCP_FLAG_ACK, Some(&envelope(b"data")));
        flow.receive(data.clone(), false);
        assert_eq!(flow.queue_full_drops.load(Ordering::Relaxed), 0);
        drop(flow.socket.lock().unwrap().take().unwrap());
        assert!(
            flow.sender
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .is_disconnected()
        );
        flow.receive(data.clone(), false);
        assert!(!flow.handshake.borrow().failed);
        assert_eq!(flow.queue_full_drops.load(Ordering::Relaxed), 0);
        flow.fail();
        flow.receive(data, false);
        assert!(flow.sender.lock().unwrap().is_none());
        assert_eq!(flow.queue_full_drops.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn decoy_eof_closes_raw_reader_and_writer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, accepted) = tokio::join!(
            TcpStream::connect(server.local_addr().unwrap()),
            server.accept()
        );
        let (tun, send) = MockTun::new();
        let (capture, flow) = Capture::new(
            tun,
            "192.0.2.2:20000".parse().unwrap(),
            None,
            Some("192.0.2.1:10000".parse().unwrap()),
        );
        let flow = flow.unwrap();
        send.send(outgoing(89, 0, TCP_FLAG_SYN)).unwrap();
        send.send(packet(10, 90, TCP_FLAG_SYN | TCP_FLAG_ACK, None))
            .unwrap();
        let socket = flow.established().await.unwrap();
        let mut socket = wrap_socket(socket, client.unwrap(), capture, flow);
        drop(accepted.unwrap());
        let mut data = [0; 1];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), socket.read(&mut data))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        assert_eq!(
            socket.write(b"closed").await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
    }

    #[tokio::test]
    async fn missing_handshake_stays_pending_and_cancellation_releases_capture() {
        let (tun, send) = MockTun::new();
        let (capture, flow) = Capture::new(
            tun.clone(),
            "192.0.2.2:20000".parse().unwrap(),
            None,
            Some("192.0.2.1:10000".parse().unwrap()),
        );
        let flow = flow.unwrap();
        // An inbound SYNACK by itself is insufficient: the matching kernel
        // SYN was never observed. Cancelling must not emit a guessed RST.
        send.send(packet(10, 90, TCP_FLAG_SYN | TCP_FLAG_ACK, None))
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(20), flow.established())
                .await
                .is_err()
        );
        drop(flow);
        drop(capture);
        tokio::task::yield_now().await;
        assert!(tun.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn fixed_port_decoy_connect_preserves_requested_source() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let lease = tokio::net::TcpSocket::new_v4().unwrap();
        lease.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let local = lease.local_addr().unwrap();
        drop(lease);
        let bind = TcpBindOptions::default()
            .with_local_addr(Some(local))
            .with_only_v6(true);
        let decoy = crate::socket::tcp::create_tcp_socket(server.local_addr().unwrap(), &bind)
            .await
            .unwrap();
        assert_eq!(decoy.local_addr().unwrap(), local);
        let (connected, accepted) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(decoy.connect(server.local_addr().unwrap()), server.accept())
        })
        .await
        .expect("fixed-port decoy connection timed out");
        assert_eq!(connected.unwrap().local_addr().unwrap(), local);
        assert_eq!(accepted.unwrap().1, local);
    }

    #[test]
    fn punch_bind_rejects_ephemeral_ports_and_family_mismatch() {
        if !supported() {
            return;
        }
        assert!(validate_bind(&TcpBindOptions::default()).is_err());
        assert!(
            validate_bind(
                &TcpBindOptions::default().with_local_addr(Some("0.0.0.0:0".parse().unwrap()))
            )
            .is_err()
        );
        let bind =
            TcpBindOptions::default().with_local_addr(Some("127.0.0.1:12345".parse().unwrap()));
        assert_eq!(validate_bind(&bind).unwrap().port(), 12345);
        assert!(validate_bind(&bind.clone().with_only_v6(true)).is_ok());
        assert!(validate_bind(&bind.clone().with_ip_version(IpVersion::V6)).is_err());
        assert!(validate_bind(&bind.with_socket_mark(Some(1))).is_err());
    }
}
