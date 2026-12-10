//! A minimum, userspace TCP based datagram stack
//!
//! # Overview
//!
//! `fake-tcp` is a reusable library that implements a minimum TCP stack in
//! user space using the Tun interface. It allows programs to send datagrams
//! as if they are part of a TCP connection. `fake-tcp` has been tested to
//! be able to pass through a variety of NAT and stateful firewalls while
//! fully preserves certain desirable behavior such as out of order delivery
//! and no congestion/flow controls.
//!
//! # Core Concepts
//!
//! The core of the `fake-tcp` crate compose of two structures. [`Stack`] and
//! [`Socket`].
//!
//! ## [`Stack`]
//!
//! [`Stack`] represents a virtual TCP stack that operates at
//! Layer 3. It is responsible for:
//!
//! * TCP active and passive open and handshake
//! * `RST` handling
//! * Interact with the Tun interface at Layer 3
//! * Distribute incoming datagrams to corresponding [`Socket`]
//!
//! ## [`Socket`]
//!
//! [`Socket`] represents a TCP connection. It registers the identifying
//! tuple `(src_ip, src_port, dest_ip, dest_port)` inside the [`Stack`] so
//! so that incoming packets can be distributed to the right [`Socket`] with
//! using a channel. It is also what the client should use for
//! sending/receiving datagrams.
//!
//! # Examples
//!
//! Please see [`client.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/client.rs)
//! and [`server.rs`](https://github.com/dndx/phantun/blob/main/phantun/src/bin/server.rs) files
//! from the `phantun` crate for how to use this library in client/server mode, respectively.

use super::fec;
use super::packet::*;
use bytes::{Bytes, BytesMut};
use crossbeam::atomic::AtomicCell;
use std::collections::HashMap;
use std::fmt;
#[cfg(test)]
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering},
};
use tokio::sync::broadcast;
use tokio::time;
use tokio_util::task::AbortOnDropHandle;
use tracing::{error, info, trace, warn};

const TIMEOUT: time::Duration = time::Duration::from_secs(1);
// Per-connection receive queue; sized with the driver queue for bursts at
// streaming bitrates.
pub(super) const MPMC_BUFFER_LEN: usize = 4096;
const TCP_OPTION_END: u8 = 0;
const TCP_OPTION_NOP: u8 = 1;
const TCP_OPTION_SACK: u8 = 5;
// Present only in negotiated punch v1. Match at the raw datagram boundary,
// before exposing bytes to AsyncRead; legacy zero gap filler cannot match.
const PUNCH_MAGIC: &[u8; 8] = b"ETFP\x01\0\0\0";
const PUNCH_HEADER_LEN: usize = 12;
// Redundant envelope: v1 plus a per-socket datagram id, sent when this host
// transmits every datagram more than once. Receivers accept each id once.
const PUNCH_REDUNDANT_MAGIC: &[u8; 8] = b"ETFP\x02\0\0\0";
const PUNCH_REDUNDANT_HEADER_LEN: usize = 16;
pub(super) const REDUNDANT_WINDOW: u32 = 1024;
const MAX_TX_COPIES: u8 = 8;

/// Copies of each punch datagram this host sends, and the gap between copies.
/// It is per host, so only the side with a lossy upstream pays for the extra
/// copies. An instance sets it from its `faketcp_tx_copies` and
/// `faketcp_tx_spacing_ms` flags (see `fake_tcp::apply_flags`), an embedding
/// process with [`set_tx_redundancy`]. Nothing reads the environment: the
/// Giga client runs the core with environment parsing off. Until something
/// sets it, punched sockets send a single copy.
///
/// The `faketcp_tx_copies` flag defaults to 1, so only a host that asks for
/// copies sends them. Giga's client sends the uplink and passes
/// `--faketcp-tx-copies 2`; the gateway sends the video downstream and keeps
/// one copy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TxRedundancy {
    copies: u8,
    spacing: time::Duration,
    /// Largest datagram that gets the extra copies; 0 copies every datagram.
    max_len: usize,
}

static CONFIGURED_TX_REDUNDANCY: std::sync::Mutex<Option<TxRedundancy>> =
    std::sync::Mutex::new(None);

/// Sets the redundancy of FakeTCP connections punched from now on. Copies are
/// clamped to 1-8 and the spacing to 20 ms.
pub fn set_tx_redundancy(copies: u8, spacing: time::Duration) {
    let redundancy = TxRedundancy::clamped(copies, spacing);
    info!(?redundancy, "FakeTCP punch redundancy configured");
    *CONFIGURED_TX_REDUNDANCY
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(redundancy);
}

impl TxRedundancy {
    pub(super) const SINGLE: Self = Self {
        copies: 1,
        spacing: time::Duration::ZERO,
        max_len: 0,
    };

    #[cfg(test)]
    pub(super) fn new(copies: u8, spacing: time::Duration) -> Self {
        Self {
            copies,
            spacing,
            max_len: 0,
        }
    }

    #[cfg(test)]
    pub(super) fn with_max_len(self, max_len: usize) -> Self {
        Self { max_len, ..self }
    }

    fn clamped(copies: u8, spacing: time::Duration) -> Self {
        let copies = copies.clamp(1, MAX_TX_COPIES);
        if copies == 1 {
            return Self::SINGLE;
        }
        Self {
            copies,
            spacing: spacing.min(time::Duration::from_millis(20)),
            max_len: 0,
        }
    }

    fn current() -> Self {
        let configured = *CONFIGURED_TX_REDUNDANCY
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        configured
            .map(|redundancy| Self {
                max_len: TX_COPIES_MAX_LEN.load(Ordering::Relaxed),
                ..redundancy
            })
            .unwrap_or(Self::SINGLE)
    }

    /// Copies of a datagram of `len` bytes. Datagrams over `max_len` go once:
    /// a bulk transfer then costs its own size on the wire, while small
    /// datagrams (input, control, inner TCP ACKs) keep their copies.
    fn copies_for(&self, len: usize) -> u8 {
        if self.max_len != 0 && len > self.max_len {
            1
        } else {
            self.copies
        }
    }
}

/// Largest datagram, in bytes, that punched sockets created from now on send
/// more than once; 0 (the default) copies every datagram. An instance sets it
/// from its `faketcp_tx_copies_max_len` flag.
static TX_COPIES_MAX_LEN: AtomicUsize = AtomicUsize::new(0);

/// Sets the largest datagram that gets the extra copies (0: all of them).
pub fn set_tx_copies_max_len(max_len: usize) {
    if TX_COPIES_MAX_LEN.swap(max_len, Ordering::Relaxed) != max_len {
        info!(max_len, "FakeTCP punch copies limited to small datagrams");
    }
}

/// Received data segments after which a punched socket sends a bare ACK, when
/// nothing it sent in between carried the acknowledgement. 1 (the default)
/// acknowledges every segment. Every segment a socket sends carries its
/// current ACK, so on a two-way flow (a transfer and its inner TCP ACKs) the
/// bare ACKs mostly disappear. An instance sets it from `faketcp_ack_every`.
static ACK_EVERY: AtomicU32 = AtomicU32::new(1);
const MAX_ACK_EVERY: u32 = 64;
/// While segments keep arriving, a bare ACK goes out at least this often.
const ACK_MAX_DELAY: time::Duration = time::Duration::from_millis(20);

/// Sets how many received segments a bare ACK may cover (clamped to 1-64)
/// for punched sockets created from now on.
pub fn set_ack_every(segments: u32) {
    let segments = segments.clamp(1, MAX_ACK_EVERY);
    if ACK_EVERY.swap(segments, Ordering::Relaxed) != segments {
        info!(segments, "FakeTCP punch bare ACK interval configured");
    }
}

/// Microseconds since the first call: a clock an atomic can hold.
fn monotonic_micros() -> u64 {
    static EPOCH: std::sync::LazyLock<std::time::Instant> =
        std::sync::LazyLock::new(std::time::Instant::now);
    EPOCH.elapsed().as_micros() as u64
}

/// Whether punched FakeTCP sockets created from now on offer FEC (advertise
/// [`fec::CAPABLE_WINDOW`]) and use it with a peer that offers it. Off unless
/// an instance's `faketcp_fec` flag turns it on.
static FEC_ENABLED: AtomicBool = AtomicBool::new(false);

/// Turns FEC on or off for FakeTCP connections punched from now on.
pub fn set_fec_enabled(enabled: bool) {
    if FEC_ENABLED.swap(enabled, Ordering::Relaxed) != enabled {
        info!(enabled, "FakeTCP punch FEC configured");
    }
}

enum Envelope {
    /// A datagram, with its id when the sender numbers them.
    Datagram(Option<u32>),
    Parity,
    Report,
}

/// Splits one envelope header: (header length, kind). The FEC envelopes exist
/// only on a flow whose peer advertised them (`fec`).
fn envelope_header(data: &[u8], fec: bool) -> Option<(usize, Envelope)> {
    if data.len() >= PUNCH_HEADER_LEN && &data[..8] == PUNCH_MAGIC {
        Some((PUNCH_HEADER_LEN, Envelope::Datagram(None)))
    } else if data.len() >= PUNCH_REDUNDANT_HEADER_LEN && &data[..8] == PUNCH_REDUNDANT_MAGIC {
        Some((
            PUNCH_REDUNDANT_HEADER_LEN,
            Envelope::Datagram(Some(u32::from_be_bytes(data[12..16].try_into().unwrap()))),
        ))
    } else if fec && data.len() >= PUNCH_HEADER_LEN && &data[..8] == fec::PARITY_MAGIC {
        Some((PUNCH_HEADER_LEN, Envelope::Parity))
    } else if fec && data.len() >= PUNCH_HEADER_LEN && &data[..8] == fec::REPORT_MAGIC {
        Some((PUNCH_HEADER_LEN, Envelope::Report))
    } else {
        None
    }
}

/// Furthest ahead of the newest id an id may move the window at once. One
/// spoofed id could otherwise carry the window so far that every real id
/// after it counted as already delivered.
const REDUNDANT_MAX_JUMP: u32 = 4 * REDUNDANT_WINDOW;
/// Ids outside the window in a row, each near the one before, after which
/// the window moves to them: how a real stream comes back after an outage
/// longer than [`REDUNDANT_MAX_JUMP`] ids, or after a spoofed id moved the
/// window away from it.
const REDUNDANT_RESYNC: u32 = 8;

/// Accepts each redundant datagram id once. Ids that fall behind the newest
/// by a full window count as already delivered. Ids further ahead than
/// [`REDUNDANT_MAX_JUMP`] are refused and leave the window where it is,
/// until [`REDUNDANT_RESYNC`] ids outside it in a row agree on a new place.
#[derive(Default)]
pub(super) struct RedundantWindow {
    newest: Option<u32>,
    seen: [u64; (REDUNDANT_WINDOW / 64) as usize],
    /// The last id outside the window, and how many came in a row near it.
    outside: Option<(u32, u32)>,
}

impl RedundantWindow {
    fn slot(id: u32) -> (usize, u64) {
        let bit = id % REDUNDANT_WINDOW;
        ((bit / 64) as usize, 1 << (bit % 64))
    }

    pub(super) fn newest(&self) -> Option<u32> {
        self.newest
    }

    /// Whether `id` is inside the window and was accepted.
    pub(super) fn contains(&self, id: u32) -> bool {
        let (word, mask) = Self::slot(id);
        self.newest
            .is_some_and(|newest| newest.wrapping_sub(id) < REDUNDANT_WINDOW)
            && self.seen[word] & mask != 0
    }

    pub(super) fn accept(&mut self, id: u32) -> bool {
        let (word, mask) = Self::slot(id);
        let Some(newest) = self.newest else {
            self.newest = Some(id);
            self.seen[word] |= mask;
            return true;
        };
        let ahead = id.wrapping_sub(newest) as i32;
        if ahead > REDUNDANT_MAX_JUMP as i32 || ahead <= -(REDUNDANT_WINDOW as i32) {
            return self.outside_window(id);
        }
        self.outside = None;
        if ahead > 0 {
            if ahead as u32 >= REDUNDANT_WINDOW {
                self.seen = Default::default();
            } else {
                for step in 1..=ahead as u32 {
                    let (w, m) = Self::slot(newest.wrapping_add(step));
                    self.seen[w] &= !m;
                }
            }
            self.newest = Some(id);
            self.seen[word] |= mask;
            return true;
        }
        if self.seen[word] & mask != 0 {
            return false;
        }
        self.seen[word] |= mask;
        true
    }

    /// An id too far ahead or behind for the window. It is refused unless it
    /// completes a run of such ids that moves the window to it.
    fn outside_window(&mut self, id: u32) -> bool {
        let run = match self.outside {
            Some((last, run))
                if (id.wrapping_sub(last) as i32).unsigned_abs() < REDUNDANT_WINDOW =>
            {
                run + 1
            }
            _ => 1,
        };
        if run < REDUNDANT_RESYNC {
            self.outside = Some((id, run));
            return false;
        }
        self.outside = None;
        self.seen = Default::default();
        self.newest = Some(id);
        let (word, mask) = Self::slot(id);
        self.seen[word] |= mask;
        true
    }
}

struct TcpOptionIter<'a> {
    remaining: &'a [u8],
}

impl<'a> TcpOptionIter<'a> {
    fn new(options: &'a [u8]) -> Self {
        Self { remaining: options }
    }
}

impl<'a> Iterator for TcpOptionIter<'a> {
    type Item = (u8, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let kind = *self.remaining.first()?;
        if kind == TCP_OPTION_END {
            self.remaining = &[];
            return None;
        }
        if kind == TCP_OPTION_NOP {
            self.remaining = &self.remaining[1..];
            return Some((kind, &[]));
        }
        let Some(&length) = self.remaining.get(1) else {
            self.remaining = &[];
            return None;
        };
        let length = usize::from(length);
        if length < 2 || length > self.remaining.len() {
            self.remaining = &[];
            return None;
        }
        let payload = &self.remaining[2..length];
        self.remaining = &self.remaining[length..];
        Some((kind, payload))
    }
}

#[async_trait::async_trait]
pub trait Tun: Send + Sync + 'static {
    async fn recv(&self, packet: &mut BytesMut) -> Result<usize, std::io::Error>;
    fn try_send(&self, packet: &Bytes) -> Result<(), std::io::Error>;
    fn driver_type(&self) -> &'static str;
}

#[derive(Hash, Eq, PartialEq, Clone, Debug)]
struct AddrTuple {
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
}

impl AddrTuple {
    fn new(local_addr: SocketAddr, remote_addr: SocketAddr) -> AddrTuple {
        AddrTuple {
            local_addr,
            remote_addr,
        }
    }
}

#[derive(Default)]
struct StackState {
    tuples: HashMap<AddrTuple, flume::Sender<Bytes>>,
    closed: bool,
}

struct Shared {
    state: RwLock<StackState>,
    tun: Arc<dyn Tun>,
    tuples_purge: broadcast::Sender<AddrTuple>,
}

impl Shared {
    fn is_closed(&self) -> bool {
        self.state.read().unwrap().closed
    }

    fn mark_closed_and_clear_tuples(&self) -> usize {
        let mut state = self.state.write().unwrap();
        state.closed = true;
        let len = state.tuples.len();
        state.tuples.clear();
        len
    }
}

pub struct Stack {
    shared: Arc<Shared>,
    local_mac: MacAddr,
    reader_task: AbortOnDropHandle<()>,
}

#[derive(Hash, Eq, PartialEq, Clone, Copy, Debug)]
pub enum State {
    Idle,
    SynSent,
    Established,
    Capturing,
}

pub struct Socket {
    shared: Arc<Shared>,
    tun: Arc<dyn Tun>,
    incoming: flume::Receiver<Bytes>,
    local_addr: SocketAddr,
    remote_addr: SocketAddr,
    local_mac: MacAddr,
    remote_mac: AtomicCell<Option<MacAddr>>,
    seq: AtomicU32,
    ack: AtomicU32,
    last_ack: AtomicU32,
    state: AtomicCell<State>,
    captured_handshake: bool,
    /// A captured socket created while FEC was on: it advertises
    /// [`fec::CAPABLE_WINDOW`] and honours the peer's. Otherwise the window is
    /// 0xffff and a capable peer is treated like one that is not.
    fec_enabled: bool,
    /// Datagrams split out of a coalesced segment, returned one per recv.
    pending: std::sync::Mutex<std::collections::VecDeque<Bytes>>,
    tx_redundancy: TxRedundancy,
    tx_datagram_id: AtomicU32,
    rx_redundant: std::sync::Mutex<RedundantWindow>,
    /// Received segments a bare ACK may cover ([`set_ack_every`]); 1 on
    /// sockets that did not capture a handshake.
    ack_every: u32,
    /// Data segments received since this socket last sent anything.
    rx_unacked: AtomicU32,
    /// When this socket last sent anything ([`monotonic_micros`]).
    ack_sent_at: AtomicU64,
    /// Whether the peer advertised [`fec::CAPABLE_WINDOW`]; once seen, it
    /// holds for the life of the socket.
    peer_fec: AtomicBool,
    fec_tx: std::sync::Mutex<fec::Sender>,
    fec_rx: std::sync::Mutex<fec::Receiver>,
    /// Wakes the parity timer when a datagram opens a group.
    fec_wake: Arc<tokio::sync::Notify>,
    closed: tokio::sync::Notify,
}

/// A socket that represents a unique TCP connection between a server and client.
///
/// The `Socket` object itself satisfies `Sync` and `Send`, which means it can
/// be safely called within an async future.
///
/// To close a TCP connection that is no longer needed, simply drop this object
/// out of scope.
impl Socket {
    #[allow(clippy::too_many_arguments)]
    fn new(
        shared: Arc<Shared>,
        tun: Arc<dyn Tun>,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        local_mac: MacAddr,
        remote_mac: Option<MacAddr>,
        ack: Option<u32>,
        state: State,
    ) -> (Socket, flume::Sender<Bytes>) {
        let (incoming_tx, incoming_rx) = flume::bounded(MPMC_BUFFER_LEN);

        (
            Socket {
                shared,
                tun,
                incoming: incoming_rx,
                local_addr,
                remote_addr,
                local_mac,
                remote_mac: AtomicCell::new(remote_mac),
                seq: AtomicU32::new(0),
                ack: AtomicU32::new(ack.unwrap_or(0)),
                last_ack: AtomicU32::new(ack.unwrap_or(0)),
                state: AtomicCell::new(state),
                captured_handshake: state == State::Capturing,
                fec_enabled: state == State::Capturing && FEC_ENABLED.load(Ordering::Relaxed),
                pending: Default::default(),
                tx_redundancy: if state == State::Capturing {
                    TxRedundancy::current()
                } else {
                    TxRedundancy::SINGLE
                },
                tx_datagram_id: AtomicU32::new(0),
                rx_redundant: Default::default(),
                ack_every: if state == State::Capturing {
                    ACK_EVERY.load(Ordering::Relaxed)
                } else {
                    1
                },
                rx_unacked: AtomicU32::new(0),
                ack_sent_at: AtomicU64::new(monotonic_micros()),
                peer_fec: Default::default(),
                fec_tx: Default::default(),
                fec_rx: Default::default(),
                fec_wake: Default::default(),
                closed: tokio::sync::Notify::new(),
            },
            incoming_tx,
        )
    }

    /// A capture-owned socket has one raw receive owner in punch::Capture.
    /// Its sender is handed to that reader before connect/listen begins.
    pub(super) fn capturing(
        tun: Arc<dyn Tun>,
        local: SocketAddr,
        remote: SocketAddr,
        mac: Option<MacAddr>,
    ) -> (Self, flume::Sender<Bytes>) {
        let shared = Arc::new(Shared {
            state: RwLock::new(StackState::default()),
            tun: tun.clone(),
            tuples_purge: broadcast::channel(1).0,
        });
        let (socket, sender) = Self::new(
            shared.clone(),
            tun,
            local,
            remote,
            mac.unwrap_or_default(),
            None,
            None,
            State::Capturing,
        );
        (socket, sender)
    }

    #[cfg(test)]
    pub(super) fn set_tx_redundancy(&mut self, redundancy: TxRedundancy) {
        self.tx_redundancy = redundancy;
    }

    #[cfg(test)]
    pub(super) fn set_ack_every(&mut self, segments: u32) {
        self.ack_every = segments.clamp(1, MAX_ACK_EVERY);
    }

    #[cfg(test)]
    pub(super) fn set_fec(&mut self, enabled: bool) {
        self.fec_enabled = enabled && self.captured_handshake;
    }

    pub(super) fn finish_capture(&self, seq: u32, ack: u32, remote_mac: MacAddr) {
        self.seq.store(seq, Ordering::Relaxed);
        self.ack.store(ack, Ordering::Relaxed);
        self.last_ack.store(ack, Ordering::Relaxed);
        self.remote_mac.store(Some(remote_mac));
        self.state.store(State::Established);
    }

    fn build_tcp_packet(&self, flags: u8, payload: Option<&[u8]>) -> Bytes {
        let ack = self.ack.load(Ordering::Relaxed);
        self.last_ack.store(ack, Ordering::Relaxed);
        if self.ack_every > 1 {
            // Whatever goes out carries the ACK.
            self.rx_unacked.store(0, Ordering::Relaxed);
            self.ack_sent_at
                .store(monotonic_micros(), Ordering::Relaxed);
        }

        build_tcp_packet_with_window(
            self.local_mac,
            self.remote_mac.load().unwrap_or_default(),
            self.local_addr,
            self.remote_addr,
            self.seq.load(Ordering::Relaxed),
            ack,
            flags,
            if self.fec_enabled {
                fec::CAPABLE_WINDOW
            } else {
                0xffff
            },
            payload,
        )
    }

    /// Sends a datagram to the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the Tun socket returned an error
    /// and this socket must be closed.
    pub fn try_send(&self, payload: &[u8]) -> Option<()> {
        if self.state.load() != State::Established {
            return None;
        }
        if !self.captured_handshake {
            let buf = self.build_data_segment(payload);
            return self.tun.try_send(&buf).ok().and(Some(()));
        }
        if payload.is_empty() {
            return Some(());
        }
        // Leave room for IPv6 + TCP + the punch envelope.
        if payload.len() > 65_000 {
            return None;
        }
        let redundancy = self.tx_redundancy;
        // A capable peer gets every datagram numbered: parity groups and loss
        // reports are both counted in ids.
        let fec = self.peer_fec.load(Ordering::Relaxed);
        let mut framed = BytesMut::with_capacity(PUNCH_REDUNDANT_HEADER_LEN + payload.len());
        if redundancy.copies == 1 && !fec {
            framed.extend_from_slice(PUNCH_MAGIC);
            framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        } else {
            framed.extend_from_slice(PUNCH_REDUNDANT_MAGIC);
            framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            let id = if fec {
                // Numbered under the sender's lock, so a group's ids are
                // consecutive.
                let mut sender = self.fec_tx.lock().unwrap();
                let id = self.tx_datagram_id.fetch_add(1, Ordering::Relaxed);
                if sender.push(id, payload, time::Instant::now()) {
                    self.fec_wake.notify_one();
                }
                id
            } else {
                self.tx_datagram_id.fetch_add(1, Ordering::Relaxed)
            };
            framed.extend_from_slice(&id.to_be_bytes());
        }
        framed.extend_from_slice(payload);
        let first = self.build_data_segment(&framed);
        // Each copy is its own segment with fresh sequence space, so the path
        // sees ordinary forward data rather than retransmissions. Spacing the
        // copies keeps one short loss burst from taking all of them.
        for copy in 1..redundancy.copies_for(payload.len()) {
            let segment = self.build_data_segment(&framed);
            let delay = redundancy.spacing * u32::from(copy);
            match tokio::runtime::Handle::try_current() {
                Ok(runtime) if !delay.is_zero() => {
                    let tun = self.tun.clone();
                    runtime.spawn(async move {
                        time::sleep(delay).await;
                        let _ = tun.try_send(&segment);
                    });
                }
                _ => {
                    let _ = self.tun.try_send(&segment);
                }
            }
        }
        self.tun.try_send(&first).ok().and(Some(()))
    }

    fn build_data_segment(&self, payload: &[u8]) -> Bytes {
        let buf = self.build_tcp_packet(TCP_FLAG_ACK, Some(payload));
        self.seq.fetch_add(payload.len() as u32, Ordering::Relaxed);
        buf
    }

    /// Sends the parity that is due, each shard a segment of its own.
    /// Returns when the timer has to look again.
    fn send_due_parity(&self) -> Option<time::Instant> {
        loop {
            let timer = self.fec_tx.lock().unwrap().timer(time::Instant::now());
            match timer {
                fec::Timer::Idle => return None,
                fec::Timer::Wait(deadline) => return Some(deadline),
                fec::Timer::Send(group) => {
                    for envelope in group.parity_envelopes() {
                        let _ = self.tun.try_send(&self.build_data_segment(&envelope));
                    }
                }
            }
        }
    }

    /// Starts the task that sends parity on time and logs the FEC counters.
    /// It holds the socket weakly and ends with it.
    pub(super) fn spawn_fec_timer(self: &Arc<Self>) -> Option<AbortOnDropHandle<()>> {
        if !self.fec_enabled {
            return None;
        }
        let socket = Arc::downgrade(self);
        let wake = self.fec_wake.clone();
        Some(AbortOnDropHandle::new(tokio::spawn(async move {
            let mut stats = time::interval_at(
                time::Instant::now() + fec::STATS_INTERVAL,
                fec::STATS_INTERVAL,
            );
            loop {
                let Some(deadline) = socket.upgrade().map(|socket| socket.send_due_parity()) else {
                    return;
                };
                let parity = async {
                    match deadline {
                        Some(deadline) => time::sleep_until(deadline).await,
                        None => wake.notified().await,
                    }
                };
                tokio::select! {
                    _ = parity => {}
                    _ = stats.tick() => {
                        if let Some(socket) = socket.upgrade() {
                            socket.log_fec_stats();
                        }
                    }
                }
            }
        })))
    }

    /// The peer's report of what the wire lost of this socket's datagrams.
    /// It sets this socket's parity and tells the tunnel pacer how lossy the
    /// path to the peer is.
    fn on_loss_report(&self, body: &[u8]) {
        let (reported, rest) = {
            let mut sender = self.fec_tx.lock().unwrap();
            let reported = sender.on_report(body, time::Instant::now());
            (reported, sender.take_rest())
        };
        if let Some(rest) = rest {
            info!(
                local_addr = %self.local_addr,
                remote_addr = %self.remote_addr,
                rest_secs = rest.as_secs(),
                "FakeTCP parity rebuilds too little of what the path loses and rests"
            );
        }
        let Some(wire_loss) = reported else {
            return;
        };
        trace!(remote_addr = %self.remote_addr, wire_loss, "FakeTCP peer reported loss");
        easytier_core::tunnel::pacer::report_path_loss(self.remote_addr, wire_loss);
    }

    /// One line per interval in which FEC did something.
    fn log_fec_stats(&self) {
        let (parity_sent, parity_ratio, reported) = {
            let mut sender = self.fec_tx.lock().unwrap();
            let (parity_sent, reported) = sender.take_stats();
            (parity_sent, sender.ratio(time::Instant::now()), reported)
        };
        let (recovered, held, received) = self.fec_rx.lock().unwrap().take_stats();
        if parity_sent == 0 && recovered == 0 && reported.wire == 0 && received.wire == 0 {
            return;
        }
        info!(
            local_addr = %self.local_addr,
            remote_addr = %self.remote_addr,
            parity_sent,
            parity_ratio = (parity_ratio * 100.0).round() / 100.0,
            recovered,
            held,
            reported_wire_loss_percent = reported.wire_percent(),
            reported_residual_loss_percent = reported.residual_percent(),
            received_wire_loss_percent = received.wire_percent(),
            received_residual_loss_percent = received.residual_percent(),
            "FakeTCP FEC"
        );
    }

    pub fn close(&self) {
        if self.state.swap(State::Idle) == State::Established {
            let buf = self.build_tcp_packet(TCP_FLAG_RST, None);
            let _ = self.tun.try_send(&buf);
        }
        self.closed.notify_waiters();
    }

    /// Attempt to receive a datagram from the other end.
    ///
    /// This method takes `&self`, and it can be called safely by multiple threads
    /// at the same time.
    ///
    /// A return of `None` means the TCP connection is broken
    /// and this socket must be closed.
    pub async fn recv(&self, buf: &mut BytesMut) -> Option<usize> {
        tracing::trace!(
            "Socket recv called, local_addr: {:?}, remote_addr: {:?}",
            self.local_addr,
            self.remote_addr
        );
        loop {
            let closed = self.closed.notified();
            tokio::pin!(closed);
            closed.as_mut().enable();
            match self.state.load() {
                State::Established => {
                    if let Some(datagram) = self.pending.lock().unwrap().pop_front() {
                        buf.extend_from_slice(&datagram);
                        return Some(datagram.len());
                    }
                    // Datagrams held behind a gap go on when their wait is
                    // over, whether or not another segment arrives.
                    let hold = if self.peer_fec.load(Ordering::Relaxed) {
                        self.fec_rx.lock().unwrap().hold_deadline()
                    } else {
                        None
                    };
                    let received = match hold {
                        None => tokio::select! {
                            packet = self.incoming.recv_async() => packet,
                            _ = &mut closed => return None,
                        },
                        Some(deadline) => tokio::select! {
                            packet = self.incoming.recv_async() => packet,
                            _ = &mut closed => return None,
                            _ = time::sleep_until(deadline) => {
                                let mut released = Vec::new();
                                self.fec_rx
                                    .lock()
                                    .unwrap()
                                    .release(time::Instant::now(), &mut released);
                                self.pending.lock().unwrap().extend(released);
                                continue;
                            }
                        },
                    };
                    let Ok(raw_buf) = received else {
                        info!("Connection {} recv error", self);
                        return None;
                    };

                    let Some((src_mac, dst_mac, _v4_packet, tcp_packet)) =
                        parse_ip_packet(&raw_buf)
                    else {
                        trace!("Dropping malformed fake tcp packet for established socket");
                        continue;
                    };

                    tracing::trace!(
                        "Socket received TCP packet from {}({:?}) to {}({:?}): {:?}",
                        self.remote_addr,
                        src_mac,
                        self.local_addr,
                        dst_mac,
                        tcp_packet
                    );

                    self.remote_mac.store(Some(src_mac));

                    if self.captured_handshake {
                        if tcp_packet.rst() || tcp_packet.fin() {
                            self.state.store(State::Idle);
                            return None;
                        }
                        // Ignore handshake retransmits and decoy ACK/SACK
                        // feedback. Neither may rewind raw sequence progress
                        // or generate zero-filled application datagrams.
                        if tcp_packet.syn() || !tcp_packet.ack() {
                            continue;
                        }
                        let data = tcp_packet.payload();
                        // A bare ACK can also come from the peer's kernel,
                        // whose window says nothing about FakeTCP; payload
                        // comes from FakeTCP alone.
                        if self.fec_enabled
                            && !data.is_empty()
                            && tcp_packet.window_len() == fec::CAPABLE_WINDOW
                        {
                            self.peer_fec.store(true, Ordering::Relaxed);
                        }
                        let fec = self.peer_fec.load(Ordering::Relaxed);
                        if envelope_header(data, fec).is_none() {
                            continue;
                        }
                        // GRO/RSC may coalesce consecutive whole raw datagrams.
                        // Parse exact envelope boundaries, never scan for magic,
                        // and keep each envelope a separate datagram.
                        let now = time::Instant::now();
                        let mut remaining = data;
                        let mut datagrams = Vec::new();
                        let mut numbered = false;
                        while !remaining.is_empty() {
                            let Some((header, envelope)) = envelope_header(remaining, fec) else {
                                self.close();
                                return None;
                            };
                            let length =
                                u32::from_be_bytes(remaining[8..12].try_into().unwrap()) as usize;
                            let whole = length <= remaining.len() - header;
                            let id = match envelope {
                                Envelope::Datagram(id) => id,
                                Envelope::Parity | Envelope::Report => {
                                    // A bad FEC envelope costs only itself, or
                                    // the rest of the segment when its length
                                    // hides where the next envelope starts.
                                    if !whole {
                                        break;
                                    }
                                    let body = &remaining[header..header + length];
                                    if matches!(envelope, Envelope::Parity) {
                                        self.fec_rx.lock().unwrap().on_parity(
                                            body,
                                            &mut self.rx_redundant.lock().unwrap(),
                                            now,
                                            &mut datagrams,
                                        );
                                    } else {
                                        self.on_loss_report(body);
                                    }
                                    remaining = &remaining[header + length..];
                                    continue;
                                }
                            };
                            if length == 0 || !whole {
                                self.close();
                                return None;
                            }
                            let datagram = &remaining[header..header + length];
                            match id {
                                Some(id) if fec => {
                                    numbered = true;
                                    self.fec_rx.lock().unwrap().on_datagram(
                                        id,
                                        datagram,
                                        &mut self.rx_redundant.lock().unwrap(),
                                        now,
                                        &mut datagrams,
                                    );
                                }
                                Some(id) => {
                                    if self.rx_redundant.lock().unwrap().accept(id) {
                                        datagrams.push(Bytes::copy_from_slice(datagram));
                                    }
                                }
                                None => datagrams.push(Bytes::copy_from_slice(datagram)),
                            }
                            remaining = &remaining[header + length..];
                        }
                        let new_ack =
                            (tcp_packet.seq_number().0 as u32).wrapping_add(data.len() as u32);
                        let previous = self.ack.load(Ordering::Relaxed);
                        if (new_ack.wrapping_sub(previous) as i32) > 0 {
                            self.ack.store(new_ack, Ordering::Relaxed);
                        }
                        // Explicit raw ACK progress also works for one-way
                        // traffic after loss; it never depends on an opposite
                        // business datagram being sent.
                        if self.bare_ack_due() {
                            let _ = self
                                .tun
                                .try_send(&self.build_tcp_packet(TCP_FLAG_ACK, None));
                        }
                        if numbered {
                            let report = self
                                .fec_rx
                                .lock()
                                .unwrap()
                                .report(&self.rx_redundant.lock().unwrap(), now);
                            if let Some(report) = report {
                                let _ = self.tun.try_send(&self.build_data_segment(&report));
                            }
                        }
                        let mut datagrams = datagrams.into_iter();
                        let Some(first) = datagrams.next() else {
                            // Extra copies already delivered, or FEC envelopes
                            // that rebuilt nothing.
                            continue;
                        };
                        self.pending.lock().unwrap().extend(datagrams);
                        buf.extend_from_slice(&first);
                        return Some(first.len());
                    }

                    if tcp_packet.rst() {
                        info!("Connection {} reset by peer", self);
                        return None;
                    }

                    if tcp_packet.ack() && tcp_packet.payload().is_empty() {
                        self.seq
                            .store(tcp_packet.ack_number().0 as u32, Ordering::Relaxed);
                    }

                    let payload = tcp_packet.payload();

                    let new_ack =
                        (tcp_packet.seq_number().0 as u32).wrapping_add(payload.len() as u32);
                    self.ack.store(new_ack, Ordering::Relaxed);

                    for (kind, option_payload) in TcpOptionIter::new(tcp_packet.options()) {
                        if kind == TCP_OPTION_SACK {
                            // SACK 选项类型为 5
                            for chunk in option_payload.chunks(8) {
                                if chunk.len() != 8 {
                                    continue;
                                }
                                let left = tcp_packet.ack_number().0 as u32;
                                let right = u32::from_be_bytes(chunk[0..4].try_into().unwrap());
                                let len = right.wrapping_sub(left);

                                let sack_end = u32::from_be_bytes(chunk[4..8].try_into().unwrap());
                                if len == 0 || sack_end <= left {
                                    continue;
                                }

                                let send_len = std::cmp::min(len, 1400) as usize;
                                let data = vec![0u8; send_len];

                                let buf = build_tcp_packet(
                                    self.local_mac,
                                    self.remote_mac.load().unwrap_or_default(),
                                    self.local_addr,
                                    self.remote_addr,
                                    left,
                                    self.ack.load(Ordering::Relaxed),
                                    TCP_FLAG_ACK,
                                    Some(&data),
                                );

                                if let Err(e) = self.tun.try_send(&buf) {
                                    tracing::error!("Failed to send SACK response: {}", e);
                                }
                                break;
                            }
                        }
                    }

                    if payload.is_empty() {
                        continue;
                    }

                    buf.extend_from_slice(payload);

                    return Some(payload.len());
                }
                State::SynSent => {
                    let Ok(Ok(buf)) = time::timeout(TIMEOUT, self.incoming.recv_async()).await
                    else {
                        info!("Waiting for client SYN + ACK timed out");
                        return None;
                    };
                    let Some((src_mac, _dst_mac, _v4_packet, tcp_packet)) = parse_ip_packet(&buf)
                    else {
                        trace!("Dropping malformed fake tcp packet during handshake");
                        continue;
                    };

                    if tcp_packet.rst() {
                        tracing::trace!("Connection {} reset by peer", self);
                        return None;
                    }

                    if tcp_packet.syn() && tcp_packet.ack() {
                        // found our SYN + ACK
                        self.seq
                            .store(tcp_packet.ack_number().0 as u32, Ordering::Relaxed);
                        self.ack.store(
                            (tcp_packet.seq_number().0 as u32).wrapping_add(1),
                            Ordering::Relaxed,
                        );
                        self.remote_mac.store(Some(src_mac));
                        self.state.store(State::Established);
                        return Some(0);
                    }
                }

                State::Idle | State::Capturing => return None,
            }
        }
    }

    /// Whether the data segment just received needs a bare ACK: always with
    /// `ack_every` 1; otherwise once `ack_every` segments arrived since this
    /// socket last sent anything, or [`ACK_MAX_DELAY`] passed.
    fn bare_ack_due(&self) -> bool {
        if self.ack_every <= 1 {
            return true;
        }
        let unacked = self.rx_unacked.fetch_add(1, Ordering::Relaxed) + 1;
        unacked >= self.ack_every
            || monotonic_micros().saturating_sub(self.ack_sent_at.load(Ordering::Relaxed))
                >= ACK_MAX_DELAY.as_micros() as u64
    }

    pub(super) fn validate_write(&self, length: usize) -> std::io::Result<()> {
        if self.captured_handshake {
            if self.state.load() != State::Established || self.incoming.is_disconnected() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "FakeTCP punch socket closed",
                ));
            }
            if length > 65_000 {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "FakeTCP punch datagram too large",
                ));
            }
        }
        Ok(())
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn remote_addr(&self) -> SocketAddr {
        self.remote_addr
    }
}

impl Drop for Socket {
    /// Drop the socket and close the TCP connection
    fn drop(&mut self) {
        let tuple = AddrTuple::new(self.local_addr, self.remote_addr);
        // dissociates ourself from the dispatch map
        let (removed, closed) = {
            let mut state = self.shared.state.write().unwrap();
            (state.tuples.remove(&tuple).is_some(), state.closed)
        };
        if !removed && !self.captured_handshake {
            if closed {
                trace!(?tuple, "Fake TCP tuple already removed after stack closed");
            } else {
                warn!(?tuple, "Fake TCP tuple missing while dropping socket");
            }
        }
        // purge cache
        let _ = self.shared.tuples_purge.send(tuple);

        if !self.captured_handshake || self.state.load() == State::Established {
            let buf = build_tcp_packet(
                self.local_mac,
                self.remote_mac.load().unwrap_or_default(),
                self.local_addr,
                self.remote_addr,
                self.seq.load(Ordering::Relaxed),
                0,
                TCP_FLAG_RST,
                None,
            );
            if let Err(e) = self.tun.try_send(&buf) {
                warn!("Unable to send RST to remote end: {}", e);
            }
        }

        info!("Fake TCP connection to {} closed", self);
    }
}

impl fmt::Display for Socket {
    /// User-friendly string representation of the socket
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "(Fake TCP connection from {} to {})",
            self.local_addr, self.remote_addr
        )
    }
}

/// A userspace TCP state machine
impl Stack {
    /// Create a new stack, `tun` is an array of [`Tun`](tokio_tun::Tun).
    /// When more than one [`Tun`](tokio_tun::Tun) object is passed in, same amount
    /// of reader will be spawned later. This allows user to utilize the performance
    /// benefit of Multiqueue Tun support on machines with SMP.
    pub fn new(tun: Arc<dyn Tun>, local_mac: Option<MacAddr>) -> Stack {
        let (tuples_purge_tx, _tuples_purge_rx) = broadcast::channel(16);
        let shared = Arc::new(Shared {
            state: RwLock::new(StackState::default()),
            tun: tun.clone(),
            tuples_purge: tuples_purge_tx.clone(),
        });

        let t = tokio::spawn(Stack::reader_task(
            tun,
            shared.clone(),
            tuples_purge_tx.subscribe(),
        ));

        Stack {
            shared,
            local_mac: local_mac.unwrap_or_default(),
            reader_task: AbortOnDropHandle::new(t),
        }
    }

    /// Returns the driver type of the stack.
    pub fn driver_type(&self) -> &'static str {
        self.shared.tun.driver_type()
    }

    pub fn is_closed(&self) -> bool {
        self.shared.is_closed() || self.reader_task.is_finished()
    }

    pub fn try_alloc_established_socket(
        &self,
        local_addr: SocketAddr,
        remote_addr: SocketAddr,
        state: State,
    ) -> Option<Socket> {
        let tuple = AddrTuple::new(local_addr, remote_addr);
        let mut stack_state = self.shared.state.write().unwrap();
        if stack_state.closed || self.reader_task.is_finished() {
            stack_state.closed = true;
            warn!(
                ?tuple,
                "fake_tcp stack is closed, refusing to allocate socket"
            );
            return None;
        }
        let (sock, incoming) = Socket::new(
            self.shared.clone(),
            // self.shared.tun.choose(&mut rng).unwrap().clone(),
            self.shared.tun.clone(), // Simplification: just use the first tun
            local_addr,
            remote_addr,
            self.local_mac,
            None,
            Some(0), // Initial ACK
            state,
        );
        assert!(stack_state.tuples.insert(tuple, incoming).is_none());
        Some(sock)
    }

    async fn reader_task(
        tun: Arc<dyn Tun>,
        shared: Arc<Shared>,
        mut tuples_purge: broadcast::Receiver<AddrTuple>,
    ) {
        let mut tuples: HashMap<AddrTuple, flume::Sender<Bytes>> = HashMap::new();

        loop {
            let mut buf = BytesMut::new();

            tokio::select! {
                size = tun.recv(&mut buf) => {
                    let size = match size {
                        Ok(size) => size,
                        Err(e) => {
                            let shared_tuple_count = shared.mark_closed_and_clear_tuples();
                            let cached_tuple_count = tuples.len();
                            tuples.clear();
                            error!(
                                ?e,
                                driver_type = tun.driver_type(),
                                shared_tuple_count,
                                cached_tuple_count,
                                "fake_tcp tun recv failed, reader_task exiting"
                            );
                            break;
                        }
                    };
                    tracing::trace!(len = size, ?buf, "PnetTun received packet");
                    let buf = buf.split().freeze();

                    match parse_ip_packet(&buf) {
                        Some((_src_mac, _dst_mac, ip_packet, tcp_packet)) => {
                            let local_addr = SocketAddr::new(
                                ip_packet.get_destination(),
                                tcp_packet.dst_port(),
                            );
                            let remote_addr = SocketAddr::new(
                                ip_packet.get_source(),
                                tcp_packet.src_port(),
                            );

                            let tuple = AddrTuple::new(local_addr, remote_addr);
                            if let Some(c) = tuples.get(&tuple) {
                                if c.send_async(buf).await.is_err() {
                                    trace!("Cache hit, but receiver already closed, dropping packet");
                                }

                                continue;

                                // If not Ok, receiver has been closed and just fall through to the slow
                                // path below
                            } else {
                                trace!("Cache miss, checking the shared tuples table for connection");
                                let sender = {
                                    let state = shared.state.read().unwrap();
                                    state.tuples.get(&tuple).cloned()
                                };

                                if let Some(c) = sender {
                                    trace!("Storing connection information into local tuples");
                                    tuples.insert(tuple, c.clone());
                                    if let Err(e) = c.send_async(buf).await {
                                        trace!("Error sending packet to connection: {:?}", e);
                                    }
                                    continue;
                                }
                            }

                            if tcp_packet.rst() {
                                info!("Unknown RST TCP packet from {}, ignoring", remote_addr);
                                continue;
                            } else {
                                trace!("Unknown TCP packet from {}, ignoring", remote_addr);
                                continue;
                            }
                        }
                        None => {
                            trace!("Dropping packet with no IP/TCP header");
                            continue;
                        }
                    }
                },
                tuple = tuples_purge.recv() => {
                    match tuple {
                        Ok(tuple) => {
                            tuples.remove(&tuple);
                            trace!("Removed cached tuple: {:?}", tuple);
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            let cached_tuple_count = tuples.len();
                            tuples.clear();
                            warn!(
                                skipped,
                                cached_tuple_count,
                                "fake_tcp tuples purge receiver lagged, cleared local cache"
                            );
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            let shared_tuple_count = shared.mark_closed_and_clear_tuples();
                            let cached_tuple_count = tuples.len();
                            tuples.clear();
                            warn!(
                                shared_tuple_count,
                                cached_tuple_count,
                                "fake_tcp tuples purge channel closed, reader_task exiting"
                            );
                            break;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    use tokio::{
        sync::Notify,
        time::{Duration, timeout},
    };

    #[test]
    fn tcp_option_iterator_preserves_all_sack_blocks() {
        for block_count in 1..=4_u32 {
            let mut options = vec![TCP_OPTION_NOP, TCP_OPTION_SACK, (2 + block_count * 8) as u8];
            for block in 0..block_count {
                options.extend_from_slice(&(100 + block * 10).to_be_bytes());
                options.extend_from_slice(&(110 + block * 10).to_be_bytes());
            }
            options.push(TCP_OPTION_END);

            let parsed = TcpOptionIter::new(&options).collect::<Vec<_>>();
            assert_eq!(parsed[0], (TCP_OPTION_NOP, &[][..]));
            assert_eq!(parsed[1].0, TCP_OPTION_SACK);
            assert_eq!(parsed[1].1.len(), block_count as usize * 8);
            let last = parsed[1].1.len() - 8;
            assert_eq!(
                u32::from_be_bytes(parsed[1].1[last..last + 4].try_into().unwrap()),
                100 + (block_count - 1) * 10
            );
            assert_eq!(
                u32::from_be_bytes(parsed[1].1[last + 4..last + 8].try_into().unwrap()),
                110 + (block_count - 1) * 10
            );
        }
    }

    #[test]
    fn tcp_option_iterator_stops_at_end_or_malformed_length() {
        assert_eq!(
            TcpOptionIter::new(&[TCP_OPTION_END, TCP_OPTION_SACK, 2]).count(),
            0
        );
        assert_eq!(TcpOptionIter::new(&[TCP_OPTION_SACK]).count(), 0);
        assert_eq!(TcpOptionIter::new(&[TCP_OPTION_SACK, 1]).count(), 0);
        assert_eq!(TcpOptionIter::new(&[TCP_OPTION_SACK, 10, 0, 0]).count(), 0);
    }

    #[test]
    fn redundant_window_accepts_each_id_once_across_wrap() {
        let mut window = RedundantWindow::default();
        let start = u32::MAX - 2;
        assert!(window.accept(start));
        assert!(!window.accept(start));
        // Out of order within the window, across the u32 wrap.
        assert!(window.accept(start.wrapping_add(3)));
        assert!(window.accept(start.wrapping_add(1)));
        assert!(!window.accept(start.wrapping_add(1)));
        assert!(!window.accept(start.wrapping_add(3)));
        // A jump clears reused slots but leaves recent ids marked.
        let newest = start.wrapping_add(3 + REDUNDANT_WINDOW - 1);
        assert!(window.accept(newest));
        assert!(!window.accept(start.wrapping_add(3)));
        assert!(window.accept(start.wrapping_add(4)));
        // Ids a full window behind the newest count as delivered.
        assert!(!window.accept(start.wrapping_add(2)));
        assert!(window.accept(newest.wrapping_add(REDUNDANT_WINDOW * 3)));
        assert!(!window.accept(newest));
    }

    #[test]
    fn a_spoofed_far_id_does_not_move_the_redundant_window() {
        let mut window = RedundantWindow::default();
        for id in 0..100 {
            assert!(window.accept(id));
        }
        // Spoofed ids too far ahead are refused and move nothing.
        assert!(!window.accept(0x8000_0000));
        assert!(!window.accept(99 + REDUNDANT_MAX_JUMP + 1));
        assert_eq!(window.newest(), Some(99));
        for id in 100..200 {
            assert!(window.accept(id));
        }
        assert!(!window.accept(150));

        // A spoofed id within reach still moves the window. The real ids it
        // left behind bring the window back after REDUNDANT_RESYNC of them.
        assert!(window.accept(199 + REDUNDANT_MAX_JUMP));
        for id in 200..200 + REDUNDANT_RESYNC - 1 {
            assert!(!window.accept(id));
        }
        assert!(window.accept(200 + REDUNDANT_RESYNC - 1));
        assert_eq!(window.newest(), Some(200 + REDUNDANT_RESYNC - 1));
        for id in 200 + REDUNDANT_RESYNC..300 {
            assert!(window.accept(id));
        }

        // A real stream back after an outage longer than the reach loses
        // the first REDUNDANT_RESYNC - 1 ids.
        let back = 300 + 10 * REDUNDANT_MAX_JUMP;
        for id in back..back + REDUNDANT_RESYNC - 1 {
            assert!(!window.accept(id));
        }
        assert!(window.accept(back + REDUNDANT_RESYNC - 1));
        assert!(window.accept(back + REDUNDANT_RESYNC));

        // Spoofed ids between real ones never add up to a run, nor do ids
        // that lie far apart.
        let mut id = back + REDUNDANT_RESYNC + 1;
        for spoof in 0..4 * REDUNDANT_RESYNC {
            assert!(!window.accept(id.wrapping_add(0x4000_0000 + spoof)));
            assert!(window.accept(id));
            id += 1;
        }
        for spoof in 1..=4 * REDUNDANT_RESYNC {
            assert!(!window.accept(id.wrapping_add(spoof * 0x0100_0000)));
        }
        assert_eq!(window.newest(), Some(id - 1));
        assert!(!window.accept(id - 1));
        assert!(window.accept(id));
    }

    #[derive(Default)]
    struct FailingTun {
        fail: Notify,
    }

    impl FailingTun {
        fn fail(&self) {
            self.fail.notify_one();
        }
    }

    #[async_trait::async_trait]
    impl Tun for FailingTun {
        async fn recv(&self, _packet: &mut BytesMut) -> Result<usize, io::Error> {
            self.fail.notified().await;
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "test tun closed"))
        }

        fn try_send(&self, _packet: &Bytes) -> Result<(), io::Error> {
            Ok(())
        }

        fn driver_type(&self) -> &'static str {
            "test"
        }
    }

    #[tokio::test]
    async fn reader_task_closes_sockets_on_tun_recv_error() {
        let tun = Arc::new(FailingTun::default());
        let mut stack = Stack::new(tun.clone(), None);
        let socket = stack
            .try_alloc_established_socket(
                SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 10_000),
                SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 20_000),
                State::Established,
            )
            .expect("socket allocation should succeed before tun failure");

        tun.fail();

        let join_result = timeout(Duration::from_secs(1), &mut stack.reader_task)
            .await
            .expect("reader task should exit after tun recv error");
        assert!(join_result.is_ok());
        assert!(stack.is_closed());

        let mut buf = BytesMut::new();
        let recv_result = timeout(Duration::from_secs(1), socket.recv(&mut buf))
            .await
            .expect("socket recv should not hang after reader task exits");
        assert_eq!(recv_result, None);

        let new_socket = stack.try_alloc_established_socket(
            SocketAddr::new(Ipv4Addr::LOCALHOST.into(), 10_001),
            SocketAddr::new(Ipv4Addr::new(192, 0, 2, 1).into(), 20_001),
            State::Established,
        );
        assert!(new_socket.is_none());

        drop(socket);
    }

    #[test]
    fn tx_redundancy_clamps_copies_and_spacing() {
        assert_eq!(
            TxRedundancy::clamped(0, time::Duration::from_millis(5)),
            TxRedundancy::SINGLE
        );
        assert_eq!(
            TxRedundancy::clamped(1, time::Duration::from_millis(5)),
            TxRedundancy::SINGLE
        );
        assert_eq!(
            TxRedundancy::clamped(2, time::Duration::from_millis(2)),
            TxRedundancy::new(2, time::Duration::from_millis(2))
        );
        assert_eq!(
            TxRedundancy::clamped(9, time::Duration::from_secs(1)),
            TxRedundancy::new(MAX_TX_COPIES, time::Duration::from_millis(20))
        );
    }
}
