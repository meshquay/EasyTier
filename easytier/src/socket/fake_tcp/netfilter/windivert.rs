use std::borrow::Cow;
use std::cell::UnsafeCell;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::time::{Duration, Instant};

use anyhow::Context as _;
use bytes::{Bytes, BytesMut};
use tokio::sync::Mutex;
use windivert::error::WinDivertError;
use windivert::packet::WinDivertPacket;
use windivert::prelude::{WinDivertFlags, WinDivertShutdownMode};
use windivert::{WinDivert, layer};

use crate::socket::fake_tcp::stack;

/// Flags every handle here opens with. WINDIVERT_FLAG_NO_INSTALLS: the Giga
/// client and gateway install and start the driver service themselves, so a
/// missing driver fails the open instead of installing a driver from beside
/// the executable.
fn open_flags() -> WinDivertFlags {
    WinDivertFlags::default().set_no_installs()
}

struct WinDivertReader {
    inner: UnsafeCell<WinDivert<layer::NetworkLayer>>,
}

unsafe impl Send for WinDivertReader {}
unsafe impl Sync for WinDivertReader {}

impl WinDivertReader {
    fn new(inner: WinDivert<layer::NetworkLayer>) -> Self {
        Self {
            inner: UnsafeCell::new(inner),
        }
    }

    fn recv<'a>(
        &self,
        buffer: Option<&'a mut [u8]>,
    ) -> Result<WinDivertPacket<'a, layer::NetworkLayer>, WinDivertError> {
        let inner = unsafe { &*self.inner.get() };
        inner.recv(buffer)
    }

    fn shutdown(&self) -> anyhow::Result<()> {
        let inner = unsafe { &mut *self.inner.get() };
        inner
            .shutdown(WinDivertShutdownMode::Recv)
            .with_context(|| "WinDivertReader shutdown failed")?;
        Ok(())
    }

    fn close(&self) -> anyhow::Result<()> {
        let inner = unsafe { &mut *self.inner.get() };
        inner
            .close(windivert::CloseAction::Nothing)
            .with_context(|| "WinDivertReader close failed")?;
        Ok(())
    }
}

impl Drop for WinDivertReader {
    fn drop(&mut self) {
        if let Err(e) = self.close() {
            tracing::error!("WinDivertReader close failed: {:?}", e);
        }
    }
}

/// What the capture thread needs from its sniffing handle. A trait so the
/// error paths of [`WinDivertTun::start`] run in tests without the driver.
trait CaptureReader: Send + Sync + 'static {
    /// Blocks for the next captured IP packet.
    fn recv_packet<'a>(&self, buffer: &'a mut [u8]) -> Result<Cow<'a, [u8]>, WinDivertError>;
    /// Makes a blocked and every later `recv_packet` fail.
    fn shutdown_recv(&self) -> anyhow::Result<()>;
}

impl CaptureReader for WinDivertReader {
    fn recv_packet<'a>(&self, buffer: &'a mut [u8]) -> Result<Cow<'a, [u8]>, WinDivertError> {
        self.recv(Some(buffer)).map(|packet| packet.data)
    }

    fn shutdown_recv(&self) -> anyhow::Result<()> {
        self.shutdown()
    }
}

/// The injection handle. Dropping it closes it, on every path.
struct WinDivertInjector(WinDivert<layer::NetworkLayer>);

impl Drop for WinDivertInjector {
    fn drop(&mut self) {
        if let Err(e) = self.0.close(windivert::CloseAction::Nothing) {
            tracing::error!("WinDivertSender close failed: {:?}", e);
        }
    }
}

/// Packets waiting for the send thread; about 0.4 s of 100 Mbps video.
const SEND_QUEUE_LEN: usize = 4096;
const SLOW_SEND: Duration = Duration::from_millis(200);

pub struct WinDivertTun {
    recv_queue: Mutex<tokio::sync::mpsc::Receiver<Vec<u8>>>,
    send_queue: SyncSender<Vec<u8>>,
    reader: Arc<dyn CaptureReader>,
}

impl Drop for WinDivertTun {
    fn drop(&mut self) {
        // Dropping send_queue ends the send thread, which closes its handle.
        if let Err(e) = self.reader.shutdown_recv() {
            tracing::error!("WinDivertReader shutdown failed: {:?}", e);
        }
    }
}

impl WinDivertTun {
    pub fn new(src_addr: Option<SocketAddr>, dst_addr: SocketAddr) -> io::Result<Self> {
        Self::with_filter(build_filter(src_addr, dst_addr)?)
    }

    /// Punch capture needs both directions of the kernel decoy handshake on
    /// the fixed local port; the capture loop narrows to the remote peer.
    pub(in crate::socket::fake_tcp) fn new_punch(local: SocketAddr) -> io::Result<Self> {
        Self::with_filter(build_punch_filter(local))
    }

    fn with_filter(filter: String) -> io::Result<Self> {
        tracing::debug!(%filter, "WinDivertTun created with filter");
        Self::start(
            // Sniff mode: 1 (WINDIVERT_FLAG_SNIFF)
            // Layer: Network (0)
            // Priority: 0
            || {
                WinDivert::network(&filter, 0, open_flags().set_sniff())
                    .map(WinDivertReader::new)
                    .map_err(io::Error::other)
            },
            // Injection handle: filter "false" captures nothing.
            || {
                WinDivert::network("false", 0, open_flags())
                    .map(WinDivertInjector)
                    .map_err(io::Error::other)
            },
        )
    }

    /// Opens the capture handle and starts its thread, then the injection
    /// handle and its thread. When a later step fails, the capture is shut
    /// down, its thread joined and its handle closed before the error returns.
    fn start<R: CaptureReader>(
        open_reader: impl FnOnce() -> io::Result<R>,
        open_injector: impl FnOnce() -> io::Result<WinDivertInjector>,
    ) -> io::Result<Self> {
        let (tx, rx) = tokio::sync::mpsc::channel(super::DRIVER_QUEUE_LEN);
        let reader: Arc<dyn CaptureReader> = Arc::new(open_reader()?);
        // A failed spawn drops the closure and with it the thread's reference.
        let capture = spawn_capture_thread(reader.clone(), tx)?;
        match open_injector().and_then(spawn_send_thread) {
            Ok(send_queue) => Ok(Self {
                recv_queue: Mutex::new(rx),
                send_queue,
                reader,
            }),
            Err(error) => {
                stop_capture(&*reader, rx, capture);
                // The last reference: dropping it closes the capture handle.
                drop(reader);
                Err(error)
            }
        }
    }
}

fn spawn_capture_thread(
    reader: Arc<dyn CaptureReader>,
    tx: tokio::sync::mpsc::Sender<Vec<u8>>,
) -> io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("windivert-recv".into())
        .spawn(move || {
            let mut buffer = vec![0u8; 65536];
            loop {
                match reader.recv_packet(&mut buffer) {
                    Ok(data) => {
                        let mut eth_data = vec![0u8; 14 + data.len()];
                        // Set EtherType
                        if !data.is_empty() && data[0] >> 4 == 4 {
                            eth_data[12] = 0x08;
                            eth_data[13] = 0x00;
                        } else {
                            eth_data[12] = 0x86;
                            eth_data[13] = 0xDD;
                        }
                        eth_data[14..].copy_from_slice(&data);

                        let started = Instant::now();
                        if tx.blocking_send(eth_data).is_err() {
                            break;
                        }
                        let waited = started.elapsed();
                        if waited >= SLOW_SEND {
                            tracing::warn!(
                                ?waited,
                                "WinDivert capture queue was full; the FakeTCP reader stopped draining"
                            );
                        }
                    }
                    Err(error) => {
                        tracing::error!(?error, "WinDivert recv failed");
                        break;
                    }
                }
            }
        })
}

/// WinDivertSend blocks until the stack accepts the packet, so it runs on its
/// own thread and never on the node's single runtime thread.
fn spawn_send_thread(sender: WinDivertInjector) -> io::Result<SyncSender<Vec<u8>>> {
    let (send_queue, send_rx) = sync_channel::<Vec<u8>>(SEND_QUEUE_LEN);
    std::thread::Builder::new()
        .name("windivert-send".into())
        .spawn(move || {
            for ip_data in send_rx {
                let mut pkt = unsafe { WinDivertPacket::<layer::NetworkLayer>::new(ip_data) };
                pkt.address.set_outbound(true);
                let started = Instant::now();
                if let Err(e) = sender.0.send(&pkt) {
                    tracing::warn!("WinDivert send failed: {}", e);
                }
                let took = started.elapsed();
                if took >= SLOW_SEND {
                    tracing::warn!(?took, "WinDivert send was slow");
                }
            }
            // Dropping the injector closes its handle.
        })?;
    Ok(send_queue)
}

/// Ends a capture thread that has no tun to feed: shutdown wakes a blocked
/// recv, and closing the queue fails a send blocked on a full queue.
fn stop_capture(
    reader: &dyn CaptureReader,
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    thread: std::thread::JoinHandle<()>,
) {
    drop(rx);
    if let Err(e) = reader.shutdown_recv() {
        // Without the shutdown recv may block until the next packet, which
        // then finds the queue closed. Do not wait for that.
        tracing::error!("WinDivertReader shutdown failed: {:?}", e);
        return;
    }
    if thread.join().is_err() {
        tracing::error!("WinDivert capture thread panicked");
    }
}

/// Drops a punched flow's inbound data and ACK segments before the Windows TCP
/// stack sees them. The capture handle (priority 0) copies them first; this
/// handle sits below it. Without it the kernel decoy socket answers every
/// out-of-window segment with an ACK of its own, about two per video packet.
/// SYN, FIN and RST still pass, so decoy EOF keeps closing the raw socket.
pub(crate) struct KernelInboundDrop {
    handle: std::sync::Mutex<WinDivert<layer::NetworkLayer>>,
}

impl KernelInboundDrop {
    pub(crate) fn new(local: SocketAddr, remote: SocketAddr) -> io::Result<Self> {
        let filter = build_kernel_inbound_filter(local, remote)?;
        let handle =
            WinDivert::network(&filter, -1, open_flags().set_drop()).map_err(io::Error::other)?;
        tracing::info!(%filter, "FakeTCP kernel inbound drop installed");
        Ok(Self {
            handle: std::sync::Mutex::new(handle),
        })
    }
}

impl Drop for KernelInboundDrop {
    fn drop(&mut self) {
        if let Ok(handle) = self.handle.get_mut()
            && let Err(e) = handle.close(windivert::CloseAction::Nothing)
        {
            tracing::error!("FakeTCP kernel inbound drop close failed: {:?}", e);
        }
    }
}

fn build_kernel_inbound_filter(local: SocketAddr, remote: SocketAddr) -> io::Result<String> {
    let (src, dst) = match (local, remote) {
        (SocketAddr::V4(_), SocketAddr::V4(_)) => ("ip.SrcAddr", "ip.DstAddr"),
        (SocketAddr::V6(_), SocketAddr::V6(_)) => ("ipv6.SrcAddr", "ipv6.DstAddr"),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "local/remote addr family mismatch",
            ));
        }
    };
    Ok(format!(
        "inbound and tcp and {src} == {} and tcp.SrcPort == {} and {dst} == {} and tcp.DstPort == {} \
         and tcp.Syn == 0 and tcp.Fin == 0 and tcp.Rst == 0",
        remote.ip(),
        remote.port(),
        local.ip(),
        local.port()
    ))
}

fn build_punch_filter(local: SocketAddr) -> String {
    let (src, dst) = match local {
        SocketAddr::V4(_) => ("ip.SrcAddr", "ip.DstAddr"),
        SocketAddr::V6(_) => ("ipv6.SrcAddr", "ipv6.DstAddr"),
    };
    let (ip, port) = (local.ip(), local.port());
    format!(
        "tcp and (({src} == {ip} and tcp.SrcPort == {port}) or ({dst} == {ip} and tcp.DstPort == {port}))"
    )
}

fn build_filter(src_addr: Option<SocketAddr>, dst_addr: SocketAddr) -> io::Result<String> {
    if let Some(src_addr) = src_addr
        && src_addr.is_ipv4() != dst_addr.is_ipv4()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "src/dst addr family mismatch",
        ));
    }

    let mut filters = Vec::with_capacity(5);
    filters.push("tcp".to_owned());

    match dst_addr {
        SocketAddr::V4(addr) => {
            filters.push(format!("ip.DstAddr == {}", addr.ip()));
            filters.push(format!("tcp.DstPort == {}", addr.port()));
        }
        SocketAddr::V6(addr) => {
            filters.push(format!("ipv6.DstAddr == {}", addr.ip()));
            filters.push(format!("tcp.DstPort == {}", addr.port()));
        }
    }

    if let Some(src_addr) = src_addr {
        match src_addr {
            SocketAddr::V4(addr) => {
                filters.push(format!("ip.SrcAddr == {}", addr.ip()));
                filters.push(format!("tcp.SrcPort == {}", addr.port()));
            }
            SocketAddr::V6(addr) => {
                filters.push(format!("ipv6.SrcAddr == {}", addr.ip()));
                filters.push(format!("tcp.SrcPort == {}", addr.port()));
            }
        }
    }

    Ok(filters.join(" and "))
}

#[async_trait::async_trait]
impl stack::Tun for WinDivertTun {
    async fn recv(&self, packet: &mut BytesMut) -> Result<usize, std::io::Error> {
        let mut rx = self.recv_queue.lock().await;
        match rx.recv().await {
            Some(data) => {
                packet.extend_from_slice(&data);
                Ok(data.len())
            }
            None => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "Channel closed",
            )),
        }
    }

    fn try_send(&self, packet: &Bytes) -> Result<(), std::io::Error> {
        // Strip ethernet header
        if packet.len() < 14 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Packet too short",
            ));
        }
        match self.send_queue.try_send(packet[14..].to_vec()) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "WinDivert send queue full",
            )),
            Err(TrySendError::Disconnected(_)) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "WinDivert send thread exited",
            )),
        }
    }

    fn driver_type(&self) -> &'static str {
        "windivert"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    const NO_INSTALLS: u64 = 0x0010;

    #[test]
    fn every_handle_opens_without_installing_the_driver() {
        for flags in [
            open_flags(),
            open_flags().set_sniff(),
            open_flags().set_drop(),
        ] {
            assert_eq!(u64::from(flags) & NO_INSTALLS, NO_INSTALLS);
        }
        // No handle builds its flags any other way: open_flags() is the only
        // place that names a WinDivertFlags constructor.
        let source = include_str!("windivert.rs");
        assert_eq!(source.matches(concat!("WinDivertFlags", "::")).count(), 1);
    }

    /// A capture handle without the driver. Its recv blocks until shutdown
    /// or, when `flood` is set, returns a packet on every call until then.
    struct FakeReader {
        flood: bool,
        shut: std::sync::Mutex<bool>,
        wake: std::sync::Condvar,
        recvs: Arc<AtomicUsize>,
        closed: Arc<AtomicBool>,
    }

    impl FakeReader {
        fn new(flood: bool) -> (Self, Arc<AtomicUsize>, Arc<AtomicBool>) {
            let recvs = Arc::new(AtomicUsize::new(0));
            let closed = Arc::new(AtomicBool::new(false));
            let reader = Self {
                flood,
                shut: std::sync::Mutex::new(false),
                wake: std::sync::Condvar::new(),
                recvs: recvs.clone(),
                closed: closed.clone(),
            };
            (reader, recvs, closed)
        }
    }

    impl CaptureReader for FakeReader {
        fn recv_packet<'a>(&self, buffer: &'a mut [u8]) -> Result<Cow<'a, [u8]>, WinDivertError> {
            self.recvs.fetch_add(1, Ordering::SeqCst);
            let mut shut = self.shut.lock().unwrap();
            if self.flood && !*shut {
                buffer[0] = 0x45;
                return Ok(Cow::Borrowed(&buffer[..20]));
            }
            while !*shut {
                shut = self.wake.wait(shut).unwrap();
            }
            Err(io::Error::from(io::ErrorKind::BrokenPipe).into())
        }

        fn shutdown_recv(&self) -> anyhow::Result<()> {
            *self.shut.lock().unwrap() = true;
            self.wake.notify_all();
            Ok(())
        }
    }

    impl Drop for FakeReader {
        /// Stands for WinDivertReader's close of its handle.
        fn drop(&mut self) {
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    fn failed_injector_open() -> io::Result<WinDivertInjector> {
        Err(io::Error::other("injected injector open failure"))
    }

    /// The capture thread holds its own reference to the reader, so the fake
    /// handle can only be closed once that thread has ended.
    #[test]
    fn a_failed_injector_open_closes_a_blocked_capture_and_ends_its_thread() {
        let (reader, recvs, closed) = FakeReader::new(false);
        let opened = AtomicBool::new(false);
        let error = WinDivertTun::start(
            || Ok(reader),
            || {
                // Let the capture thread block in recv first.
                while recvs.load(Ordering::SeqCst) == 0 {
                    std::thread::yield_now();
                }
                opened.store(true, Ordering::SeqCst);
                failed_injector_open()
            },
        )
        .err()
        .unwrap();
        assert!(opened.load(Ordering::SeqCst));
        assert_eq!(error.to_string(), "injected injector open failure");
        assert!(closed.load(Ordering::SeqCst));
    }

    #[test]
    fn a_failed_injector_open_ends_a_capture_thread_blocked_on_a_full_queue() {
        let (reader, recvs, closed) = FakeReader::new(true);
        let error = WinDivertTun::start(
            || Ok(reader),
            || {
                // The queue is full and the thread waits to send one more.
                while recvs.load(Ordering::SeqCst) <= super::super::DRIVER_QUEUE_LEN {
                    std::thread::yield_now();
                }
                failed_injector_open()
            },
        )
        .err()
        .unwrap();
        assert_eq!(error.to_string(), "injected injector open failure");
        assert!(closed.load(Ordering::SeqCst));
    }

    #[test]
    fn a_failed_capture_open_starts_nothing() {
        let injector_opened = AtomicBool::new(false);
        let result = WinDivertTun::start::<FakeReader>(
            || Err(io::Error::other("injected capture open failure")),
            || {
                injector_opened.store(true, Ordering::SeqCst);
                failed_injector_open()
            },
        );
        assert_eq!(
            result.err().unwrap().to_string(),
            "injected capture open failure"
        );
        assert!(!injector_opened.load(Ordering::SeqCst));
    }
}
