use std::{
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use futures::SinkExt;
use tokio::{
    sync::{
        Notify,
        mpsc::{Permit, Receiver, Sender, channel, error::TrySendError},
    },
    task::JoinHandle,
};

use crate::{
    foundation::time::{Instant, sleep_until, timeout},
    packet::{PacketType, ZCPacket},
    proto::common::TunnelInfo,
    tunnel::{
        Tunnel, TunnelError, ZCPacketSink, ZCPacketStream,
        pacer::{Pacer, SUSPEND_DURATION, Verdict, pacing_enabled, path_loss},
    },
};

pub(crate) fn is_heartbeat(packet: &ZCPacket) -> bool {
    packet.peer_manager_header().is_some_and(|header| {
        header.packet_type == PacketType::Ping as u8 || header.packet_type == PacketType::Pong as u8
    })
}

#[derive(Clone)]
pub struct MpscTunnelSender {
    sender: Sender<ZCPacket>,
    heartbeat: Option<Sender<ZCPacket>>,
    /// Bytes waiting in the channels, which the forward task paces against.
    queued: Arc<AtomicUsize>,
    /// Tells the forward task that a packet found its channel full.
    full: Arc<Notify>,
}

impl MpscTunnelSender {
    fn new(sender: Sender<ZCPacket>, heartbeat: Option<Sender<ZCPacket>>) -> Self {
        Self {
            sender,
            heartbeat,
            queued: Arc::new(AtomicUsize::new(0)),
            full: Arc::new(Notify::new()),
        }
    }

    fn sender(&self, item: &ZCPacket) -> &Sender<ZCPacket> {
        if let Some(heartbeat) = &self.heartbeat
            && is_heartbeat(item)
        {
            return heartbeat;
        }
        &self.sender
    }

    pub async fn send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        let sender = self.sender(&item);
        let permit = match sender.try_reserve() {
            Ok(permit) => permit,
            Err(TrySendError::Full(())) => {
                // The forward task may be sleeping on a packet it paces,
                // which must not keep the senders waiting for room.
                self.full.notify_one();
                sender.reserve().await.map_err(|_| TunnelError::Shutdown)?
            }
            Err(TrySendError::Closed(())) => return Err(TunnelError::Shutdown),
        };
        self.enqueue(permit, item);
        Ok(())
    }

    pub fn try_send(&self, item: ZCPacket) -> Result<(), TunnelError> {
        let permit = self.sender(&item).try_reserve().map_err(|e| match e {
            TrySendError::Full(()) => {
                // A connection drops what finds its channel full instead of
                // waiting (PeerConn::send_msg); the paced packet must give way.
                self.full.notify_one();
                TunnelError::BufferFull
            }
            TrySendError::Closed(()) => TunnelError::Shutdown,
        })?;
        self.enqueue(permit, item);
        Ok(())
    }

    pub(crate) fn ordinary_queue_is_full(&self) -> bool {
        self.sender.capacity() == 0
    }

    // The bytes are counted before the packet becomes visible to the forward
    // task, so it never subtracts what has not been added yet. A batch counts
    // all its fragments.
    fn enqueue(&self, permit: Permit<'_, ZCPacket>, item: ZCPacket) {
        self.queued
            .fetch_add(item.batch_buf_len(), Ordering::Relaxed);
        permit.send(item);
        // A sender that does not wait yields to the forward task once the
        // channel is full; it must not find that task asleep on a paced packet.
        if self.ordinary_queue_is_full() {
            self.full.notify_one();
        }
    }
}

/// Only connection writers expand batches. Internal RPC rings keep one entry
/// per RPC. Ordinary fragments stay FIFO, including pre-encrypted relay traffic.
pub(crate) struct MpscTunnelReceiver {
    receiver: Receiver<ZCPacket>,
    heartbeat: Option<Receiver<ZCPacket>>,
    pending: std::vec::IntoIter<ZCPacket>,
    /// The senders' count of queued bytes. A packet leaves it as it leaves the
    /// queues, so a split batch leaves it one fragment at a time.
    queued: Arc<AtomicUsize>,
}

impl MpscTunnelReceiver {
    pub(crate) fn channel(connection: bool) -> (MpscTunnelSender, Self) {
        let (sender, receiver) = channel(32);
        let (heartbeat_tx, heartbeat_rx) = if connection {
            let (tx, rx) = channel(8);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let sender = MpscTunnelSender::new(sender, heartbeat_tx);
        let queued = sender.queued.clone();
        (
            sender,
            Self {
                receiver,
                heartbeat: heartbeat_rx,
                pending: Vec::new().into_iter(),
                queued,
            },
        )
    }

    fn expand(&mut self, mut packet: ZCPacket) -> ZCPacket {
        if self.heartbeat.is_some() {
            self.pending = packet.take_batch();
        }
        packet
    }

    fn dequeued(&self, packet: ZCPacket) -> ZCPacket {
        self.queued
            .fetch_sub(packet.batch_buf_len(), Ordering::Relaxed);
        packet
    }

    fn try_recv(&mut self) -> Option<ZCPacket> {
        if let Some(heartbeat) = &mut self.heartbeat
            && let Ok(packet) = heartbeat.try_recv()
        {
            return Some(self.dequeued(packet));
        }
        if let Some(packet) = self.pending.next() {
            return Some(self.dequeued(packet));
        }
        self.receiver
            .try_recv()
            .ok()
            .map(|packet| self.expand(packet))
            .map(|packet| self.dequeued(packet))
    }

    pub(crate) async fn recv(&mut self) -> Option<ZCPacket> {
        if let Some(packet) = self.try_recv() {
            return Some(packet);
        }
        let packet = if let Some(heartbeat) = &mut self.heartbeat {
            tokio::select! {
                biased;
                packet = heartbeat.recv() => packet,
                packet = self.receiver.recv() => packet,
            }
        } else {
            self.receiver.recv().await
        };
        packet
            .map(|packet| self.expand(packet))
            .map(|packet| self.dequeued(packet))
    }

    /// Whether the ordinary channel has no room left, so that its senders wait.
    fn ordinary_queue_is_full(&self) -> bool {
        self.receiver.capacity() == 0
    }

    pub(crate) fn close(&mut self) {
        self.receiver.close();
        if let Some(heartbeat) = &mut self.heartbeat {
            heartbeat.close();
        }
    }
}

/// Socket address the tunnel sends to, if its info names one.
fn remote_socket_addr(info: &TunnelInfo) -> Option<SocketAddr> {
    // A dialed tunnel keeps the URL it was asked for, which may hold a host
    // name, in `remote_addr`; the address it reached is the resolved one.
    [&info.resolved_remote_addr, &info.remote_addr]
        .into_iter()
        .flatten()
        .find_map(|addr| {
            let url = url::Url::try_from(addr).ok()?;
            let ip: IpAddr = url.host_str()?.trim_matches(['[', ']']).parse().ok()?;
            Some(SocketAddr::new(ip, url.port_or_known_default()?))
        })
}

/// Pacing state of the forward task, kept from one round to the next.
struct Pacing {
    pacer: Pacer,
    /// Address the path's loss is reported under. A tunnel without one is
    /// never paced.
    remote: Option<SocketAddr>,
    queued: Arc<AtomicUsize>,
    full: Arc<Notify>,
    /// Packet the pacer held back. The round that stopped at it flushes what
    /// was already fed, and the next round starts with it.
    held: Option<ZCPacket>,
}

impl Pacing {
    fn new(remote: Option<SocketAddr>, sender: &MpscTunnelSender) -> Self {
        Self {
            pacer: Pacer::new(Instant::now()),
            remote,
            queued: sender.queued.clone(),
            full: sender.full.clone(),
            held: None,
        }
    }

    fn offer(&mut self, now: Instant, item: &ZCPacket) -> Verdict {
        let len = item.buf_len();
        let backlog = self.queued.load(Ordering::Relaxed) + len;
        self.pacer.offer(now, len, backlog)
    }

    /// Whether `item`, next in line within a round, has to stay back.
    fn holds(&mut self, item: &ZCPacket) -> bool {
        self.pacer.is_on() && matches!(self.offer(Instant::now(), item), Verdict::Hold(_))
    }

    /// Waits until `item`, the first packet of a round, may leave. Returns at
    /// once unless the path is reporting loss, and does not wait while the
    /// ordinary channel `rx` receives from is full.
    async fn wait_turn(&mut self, item: &ZCPacket, rx: &MpscTunnelReceiver) {
        let Some(remote) = self.remote else {
            return;
        };
        let mut now = Instant::now();
        if let Some(change) = self.pacer.observe_loss(now, path_loss(remote, now)) {
            let avg_loss = self
                .pacer
                .average_loss()
                .map_or_else(|| "none".to_owned(), |loss| format!("{:.2}%", loss * 100.0));
            tracing::info!(
                %remote,
                %avg_loss,
                reason = change.reason,
                "tunnel pacing {}",
                if change.on { "on" } else { "off" }
            );
        }
        if !self.pacer.is_on() {
            return;
        }

        if let Some(report) = self.pacer.take_report(now) {
            tracing::info!(
                %remote,
                delayed = report.delayed,
                longest_wait_ms = %format_args!("{:.1}", report.longest_wait.as_secs_f64() * 1e3),
                rate_mbps = %format_args!("{:.1}", report.rate_bps as f64 / 1e6),
                "tunnel pacing summary"
            );
        }

        while let Verdict::Hold(until) = self.offer(now, item) {
            // A burst longer than the channel has its senders waiting for
            // room. Pacing gives way to them: the wait would add to the
            // delay of everything behind, in the channel and before it.
            if rx.ordinary_queue_is_full() {
                self.pacer.let_go(now, item.buf_len());
                return;
            }
            tokio::select! {
                _ = sleep_until(until) => {
                    now = Instant::now();
                    if let Some(late) = self.pacer.on_wake(until, now) {
                        tracing::warn!(
                            %remote,
                            late_ms = %format_args!("{:.1}", late.as_secs_f64() * 1e3),
                            "pacing sleep woke late, pacing suspended for {} s",
                            SUSPEND_DURATION.as_secs()
                        );
                    }
                }
                _ = self.full.notified() => now = Instant::now(),
            }
        }
    }
}

pub struct MpscTunnel<T> {
    sender: Option<MpscTunnelSender>,
    tunnel: T,
    stream: Option<Pin<Box<dyn ZCPacketStream>>>,
    task: JoinHandle<()>,
}

impl<T: Tunnel> MpscTunnel<T> {
    pub fn new(tunnel: T, send_timeout: Option<Duration>) -> Self {
        Self::new_inner(tunnel, send_timeout, false)
    }

    pub(crate) fn new_peer_conn(tunnel: T, send_timeout: Duration) -> Self {
        Self::new_inner(tunnel, Some(send_timeout), true)
    }

    fn new_inner(tunnel: T, send_timeout: Option<Duration>, connection: bool) -> Self {
        Self::with_pacing(tunnel, send_timeout, connection, pacing_enabled())
    }

    /// `pacing` decides for the life of the tunnel whether it may pace. When
    /// it may not, it has no remote address to read loss for, so the forward
    /// task never waits and never holds a packet back.
    pub(super) fn with_pacing(
        tunnel: T,
        send_timeout: Option<Duration>,
        connection: bool,
        pacing: bool,
    ) -> Self {
        let (sender, mut rx) = MpscTunnelReceiver::channel(connection);
        let (stream, mut sink) = tunnel.split();
        let remote = pacing
            .then(|| tunnel.info().as_ref().and_then(remote_socket_addr))
            .flatten();
        let mut pacing = Pacing::new(remote, &sender);

        let task = tokio::spawn(async move {
            loop {
                if let Err(e) =
                    Self::forward_one_round(&mut rx, &mut sink, send_timeout, &mut pacing).await
                {
                    tracing::error!(?e, "forward error");
                    break;
                }
            }
            rx.close();
            drop(rx);
            let close_ret = timeout(Duration::from_secs(5), sink.close()).await;
            tracing::warn!(?close_ret, "mpsc close sink");
        });

        Self {
            sender: Some(sender),
            tunnel,
            stream: Some(stream),
            task,
        }
    }

    async fn forward_one_round(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        send_timeout_ms: Option<Duration>,
        pacing: &mut Pacing,
    ) -> Result<(), TunnelError> {
        let item = match pacing.held.take() {
            Some(item) => item,
            None => rx.recv().await.ok_or(TunnelError::Shutdown)?,
        };
        // The wait stays outside the send timeout, which is there to catch a
        // sink that stopped taking packets.
        pacing.wait_turn(&item, rx).await;

        if let Some(timeout_ms) = send_timeout_ms {
            Self::forward_one_round_with_timeout(rx, sink, item, timeout_ms, pacing).await
        } else {
            Self::forward_one_round_no_timeout(rx, sink, item, pacing).await
        }
    }

    async fn forward_one_round_no_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
        pacing: &mut Pacing,
    ) -> Result<(), TunnelError> {
        let connection = rx.heartbeat.is_some();
        let heartbeat = connection && is_heartbeat(&initial_item);
        sink.feed(initial_item).await?;
        if heartbeat {
            return sink.flush().await;
        }

        // Bound each flush/timeout round; a large RPC must not own one
        // seven-second send future. Check for Ping/Pong between every fragment.
        let limit = if connection { 8 } else { usize::MAX };
        for _ in 1..limit {
            let Some(item) = rx.try_recv() else {
                break;
            };
            if pacing.holds(&item) {
                pacing.held = Some(item);
                break;
            }
            let heartbeat = connection && is_heartbeat(&item);
            if let Err(e) = sink.feed(item).await {
                tracing::error!(?e, "feed error");
                return Err(e);
            }
            if heartbeat {
                break;
            }
        }

        sink.flush().await
    }

    async fn forward_one_round_with_timeout(
        rx: &mut MpscTunnelReceiver,
        sink: &mut Pin<Box<dyn ZCPacketSink>>,
        initial_item: ZCPacket,
        timeout_ms: Duration,
        pacing: &mut Pacing,
    ) -> Result<(), TunnelError> {
        match timeout(timeout_ms, async move {
            Self::forward_one_round_no_timeout(rx, sink, initial_item, pacing).await
        })
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(e)) => {
                tracing::error!(?e, "forward error");
                Err(e)
            }
            Err(e) => {
                tracing::error!(?e, "forward timeout");
                Err(e.into())
            }
        }
    }

    pub fn get_stream(&mut self) -> Pin<Box<dyn ZCPacketStream>> {
        self.stream.take().unwrap()
    }

    pub fn get_sink(&self) -> MpscTunnelSender {
        self.sender.as_ref().unwrap().clone()
    }

    pub fn close(&mut self) {
        self.sender.take();
        self.task.abort();
    }

    pub fn tunnel_info(&self) -> Option<TunnelInfo> {
        self.tunnel.info()
    }
}

impl<T> Drop for MpscTunnel<T> {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use futures::StreamExt;

    use super::*;
    use crate::tunnel::{
        SplitTunnel,
        pacer::{MAX_DELAY, report_path_loss},
        ring::{RING_TUNNEL_CAP, RingTunnel, create_ring_socket_pair},
    };

    /// A burst that fits the channel, and one that does not.
    const BURST: u8 = 30;
    const LONG_BURST: u8 = 70;
    /// Resolution of the runtime's timer, which every pacing sleep is rounded up to.
    const TICK: Duration = Duration::from_millis(1);

    #[tokio::test]
    async fn sender_falls_back_to_waiting_when_channel_is_full() {
        let (tx, mut rx) = channel(1);
        let sender = MpscTunnelSender::new(tx, None);
        sender
            .send(ZCPacket::new_with_payload(b"first"))
            .await
            .unwrap();

        let blocked_send = sender.send(ZCPacket::new_with_payload(b"second"));
        tokio::pin!(blocked_send);
        assert!(
            tokio::time::timeout(Duration::from_millis(10), &mut blocked_send)
                .await
                .is_err()
        );

        assert_eq!(rx.recv().await.unwrap().payload(), b"first");
        tokio::time::timeout(Duration::from_secs(1), &mut blocked_send)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rx.recv().await.unwrap().payload(), b"second");
    }

    fn rpc_fragment(payload: &[u8]) -> ZCPacket {
        let mut packet = ZCPacket::new_with_payload(payload);
        packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
        packet
    }

    #[tokio::test(start_paused = true)]
    async fn rpc_batch_leaves_room_for_heartbeats_on_slow_connection() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};
        use futures::StreamExt;

        let (local, remote) = create_ring_socket_pair(1);
        let mut tunnel =
            MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
        let sender = tunnel.get_sink();
        let (mut received, _) = RingTunnel::new(remote, None).split();
        let packets = (0u32..207)
            .map(|index| {
                let mut packet = ZCPacket::new_with_payload(&index.to_le_bytes());
                packet.fill_peer_manager_hdr(1, 2, PacketType::RpcReq as u8);
                packet
            })
            .collect();
        sender.send(ZCPacket::batch(packets)).await.unwrap();
        // Ring sockets reserve at least eight transport slots. Let the
        // writer fill those slots and wait on the next fragment.
        tokio::task::yield_now().await;
        for kind in [PacketType::Ping, PacketType::Pong] {
            let mut packet = ZCPacket::new_with_payload(b"heartbeat");
            packet.fill_peer_manager_hdr(1, 2, kind as u8);
            sender.send(packet).await.unwrap();
        }
        let mut indexes = Vec::new();
        let mut heartbeats = Vec::new();
        for _ in 0..209 {
            let packet = received.next().await.unwrap().unwrap();
            assert_eq!(packet.batch_len(), 1);
            let kind = packet.peer_manager_header().unwrap().packet_type;
            if kind == PacketType::RpcReq as u8 {
                indexes.push(u32::from_le_bytes(packet.payload().try_into().unwrap()));
            } else {
                heartbeats.push((kind, indexes.len()));
            }
            // About 2.93 KB/s for a normal RPC fragment. The complete batch
            // takes much longer than seven seconds, but each flush progresses.
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        assert_eq!(indexes, (0..207).collect::<Vec<_>>());
        assert_eq!(heartbeats.len(), 2);
        assert_eq!(heartbeats[0].0, PacketType::Ping as u8);
        assert_eq!(heartbeats[1].0, PacketType::Pong as u8);
        // Eight packets may already be buffered, and one feed may already
        // be waiting when the heartbeats arrive. Neither can be preempted.
        assert!(heartbeats.iter().all(|(_, before)| *before <= 9));
        tunnel.close();
        tokio::task::yield_now().await;
        assert!(matches!(
            sender.send(rpc_fragment(b"closed")).await,
            Err(TunnelError::Shutdown)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn stalled_writer_closes_both_queues_and_releases_pending_batch() {
        use crate::tunnel::ring::{RingTunnel, create_ring_socket_pair};

        let (local, _remote) = create_ring_socket_pair(1);
        let tunnel =
            MpscTunnel::new_peer_conn(RingTunnel::new(local, None), Duration::from_secs(7));
        let sender = tunnel.get_sink();
        sender
            .send(ZCPacket::batch(
                (0..207).map(|_| rpc_fragment(b"fragment")).collect(),
            ))
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(8)).await;
        tokio::task::yield_now().await;
        let mut ping = ZCPacket::new_with_payload(b"ping");
        ping.fill_peer_manager_hdr(1, 2, PacketType::Ping as u8);
        assert!(matches!(sender.try_send(ping), Err(TunnelError::Shutdown)));
        assert!(matches!(
            sender.try_send(rpc_fragment(b"data")),
            Err(TunnelError::Shutdown)
        ));
        drop(tunnel);
    }

    #[tokio::test]
    async fn ordinary_batches_remain_fifo_and_control_capacity_is_independent() {
        let (sender, mut receiver) = MpscTunnelReceiver::channel(true);
        for batch in 0u32..32 {
            sender
                .try_send(ZCPacket::batch(
                    (0u32..207)
                        .map(|piece| {
                            rpc_fragment(&[batch.to_le_bytes(), piece.to_le_bytes()].concat())
                        })
                        .collect(),
                ))
                .unwrap();
        }
        assert!(matches!(
            sender.try_send(rpc_fragment(b"full")),
            Err(TunnelError::BufferFull)
        ));
        let mut pong = ZCPacket::new_with_payload(b"pong");
        pong.fill_peer_manager_hdr(1, 2, PacketType::Pong as u8);
        sender.try_send(pong.clone()).unwrap();
        assert_eq!(receiver.recv().await.unwrap().payload(), b"pong");
        for batch in 0u32..32 {
            for piece in 0u32..207 {
                assert_eq!(
                    receiver.recv().await.unwrap().payload(),
                    &[batch.to_le_bytes(), piece.to_le_bytes()].concat()
                );
            }
        }
        for _ in 0..8 {
            sender.try_send(pong.clone()).unwrap();
        }
        assert!(matches!(
            sender.try_send(pong),
            Err(TunnelError::BufferFull)
        ));
    }

    fn info(remote_addr: Option<&str>, resolved_remote_addr: Option<&str>) -> TunnelInfo {
        TunnelInfo {
            tunnel_type: "faketcp".to_owned(),
            local_addr: None,
            remote_addr: remote_addr.map(|url| url.parse().unwrap()),
            resolved_remote_addr: resolved_remote_addr.map(|url| url.parse().unwrap()),
        }
    }

    #[test]
    fn remote_socket_addr_comes_from_the_tunnel_info() {
        let v4 = "203.0.113.7:11010".parse().unwrap();
        assert_eq!(
            remote_socket_addr(&info(Some("faketcp://203.0.113.7:11010"), None)),
            Some(v4)
        );
        assert_eq!(
            remote_socket_addr(&info(
                Some("faketcp://relay.example.com:11010"),
                Some("faketcp://203.0.113.7:11010")
            )),
            Some(v4)
        );
        assert_eq!(
            remote_socket_addr(&info(Some("udp://[2001:db8::7]:11010"), None)),
            Some("[2001:db8::7]:11010".parse().unwrap())
        );
        assert_eq!(
            remote_socket_addr(&info(Some("faketcp://relay.example.com:11010"), None)),
            None
        );
        assert_eq!(
            remote_socket_addr(&info(
                Some("ring://2f1c3f9e-5a53-4a60-9d0c-6f1d0c6b7f11"),
                None
            )),
            None
        );
    }

    /// An in-memory tunnel that claims to send to `remote`, and the far end
    /// of it. Pacing is on for it, as the `faketcp_pacer` flag would set it.
    fn tunnel_to(remote: SocketAddr) -> (MpscTunnel<RingTunnel>, SplitTunnel) {
        tunnel_with_pacing(remote, true)
    }

    fn tunnel_with_pacing(
        remote: SocketAddr,
        pacing: bool,
    ) -> (MpscTunnel<RingTunnel>, SplitTunnel) {
        let (near, far) = create_ring_socket_pair(RING_TUNNEL_CAP);
        let info = info(Some(&format!("faketcp://{remote}")), None);
        let tunnel = MpscTunnel::with_pacing(
            RingTunnel::new(near, Some(info)),
            Some(Duration::from_secs(7)),
            false,
            pacing,
        );
        (tunnel, RingTunnel::new(far, None).split())
    }

    #[test]
    fn pacing_is_off_unless_configured() {
        // No test turns the process-wide switch on; tunnels opt in above.
        assert!(!pacing_enabled());
    }

    #[tokio::test(start_paused = true)]
    async fn burst_passes_straight_through_while_pacing_is_off() {
        let remote = "203.0.113.25:11010".parse().unwrap();
        let (tunnel, mut far) = tunnel_with_pacing(remote, false);

        // Loss far above the threshold changes nothing on a tunnel that may
        // not pace.
        stream_with_loss(&tunnel, &mut far, remote, 0.2).await;
        let arrivals = burst_arrivals(&tunnel, &mut far, LONG_BURST).await;
        assert!(arrivals.iter().all(Duration::is_zero), "{arrivals:?}");
    }

    /// Carries a packet every 10 ms for two seconds, as a stream does
    /// between its bursts, while the path to `remote` reports `loss`: long
    /// enough for loss above the threshold to turn pacing on.
    async fn stream_with_loss(
        tunnel: &MpscTunnel<RingTunnel>,
        far: &mut SplitTunnel,
        remote: SocketAddr,
        loss: f32,
    ) {
        let sender = tunnel.get_sink();
        for _ in 0..200 {
            report_path_loss(remote, loss);
            sender
                .send(ZCPacket::new_with_payload(b"between bursts"))
                .await
                .unwrap();
            far.0.next().await.unwrap().unwrap();
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Sends a burst of `count` packets in one go and returns how long after
    /// that each one arrived, having checked that the burst arrived whole
    /// and in order.
    async fn burst_arrivals(
        tunnel: &MpscTunnel<RingTunnel>,
        far: &mut SplitTunnel,
        count: u8,
    ) -> Vec<Duration> {
        let sender = tunnel.get_sink();
        let started = Instant::now();
        for seq in 0..count {
            let mut payload = [0u8; 1400];
            payload[0] = seq;
            sender
                .send(ZCPacket::new_with_payload(&payload))
                .await
                .unwrap();
        }
        let mut arrivals = Vec::new();
        for seq in 0..count {
            let packet = far.0.next().await.unwrap().unwrap();
            assert_eq!(packet.payload().len(), 1400);
            assert_eq!(packet.payload()[0], seq);
            arrivals.push(started.elapsed());
        }
        arrivals
    }

    #[tokio::test(start_paused = true)]
    async fn burst_passes_straight_through_while_no_loss_is_reported() {
        let (tunnel, mut far) = tunnel_to("203.0.113.21:11010".parse().unwrap());

        let arrivals = burst_arrivals(&tunnel, &mut far, BURST).await;
        assert!(arrivals.iter().all(Duration::is_zero), "{arrivals:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn burst_is_paced_while_the_path_reports_loss() {
        let remote = "203.0.113.22:11010".parse().unwrap();
        let (tunnel, mut far) = tunnel_to(remote);

        // Loss below the threshold leaves the burst alone.
        stream_with_loss(&tunnel, &mut far, remote, 0.004).await;
        let arrivals = burst_arrivals(&tunnel, &mut far, BURST).await;
        assert!(arrivals.iter().all(Duration::is_zero), "{arrivals:?}");

        // Above it, a few packets leave at once and the rest of the burst
        // follows over MAX_DELAY, a timer tick at a time.
        stream_with_loss(&tunnel, &mut far, remote, 0.05).await;
        let arrivals = burst_arrivals(&tunnel, &mut far, BURST).await;
        let at_once = arrivals.iter().filter(|at| at.is_zero()).count();
        assert!((1..=6).contains(&at_once), "{arrivals:?}");
        let last = arrivals[arrivals.len() - 1];
        assert!(
            last >= MAX_DELAY - TICK && last <= MAX_DELAY + TICK,
            "{arrivals:?}"
        );

        // The reports go stale and the next burst is no longer paced.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let arrivals = burst_arrivals(&tunnel, &mut far, BURST).await;
        assert!(arrivals.iter().all(Duration::is_zero), "{arrivals:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn burst_longer_than_the_channel_is_not_kept_waiting() {
        let remote = "203.0.113.23:11010".parse().unwrap();
        let (tunnel, mut far) = tunnel_to(remote);
        stream_with_loss(&tunnel, &mut far, remote, 0.05).await;

        // What the channel has no room for passes at once, so that only a
        // channel's worth of the burst is ever held, and for no longer than
        // a burst that fits.
        let arrivals = burst_arrivals(&tunnel, &mut far, LONG_BURST).await;
        let held = arrivals.iter().filter(|at| !at.is_zero()).count();
        assert!((24..=33).contains(&held), "{arrivals:?}");
        let last = arrivals[arrivals.len() - 1];
        assert!(
            last >= MAX_DELAY - TICK && last <= MAX_DELAY + TICK,
            "{arrivals:?}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn burst_offered_without_waiting_is_not_dropped_while_paced() {
        let remote = "203.0.113.24:11010".parse().unwrap();
        let (tunnel, mut far) = tunnel_to(remote);
        stream_with_loss(&tunnel, &mut far, remote, 0.05).await;

        // Offered the way PeerConn::send_msg does it: no waiting for room, a
        // yield to the forward task whenever the channel is full.
        let sender = tunnel.get_sink();
        for seq in 0..LONG_BURST {
            let mut payload = [0u8; 1400];
            payload[0] = seq;
            sender
                .try_send(ZCPacket::new_with_payload(&payload))
                .unwrap();
            if sender.ordinary_queue_is_full() {
                tokio::task::yield_now().await;
            }
        }
        for seq in 0..LONG_BURST {
            let packet = far.0.next().await.unwrap().unwrap();
            assert_eq!(packet.payload()[0], seq);
        }
    }
}
