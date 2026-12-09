use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::{DashMap, DashSet};
use parking_lot::{Mutex, RwLock};

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    interop::is_legacy_263_peer,
    peer_conn::{PeerConn, PeerConnId},
    peer_flow::FlowBindings,
};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, PeerEvent},
    util::shrink_dashmap,
};
use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::{FlowKey, ZCPacket},
    peers::error::Error,
    proto::{core_peer::peer::PeerConnInfo, peer_rpc::PeerIdentityType},
};
use tokio_util::task::AbortOnDropHandle;

type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

/// Giga: a punched FakeTCP link that carries data goes ahead of a UDP link to
/// the same peer while its RTT is at most this much above the UDP link's.
const FAKETCP_PREFERENCE_MARGIN_US: u64 = 20_000;

/// What the default-connection choice needs to know about one open connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ConnRank {
    key: (u8, u64),
    /// A punched FakeTCP link that answered a ping (`carries_data`).
    faketcp_carrying_data: bool,
    udp: bool,
}

impl ConnRank {
    fn of(conn: &PeerConn) -> Self {
        let faketcp = conn.is_faketcp_hole_punched();
        Self {
            key: conn_selection_key(conn),
            faketcp_carrying_data: faketcp && conn.carries_data(),
            udp: conn.is_udp(),
        }
    }

    fn latency_us(&self) -> u64 {
        self.key.1
    }
}

/// Picks the default connection among open ones: the lowest selection key,
/// except that a punched FakeTCP link carrying data goes ahead of a UDP link
/// when its RTT is within `FAKETCP_PREFERENCE_MARGIN_US` of the UDP link's.
/// The UDP link stays open as a warm standby and wins again once the FakeTCP
/// link closes or falls behind by more than the margin. Loss is not measured
/// here: a link that stops answering pings is closed by its pinger.
fn pick_default_conn(ranks: &[ConnRank]) -> Option<usize> {
    let best = (0..ranks.len()).min_by_key(|&index| ranks[index].key)?;
    // A FakeTCP link carrying data has a measured RTT, so whenever there is
    // one, a UDP link that comes out best has a measured RTT as well.
    if !ranks[best].udp {
        return Some(best);
    }
    let udp_latency = ranks[best].latency_us();
    let faketcp = (0..ranks.len())
        .filter(|&index| ranks[index].faketcp_carrying_data)
        .min_by_key(|&index| ranks[index].key);
    match faketcp {
        Some(index)
            if ranks[index].latency_us()
                <= udp_latency.saturating_add(FAKETCP_PREFERENCE_MARGIN_US) =>
        {
            Some(index)
        }
        _ => Some(best),
    }
}

fn conn_selection_key(conn: &PeerConn) -> (u8, u64) {
    let latency = conn.get_stats().latency_us;
    (
        if latency > 0 {
            0
        } else if conn.is_hole_punched() {
            // Prefer regular connections until hole punching has a measured RTT.
            2
        } else {
            1
        },
        latency,
    )
}

pub struct Peer {
    pub peer_node_id: PeerId,
    conns: ConnMap,
    context: ArcPeerContext,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn: Arc<ArcSwapOption<PeerConn>>,
    default_conn_update_lock: Arc<Mutex<()>>,
    flow_bindings: Mutex<FlowBindings>,
    data_active: Arc<AtomicBool>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    peer_public_key: Arc<RwLock<Option<Vec<u8>>>>,
    #[allow(dead_code)]
    default_conn_clear_task: AbortOnDropHandle<()>,
}

impl Peer {
    pub(crate) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        context: ArcPeerContext,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::with_shard_amount(small_map_shard_amount()));
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let peer_public_key = Arc::new(RwLock::new(None));
        let peer_public_key_copy = peer_public_key.clone();
        let default_conn = Arc::new(ArcSwapOption::empty());
        let default_conn_update_lock = Arc::new(Mutex::new(()));
        let data_active = Arc::new(AtomicBool::new(false));
        let flow_bindings = Mutex::new(FlowBindings::default());

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let context_copy = context.clone();
        let default_conn_copy = default_conn.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                loop {
                    select! {
                        ret = close_event_receiver.recv() => {
                            if ret.is_none() {
                                break;
                            }
                            let ret = ret.unwrap();
                            tracing::warn!(
                                ?peer_node_id,
                                ?ret,
                                "notified that peer conn is closed",
                            );

                            let removed_conn = {
                                let _update_guard = default_conn_update_lock_copy.lock();
                                let removed_conn = conns_copy.remove(&ret);
                                if let Some((_, conn)) = removed_conn.as_ref() {
                                    let cached_conn = default_conn_copy.load();
                                    if cached_conn
                                        .as_ref()
                                        .is_some_and(|cached| Arc::ptr_eq(cached, conn))
                                    {
                                        default_conn_copy.store(None);
                                    }
                                }
                                removed_conn
                            };

                            if let Some((_, conn)) = removed_conn {
                                context_copy.issue_event(PeerEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *peer_public_key_copy.write() = None;
                                }
                            }
                        }

                        _ = shutdown_notifier_copy.notified() => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                        }
                    }
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        let conns_copy = conns.clone();
        let default_conn_copy = default_conn.clone();
        let data_active_copy = data_active.clone();
        let default_conn_clear_task = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                if conns_copy.len() > 1 {
                    default_conn_copy.store(None);
                }
                let active = data_active_copy.swap(false, Ordering::Relaxed);
                let fast_ping = conns_copy.len() > 1 && active;
                for conn in conns_copy.iter() {
                    conn.fast_ping.store(fast_ping, Ordering::Relaxed);
                }
            }
        }));

        Peer {
            peer_node_id,
            conns,
            packet_recv_chan,
            context,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn,
            default_conn_update_lock,
            flow_bindings,
            data_active,
            peer_identity_type,
            peer_public_key,
            default_conn_clear_task,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_identity_type = conn.get_peer_identity_type();
        let peer_identity_type = self.peer_identity_type.load();
        if let Some(peer_identity_type) = peer_identity_type {
            if peer_identity_type != conn_identity_type {
                return Err(Error::SecretKeyError(format!(
                    "peer identity type mismatch. peer: {:?}, conn: {:?}",
                    peer_identity_type, conn_identity_type
                )));
            }
        } else {
            self.peer_identity_type.store(Some(conn_identity_type));
        }

        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut peer_pubkey = self.peer_public_key.write();
            if let Some(existing_pubkey) = peer_pubkey.as_ref() {
                if existing_pubkey != &conn_pubkey {
                    return Err(Error::SecretKeyError(format!(
                        "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                        self.peer_node_id,
                        existing_pubkey.len(),
                        conn_pubkey.len()
                    )));
                }
            } else {
                *peer_pubkey = Some(conn_pubkey);
            }
        }

        conn.start_recv_loop(self.packet_recv_chan.clone()).await;
        conn.start_pingpong();
        self.conns.insert(conn.get_conn_id(), Arc::new(conn));

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.context
            .issue_event(PeerEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    fn select_conn(&self) -> Option<ArcPeerConn> {
        let _update_guard = self.default_conn_update_lock.lock();
        if let Some(conn) = self.default_conn.load_full()
            && !conn.is_closed()
        {
            return Some(conn);
        }

        // Unmeasured paths are usable for startup/recovery, but cannot outrank a
        // measured path merely because their RTT is still zero.
        let open: Vec<ArcPeerConn> = self
            .conns
            .iter()
            .filter(|conn| !conn.is_closed())
            .map(|conn| conn.value().clone())
            .collect();
        let ranks: Vec<ConnRank> = open.iter().map(|conn| ConnRank::of(conn)).collect();
        let selected = pick_default_conn(&ranks).map(|index| open[index].clone());

        if let Some(conn) = selected.as_ref() {
            self.default_conn.store(Some(conn.clone()));
        }
        selected
    }

    fn select_flow_conn(&self, key: FlowKey) -> Option<ArcPeerConn> {
        let mut flows = self.flow_bindings.lock();
        let bucket = flows.bucket(key);
        if let Some(binding) = flows.buckets.get_mut(&bucket)
            && binding.last_active.elapsed() < FlowBindings::IDLE_TIMEOUT
        {
            let bound = self
                .conns
                .get(&binding.conn_id)
                .map(|conn| conn.value().clone());
            if let Some(conn) = bound.filter(|conn| !conn.is_closed()) {
                binding.last_active = Instant::now();
                return Some(conn);
            }
        }
        let conn = self.select_conn()?;
        // A collision joins the bucket's active binding rather than evicting an
        // existing flow. This bounds memory without migrating flows under load.
        flows.bind(bucket, conn.get_conn_id(), Instant::now());
        Some(conn)
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        match self.try_send_msg(msg).await? {
            None => Ok(()),
            Some(_) => Err(Error::PeerNoConnectionError(self.peer_node_id)),
        }
    }

    /// Returns the unsent packet only when no usable connection can be selected.
    pub(crate) async fn try_send_msg(&self, msg: ZCPacket) -> Result<Option<ZCPacket>, Error> {
        if crate::peers::traffic_metrics::data_packet_payload_len(&msg).is_some() {
            self.data_active.store(true, Ordering::Relaxed);
        }
        if let Some(key) = msg.flow_key {
            let Some(conn) = self.select_flow_conn(key) else {
                return Ok(Some(msg));
            };
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        let default_conn = self.default_conn.load();
        if let Some(conn) = default_conn.as_ref()
            && !conn.is_closed()
        {
            conn.send_msg(msg).await?;
            return Ok(None);
        }
        drop(default_conn);

        let Some(conn) = self.select_conn() else {
            return Ok(Some(msg));
        };
        conn.send_msg(msg).await?;

        Ok(None)
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let has_key = self.conns.contains_key(conn_id);
        if !has_key {
            return Err(Error::NotFound);
        }
        self.close_event_sender.send(*conn_id).await.unwrap();
        Ok(())
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // do not lock here, otherwise it will cause dashmap deadlock
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    /// Whether data sent to this peer directly would arrive: some open connection
    /// carries data. Otherwise data follows the route through other nodes.
    pub fn carries_data(&self) -> bool {
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed() && conn.carries_data())
        {
            return true;
        }
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && conn.carries_data()
        })
    }

    pub fn has_live_conns(&self) -> bool {
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed())
        {
            return true;
        }
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    /// True unless an open connection to this peer advertised the 2.7 wire.
    /// All connections of one peer come from the same binary.
    pub(crate) fn is_legacy_263(&self) -> bool {
        !self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !is_legacy_263_peer(conn.remote_features())
        })
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub(crate) fn has_conn_beyond_udp_punch(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_udp_hole_punched()
        })
    }

    pub(crate) fn has_direct_attached_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_hole_punched() && conn.is_attached()
        })
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn
            .load()
            .as_ref()
            .map(|conn| conn.get_conn_id())
            .unwrap_or_default()
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        self.peer_identity_type.load()
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.peer_public_key.read().clone()
    }
}

// pritn on drop
impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|_, conn| {
            self.context
                .issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::PacketType,
        peers::{
            PeerConnectionOrigin, conn::peer_session::PeerSessionStore, create_packet_recv_chan,
            recv_packet_envelope_from_chan, test_support::NoopPeerContext,
        },
        proto::common::TunnelInfo,
        tunnel::{Tunnel as _, ring::create_ring_tunnel_pair, wrapper::TunnelWrapper},
    };

    fn flow(port: u16) -> FlowKey {
        FlowKey {
            src: ([10, 0, 0, 1], port).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        }
    }

    async fn add_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let context = Arc::new(NoopPeerContext::default());
        let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
        let mut server = PeerConn::new(2, context, right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        let id = client.get_conn_id();
        peer.add_peer_conn(client).await.unwrap();
        (id, server)
    }

    fn new_peer() -> Peer {
        let (sender, _receiver) = create_packet_recv_chan();
        Peer::new(2, sender, Arc::new(NoopPeerContext::default()))
    }

    #[tokio::test]
    async fn cached_live_connection_does_not_scan_connection_map() {
        let peer = Arc::new(new_peer());
        assert!(!peer.has_live_conns());
        let (sender, _receiver) = create_packet_recv_chan();
        let (conn_id, _server) = add_connection(&peer, sender, Some(1_000)).await;
        assert!(peer.has_live_conns());
        peer.select_conn().unwrap();

        // Cached availability must not wait for the connection map's shard lock.
        let conn_guard = peer.conns.get_mut(&conn_id).unwrap();
        let check_peer = peer.clone();
        let check = tokio::task::spawn_blocking(move || check_peer.has_live_conns());
        let result = crate::foundation::time::timeout(Duration::from_secs(1), check).await;
        drop(conn_guard);
        assert!(result.unwrap().unwrap());
    }

    #[tokio::test]
    async fn send_failure_marks_connection_closed_without_waiting_for_ping() {
        let (left, right) = create_ring_tunnel_pair();
        let (stream, _sink) = right.split();
        drop(stream);
        let conn = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            left,
            Arc::new(PeerSessionStore::new()),
        );
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed());
    }

    async fn packet_skips_failed_connection_before_cache_cleanup(flow_key: Option<FlowKey>) {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (_, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        let old_conn = peer.conns.get(&old).unwrap().value().clone();
        peer.default_conn.store(Some(old_conn.clone()));
        if let Some(key) = flow_key {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        // Keep the stale cache entry so the result cannot depend on task ordering.
        peer.close_event_listener.abort();
        drop(old_server);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if old_conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(old_conn.is_closed());
        assert!(peer.has_live_conns());
        assert_eq!(peer.get_default_conn_id(), old);

        let mut packet = ZCPacket::new_with_payload(b"packet after failure");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet.flow_key = flow_key;
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet after failure");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            new_server.get_conn_id()
        );
    }

    #[tokio::test]
    async fn unkeyed_packet_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(None).await;
    }

    #[tokio::test]
    async fn active_flow_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(Some(flow(1234))).await;
    }

    #[tokio::test]
    async fn unmeasured_regular_connection_precedes_unverified_hole_punch() {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let regular = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        for origin in [
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let (tunnel, _remote) = create_ring_tunnel_pair();
            let hole_punched = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );
            assert!(conn_selection_key(&regular) < conn_selection_key(&hole_punched));
            hole_punched.record_latency_for_test(1_000);
            assert!(conn_selection_key(&hole_punched) < conn_selection_key(&regular));
        }
    }

    /// A connection as the choice sees it: RTT in ms (0 = not measured yet).
    fn rank(kind: &str, latency_ms: u64) -> ConnRank {
        let latency_us = latency_ms * 1_000;
        ConnRank {
            key: (if latency_us > 0 { 0 } else { 2 }, latency_us),
            faketcp_carrying_data: kind == "faketcp" && latency_us > 0,
            udp: kind == "udp",
        }
    }

    #[test]
    fn faketcp_goes_ahead_of_udp_within_twenty_ms() {
        for (faketcp_ms, expected) in [(5, 1), (10, 1), (29, 1), (30, 1), (31, 0), (80, 0)] {
            assert_eq!(
                pick_default_conn(&[rank("udp", 10), rank("faketcp", faketcp_ms)]),
                Some(expected),
                "FakeTCP at {faketcp_ms} ms"
            );
        }
        // Several UDP links: the margin counts from the fastest.
        assert_eq!(
            pick_default_conn(&[rank("udp", 40), rank("faketcp", 38), rank("udp", 20)]),
            Some(1)
        );
        assert_eq!(
            pick_default_conn(&[rank("udp", 40), rank("faketcp", 45), rank("udp", 20)]),
            Some(2)
        );
    }

    #[test]
    fn udp_stays_in_front_until_faketcp_carries_data() {
        // A FakeTCP link that has not answered a ping yet, or that closed and
        // left the open set, leaves the UDP link in front.
        assert_eq!(
            pick_default_conn(&[rank("udp", 10), rank("faketcp", 0)]),
            Some(0)
        );
        assert_eq!(pick_default_conn(&[rank("udp", 10)]), Some(0));
        assert_eq!(pick_default_conn(&[rank("faketcp", 0)]), Some(0));
        assert_eq!(pick_default_conn(&[]), None);
    }

    #[test]
    fn faketcp_preference_applies_only_against_udp() {
        // Against a non-UDP link the lowest RTT still wins.
        assert_eq!(
            pick_default_conn(&[rank("tcp", 10), rank("faketcp", 25)]),
            Some(0)
        );
        assert_eq!(
            pick_default_conn(&[rank("tcp", 10), rank("udp", 12), rank("faketcp", 25)]),
            Some(0)
        );
        assert_eq!(
            pick_default_conn(&[rank("tcp", 30), rank("faketcp", 25)]),
            Some(1)
        );
    }

    fn typed_conn(origin: PeerConnectionOrigin, tunnel_type: &str) -> PeerConn {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let (stream, sink) = tunnel.split();
        let tunnel = Box::new(TunnelWrapper::new(
            stream,
            sink,
            Some(TunnelInfo {
                tunnel_type: tunnel_type.to_owned(),
                ..Default::default()
            }),
        ));
        PeerConn::new_with_peer_id_hint_and_origin(
            1,
            Arc::new(NoopPeerContext::default()),
            tunnel,
            None,
            Arc::new(PeerSessionStore::new()),
            origin,
        )
    }

    #[tokio::test]
    async fn only_a_punched_faketcp_link_counts_as_faketcp() {
        let punched = typed_conn(PeerConnectionOrigin::TcpHolePunch, "faketcp_windivert");
        assert!(punched.is_faketcp_hole_punched() && !punched.is_udp());
        let tcp_punch = typed_conn(PeerConnectionOrigin::TcpHolePunch, "tcp");
        assert!(!tcp_punch.is_faketcp_hole_punched() && !tcp_punch.is_udp());
        let listener = typed_conn(PeerConnectionOrigin::Manual, "faketcp_windivert");
        assert!(!listener.is_faketcp_hole_punched());
        for origin in [
            PeerConnectionOrigin::UdpHolePunch,
            PeerConnectionOrigin::Direct,
        ] {
            let udp = typed_conn(origin, "udp");
            assert!(udp.is_udp() && !udp.is_faketcp_hole_punched());
        }
    }

    /// Empties the peer before it drops: these connections never shook hands,
    /// and `Peer::drop` reads the handshake info of every connection it holds.
    struct ClearConns<'a>(&'a Peer);

    impl Drop for ClearConns<'_> {
        fn drop(&mut self) {
            self.0.conns.clear();
        }
    }

    #[tokio::test]
    async fn default_conn_prefers_confirmed_faketcp_and_keeps_udp_as_standby() {
        let peer = new_peer();
        let _clear = ClearConns(&peer);
        let udp = typed_conn(PeerConnectionOrigin::UdpHolePunch, "udp");
        udp.record_latency_for_test(10_000);
        let faketcp = typed_conn(PeerConnectionOrigin::TcpHolePunch, "faketcp_windivert");
        let (udp_id, faketcp_id) = (udp.get_conn_id(), faketcp.get_conn_id());
        peer.conns.insert(udp_id, Arc::new(udp));
        peer.conns.insert(faketcp_id, Arc::new(faketcp));
        let reselect = |peer: &Peer| {
            // What the 5 s timer does before the next send.
            peer.default_conn.store(None);
            peer.select_conn().unwrap().get_conn_id()
        };

        // The FakeTCP link has not answered a ping: UDP carries the data.
        assert_eq!(reselect(&peer), udp_id);

        // It answers at 25 ms, within 20 ms of UDP's 10 ms: it goes first and
        // the UDP link stays open.
        peer.conns
            .get(&faketcp_id)
            .unwrap()
            .record_latency_for_test(25_000);
        assert_eq!(reselect(&peer), faketcp_id);
        assert!(peer.conns.contains_key(&udp_id));
        assert!(peer.has_conn_beyond_udp_punch());

        // Its RTT climbs past the margin: UDP is back in front.
        for _ in 0..15 {
            peer.conns
                .get(&faketcp_id)
                .unwrap()
                .record_latency_for_test(100_000);
        }
        assert_eq!(reselect(&peer), udp_id);

        // It recovers, then closes (the close listener drops it): UDP again.
        for _ in 0..15 {
            peer.conns
                .get(&faketcp_id)
                .unwrap()
                .record_latency_for_test(12_000);
        }
        assert_eq!(reselect(&peer), faketcp_id);
        peer.conns.remove(&faketcp_id);
        assert_eq!(reselect(&peer), udp_id);
    }

    fn distinct_flow(peer: &Peer, existing: FlowKey) -> FlowKey {
        let flows = peer.flow_bindings.lock();
        (1..=u16::MAX)
            .map(flow)
            .find(|key| flows.bucket(*key) != flows.bucket(existing))
            .unwrap()
    }

    #[tokio::test]
    async fn active_flow_survives_new_connection_and_periodic_reselection() {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        // A slow but open connection must keep its existing flow.
        for _ in 0..15 {
            peer.conns
                .get(&old)
                .unwrap()
                .record_latency_for_test(500_000);
        }
        peer.default_conn.store(None);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key).unwrap().get_conn_id(), new);

        for (key, expected) in [
            (key, old_server.get_conn_id()),
            (new_key, new_server.get_conn_id()),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"business data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_key = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut receiver),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"business data");
            assert_eq!(ingress.peer_connection().unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn idle_flow_can_rebind_and_closed_connection_cannot_trap_active_flow() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        // Activity renews the idle timeout even across repeated intervals.
        for _ in 0..2 {
            {
                let mut flows = peer.flow_bindings.lock();
                let bucket = flows.bucket(key);
                flows.buckets.get_mut(&bucket).unwrap().last_active -=
                    FlowBindings::IDLE_TIMEOUT - Duration::from_secs(1);
            }
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.buckets.get_mut(&bucket).unwrap().last_active -= FlowBindings::IDLE_TIMEOUT;
        }
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), new);
        peer.close_peer_conn(&new).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.conns.contains_key(&new) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
    }

    #[tokio::test]
    async fn bucket_collisions_and_capacity_never_evict_an_active_binding() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
        assert!(peer.flow_bindings.lock().buckets.len() <= FlowBindings::BUCKETS);
        let (_new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
    }
}
