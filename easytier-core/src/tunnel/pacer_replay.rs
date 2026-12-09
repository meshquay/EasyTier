//! Replays a recorded video stream through [`MpscTunnel`] and prints what
//! pacing does to it: when the gate turns on and off, the delay packets and
//! frames pick up, and the bursts that reach the far end.
//!
//! The recording is a CSV with a header line and one row per packet the host
//! sent, lost ones included, in send order. The columns read here are the
//! second to fifth: arrival time in microseconds, whether the packet was
//! lost, its size, and its video frame, -1 where that is not known.
//!
//! ```text
//! STREAM_REPLAY_CSV=<recording.csv> cargo test -p easytier-core \
//!     tunnel::pacer_replay -- --ignored --nocapture
//! ```
//!
//! The clock is paused and moved by the replay itself, so packets are offered
//! at their recorded microsecond while pacing sleeps still wake on the
//! runtime's millisecond ticks.

use std::{
    env, fmt, fs,
    net::SocketAddr,
    ops::Range,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures::StreamExt;
use tracing::{
    Event, Metadata, Subscriber,
    field::{Field, Visit},
    span,
};

use crate::{
    foundation::time::{Instant, sleep_until},
    packet::ZCPacket,
    proto::common::TunnelInfo,
    tunnel::{
        SplitTunnel, Tunnel,
        mpsc::{MpscTunnel, MpscTunnelSender},
        pacer::report_path_loss,
        ring::{RING_TUNNEL_CAP, RingTunnel, create_ring_socket_pair},
    },
};

/// Resolution of the runtime's timer.
const TICK: Duration = Duration::from_millis(1);
/// Span of one loss report.
const REPORT_WINDOW: Duration = Duration::from_millis(100);
/// How long after its window a report reaches the sender.
const REPORT_LAG: Duration = Duration::from_millis(50);
/// Share of the recorded loss that a path which responds to pacing reports while paced.
const PACED_LOSS: f32 = 0.3;
/// Recorded loss below which a second counts as clean.
const CLEAN: f32 = 0.005;
/// Slots in the tunnel's channel; a longer frame cannot queue up whole.
const CHANNEL_SLOTS: usize = 32;

const SECOND: Duration = Duration::from_secs(1);

struct Sent {
    at: Duration,
    len: usize,
    lost: bool,
}

#[derive(Clone, Copy, Default)]
struct Tally {
    sent: u32,
    lost: u32,
}

impl Tally {
    fn loss(self) -> Option<f32> {
        (self.sent > 0).then(|| self.lost as f32 / self.sent as f32)
    }

    fn is_clean(self) -> bool {
        self.loss().is_none_or(|loss| loss < CLEAN)
    }
}

fn slot(at: Duration, span: Duration) -> usize {
    (at.as_nanos() / span.as_nanos()) as usize
}

struct Recording {
    packets: Vec<Sent>,
    /// First packet of each frame.
    frame_starts: Vec<usize>,
}

impl Recording {
    fn load(path: &str) -> Self {
        let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let mut packets = Vec::new();
        let mut frame_starts = Vec::new();
        let mut current = None;
        for row in text.lines().skip(1) {
            let mut columns = row
                .split(',')
                .skip(1)
                .map(|column| column.parse::<i64>().expect("numeric column"));
            let mut next = || columns.next().expect("short row");
            let (t_us, lost, len, frame) = (next(), next(), next(), next());
            // A packet whose frame is not known counts with the frame before it.
            if packets.is_empty() || (frame >= 0 && current != Some(frame)) {
                frame_starts.push(packets.len());
            }
            if frame >= 0 {
                current = Some(frame);
            }
            packets.push(Sent {
                at: Duration::from_micros(t_us as u64),
                len: len as usize,
                lost: lost != 0,
            });
        }
        assert!(!packets.is_empty(), "{path}: no packets");
        Self {
            packets,
            frame_starts,
        }
    }

    fn duration(&self) -> Duration {
        self.packets[self.packets.len() - 1].at
    }

    fn frames(&self) -> impl Iterator<Item = Range<usize>> + '_ {
        let ends = self.frame_starts[1..]
            .iter()
            .copied()
            .chain([self.packets.len()]);
        self.frame_starts
            .iter()
            .zip(ends)
            .map(|(start, end)| *start..end)
    }

    /// When each packet is handed to the tunnel.
    fn offers(&self, load: Load) -> Vec<Duration> {
        match load {
            Load::AsRecorded => self.packets.iter().map(|packet| packet.at).collect(),
            Load::WholeFrames => self
                .frames()
                .flat_map(|frame| {
                    let first = self.packets[frame.start].at;
                    frame.map(move |_| first)
                })
                .collect(),
        }
    }

    /// Packets sent and lost in each `span` of the recording.
    fn tallies(&self, span: Duration) -> Vec<Tally> {
        let mut tallies = vec![Tally::default(); slot(self.duration(), span) + 1];
        for packet in &self.packets {
            let tally = &mut tallies[slot(packet.at, span)];
            tally.sent += 1;
            tally.lost += u32::from(packet.lost);
        }
        tallies
    }
}

#[derive(Clone, Copy)]
enum Load {
    /// Every packet at its recorded time.
    AsRecorded,
    /// Each frame in one go at the time of its first packet, which is how a
    /// video host hands it over.
    WholeFrames,
}

#[derive(Clone, Copy, PartialEq)]
enum Reports {
    /// The path reports nothing, so the tunnel never paces.
    None,
    /// The recorded loss, whatever the tunnel does.
    Recorded,
    /// [`PACED_LOSS`] of the recorded loss for the time pacing is on.
    Responding,
}

struct Change<T> {
    at: T,
    on: bool,
    reason: String,
    smoothed_loss: String,
}

/// The stretches during which pacing was on, the last one closed at `end`.
fn on_spans<T: Copy>(changes: &[Change<T>], end: T) -> Vec<(T, T)> {
    let mut spans = Vec::new();
    let mut since = None;
    for change in changes {
        match (change.on, since) {
            (true, None) => since = Some(change.at),
            (false, Some(from)) => {
                spans.push((from, change.at));
                since = None;
            }
            _ => {}
        }
    }
    spans.extend(since.map(|from| (from, end)));
    spans
}

/// What the forward task logged about its pacing.
#[derive(Default)]
struct GateLog {
    changes: Vec<Change<Instant>>,
    late_wakes: usize,
}

#[derive(Default)]
struct Fields {
    message: String,
    reason: String,
    avg_loss: String,
}

impl Visit for Fields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "reason" {
            self.reason = value.to_owned();
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        match field.name() {
            "message" => self.message = format!("{value:?}"),
            "avg_loss" => self.avg_loss = format!("{value:?}"),
            _ => {}
        }
    }
}

/// Collects the forward task's pacing events: the log is the only place the
/// gate shows itself.
struct LogTap(Arc<Mutex<GateLog>>);

impl Subscriber for LogTap {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.is_event() && metadata.target().ends_with("tunnel::mpsc")
    }

    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }

    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}

    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}

    fn event(&self, event: &Event<'_>) {
        let mut fields = Fields::default();
        event.record(&mut fields);
        let mut log = self.0.lock().unwrap();
        let on = match fields.message.as_str() {
            "tunnel pacing on" => true,
            "tunnel pacing off" => false,
            message => {
                if message.starts_with("pacing sleep woke late") {
                    log.late_wakes += 1;
                }
                return;
            }
        };
        log.changes.push(Change {
            at: Instant::now(),
            on,
            reason: fields.reason,
            smoothed_loss: fields.avg_loss,
        });
    }

    fn enter(&self, _: &span::Id) {}

    fn exit(&self, _: &span::Id) {}
}

/// An in-memory tunnel that claims to send to `remote`, and the far end of it.
/// Pacing is on for it, as the `faketcp_pacer` flag would set it.
fn tunnel_to(remote: SocketAddr) -> (MpscTunnel<RingTunnel>, SplitTunnel) {
    let (near, far) = create_ring_socket_pair(RING_TUNNEL_CAP);
    let info = TunnelInfo {
        tunnel_type: "faketcp".to_owned(),
        local_addr: None,
        remote_addr: Some(format!("faketcp://{remote}").parse().unwrap()),
        resolved_remote_addr: None,
    };
    let tunnel = MpscTunnel::with_pacing(
        RingTunnel::new(near, Some(info)),
        Some(Duration::from_secs(7)),
        false,
        true,
    );
    (tunnel, RingTunnel::new(far, None).split())
}

/// Lets the forward task and the far end finish what they can do at the
/// current instant, so that nothing of it is stamped after the clock moved.
async fn settle() {
    for _ in 0..2 {
        tokio::task::yield_now().await;
    }
}

/// Moves the paused clock on to `at` after `start`, stopping at every timer
/// tick on the way: that is where a running clock wakes the sleepers.
async fn advance_to(start: Instant, at: Duration) {
    loop {
        settle().await;
        let now = start.elapsed();
        if now >= at {
            return;
        }
        let into_tick = Duration::from_nanos((now.as_nanos() % TICK.as_nanos()) as u64);
        tokio::time::advance((TICK - into_tick).min(at - now)).await;
    }
}

/// Hands each packet to the tunnel at its time, or as soon after it as the
/// tunnel takes it. The forward task runs between two packets, as it does
/// when the sender is another thread.
async fn offer_all(sink: MpscTunnelSender, packets: Vec<(Duration, usize)>, start: Instant) {
    for (seq, (at, len)) in packets.into_iter().enumerate() {
        advance_to(start, at).await;
        let mut payload = vec![0; len];
        payload[..4].copy_from_slice(&(seq as u32).to_le_bytes());
        sink.send(ZCPacket::new_with_payload(&payload))
            .await
            .unwrap();
    }
}

/// Publishes the loss of each [`REPORT_WINDOW`] the way a receiver would,
/// [`REPORT_LAG`] after the window ended.
async fn report_loss(
    windows: Vec<Tally>,
    reports: Reports,
    log: Arc<Mutex<GateLog>>,
    start: Instant,
    remote: SocketAddr,
) {
    for (number, window) in windows.into_iter().enumerate() {
        let from = start + REPORT_WINDOW * number as u32;
        let to = from + REPORT_WINDOW;
        sleep_until(to + REPORT_LAG).await;
        let Some(mut loss) = window.loss() else {
            continue;
        };
        if reports == Reports::Responding {
            let paced: Duration = on_spans(&log.lock().unwrap().changes, to)
                .into_iter()
                .map(|(on, off)| off.min(to).saturating_duration_since(on.max(from)))
                .sum();
            let paced = paced.as_secs_f32() / REPORT_WINDOW.as_secs_f32();
            loss *= 1.0 - paced * (1.0 - PACED_LOSS);
        }
        report_path_loss(remote, loss);
    }
}

/// One pass of the recording through a tunnel. Times count from its start.
struct Replay {
    offered: Vec<Duration>,
    /// When each packet came out of the far end.
    left: Vec<Duration>,
    changes: Vec<Change<Duration>>,
    on: Vec<(Duration, Duration)>,
    late_wakes: usize,
}

fn replay(recording: &Recording, load: Load, reports: Reports, remote: SocketAddr) -> Replay {
    let offered = recording.offers(load);
    let packets: Vec<_> = offered
        .iter()
        .zip(&recording.packets)
        .map(|(at, packet)| (*at, packet.len))
        .collect();
    let windows = recording.tallies(REPORT_WINDOW);
    let log = Arc::new(Mutex::new(GateLog::default()));
    // A runtime of its own starts the replay on a timer tick.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .unwrap();

    let (start, left) = tracing::subscriber::with_default(LogTap(log.clone()), || {
        runtime.block_on(async {
            let start = Instant::now();
            let (tunnel, mut far) = tunnel_to(remote);
            let count = packets.len();
            let receiver = tokio::spawn(async move {
                let mut left = Vec::with_capacity(count);
                for seq in 0..count {
                    let packet = far.0.next().await.unwrap().unwrap();
                    assert_eq!(packet.payload()[..4], (seq as u32).to_le_bytes());
                    left.push(start.elapsed());
                }
                left
            });
            let reporter = (reports != Reports::None)
                .then(|| tokio::spawn(report_loss(windows, reports, log.clone(), start, remote)));
            tokio::spawn(offer_all(tunnel.get_sink(), packets, start))
                .await
                .unwrap();
            let left = receiver.await.unwrap();
            if let Some(reporter) = reporter {
                reporter.abort();
            }
            (start, left)
        })
    });

    let log = std::mem::take(&mut *log.lock().unwrap());
    let changes: Vec<_> = log
        .changes
        .into_iter()
        .map(|change| Change {
            at: change.at.duration_since(start),
            on: change.on,
            reason: change.reason,
            smoothed_loss: change.smoothed_loss,
        })
        .collect();
    let end = left[left.len() - 1].max(recording.duration());
    Replay {
        on: on_spans(&changes, end),
        offered,
        left,
        changes,
        late_wakes: log.late_wakes,
    }
}

fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1e3
}

/// The value `percent` of the sorted values do not exceed.
fn percentile<T: Copy>(sorted: &[T], percent: usize) -> T {
    sorted[(sorted.len() * percent).div_ceil(100).saturating_sub(1)]
}

fn delay_row(label: &str, mut delays: Vec<Duration>) {
    if delays.is_empty() {
        println!("  {label:<46} {:>7}", 0);
        return;
    }
    delays.sort_unstable();
    let delayed = delays.iter().filter(|delay| !delay.is_zero()).count();
    println!(
        "  {label:<46} {:>7} {:>7.1}% {:>6.2} {:>6.2} {:>6.2} {:>6.2}",
        delays.len(),
        100.0 * delayed as f64 / delays.len() as f64,
        ms(percentile(&delays, 50)),
        ms(percentile(&delays, 95)),
        ms(percentile(&delays, 99)),
        ms(delays[delays.len() - 1]),
    );
}

impl Replay {
    fn delay(&self, packet: usize) -> Duration {
        self.left[packet] - self.offered[packet]
    }

    fn was_on(&self, at: Duration) -> bool {
        self.on.iter().any(|(from, to)| (*from..*to).contains(&at))
    }

    /// Bytes passing in the `window` that starts with each packet that
    /// passes at one of `times` while pacing is on, sorted.
    fn window_bytes(
        &self,
        recording: &Recording,
        times: &[Duration],
        window: Duration,
    ) -> Vec<usize> {
        let mut bytes = Vec::new();
        let (mut end, mut inside) = (0, 0);
        for (first, at) in times.iter().enumerate() {
            while end < times.len() && times[end] < *at + window {
                inside += recording.packets[end].len;
                end += 1;
            }
            if self.was_on(*at) {
                bytes.push(inside);
            }
            inside -= recording.packets[first].len;
        }
        bytes.sort_unstable();
        bytes
    }

    fn burst_row(&self, recording: &Recording, label: &str, times: &[Duration]) {
        let narrow = self.window_bytes(recording, times, TICK);
        let wide = self.window_bytes(recording, times, TICK * 10);
        if narrow.is_empty() {
            return;
        }
        println!(
            "  {label:<46} {:>7} {:>8} {:>8} {:>8}",
            percentile(&narrow, 99),
            narrow[narrow.len() - 1],
            percentile(&wide, 99),
            wide[wide.len() - 1],
        );
    }

    fn delays(&self, packets: impl Iterator<Item = usize>) -> Vec<Duration> {
        packets.map(|packet| self.delay(packet)).collect()
    }

    fn print(&self, recording: &Recording) {
        let seconds = recording.tallies(SECOND);
        let clean_at = |at: Duration| {
            seconds
                .get(slot(at, SECOND))
                .is_none_or(|second| second.is_clean())
        };
        // End of the last second with loss before each second.
        let mut loss_ended = Vec::with_capacity(seconds.len() + 1);
        let mut last = None;
        for (number, second) in seconds.iter().enumerate() {
            loss_ended.push(last);
            if !second.is_clean() {
                last = Some(SECOND * (number as u32 + 1));
            }
        }
        loss_ended.push(last);
        // How long the loss has been over at a time in a clean second.
        let since_loss = |at: Duration| {
            loss_ended[slot(at, SECOND).min(seconds.len())]
                .filter(|_| clean_at(at))
                .map(|ended| at - ended)
        };
        let after_loss = |at: Duration| {
            since_loss(at).map_or_else(String::new, |after| {
                format!(", {:.1} s after the last lossy second", after.as_secs_f64())
            })
        };

        println!("  gate:");
        if self.changes.is_empty() {
            println!("    never on");
        }
        for change in &self.changes {
            println!(
                "    {:>8.3} s  {:<3}  {} (smoothed loss {}){}",
                change.at.as_secs_f64(),
                if change.on { "on" } else { "off" },
                change.reason,
                change.smoothed_loss,
                if change.on {
                    String::new()
                } else {
                    after_loss(change.at)
                },
            );
        }
        let on: Duration = self.on.iter().map(|(from, to)| *to - *from).sum();
        let end = self.left[self.left.len() - 1].max(recording.duration());
        println!(
            "    on for {:.1} s of {:.1} s{}",
            on.as_secs_f64(),
            end.as_secs_f64(),
            if self.changes.last().is_some_and(|change| change.on) {
                format!(", still on at the end{}", after_loss(end))
            } else {
                String::new()
            }
        );
        if self.late_wakes > 0 {
            println!("    {} pacing sleeps woke late", self.late_wakes);
        }

        let packets = 0..self.left.len();
        let while_on = |packet: &usize| self.was_on(self.offered[*packet]);
        let frames: Vec<_> = recording.frames().collect();
        let last_packets = frames.iter().map(|frame| frame.end - 1);
        println!(
            "  {:<46} {:>7} {:>8} {:>6} {:>6} {:>6} {:>6}",
            "added delay, ms", "count", "delayed", "p50", "p95", "p99", "max"
        );
        delay_row("packets", self.delays(packets.clone()));
        delay_row(
            "packets offered while pacing is on",
            self.delays(packets.clone().filter(while_on)),
        );
        delay_row("last packet of a frame", self.delays(last_packets.clone()));
        delay_row(
            "last packet of a frame while pacing is on",
            self.delays(last_packets.filter(while_on)),
        );
        delay_row(
            &format!("  of those, frames over {CHANNEL_SLOTS} packets"),
            self.delays(
                frames
                    .iter()
                    .filter(|frame| frame.len() > CHANNEL_SLOTS)
                    .map(|frame| frame.end - 1)
                    .filter(while_on),
            ),
        );

        println!(
            "  {:<46} {:>7} {:>8} {:>8} {:>8}",
            "far-end bytes per window while pacing is on",
            "1ms p99",
            "1ms max",
            "10ms p99",
            "10ms max"
        );
        self.burst_row(recording, "unpaced", &self.offered);
        self.burst_row(recording, "paced", &self.left);

        let mut clean_packets = 0;
        let mut delayed = Vec::new();
        let mut latest = Duration::ZERO;
        for packet in packets {
            let offered = self.offered[packet];
            if !clean_at(offered) {
                continue;
            }
            clean_packets += 1;
            let delay = self.delay(packet);
            if delay.is_zero() {
                continue;
            }
            delayed.push(delay);
            latest = latest.max(since_loss(offered).unwrap_or(offered));
        }
        let clean_seconds = seconds.iter().filter(|second| second.is_clean()).count();
        println!(
            "  seconds under {:.1}% recorded loss: {clean_seconds} of {}, {clean_packets} packets",
            CLEAN * 100.0,
            seconds.len()
        );
        if delayed.is_empty() {
            println!("    none of them delayed");
        } else {
            delayed.sort_unstable();
            println!(
                "    {} of them delayed ({:.1}%): p50 {:.2} ms, p95 {:.2} ms, max {:.2} ms; the last one {:.1} s after a lossy second",
                delayed.len(),
                100.0 * delayed.len() as f64 / clean_packets as f64,
                ms(percentile(&delayed, 50)),
                ms(percentile(&delayed, 95)),
                ms(delayed[delayed.len() - 1]),
                latest.as_secs_f64(),
            );
        }
    }
}

#[test]
#[ignore = "needs a recording: set STREAM_REPLAY_CSV"]
fn recorded_stream_through_the_pacer() {
    let path = env::var("STREAM_REPLAY_CSV").expect("STREAM_REPLAY_CSV names the recording");
    let recording = Recording::load(&path);
    let lost = recording
        .packets
        .iter()
        .filter(|packet| packet.lost)
        .count();
    println!(
        "{path}: {} packets in {} frames over {:.1} s, {:.1}% lost",
        recording.packets.len(),
        recording.frame_starts.len(),
        recording.duration().as_secs_f64(),
        100.0 * lost as f64 / recording.packets.len() as f64,
    );

    let mut remotes = (1..).map(|host| SocketAddr::from(([203, 0, 113, host], 11010)));
    for (load, title) in [
        (Load::AsRecorded, "packets offered at their recorded times"),
        (Load::WholeFrames, "each frame offered in one go"),
    ] {
        println!("\n== {title}");
        let unpaced = replay(&recording, load, Reports::None, remotes.next().unwrap());
        assert!(unpaced.changes.is_empty());
        assert!(
            unpaced.left == unpaced.offered,
            "a tunnel that never paced delayed a packet"
        );
        println!("no loss reported: never paced, every packet leaves as it is offered");

        for (reports, title) in [
            (Reports::Recorded, "loss reported as recorded"),
            (
                Reports::Responding,
                "loss reported at 0.3 of the recorded while pacing is on",
            ),
        ] {
            println!("\n{title}");
            replay(&recording, load, reports, remotes.next().unwrap()).print(&recording);
        }
    }
}
