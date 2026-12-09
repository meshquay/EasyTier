//! Replays a recorded stream through the FEC sender and receiver in virtual
//! time and prints what recovery makes of it.
//!
//! `STREAM_REPLAY_CSV` names the recording: one row per datagram the stream
//! sent, in send order, with the columns
//! `seq,t_us,lost,size,frame,block,idx,data,parity`. A row is offered at
//! `t_us` as a datagram of `size` bytes and arrives unless `lost` is set.
//! `frame`, `block` and `data` are the video stream's own Reed-Solomon
//! layout: a block decodes from `data` of its shards, a frame when all its
//! blocks do, and `frame` is -1 where a whole block was lost. Rows without a
//! layout count as frames that need every one of their rows.
//!
//! `STREAM_REPLAY_LOSS`, a share such as `0.02`, replaces the recorded
//! losses by independent ones at that share, on the recorded sizes and
//! timing.
//!
//! The sender and receiver are wired the way the socket wires them: a
//! datagram is numbered and pushed as it is sent, the timer sends the parity
//! that is due, the receiver reports after a numbered datagram, and the
//! report reaches the sender [`REPORT_DELAY`] later. Timers fire on whole
//! milliseconds, as the runtime's do. A recording holds no parity, so every
//! run is made under two rules for its fate, [`ParityFate`].
//!
//! The video stream takes the packets of a block until the first packet of a
//! later block or frame reaches it and gives the block up if it is short by
//! then. "In time" counts a frame by that rule, on the order in which the
//! receiver hands datagrams on.

use std::collections::{BTreeMap, VecDeque};

use bytes::Bytes;
use tokio::time::{Duration, Instant};

use super::fec::{Receiver, Sender, Timer};
use super::stack::RedundantWindow;

/// Microseconds a loss report takes back to the sender.
const REPORT_DELAY: u64 = 5_000;
/// Microseconds after a lost row in which the path still drops what follows.
const OUTAGE: u64 = 2_000;
/// Bytes of the envelope around a numbered datagram.
const DATAGRAM_HEADER_LEN: u64 = 16;

/// The first timer tick at or after `micros`.
fn tick(micros: u64) -> u64 {
    micros.div_ceil(1_000) * 1_000
}

struct Row {
    t_us: u64,
    lost: bool,
    size: usize,
    frame: i64,
    block: i64,
    data: i64,
}

fn load(path: &str) -> Vec<Row> {
    let text = std::fs::read_to_string(path).expect("the recording is readable");
    let rows: Vec<Row> = text
        .lines()
        .skip(1)
        .map(|line| {
            let fields: Vec<i64> = line
                .split(',')
                .map(|field| field.parse().expect("every column is an integer"))
                .collect();
            Row {
                t_us: fields[1] as u64,
                lost: fields[2] != 0,
                size: fields[3] as usize,
                frame: fields[4],
                block: fields[5],
                data: fields[7],
            }
        })
        .collect();
    assert!(rows.windows(2).all(|pair| pair[0].t_us <= pair[1].t_us));
    rows
}

/// Loses every row independently with probability `share`.
fn lose_independently(rows: &mut [Row], share: f64) {
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for row in rows {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        row.lost = (state >> 11) as f64 / (1u64 << 53) as f64 <= share;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ParityFate {
    /// Every parity datagram arrives.
    Arrives,
    /// A parity datagram sent within [`OUTAGE`] of a lost row, the last one
    /// sent before it, is lost with it.
    SharesOutage,
}

/// The datagram of a row: its index and a filling only that index produces,
/// so a rebuilt datagram says which row it is and whether it is right.
fn datagram(index: usize, size: usize) -> Vec<u8> {
    let mut datagram = vec![0; size];
    datagram[..4].copy_from_slice(&(index as u32).to_be_bytes());
    let mut state = index as u32 ^ 0x9e37_79b9;
    for byte in &mut datagram[4..] {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8;
    }
    datagram
}

struct Replay<'a> {
    rows: &'a [Row],
    fate: ParityFate,
    start: Instant,
    sender: Sender,
    receiver: Receiver,
    delivered: RedundantWindow,
    /// Rows sent so far.
    sent: usize,
    /// When each lost row was rebuilt.
    rebuilt: Vec<Option<u64>>,
    /// (send time, bytes, arrived) of every parity datagram.
    parity: Vec<(u64, u64, bool)>,
    /// (time, row) of every datagram the receiver handed on, in that order.
    handed_on: Vec<(u64, usize)>,
}

impl Replay<'_> {
    fn at(&self, micros: u64) -> Instant {
        self.start + Duration::from_micros(micros)
    }

    /// The socket's timer task waking: parity that is due leaves. Returns
    /// when it wakes next.
    fn timer(&mut self, now: u64) -> Option<u64> {
        let at = self.at(now);
        loop {
            match self.sender.timer(at) {
                Timer::Idle => return None,
                Timer::Wait(deadline) => {
                    return Some(deadline.duration_since(self.start).as_micros() as u64);
                }
                Timer::Send(group) => {
                    let arrives = self.fate == ParityFate::Arrives
                        || !self.rows[..self.sent]
                            .last()
                            .is_some_and(|row| row.lost && now - row.t_us <= OUTAGE);
                    for envelope in group.parity_envelopes() {
                        self.parity.push((now, envelope.len() as u64, arrives));
                        if arrives {
                            let mut out = Vec::new();
                            self.receiver.on_parity(
                                &envelope[12..],
                                &mut self.delivered,
                                at,
                                &mut out,
                            );
                            self.note_handed_on(&out, now);
                        }
                    }
                }
            }
        }
    }

    /// Sends the next row and takes it at the receiver if the path kept it.
    /// Returns the report the receiver emits and whether the timer has to
    /// wake.
    fn send(&mut self, now: u64) -> (Option<Bytes>, bool) {
        let at = self.at(now);
        let index = self.sent;
        let row = &self.rows[index];
        let datagram = datagram(index, row.size);
        let opened = self.sender.push(index as u32, &datagram, at);
        self.sent += 1;
        if row.lost {
            return (None, opened);
        }
        let mut out = Vec::new();
        self.receiver
            .on_datagram(index as u32, &datagram, &mut self.delivered, at, &mut out);
        self.note_handed_on(&out, now);
        (self.receiver.report(&self.delivered, at), opened)
    }

    /// The socket's receive loop waking for the datagrams whose wait is over.
    fn release(&mut self, now: u64) {
        let mut out = Vec::new();
        self.receiver.release(self.at(now), &mut out);
        self.note_handed_on(&out, now);
    }

    /// When the receive loop wakes for a held datagram.
    fn hold_wake(&self) -> Option<u64> {
        let deadline = self.receiver.hold_deadline()?;
        Some(tick(deadline.duration_since(self.start).as_micros() as u64))
    }

    fn note_handed_on(&mut self, datagrams: &[Bytes], now: u64) {
        for handed_on in datagrams {
            let index = u32::from_be_bytes(handed_on[..4].try_into().unwrap()) as usize;
            assert_eq!(handed_on[..], datagram(index, self.rows[index].size)[..]);
            if self.rows[index].lost {
                assert!(self.rebuilt[index].is_none());
                self.rebuilt[index] = Some(now);
            }
            self.handed_on.push((now, index));
        }
    }
}

fn replay(rows: &[Row], fate: ParityFate) -> Replay<'_> {
    let mut replay = Replay {
        rows,
        fate,
        start: Instant::now(),
        sender: Sender::default(),
        receiver: Receiver::default(),
        delivered: RedundantWindow::default(),
        sent: 0,
        rebuilt: vec![None; rows.len()],
        parity: Vec::new(),
        handed_on: Vec::new(),
    };
    // Reports on their way to the sender, and when the timer task wakes.
    let mut reports: VecDeque<(u64, Bytes)> = VecDeque::new();
    let mut wake = None;
    loop {
        let report_at = reports.front().map(|(arrival, _)| *arrival);
        let hold_at = replay.hold_wake();
        let row_at = rows.get(replay.sent).map(|row| row.t_us);
        let Some(now) = [report_at, wake, hold_at, row_at]
            .into_iter()
            .flatten()
            .min()
        else {
            return replay;
        };
        if report_at == Some(now) {
            let (_, report) = reports.pop_front().unwrap();
            replay.sender.on_report(&report[12..], replay.at(now));
        } else if wake == Some(now) {
            wake = replay.timer(now).map(tick);
        } else if hold_at == Some(now) {
            replay.release(now);
        } else {
            let (report, opened) = replay.send(now);
            if let Some(report) = report {
                reports.push_back((now + REPORT_DELAY, report));
            }
            if opened {
                wake = replay.timer(now).map(tick);
            }
        }
    }
}

/// Seconds of the recording, by the share of their datagrams the wire lost.
const CLASSES: [&str; 5] = ["under 1%", "1-5%", "5-20%", "over 20%", "all"];
const ALL: usize = 4;

#[derive(Clone, Default)]
struct Class {
    seconds: u64,
    datagrams: u64,
    data_bytes: u64,
    wire_lost: u64,
    residual: u64,
    parity_bytes: u64,
    /// Microseconds from a lost row's own time to when it was handed on.
    delays: Vec<u64>,
    arrived: u64,
    /// Microseconds each arrived datagram that waited was held.
    waits: Vec<u64>,
    frames: u64,
    decodable_before: u64,
    decodable_after: u64,
    decodable_in_time: u64,
    /// Frames that decode from what arrives and still decode in time.
    unaided: u64,
    /// Microseconds each of them that decodes later than it would without
    /// the receiver's hold is late.
    late: Vec<u64>,
}

struct Analysis {
    classes: Vec<Class>,
    /// Seconds whose wire loss stayed under the sender's clean threshold.
    clean_seconds: u64,
    clean_with_parity: u64,
    /// The furthest a clean second with parity lies behind a second at or
    /// over the threshold.
    parity_tail_seconds: u64,
}

fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        return 0.0;
    }
    100.0 * part as f64 / whole as f64
}

fn analyse(replay: &Replay<'_>) -> Analysis {
    let rows = replay.rows;
    let second_of = |micros: u64| (micros / 1_000_000) as usize;
    let seconds = second_of(replay.parity.last().map_or(0, |parity| parity.0))
        .max(second_of(rows.last().map_or(0, |row| row.t_us)))
        + 1;
    let mut wire = vec![(0_u64, 0_u64); seconds];
    for row in rows {
        let (sent, lost) = &mut wire[second_of(row.t_us)];
        *sent += 1;
        *lost += u64::from(row.lost);
    }
    let loss_of = |second: usize| percent(wire[second].1, wire[second].0);
    let class_of = |micros: u64| match loss_of(second_of(micros)) {
        loss if loss < 1.0 => 0,
        loss if loss < 5.0 => 1,
        loss if loss < 20.0 => 2,
        _ => 3,
    };

    // Rows sort by (frame, block); a row without a frame lies behind every
    // block of the last frame known before it. A row is in time when nothing
    // later was handed on before it.
    let mut keys = Vec::with_capacity(rows.len());
    let mut known_frame = -1;
    for row in rows {
        if row.frame >= 0 {
            known_frame = row.frame;
            keys.push((row.frame, row.block));
        } else {
            keys.push((known_frame, i64::MAX));
        }
    }
    let mut handed_at = vec![None; rows.len()];
    let mut in_time = vec![false; rows.len()];
    let mut newest = (i64::MIN, i64::MIN);
    for &(at, index) in &replay.handed_on {
        handed_at[index] = Some(at);
        if keys[index] >= newest {
            newest = keys[index];
            in_time[index] = true;
        }
    }

    let mut classes = vec![Class::default(); CLASSES.len()];
    for second in (0..seconds).filter(|&second| wire[second].0 != 0) {
        classes[class_of(second as u64 * 1_000_000)].seconds += 1;
        classes[ALL].seconds += 1;
    }
    for (index, row) in rows.iter().enumerate() {
        for class in [class_of(row.t_us), ALL] {
            let class = &mut classes[class];
            class.datagrams += 1;
            class.data_bytes += DATAGRAM_HEADER_LEN + row.size as u64;
            if row.lost {
                class.wire_lost += 1;
                match replay.rebuilt[index] {
                    Some(rebuilt) => class.delays.push(rebuilt - row.t_us),
                    None => class.residual += 1,
                }
            } else {
                class.arrived += 1;
                let waited = handed_at[index].expect("what arrives is handed on") - row.t_us;
                if waited != 0 {
                    class.waits.push(waited);
                }
            }
        }
    }
    let mut parity_in = vec![false; seconds];
    for &(sent, bytes, _) in &replay.parity {
        parity_in[second_of(sent)] = true;
        classes[class_of(sent)].parity_bytes += bytes;
        classes[ALL].parity_bytes += bytes;
    }

    // A frame decodes when every block of it the recording knows does. A
    // frame none of whose rows are known hides in a stretch of rows without
    // a frame; it decodes only once that whole stretch is rebuilt.
    let delivered = |index: usize| !rows[index].lost || replay.rebuilt[index].is_some();
    // (frame, block) -> (shards needed, arrived, arrived or rebuilt, in time)
    let mut blocks: BTreeMap<(i64, i64), (i64, i64, i64, i64)> = BTreeMap::new();
    // (frame, block) -> when each shard arrived, when each in-time shard was
    // handed on
    let mut shards: BTreeMap<(i64, i64), (Vec<u64>, Vec<u64>)> = BTreeMap::new();
    // frame -> (class, decodable before, decodable after, decodable in time)
    let mut frames: BTreeMap<i64, (usize, bool, bool, bool)> = BTreeMap::new();
    let mut known: Option<i64> = None;
    let mut stretch: Option<(usize, bool, bool, bool)> = None;
    for (index, row) in rows.iter().enumerate() {
        if row.frame < 0 {
            let (_, arrived, whole, timely) = stretch.get_or_insert((index, true, true, true));
            *arrived &= !row.lost;
            *whole &= delivered(index);
            *timely &= in_time[index];
            continue;
        }
        let (hidden_since, arrived, rebuilt, timely) =
            stretch.take().unwrap_or((index, false, false, false));
        for hidden in known.map_or(row.frame, |known| known + 1)..row.frame {
            frames.entry(hidden).or_insert((
                class_of(rows[hidden_since].t_us),
                arrived,
                rebuilt,
                timely,
            ));
        }
        known = Some(row.frame);
        let block = blocks
            .entry((row.frame, row.block))
            .or_insert((row.data, 0, 0, 0));
        block.1 += i64::from(!row.lost);
        block.2 += i64::from(delivered(index));
        block.3 += i64::from(in_time[index]);
        let times = shards.entry((row.frame, row.block)).or_default();
        if !row.lost {
            times.0.push(row.t_us);
        }
        if in_time[index] {
            times.1.extend(handed_at[index]);
        }
        frames
            .entry(row.frame)
            .or_insert((class_of(row.t_us), true, true, true));
    }
    for ((frame, _), (needed, arrived, restored, timely)) in &blocks {
        let (_, before, after, in_time) = frames.get_mut(frame).unwrap();
        *before &= arrived >= needed;
        *after &= restored >= needed;
        *in_time &= timely >= needed;
    }
    // frame -> when it decodes from what arrives, when from what is handed on
    let mut decoded: BTreeMap<i64, (u64, u64)> = BTreeMap::new();
    for ((frame, block), (arrived, handed_on)) in &mut shards {
        let (_, before, _, in_time) = frames[frame];
        if !(before && in_time) {
            continue;
        }
        // A block decodes with the last shard it needs.
        let needed = blocks[&(*frame, *block)].0 as usize - 1;
        arrived.sort_unstable();
        handed_on.sort_unstable();
        let times = decoded.entry(*frame).or_default();
        times.0 = times.0.max(arrived[needed]);
        times.1 = times.1.max(handed_on[needed]);
    }
    for (frame, (unaided, held)) in decoded {
        for class in [frames[&frame].0, ALL] {
            let class = &mut classes[class];
            class.unaided += 1;
            if held > unaided {
                class.late.push(held - unaided);
            }
        }
    }
    for (class, before, after, in_time) in frames.into_values() {
        for class in [class, ALL] {
            let class = &mut classes[class];
            class.frames += 1;
            class.decodable_before += u64::from(before);
            class.decodable_after += u64::from(after);
            class.decodable_in_time += u64::from(in_time);
        }
    }

    let mut analysis = Analysis {
        classes,
        clean_seconds: 0,
        clean_with_parity: 0,
        parity_tail_seconds: 0,
    };
    let mut since_lossy = 0;
    for second in (0..seconds).filter(|&second| wire[second].0 != 0) {
        if loss_of(second) >= 0.3 {
            since_lossy = 0;
            continue;
        }
        since_lossy += 1;
        analysis.clean_seconds += 1;
        if parity_in[second] {
            analysis.clean_with_parity += 1;
            analysis.parity_tail_seconds = analysis.parity_tail_seconds.max(since_lossy);
        }
    }
    analysis
}

/// Milliseconds at `share` of the way through the sorted delays.
fn percentile(sorted: &[u64], share: f64) -> String {
    if sorted.is_empty() {
        return "-".to_owned();
    }
    let micros = sorted[((sorted.len() - 1) as f64 * share).round() as usize];
    format!("{:.1}", micros as f64 / 1_000.0)
}

fn print_tables(replay: &Replay<'_>) {
    let analysis = analyse(replay);
    let arrived = replay.parity.iter().filter(|parity| parity.2).count();
    println!(
        "\n{}: {} parity datagrams, {:.1}% arrive",
        match replay.fate {
            ParityFate::Arrives => "A, every parity datagram arrives",
            ParityFate::SharesOutage => "B, parity within 2 ms of a lost datagram is lost with it",
        },
        replay.parity.len(),
        percent(arrived as u64, replay.parity.len() as u64),
    );
    println!(
        "  second's loss  seconds  datagrams  wire loss  residual  parity/data  \
         rebuilt after ms p50/p95/max  frames  decodable before -> in time (any order)  \
         arrived that waited, ms p50/p95/max  frames decoded late, ms p50/p95/max"
    );
    for (name, class) in CLASSES.iter().zip(&analysis.classes) {
        let mut delays = class.delays.clone();
        delays.sort_unstable();
        let mut waits = class.waits.clone();
        waits.sort_unstable();
        let mut late = class.late.clone();
        late.sort_unstable();
        println!(
            "  {name:>13}  {:7}  {:9}  {:8.2}%  {:7.2}%  {:10.1}%  {:>13} {:>5} {:>5}  {:6}  \
             {:15.1}% -> {:5.1}% ({:5.1}%)  {:17.2}% {:>5} {:>5} {:>5}  {:17.2}% {:>5} {:>5} {:>5}",
            class.seconds,
            class.datagrams,
            percent(class.wire_lost, class.datagrams),
            percent(class.residual, class.datagrams),
            percent(class.parity_bytes, class.data_bytes),
            percentile(&delays, 0.5),
            percentile(&delays, 0.95),
            percentile(&delays, 1.0),
            class.frames,
            percent(class.decodable_before, class.frames),
            percent(class.decodable_in_time, class.frames),
            percent(class.decodable_after, class.frames),
            percent(class.waits.len() as u64, class.arrived),
            percentile(&waits, 0.5),
            percentile(&waits, 0.95),
            percentile(&waits, 1.0),
            percent(class.late.len() as u64, class.unaided),
            percentile(&late, 0.5),
            percentile(&late, 0.95),
            percentile(&late, 1.0),
        );
    }
    println!(
        "  seconds under 0.3% loss: {}; {} of them carry parity, none later than {} s after a \
         second at or over 0.3%",
        analysis.clean_seconds, analysis.clean_with_parity, analysis.parity_tail_seconds,
    );
}

#[test]
#[ignore = "needs a recording named by STREAM_REPLAY_CSV"]
fn recorded_stream() {
    let path = std::env::var("STREAM_REPLAY_CSV").expect("STREAM_REPLAY_CSV names the recording");
    let mut rows = load(&path);
    println!(
        "{path}: {} datagrams over {:.0} s",
        rows.len(),
        rows.last().map_or(0, |row| row.t_us) as f64 / 1e6,
    );
    if let Ok(share) = std::env::var("STREAM_REPLAY_LOSS") {
        let share = share.parse().expect("STREAM_REPLAY_LOSS is a share");
        lose_independently(&mut rows, share);
        println!(
            "losses replaced by independent ones at {:.1}%",
            share * 100.0
        );
    }
    for fate in [ParityFate::Arrives, ParityFate::SharesOutage] {
        print_tables(&replay(&rows, fate));
    }
}
