//! Send pacing for the tunnel forward task.
//!
//! A video host hands over each frame as a line-rate burst: tens of packets
//! inside a millisecond, then nothing until the next frame. On a path that
//! loses packets under such bursts, [`Pacer`] lets the first few packets of
//! each one go and spreads the rest over a few milliseconds. Nothing is
//! dropped or reordered.
//!
//! Latency comes first, so pacing stays off until the path has reported
//! loss through [`report_path_loss`] for about a second, and goes off again
//! once the loss has cleared or has turned out not to respond to pacing. A
//! tunnel whose path reports nothing is never delayed, and no packet is held
//! for longer than [`MAX_DELAY`] and a timer tick.
//!
//! [`Pacer`] only decides. It reads no clock and does no I/O: the forward
//! task passes the current time in and does the sleeping.
//!
//! Pacing as a whole is off unless [`set_pacing_enabled`] turned it on (the
//! `faketcp_pacer` flag): a tunnel created while it is off never consults the
//! pacer and forwards exactly as before.

use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::foundation::time::Instant;

/// Rate floor in bit/s; a connection sending less is only ever paced through a burst.
const MIN_PACING_RATE_BPS: u64 = 12_000_000;
/// Pacing rate as a percentage of the measured send rate, leaving room for the stream to grow.
const PACING_GAIN_PERCENT: u64 = 150;
/// A queued backlog raises the rate until it is gone this long after it began to form, which bounds the delay pacing adds.
pub(super) const MAX_DELAY: Duration = Duration::from_millis(3);
/// Bytes of a burst that leave at once when it arrives at an empty queue, so that two or three packets on their own are never held.
const IDLE_BURST_BYTES: usize = 4200;
/// Width of one bucket of the send-rate estimate.
const RATE_BUCKET: Duration = Duration::from_millis(100);
/// Buckets in the send-rate window, 500 ms in all.
const RATE_BUCKETS: usize = 5;
/// A pacing sleep that wakes later than this marks the timer as too coarse to pace with.
const MAX_SLEEP_OVERSHOOT: Duration = Duration::from_millis(3);
/// How long packets pass unpaced after such a wake-up.
pub(super) const SUSPEND_DURATION: Duration = Duration::from_secs(5);
/// Interval between pacing summaries in the log.
const REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// A loss report older than this counts as none.
const LOSS_REPORT_TTL: Duration = Duration::from_secs(2);
/// Time constant of the smoothed loss, which is what the thresholds below apply to.
const LOSS_SMOOTHING: Duration = Duration::from_secs(1);
/// Longest time one observation counts for, about a report interval, so that a single report after a quiet spell cannot swing the smoothed loss.
const MAX_LOSS_STEP: Duration = Duration::from_millis(100);
/// Smoothed loss that turns pacing on.
const LOSS_ON: f32 = 0.01;
/// Loss below which the path counts as clean, in the smoothed loss and in a single report.
const LOSS_CLEAN: f32 = 0.005;
/// Time of reported loss without pacing that pacing waits for before it turns on: the level it then has to improve on.
const REFERENCE: Duration = Duration::from_secs(1);
/// Time of reported loss pacing gets to bring that level below half.
const TRIAL: Duration = Duration::from_secs(5);
/// How long pacing stays off after a trial it failed.
const LOCKOUT: Duration = Duration::from_secs(600);
/// Clean time after which pacing turns off to probe the path, while no probe has failed.
const MIN_HOLD: Duration = Duration::from_secs(30);
/// Upper bound on that time as failed probes double it.
const MAX_HOLD: Duration = Duration::from_secs(600);
/// Pacing having to come back this soon after a probe started means the path still needs it.
const PROBE_VERDICT: Duration = Duration::from_secs(10);
/// A probe that stays clean this long has succeeded.
const PROBE_CLEAR: Duration = Duration::from_secs(60);

const NANOS_PER_SECOND: u64 = 1_000_000_000;

struct LossReport {
    loss: f32,
    at: Instant,
}

impl LossReport {
    fn is_fresh(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.at) <= LOSS_REPORT_TTL
    }
}

/// Latest loss report per remote address.
struct LossBoard(BTreeMap<SocketAddr, LossReport>);

impl LossBoard {
    const fn new() -> Self {
        Self(BTreeMap::new())
    }

    fn report(&mut self, remote: SocketAddr, loss: f32, now: Instant) {
        // Links come and go; dropping what went stale keeps the board at the
        // size of the set of links that are reporting.
        self.0.retain(|_, report| report.is_fresh(now));
        self.0.insert(remote, LossReport { loss, at: now });
    }

    fn loss(&self, remote: SocketAddr, now: Instant) -> Option<f32> {
        self.0
            .get(&remote)
            .filter(|report| report.is_fresh(now))
            .map(|report| report.loss)
    }
}

#[cfg(not(test))]
static LOSS_BOARD: Mutex<LossBoard> = Mutex::new(LossBoard::new());

// Tests run side by side, each on its own thread and paused clock. A report
// on one test's clock would otherwise drop another test's reports as stale.
#[cfg(test)]
thread_local! {
    static LOSS_BOARD: Mutex<LossBoard> = const { Mutex::new(LossBoard::new()) };
}

#[cfg(not(test))]
fn with_loss_board<R>(f: impl FnOnce(&mut LossBoard) -> R) -> R {
    f(&mut LOSS_BOARD.lock().unwrap())
}

#[cfg(test)]
fn with_loss_board<R>(f: impl FnOnce(&mut LossBoard) -> R) -> R {
    LOSS_BOARD.with(|board| f(&mut board.lock().unwrap()))
}

static PACING_ENABLED: AtomicBool = AtomicBool::new(false);

/// Lets tunnels created from now on pace bursts while their path reports
/// loss. Off by default; an instance sets it from its `faketcp_pacer` flag.
pub fn set_pacing_enabled(enabled: bool) {
    if PACING_ENABLED.swap(enabled, Ordering::Relaxed) != enabled {
        tracing::info!(enabled, "tunnel pacing configured");
    }
}

/// Whether tunnels created now may pace.
pub(super) fn pacing_enabled() -> bool {
    PACING_ENABLED.load(Ordering::Relaxed)
}

/// Publishes the wire loss the receiver last reported for the path to
/// `remote`, as a fraction from 0.0 to 1.0. Tunnels sending to that address
/// pace their bursts while the path keeps reporting loss.
pub fn report_path_loss(remote: SocketAddr, loss: f32) {
    with_loss_board(|board| board.report(remote, loss, Instant::now()));
}

/// Loss last reported for the path to `remote`, unless that report is stale.
pub(super) fn path_loss(remote: SocketAddr, now: Instant) -> Option<f32> {
    with_loss_board(|board| board.loss(remote, now))
}

fn bits_per_second(bytes: u64, over: Duration) -> u64 {
    let nanos = (over.as_nanos() as u64).max(1);
    bytes.saturating_mul(8 * NANOS_PER_SECOND) / nanos
}

fn time_to_send(len: usize, rate_bps: u64) -> Duration {
    Duration::from_nanos((len as u64).saturating_mul(8 * NANOS_PER_SECOND) / rate_bps.max(1))
}

/// Bytes sent over the last [`RATE_BUCKETS`] buckets, the newest still filling.
struct SendRate {
    origin: Instant,
    /// Number of the newest bucket, counted from `origin`.
    newest: u64,
    buckets: [u64; RATE_BUCKETS],
}

impl SendRate {
    fn new(now: Instant) -> Self {
        Self {
            origin: now,
            newest: 0,
            buckets: [0; RATE_BUCKETS],
        }
    }

    /// Clears the buckets that left the window and returns how long the
    /// newest one has been filling.
    fn advance(&mut self, now: Instant) -> Duration {
        let since_origin = now.saturating_duration_since(self.origin).as_nanos();
        let bucket = RATE_BUCKET.as_nanos();
        let number = (since_origin / bucket) as u64;
        let expired = number.saturating_sub(self.newest).min(RATE_BUCKETS as u64);
        for step in 1..=expired {
            self.buckets[((self.newest + step) % RATE_BUCKETS as u64) as usize] = 0;
        }
        self.newest = self.newest.max(number);
        Duration::from_nanos((since_origin % bucket) as u64)
    }

    fn record(&mut self, now: Instant, bytes: usize) {
        self.advance(now);
        self.buckets[(self.newest % RATE_BUCKETS as u64) as usize] += bytes as u64;
    }

    fn bps(&mut self, now: Instant) -> u64 {
        let filling = self.advance(now);
        // Dividing by the time the buckets really cover keeps the estimate
        // level through a bucket instead of sagging each time one starts.
        let covered = RATE_BUCKET * (RATE_BUCKETS as u32 - 1) + filling;
        bits_per_second(self.buckets.iter().sum(), covered)
    }
}

/// Reported loss as an exponential average over [`LOSS_SMOOTHING`].
#[derive(Clone, Copy)]
struct SmoothedLoss {
    value: f32,
    /// When the path's report was last taken in.
    at: Instant,
}

/// Mean of the reports that were not clean. Loss comes in spells with clean
/// time in between, and pacing is judged on how lossy the spells are, not on
/// how much of the time the path is in one.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct LossLevel {
    /// Reported loss, each report weighted by the seconds it counted for.
    loss_seconds: f64,
    /// Time the reports counted for.
    span: Duration,
}

impl LossLevel {
    /// Adds a report that counted for `step`. Older reports make room once
    /// the level covers `memory`.
    fn add(&mut self, loss: f32, step: Duration, memory: Duration) {
        if self.span + step > memory {
            let kept = memory.saturating_sub(step);
            self.loss_seconds *= kept.as_secs_f64() / self.span.as_secs_f64();
            self.span = kept;
        }
        self.loss_seconds += f64::from(loss) * step.as_secs_f64();
        self.span += step;
    }

    fn mean(&self) -> f32 {
        (self.loss_seconds / self.span.as_secs_f64()) as f32
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    /// The packet leaves now.
    Send,
    /// The packet stays back; offer it again at this time.
    Hold(Instant),
}

/// Pacing turning on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Transition {
    pub on: bool,
    pub reason: &'static str,
}

/// What pacing did since the previous report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Report {
    /// Packets that were held back.
    pub delayed: u64,
    /// Longest time one of them was held.
    pub longest_wait: Duration,
    pub rate_bps: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Gate {
    Off,
    On {
        /// Level of the loss the path showed without pacing before it turned on.
        trigger: f32,
        /// Level of the loss reported since, until [`TRIAL`] of it has been
        /// held against `trigger`.
        trial: Option<LossLevel>,
        /// Since when the smoothed loss has stayed below [`LOSS_CLEAN`].
        clean_since: Option<Instant>,
    },
    /// Off after a clean hold, to see whether the loss stays away unpaced.
    Probing {
        since: Instant,
    },
    /// Off because pacing did not reduce the loss.
    LockedOut {
        until: Instant,
    },
}

pub(super) struct Pacer {
    gate: Gate,
    /// `None` while the path reports nothing.
    loss: Option<SmoothedLoss>,
    /// Level of the loss reported with pacing off since the smoothed loss
    /// was last clean, over the latest [`REFERENCE`] of it.
    unpaced: LossLevel,
    /// Clean time required before pacing turns off to probe.
    hold: Duration,
    /// Earliest departure of the next packet.
    next: Instant,
    sent: SendRate,
    /// When what is queued has to be gone: [`MAX_DELAY`] after the first
    /// packet offered since the queue was last empty. `None` while nothing
    /// is queued.
    drain_by: Option<Instant>,
    /// Highest rate needed so far to meet `drain_by`. It is held rather than
    /// recomputed per packet: a rate that follows the shrinking backlog down
    /// misses the deadline.
    drain_bps: u64,
    /// Whether the packet sent last left others queued behind it.
    more_queued: bool,
    suspended_until: Option<Instant>,
    /// When the packet now held back was first offered.
    held_since: Option<Instant>,
    delayed: u64,
    longest_wait: Duration,
    report_due: Instant,
}

impl Pacer {
    pub(super) fn new(now: Instant) -> Self {
        // Far enough back for the first burst to get its whole idle allowance.
        let idle = time_to_send(IDLE_BURST_BYTES, MIN_PACING_RATE_BPS);
        Self {
            gate: Gate::Off,
            loss: None,
            unpaced: LossLevel::default(),
            hold: MIN_HOLD,
            next: now.checked_sub(idle).unwrap_or(now),
            sent: SendRate::new(now),
            drain_by: None,
            drain_bps: 0,
            more_queued: false,
            suspended_until: None,
            held_since: None,
            delayed: 0,
            longest_wait: Duration::ZERO,
            report_due: now + REPORT_INTERVAL,
        }
    }

    pub(super) fn is_on(&self) -> bool {
        matches!(self.gate, Gate::On { .. })
    }

    /// Smoothed loss of the path, `None` while it reports nothing.
    pub(super) fn average_loss(&self) -> Option<f32> {
        self.loss.map(|loss| loss.value)
    }

    /// Moves the smoothed loss on to `now` with the loss the path currently
    /// reports, keeps the unpaced level or that of the trial alongside it and
    /// returns the smoothed loss. A path that reports nothing has no average.
    fn track_loss(&mut self, now: Instant, reported: Option<f32>) -> Option<f32> {
        let Some(reported) = reported else {
            self.loss = None;
            self.unpaced = LossLevel::default();
            return None;
        };
        // The average starts from zero, not from the first report, which
        // could otherwise turn pacing on by itself.
        let SmoothedLoss { value, at } = self.loss.unwrap_or(SmoothedLoss {
            value: 0.0,
            at: now,
        });
        let step = now.saturating_duration_since(at).min(MAX_LOSS_STEP);
        let weight = 1.0 - (-step.as_secs_f32() / LOSS_SMOOTHING.as_secs_f32()).exp();
        let value = value + (reported - value) * weight;
        self.loss = Some(SmoothedLoss { value, at: now });
        // A clean path ends the spell the unpaced level describes; the next
        // one is measured anew.
        if value < LOSS_CLEAN {
            self.unpaced = LossLevel::default();
        }
        if reported >= LOSS_CLEAN {
            match &mut self.gate {
                Gate::On { trial, .. } => {
                    if let Some(paced) = trial {
                        paced.add(reported, step, TRIAL);
                    }
                }
                _ => self.unpaced.add(reported, step, REFERENCE),
            }
        }
        Some(value)
    }

    /// Takes in the loss the path currently reports, `None` when it reports
    /// nothing, and returns the change if that turns pacing on or off.
    pub(super) fn observe_loss(
        &mut self,
        now: Instant,
        reported: Option<f32>,
    ) -> Option<Transition> {
        let loss = self.track_loss(now, reported);
        // Pacing that started on the first lossy reports would have only
        // those to be held against, and the onset of a spell says little
        // about its level.
        let lossy = loss.is_some_and(|loss| loss >= LOSS_ON) && self.unpaced.span >= REFERENCE;
        match self.gate {
            Gate::LockedOut { until } if now < until => None,
            Gate::Off | Gate::LockedOut { .. } => {
                self.gate = Gate::Off;
                lossy.then(|| self.turn_on(now, "loss reported"))
            }
            Gate::Probing { since } => {
                let probed = now.saturating_duration_since(since);
                if !lossy {
                    if probed >= PROBE_CLEAR {
                        self.hold = MIN_HOLD;
                        self.gate = Gate::Off;
                    }
                    return None;
                }
                if probed > PROBE_VERDICT {
                    return Some(self.turn_on(now, "loss reported"));
                }
                self.hold = (self.hold * 2).min(MAX_HOLD);
                Some(self.turn_on(now, "loss returned after probe"))
            }
            Gate::On {
                trigger,
                mut trial,
                clean_since,
            } => {
                let Some(loss) = loss else {
                    return Some(self.turn_off(Gate::Off, "loss reports stopped"));
                };
                if let Some(paced) = trial.filter(|paced| paced.span >= TRIAL) {
                    if paced.mean() >= trigger / 2.0 {
                        let until = now + LOCKOUT;
                        return Some(
                            self.turn_off(Gate::LockedOut { until }, "loss not halved by pacing"),
                        );
                    }
                    trial = None;
                }
                let clean_since = (loss < LOSS_CLEAN).then(|| clean_since.unwrap_or(now));
                if clean_since
                    .is_some_and(|clean| now.saturating_duration_since(clean) >= self.hold)
                {
                    return Some(self.turn_off(
                        Gate::Probing { since: now },
                        "path clean, probing without pacing",
                    ));
                }
                self.gate = Gate::On {
                    trigger,
                    trial,
                    clean_since,
                };
                None
            }
        }
    }

    /// Turns pacing on at `now`, to be held against the unpaced level.
    fn turn_on(&mut self, now: Instant, reason: &'static str) -> Transition {
        // The schedule, rate estimate and counters start afresh: nothing was
        // measured while pacing was off.
        *self = Self {
            gate: Gate::On {
                trigger: self.unpaced.mean(),
                trial: Some(LossLevel::default()),
                clean_since: None,
            },
            loss: self.loss,
            hold: self.hold,
            ..Self::new(now)
        };
        Transition { on: true, reason }
    }

    fn turn_off(&mut self, gate: Gate, reason: &'static str) -> Transition {
        self.gate = gate;
        Transition { on: false, reason }
    }

    /// Rate the measured traffic is paced at, before any backlog raises it.
    pub(super) fn pacing_rate_bps(&mut self, now: Instant) -> u64 {
        (self.sent.bps(now).saturating_mul(PACING_GAIN_PERCENT) / 100).max(MIN_PACING_RATE_BPS)
    }

    /// Decides whether a packet of `len` bytes may leave at `now`. `backlog`
    /// counts every byte waiting to be sent, this packet included.
    ///
    /// [`Verdict::Send`] commits the packet to the schedule, so it must then
    /// be sent. After [`Verdict::Hold`] the same packet is offered again.
    pub(super) fn offer(&mut self, now: Instant, len: usize, backlog: usize) -> Verdict {
        if !self.is_on() {
            return Verdict::Send;
        }
        if self.suspended_until.is_some_and(|until| now < until) {
            self.release(now, len);
            return Verdict::Send;
        }
        self.suspended_until = None;

        // A packet that had to wait, held back here or queued behind the one
        // sent before it, is behind schedule only because the forward task
        // was, and keeps its place: after a late wake-up all that has come
        // due leaves together.
        let waited = self.held_since.is_some() || self.more_queued;

        let backlog = backlog.max(len);
        // The deadline counts from the first packet of the backlog, not from
        // when the rest of it came into view: a burst handed over packet by
        // packet shows as backlog only at the first wake-up.
        let drain_by = *self.drain_by.get_or_insert(now + MAX_DELAY);
        let left = drain_by.saturating_duration_since(now);
        self.drain_bps = self.drain_bps.max(bits_per_second(backlog as u64, left));
        let rate = self.pacing_rate_bps(now).max(self.drain_bps);

        // A packet that arrives at an empty queue starts a burst instead, of
        // which IDLE_BURST_BYTES may leave at once however long the idle time
        // before it was.
        let earliest = if waited {
            self.next
        } else {
            let idle = time_to_send(IDLE_BURST_BYTES, rate);
            self.next.max(now.checked_sub(idle).unwrap_or(now))
        };
        if earliest > now && now < drain_by {
            self.held_since.get_or_insert(now);
            return Verdict::Hold(earliest.min(drain_by));
        }

        self.next = earliest.min(now) + time_to_send(len, rate);
        self.more_queued = backlog > len;
        if !self.more_queued {
            self.drain_by = None;
            self.drain_bps = 0;
        }
        self.release(now, len);
        Verdict::Send
    }

    /// Lets the packet now held back leave ahead of its turn. The schedule
    /// stays where it is, so what is queued behind it is not pushed back.
    pub(super) fn let_go(&mut self, now: Instant, len: usize) {
        self.more_queued = true;
        self.release(now, len);
    }

    fn release(&mut self, now: Instant, len: usize) {
        self.sent.record(now, len);
        if let Some(since) = self.held_since.take() {
            self.delayed += 1;
            self.longest_wait = self.longest_wait.max(now.saturating_duration_since(since));
        }
    }

    /// Records that a sleep until `deadline` ended at `now`. A wake-up later
    /// than [`MAX_SLEEP_OVERSHOOT`] suspends pacing and returns how late it
    /// was: on a timer that coarse every held packet would wait a whole tick.
    pub(super) fn on_wake(&mut self, deadline: Instant, now: Instant) -> Option<Duration> {
        let late = now.saturating_duration_since(deadline);
        if late <= MAX_SLEEP_OVERSHOOT {
            return None;
        }
        self.suspended_until = Some(now + SUSPEND_DURATION);
        self.drain_by = None;
        self.drain_bps = 0;
        self.more_queued = false;
        Some(late)
    }

    /// Returns the summary of a finished report interval if any packet was
    /// delayed in it.
    pub(super) fn take_report(&mut self, now: Instant) -> Option<Report> {
        if now < self.report_due {
            return None;
        }
        self.report_due = now + REPORT_INTERVAL;
        let delayed = std::mem::take(&mut self.delayed);
        let longest_wait = std::mem::take(&mut self.longest_wait);
        (delayed > 0).then(|| Report {
            delayed,
            longest_wait,
            rate_bps: self.pacing_rate_bps(now),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEN: usize = 1400;
    /// Interval of the loss reports in these tests.
    const STEP: Duration = Duration::from_millis(100);
    /// What a path without burst loss reports.
    const CLEAN: Option<f32> = Some(0.001);
    /// What a path that loses packets under bursts reports.
    const LOSSY: Option<f32> = Some(0.04);
    /// How much longer than [`REFERENCE`] pacing may take to turn on: the
    /// first reports of a spell come before the smoothed loss stops being
    /// clean and do not count.
    const ONSET: Duration = Duration::from_millis(500);

    const ON: Transition = Transition {
        on: true,
        reason: "loss reported",
    };
    const ON_AFTER_PROBE: Transition = Transition {
        on: true,
        reason: "loss returned after probe",
    };
    const PROBE: Transition = Transition {
        on: false,
        reason: "path clean, probing without pacing",
    };
    const LOCKED_OUT: Transition = Transition {
        on: false,
        reason: "loss not halved by pacing",
    };

    /// Reports `loss` every [`STEP`] after `from` until pacing turns on or
    /// off; returns when and how.
    fn next_change(pacer: &mut Pacer, from: Instant, loss: Option<f32>) -> (Instant, Transition) {
        let mut now = from;
        loop {
            now += STEP;
            assert!(now - from <= Duration::from_secs(3600), "no change");
            if let Some(change) = pacer.observe_loss(now, loss) {
                return (now, change);
            }
        }
    }

    /// Reports `loss` every [`STEP`] after `from` for `span`, during which
    /// pacing must not turn on or off; returns the time of the last report.
    fn steady(pacer: &mut Pacer, from: Instant, span: Duration, loss: Option<f32>) -> Instant {
        let mut now = from;
        while now - from < span {
            now += STEP;
            assert_eq!(pacer.observe_loss(now, loss), None, "{:?}", now - from);
        }
        now
    }

    /// A pacer that a path reporting `loss` has just turned on, and when it did.
    fn pacing_after(loss: Option<f32>) -> (Pacer, Instant) {
        let begin = Instant::now();
        let mut pacer = Pacer::new(begin);
        let (on, change) = next_change(&mut pacer, begin, loss);
        assert_eq!(change, ON);
        (pacer, on)
    }

    fn pacing() -> (Pacer, Instant) {
        pacing_after(LOSSY)
    }

    fn floor_gap() -> Duration {
        time_to_send(LEN, MIN_PACING_RATE_BPS)
    }

    /// Runs a burst of `count` packets that arrives at `start` through the
    /// pacer on an exact timer and returns when each one left. `queued` tells
    /// whether the pacer sees the rest of the burst as backlog.
    fn departures(pacer: &mut Pacer, start: Instant, count: usize, queued: bool) -> Vec<Instant> {
        let mut now = start;
        (0..count)
            .map(|sent| {
                let backlog = if queued { (count - sent) * LEN } else { LEN };
                loop {
                    match pacer.offer(now, LEN, backlog) {
                        Verdict::Send => break now,
                        Verdict::Hold(until) => {
                            assert!(until > now);
                            now = until;
                        }
                    }
                }
            })
            .collect()
    }

    /// Offers the packets of a queue `queued` long at `now` until one is
    /// held; returns how many left and when the held one may go.
    fn send_until_held(pacer: &mut Pacer, now: Instant, queued: &mut usize) -> (usize, Instant) {
        let mut sent = 0;
        loop {
            assert!(*queued > 0, "queue ran dry");
            match pacer.offer(now, LEN, *queued * LEN) {
                Verdict::Send => {
                    sent += 1;
                    *queued -= 1;
                }
                Verdict::Hold(until) => return (sent, until),
            }
        }
    }

    /// Checks that pacing which turned on at `on` went to probe once the
    /// loss had been clean for `hold`.
    fn assert_probed_after(on: Instant, probe: Instant, hold: Duration) {
        // The smoothed loss takes a couple of seconds to come down to clean.
        let took = probe - on;
        assert!(
            took >= hold && took <= hold + Duration::from_secs(3),
            "{took:?} for a hold of {hold:?}"
        );
    }

    #[test]
    fn clean_path_is_never_delayed() {
        let mut now = Instant::now();
        let mut pacer = Pacer::new(now);

        for loss in [None, Some(0.0), Some(0.009)] {
            now = steady(&mut pacer, now, Duration::from_secs(120), loss);
            assert!(!pacer.is_on());
            let left = departures(&mut pacer, now, 70, true);
            assert!(left.iter().all(|at| *at == now));
        }
    }

    #[test]
    fn sustained_loss_turns_pacing_on() {
        let start = Instant::now();
        let mut pacer = Pacer::new(start);

        let (on, change) = next_change(&mut pacer, start, Some(0.02));
        assert_eq!(change, ON);
        let took = on - start;
        assert!(took >= REFERENCE && took <= REFERENCE + ONSET, "{took:?}");
        assert!(pacer.is_on());
        assert!(pacer.average_loss().unwrap() >= LOSS_ON);

        let left = departures(&mut pacer, on, 70, true);
        assert!(left[69] > on);
        assert!(left[69] - on <= MAX_DELAY);
    }

    #[test]
    fn single_report_does_not_turn_pacing_on() {
        let start = Instant::now();

        // One report of 5% among clean ones.
        let mut pacer = Pacer::new(start);
        let now = steady(&mut pacer, start, Duration::from_secs(1), Some(0.0));
        let now = steady(&mut pacer, now, STEP, Some(0.05));
        steady(&mut pacer, now, Duration::from_secs(5), Some(0.0));
        assert!(!pacer.is_on());

        // The same as the first report of all.
        let mut pacer = Pacer::new(start);
        let now = steady(&mut pacer, start, STEP * 2, Some(0.05));
        steady(&mut pacer, now, Duration::from_secs(5), Some(0.0));
        assert!(!pacer.is_on());
    }

    #[test]
    fn pacing_that_halves_the_loss_stays_on() {
        for (unpaced, paced) in [(0.30, 0.03), (0.04, 0.015)] {
            let (mut pacer, on) = pacing_after(Some(unpaced));
            steady(&mut pacer, on, Duration::from_secs(20), Some(paced));
            assert!(pacer.is_on());
        }
    }

    #[test]
    fn pacing_is_held_against_the_whole_reference_not_its_first_report() {
        let begin = Instant::now();
        let mut pacer = Pacer::new(begin);

        // A spell that sets in mildly before it shows its level.
        let now = steady(&mut pacer, begin, STEP * 2, Some(0.02));
        let (on, change) = next_change(&mut pacer, now, Some(0.40));
        assert_eq!(change, ON);

        // 15% is less than half of that level, though not of its onset.
        steady(&mut pacer, on, Duration::from_secs(20), Some(0.15));
        assert!(pacer.is_on());
    }

    #[test]
    fn trial_counts_only_the_time_loss_is_reported() {
        let (mut pacer, on) = pacing();

        // The spell ends halfway through the trial, and the clean time that
        // follows says nothing about pacing either way.
        let now = steady(&mut pacer, on, TRIAL / 2, LOSSY);
        let now = steady(&mut pacer, now, Duration::from_secs(10), CLEAN);

        let (off, change) = next_change(&mut pacer, now, LOSSY);
        assert_eq!(change, LOCKED_OUT);
        assert_eq!(off - now, TRIAL / 2);
    }

    #[test]
    fn pacing_that_does_not_halve_the_loss_is_locked_out() {
        for paced in [0.025, 0.04] {
            let (mut pacer, on) = pacing();
            let (off, change) = next_change(&mut pacer, on, Some(paced));
            assert_eq!(off, on + TRIAL);
            assert_eq!(change, LOCKED_OUT);
        }

        let (mut pacer, on) = pacing();
        let (off, _) = next_change(&mut pacer, on, LOSSY);
        let now = steady(&mut pacer, off, LOCKOUT - STEP, LOSSY);
        assert!(
            departures(&mut pacer, now, 70, true)
                .iter()
                .all(|at| *at == now)
        );
        assert_eq!(pacer.observe_loss(off + LOCKOUT, LOSSY), Some(ON));
    }

    #[test]
    fn retry_after_a_lockout_is_measured_against_the_loss_during_it() {
        let (mut pacer, on) = pacing();
        let (off, change) = next_change(&mut pacer, on, LOSSY);
        assert_eq!(change, LOCKED_OUT);
        steady(&mut pacer, off, LOCKOUT - STEP, LOSSY);
        let retry = off + LOCKOUT;
        assert_eq!(pacer.observe_loss(retry, LOSSY), Some(ON));

        steady(&mut pacer, retry, Duration::from_secs(20), Some(0.015));
        assert!(pacer.is_on());
    }

    #[test]
    fn failed_probe_doubles_the_hold() {
        let (mut pacer, mut on) = pacing();

        let mut hold = MIN_HOLD;
        for _ in 0..7 {
            let (probe, change) = next_change(&mut pacer, on, CLEAN);
            assert_eq!(change, PROBE);
            assert_probed_after(on, probe, hold);

            // The loss is back at once: the path still needs pacing.
            let (back, change) = next_change(&mut pacer, probe, LOSSY);
            assert_eq!(change, ON_AFTER_PROBE);
            assert!(back - probe <= REFERENCE + ONSET);
            on = back;
            hold = (hold * 2).min(MAX_HOLD);
        }
        assert_eq!(hold, MAX_HOLD);
    }

    #[test]
    fn clean_probe_resets_the_hold() {
        let (mut pacer, on) = pacing();

        let (probe, _) = next_change(&mut pacer, on, CLEAN);
        let (on, change) = next_change(&mut pacer, probe, LOSSY);
        assert_eq!(change, ON_AFTER_PROBE);
        let (probe, _) = next_change(&mut pacer, on, CLEAN);
        assert_probed_after(on, probe, MIN_HOLD * 2);

        // Loss that shows up after the verdict window is not the probe's doing.
        let now = steady(&mut pacer, probe, PROBE_VERDICT, CLEAN);
        let (on, change) = next_change(&mut pacer, now, LOSSY);
        assert_eq!(change, ON);
        let (probe, _) = next_change(&mut pacer, on, CLEAN);
        assert_probed_after(on, probe, MIN_HOLD * 2);

        // A probe that stays clean brings the hold back to where it started.
        let now = steady(&mut pacer, probe, PROBE_CLEAR, CLEAN);
        let (on, change) = next_change(&mut pacer, now, LOSSY);
        assert_eq!(change, ON);
        let (probe, _) = next_change(&mut pacer, on, CLEAN);
        assert_probed_after(on, probe, MIN_HOLD);
    }

    #[test]
    fn stale_reports_turn_pacing_off() {
        let (mut pacer, on) = pacing();

        let now = on + Duration::from_secs(1);
        assert_eq!(
            pacer.observe_loss(now, None),
            Some(Transition {
                on: false,
                reason: "loss reports stopped"
            })
        );
        assert_eq!(pacer.average_loss(), None);
        assert!(
            departures(&mut pacer, now, 70, true)
                .iter()
                .all(|at| *at == now)
        );

        // When the reports come back the path has to show its level again
        // before pacing does.
        let (back, change) = next_change(&mut pacer, now, LOSSY);
        assert_eq!(change, ON);
        assert!(back - now >= REFERENCE);
    }

    #[test]
    fn loss_board_forgets_stale_reports() {
        let start = Instant::now();
        let first: SocketAddr = "203.0.113.1:11010".parse().unwrap();
        let second: SocketAddr = "203.0.113.2:11010".parse().unwrap();
        let mut board = LossBoard::new();

        board.report(first, 0.05, start);
        assert_eq!(board.loss(first, start + LOSS_REPORT_TTL), Some(0.05));
        assert_eq!(board.loss(second, start), None);

        let stale = start + LOSS_REPORT_TTL + Duration::from_millis(1);
        assert_eq!(board.loss(first, stale), None);
        board.report(second, 0.01, stale);
        assert_eq!(board.0.len(), 1);
        assert_eq!(board.loss(second, stale), Some(0.01));
    }

    #[test]
    fn a_report_on_another_test_thread_leaves_this_threads_board_alone() {
        let start = Instant::now();
        let remote: SocketAddr = "203.0.113.3:11010".parse().unwrap();
        report_path_loss(remote, 0.05);
        // Another test, on a clock that ran far ahead, reports a path of its
        // own. It neither sees this report nor drops it as stale.
        std::thread::spawn(move || {
            let later = start + LOSS_REPORT_TTL * 10;
            with_loss_board(|board| board.report("203.0.113.4:11010".parse().unwrap(), 0.1, later));
            assert_eq!(path_loss(remote, start), None);
        })
        .join()
        .unwrap();
        assert_eq!(path_loss(remote, start), Some(0.05));
    }

    #[test]
    fn two_or_three_packets_leave_immediately() {
        let (mut pacer, start) = pacing();

        assert_eq!(pacer.offer(start, LEN, LEN), Verdict::Send);
        for step in 1..=200 {
            let now = start + Duration::from_millis(10) * step;
            for queued in [3, 2, 1] {
                assert_eq!(pacer.offer(now, LEN, queued * LEN), Verdict::Send);
            }
        }
        assert_eq!(pacer.take_report(start + REPORT_INTERVAL), None);
    }

    #[test]
    fn burst_is_spread_at_the_pacing_rate() {
        let (mut pacer, start) = pacing();

        // Handed over one at a time there is no backlog, so the rate floor paces the burst.
        let left = departures(&mut pacer, start, 30, false);

        let gap = floor_gap();
        let idle = time_to_send(IDLE_BURST_BYTES, MIN_PACING_RATE_BPS);
        for (sent, at) in left.iter().enumerate() {
            let scheduled = (start + gap * sent as u32).checked_sub(idle).unwrap();
            assert_eq!(*at, scheduled.max(start), "packet {sent}");
        }
        assert_eq!(left.iter().filter(|at| **at == start).count(), 4);
    }

    #[test]
    fn backlog_raises_the_rate_to_drain_in_time() {
        let (mut pacer, start) = pacing();

        let left = departures(&mut pacer, start, 30, true);

        // 42 kB due within 3 ms is 112 Mbit/s, nine times the floor.
        let rate = bits_per_second(30 * LEN as u64, MAX_DELAY);
        let gap = time_to_send(LEN, rate);
        assert_eq!(gap, MAX_DELAY / 30);
        let last = left[29] - start;
        assert_eq!(last, gap * 29 - time_to_send(IDLE_BURST_BYTES, rate));
        assert!(last <= MAX_DELAY);

        // The rate holds while the backlog shrinks, so the packets past the
        // first few leave evenly instead of slowing towards the floor.
        let paced: Vec<_> = left.iter().filter(|at| **at > start).collect();
        assert_eq!(paced.len(), 26);
        for pair in paced.windows(2) {
            assert_eq!(*pair[1] - *pair[0], gap);
        }
    }

    #[test]
    fn backlog_seen_late_still_drains_on_time() {
        let (mut pacer, start) = pacing();

        // Handed over one at a time, the first packets of a burst leave with
        // nothing queued behind them.
        let mut alone = 0;
        let until = loop {
            match pacer.offer(start, LEN, LEN) {
                Verdict::Send => alone += 1,
                Verdict::Hold(until) => break until,
            }
        };
        assert_eq!(alone, 4);

        // The rest of the burst has queued up by the time the timer fires,
        // and is due MAX_DELAY after the hold began, not after this.
        let woke = start + Duration::from_millis(1);
        assert!(until <= woke);
        let left = departures(&mut pacer, woke, 26, true);
        assert_eq!(left[0], woke);
        assert!(left[25] > start + Duration::from_millis(2));
        assert!(left[25] <= start + MAX_DELAY);
    }

    #[test]
    fn nothing_is_held_past_the_deadline() {
        let (mut pacer, start) = pacing();
        let mut queued = 30;
        let (_, until) = send_until_held(&mut pacer, start, &mut queued);

        let now = start + MAX_DELAY;
        assert_eq!(pacer.on_wake(until, now), None);
        let left = departures(&mut pacer, now, queued, true);
        assert!(left.iter().all(|at| *at == now));

        // The next burst is paced like any other.
        let arrived = now + Duration::from_millis(5);
        let left = departures(&mut pacer, arrived, 30, true);
        assert_eq!(left.iter().filter(|at| **at == arrived).count(), 4);
        assert!(left[29] - arrived <= MAX_DELAY);
    }

    #[test]
    fn packet_let_go_early_leaves_the_schedule_alone() {
        let (mut pacer, start) = pacing();
        let mut queued = 30;
        let (_, until) = send_until_held(&mut pacer, start, &mut queued);

        pacer.let_go(start, LEN);
        queued -= 1;
        assert_eq!(pacer.offer(start, LEN, queued * LEN), Verdict::Hold(until));

        let left = departures(&mut pacer, start, queued, true);
        assert_eq!(left[0], until);
        assert!(left[queued - 1] - start <= MAX_DELAY);
    }

    #[test]
    fn every_burst_after_idle_starts_with_a_few_packets() {
        let (mut pacer, start) = pacing();
        let frame = Duration::from_micros(8333);

        for number in 0..5 {
            let arrived = start + frame * number;
            let left = departures(&mut pacer, arrived, 30, true);
            let at_once = left.iter().filter(|at| **at == arrived).count();
            assert_eq!(at_once, 4, "frame {number}");
            assert!(left[29] - arrived <= MAX_DELAY, "frame {number}");
        }
    }

    #[test]
    fn rate_estimate_follows_traffic_and_decays() {
        let start = Instant::now();
        let mut rate = SendRate::new(start);
        let millisecond = Duration::from_millis(1);

        let mut now = start;
        for _ in 0..1000 {
            rate.record(now, LEN);
            now += millisecond;
        }
        assert_eq!(rate.bps(now), 11_200_000);

        for _ in 0..1000 {
            rate.record(now, 2 * LEN);
            now += millisecond;
        }
        assert_eq!(rate.bps(now), 22_400_000);

        let fading = rate.bps(now + Duration::from_millis(250));
        assert!((6_000_000..16_000_000).contains(&fading), "{fading}");
        assert_eq!(rate.bps(now + RATE_BUCKET * RATE_BUCKETS as u32), 0);
    }

    #[test]
    fn pacing_rate_keeps_headroom_over_the_send_rate() {
        let (mut pacer, start) = pacing();
        assert_eq!(pacer.pacing_rate_bps(start), MIN_PACING_RATE_BPS);

        // 1400 bytes every millisecond is 11.2 Mbit/s.
        let mut now = start;
        for _ in 0..1000 {
            assert_eq!(pacer.offer(now, LEN, LEN), Verdict::Send);
            now += Duration::from_millis(1);
        }
        assert_eq!(pacer.pacing_rate_bps(now), 16_800_000);

        now += Duration::from_secs(1);
        assert_eq!(pacer.pacing_rate_bps(now), MIN_PACING_RATE_BPS);
    }

    #[test]
    fn late_wake_is_made_up() {
        let gap = MAX_DELAY / 30;

        // Four packets of a queued burst leave at once, the fifth is held.
        let (mut pacer, start) = pacing();
        let mut queued = 30;
        let (sent, until) = send_until_held(&mut pacer, start, &mut queued);
        assert_eq!(sent, 4);
        assert_eq!(until, start + gap);

        // Woken a timer tick late, the held packet leaves together with all
        // that came due behind it, at the rate that still empties the queue
        // by the deadline.
        let late = Duration::from_millis(1);
        let now = until + late;
        assert_eq!(pacer.on_wake(until, now), None);
        let rate = bits_per_second(26 * LEN as u64, MAX_DELAY - gap - late);
        let gap = time_to_send(LEN, rate);
        let (sent, next) = send_until_held(&mut pacer, now, &mut queued);
        assert_eq!(sent, 14);
        assert_eq!(next, until + gap * 14);

        let left = departures(&mut pacer, now, queued, true);
        assert!(left[queued - 1] <= start + MAX_DELAY);
    }

    #[test]
    fn coarse_timer_suspends_pacing() {
        let (mut pacer, start) = pacing();
        let mut queued = 30;
        let (_, until) = send_until_held(&mut pacer, start, &mut queued);

        assert_eq!(pacer.on_wake(until, until + MAX_SLEEP_OVERSHOOT), None);
        let late = Duration::from_micros(15_600);
        let woke = until + late;
        assert_eq!(pacer.on_wake(until, woke), Some(late));

        // A whole burst passes straight through until the suspension ends.
        for now in [woke, woke + SUSPEND_DURATION - Duration::from_millis(1)] {
            for _ in 0..30 {
                assert_eq!(pacer.offer(now, LEN, 30 * LEN), Verdict::Send);
            }
        }

        let mut queued = 30;
        let (sent, _) = send_until_held(&mut pacer, woke + SUSPEND_DURATION, &mut queued);
        assert_eq!(sent, 4);
    }

    #[test]
    fn report_covers_delayed_packets_once_per_interval() {
        let (mut pacer, start) = pacing();

        let left = departures(&mut pacer, start, 30, false);
        let delayed = left.iter().filter(|at| **at > start).count() as u64;
        assert_eq!(delayed, 26);

        assert_eq!(pacer.take_report(start + REPORT_INTERVAL / 2), None);
        let due = start + REPORT_INTERVAL;
        assert_eq!(
            pacer.take_report(due),
            Some(Report {
                delayed,
                // The first held packet waits a nanosecond less than a gap,
                // every later one a full gap.
                longest_wait: floor_gap(),
                rate_bps: MIN_PACING_RATE_BPS,
            })
        );
        assert_eq!(pacer.take_report(due + Duration::from_secs(1)), None);
        assert_eq!(pacer.take_report(due + REPORT_INTERVAL), None);
    }
}
