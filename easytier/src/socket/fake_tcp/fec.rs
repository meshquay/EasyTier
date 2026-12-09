//! Adaptive forward error correction for punched FakeTCP datagrams.
//!
//! The path drops segments, sometimes several in a row, and one round trip is
//! several video frame intervals, so a lost datagram is rebuilt from parity
//! instead of being sent again. The receiver reports what the wire lost; the
//! sender adds parity in proportion, and none while the path is clean.
//!
//! Numbered datagrams are grouped by consecutive id. A group of `k` datagrams
//! gets `m` Reed-Solomon parity shards over GF(2^8), and any `k` of the
//! `k + m` shards rebuild it. A data shard is the datagram behind a u16
//! length, zero-padded to the longest in its group. Datagrams leave as they
//! come; the parity of a group follows a few milliseconds behind them.
//!
//! The receiver hands datagrams on in id order while parity is arriving: a
//! datagram that follows a gap waits, at most [`HOLD`], for parity to fill
//! it. The video stream on top gives up a frame at the first packet of the
//! next one, so a datagram rebuilt after its successors went on is rebuilt
//! too late. A path without loss carries no parity and nothing ever waits.
//!
//! Parity has to earn its bandwidth. Where loss comes as outages longer than
//! a group it rebuilds little, and parity that rebuilds less than half of
//! what the wire loses stops. It is tried again after a rest that doubles
//! with every failure in a row.
//!
//! Both envelopes travel as segments of their own, and only to a peer that
//! advertised [`CAPABLE_WINDOW`]: a peer that predates them closes the
//! connection when an envelope it does not know follows a datagram in a
//! coalesced segment. Integers are big-endian, as in the datagram envelopes.
//!
//! * Parity: `ETFP\x03\0\0\0`, u32 body length, then u32 first id, u8 `k`,
//!   u8 `m`, u8 shard index, u8 reserved, and the shard.
//! * Report: `ETFP\x04\0\0\0`, u32 body length, then u32 first id, u32 ids
//!   covered, u32 ids that never arrived, u32 ids still missing after
//!   recovery, u32 longest run of ids that never arrived.

use std::collections::VecDeque;

use bytes::{BufMut, Bytes, BytesMut};
use tokio::time::{Duration, Instant};

use super::stack::{REDUNDANT_WINDOW, RedundantWindow};

/// TCP window a punched socket advertises to show that it understands the FEC
/// envelopes. Peers that predate them advertise 0xffff and ignore the field.
pub(super) const CAPABLE_WINDOW: u16 = 0xfffe;
pub(super) const PARITY_MAGIC: &[u8; 8] = b"ETFP\x03\0\0\0";
pub(super) const REPORT_MAGIC: &[u8; 8] = b"ETFP\x04\0\0\0";
const ENVELOPE_HEADER_LEN: usize = 12;
const PARITY_HEADER_LEN: usize = 8;
const REPORT_LEN: usize = 20;

const GROUP_LEN: usize = 16;
/// Most parity shards the sender gives a group: a reported run of losses
/// takes at most half of it. A parity envelope that claims a larger group or
/// more parity is refused.
const MAX_PARITY: usize = GROUP_LEN / 2;
/// Longest a group stays open when traffic never pauses.
const GROUP_SPAN: Duration = Duration::from_millis(4);
/// A group's parity leaves this long after its last datagram, all shards
/// together, and a group still open by then closes. Loss on the path comes
/// as short outages: what follows a lost datagram within about 2 ms is mostly
/// lost with it, so parity sent right behind a burst shares the fate of the
/// tail it should rebuild. The wait also outlasts the pauses of about 1 ms
/// inside a paced video frame, which would otherwise cut the frame into
/// groups too small to rebuild a lost tail.
const PARITY_DELAY: Duration = Duration::from_millis(2);
/// Longest a datagram waits for the ids before it.
const HOLD: Duration = Duration::from_millis(4);
/// A sender that adds parity adds some to every group. One whose parity has
/// not arrived for this long is sending none, and nothing waits for it.
const PARITY_EXPECTED: Duration = Duration::from_millis(250);

const REPORT_INTERVAL: Duration = Duration::from_millis(100);
/// Ids this close to the newest may still arrive: reordering and the spaced
/// copies of a redundant sender are not loss.
const REPORT_LAG: u32 = 32;
/// Ids further behind the newest than this are left out of a report, so the
/// ids it counts are still inside both id windows.
const REPORT_REACH: u32 = REDUNDANT_WINDOW / 2;
/// A sender that has heard no report for this long knows nothing about the
/// path as it is now.
const REPORT_TIMEOUT: Duration = Duration::from_secs(2);
const LOSS_SMOOTHING: f32 = 0.125;
/// Below this smoothed loss the path counts as clean and carries no parity.
const CLEAN_LOSS: f32 = 0.003;
const MIN_RATIO: f32 = 0.05;
const MAX_RATIO: f32 = 0.35;
/// Parity has to earn its bandwidth. Each stretch of this length in which it
/// flows is a trial, judged on what the peer reports of the ids it covered.
const TRIAL: Duration = Duration::from_secs(2);
/// Lost ids a trial needs before it is judged.
const TRIAL_LOSSES: u32 = 20;
/// Share of the lost ids parity has to rebuild to pass its trial. Loss that
/// comes as outages longer than a group leaves it far below.
const WORTHWHILE: f32 = 0.5;
/// Parity that fails its trial rests this long, and twice as long after
/// every further failure in a row, up to [`MAX_REST`].
const REST: Duration = Duration::from_secs(10);
const MAX_REST: Duration = Duration::from_secs(300);

/// Received datagrams kept for rebuilding their groups, about a quarter of a
/// second of a 2000 packet/s stream.
const RING_LEN: usize = 512;
const GROUP_LIFETIME: Duration = Duration::from_millis(200);
/// Groups that wait for parity at once; a new one beyond this pushes out the
/// oldest. A clean path keeps none, and a lossy one keeps a few at a time.
const MAX_GROUPS: usize = 64;
pub(super) const STATS_INTERVAL: Duration = Duration::from_secs(30);

/// Powers of the generator 2 modulo x^8 + x^4 + x^3 + x^2 + 1 (0x11d), twice
/// over so a sum of two logarithms indexes without a reduction, and the
/// logarithms.
const fn powers() -> ([u8; 510], [u8; 256]) {
    let mut exp = [0; 510];
    let mut log = [0; 256];
    let mut value: u16 = 1;
    let mut power = 0;
    while power < 255 {
        exp[power] = value as u8;
        exp[power + 255] = value as u8;
        log[value as usize] = power as u8;
        value <<= 1;
        if value & 0x100 != 0 {
            value ^= 0x11d;
        }
        power += 1;
    }
    (exp, log)
}

/// One row per coefficient, so coding a shard costs one lookup per byte.
static MUL: [[u8; 256]; 256] = {
    let (exp, log) = powers();
    let mut table = [[0; 256]; 256];
    let mut a = 1;
    while a < 256 {
        let mut b = 1;
        while b < 256 {
            table[a][b] = exp[log[a] as usize + log[b] as usize];
            b += 1;
        }
        a += 1;
    }
    table
};

static INVERSE: [u8; 256] = {
    let (exp, log) = powers();
    let mut table = [0; 256];
    let mut a = 1;
    while a < 256 {
        table[a] = exp[255 - log[a] as usize];
        a += 1;
    }
    table
};

fn mul(a: u8, b: u8) -> u8 {
    MUL[usize::from(a)][usize::from(b)]
}

/// Cauchy coefficient of data shard `data` in parity shard `parity`. Parity
/// points count down from 255 and data points up from 0; while `k + m <= 256`
/// the two sets are disjoint, every square submatrix is invertible, and any
/// `k` shards determine the group.
fn coefficient(parity: usize, data: usize) -> u8 {
    INVERSE[(255 - parity) ^ data]
}

/// Adds `coefficient` times `shard` to `sum`.
fn add_scaled(sum: &mut [u8], coefficient: u8, shard: &[u8]) {
    let row = &MUL[usize::from(coefficient)];
    for (sum, byte) in sum.iter_mut().zip(shard) {
        *sum ^= row[usize::from(*byte)];
    }
}

/// Adds `coefficient` times the data shard of `datagram` to `sum`. The zero
/// padding contributes nothing.
fn add_scaled_datagram(sum: &mut [u8], coefficient: u8, datagram: &[u8]) {
    add_scaled(sum, coefficient, &(datagram.len() as u16).to_be_bytes());
    add_scaled(&mut sum[2..], coefficient, datagram);
}

fn invert(mut matrix: Vec<Vec<u8>>) -> Option<Vec<Vec<u8>>> {
    let size = matrix.len();
    let mut inverse: Vec<Vec<u8>> = (0..size)
        .map(|row| (0..size).map(|column| u8::from(row == column)).collect())
        .collect();
    for column in 0..size {
        let pivot = (column..size).find(|&row| matrix[row][column] != 0)?;
        matrix.swap(column, pivot);
        inverse.swap(column, pivot);
        let scale = INVERSE[usize::from(matrix[column][column])];
        for row in [&mut matrix[column], &mut inverse[column]] {
            row.iter_mut().for_each(|cell| *cell = mul(*cell, scale));
        }
        let (pivot_row, pivot_inverse) = (matrix[column].clone(), inverse[column].clone());
        for row in (0..size).filter(|&row| row != column) {
            let factor = matrix[row][column];
            add_scaled(&mut matrix[row], factor, &pivot_row);
            add_scaled(&mut inverse[row], factor, &pivot_inverse);
        }
    }
    Some(inverse)
}

/// Rebuilds the datagrams missing from a group. `data` is the group in id
/// order and `parity` holds distinct (index, shard) pairs. Returns the
/// (position, datagram) pairs that were missing, or `None` when the shards on
/// hand do not determine the group.
fn recover(data: &[Option<&[u8]>], parity: &[(usize, &[u8])]) -> Option<Vec<(usize, Vec<u8>)>> {
    let missing: Vec<usize> = (0..data.len())
        .filter(|&position| data[position].is_none())
        .collect();
    if missing.is_empty() {
        return Some(Vec::new());
    }
    let parity = parity.get(..missing.len())?;
    let shard_len = parity[0].1.len();
    if shard_len < 2
        || parity
            .iter()
            .any(|(index, shard)| index + data.len() > 255 || shard.len() != shard_len)
        || data
            .iter()
            .flatten()
            .any(|datagram| datagram.len() + 2 > shard_len)
    {
        return None;
    }
    // Taking the known datagrams out of each parity shard leaves what the
    // missing ones put into it.
    let mut syndromes: Vec<Vec<u8>> = parity.iter().map(|(_, shard)| shard.to_vec()).collect();
    for ((index, _), syndrome) in parity.iter().zip(&mut syndromes) {
        for (position, datagram) in data.iter().enumerate() {
            if let Some(datagram) = datagram {
                add_scaled_datagram(syndrome, coefficient(*index, position), datagram);
            }
        }
    }
    let inverse = invert(
        parity
            .iter()
            .map(|(index, _)| {
                missing
                    .iter()
                    .map(|&position| coefficient(*index, position))
                    .collect()
            })
            .collect(),
    )?;
    missing
        .iter()
        .zip(&inverse)
        .map(|(&position, row)| {
            let mut shard = vec![0; shard_len];
            for (coefficient, syndrome) in row.iter().zip(&syndromes) {
                add_scaled(&mut shard, *coefficient, syndrome);
            }
            let length = usize::from(u16::from_be_bytes([shard[0], shard[1]]));
            // No datagram is empty, so such a shard is not one the sender made.
            (length != 0 && length + 2 <= shard_len)
                .then(|| (position, shard[2..2 + length].to_vec()))
        })
        .collect()
}

/// Whether id `a` comes before id `b`.
fn precedes(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

/// Loss counted over a range of datagram ids.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Loss {
    pub(super) ids: u64,
    /// Ids that never arrived on the wire.
    pub(super) wire: u64,
    /// Ids still missing after recovery.
    pub(super) residual: u64,
}

impl Loss {
    pub(super) fn wire_percent(&self) -> f64 {
        Self::percent(self.wire, self.ids)
    }

    pub(super) fn residual_percent(&self) -> f64 {
        Self::percent(self.residual, self.ids)
    }

    /// Two decimals, for the log.
    fn percent(lost: u64, ids: u64) -> f64 {
        if ids == 0 {
            return 0.0;
        }
        (lost as f64 * 10_000.0 / ids as f64).round() / 100.0
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Report {
    first: u32,
    ids: u32,
    wire_lost: u32,
    residual: u32,
    longest_run: u32,
}

impl Report {
    fn envelope(&self) -> Bytes {
        let mut envelope = BytesMut::with_capacity(ENVELOPE_HEADER_LEN + REPORT_LEN);
        envelope.put_slice(REPORT_MAGIC);
        envelope.put_u32(REPORT_LEN as u32);
        for field in [
            self.first,
            self.ids,
            self.wire_lost,
            self.residual,
            self.longest_run,
        ] {
            envelope.put_u32(field);
        }
        envelope.freeze()
    }

    fn parse(body: &[u8]) -> Option<Self> {
        let body: &[u8; REPORT_LEN] = body.try_into().ok()?;
        let field =
            |index: usize| u32::from_be_bytes(body[index * 4..index * 4 + 4].try_into().unwrap());
        let report = Self {
            first: field(0),
            ids: field(1),
            wire_lost: field(2),
            residual: field(3),
            longest_run: field(4),
        };
        (report.ids != 0 && report.residual <= report.wire_lost && report.wire_lost <= report.ids)
            .then_some(report)
    }
}

/// A closed group and the number of parity shards it gets.
pub(super) struct Group {
    pub(super) first: u32,
    pub(super) datagrams: Vec<Bytes>,
    pub(super) parity: usize,
}

impl Group {
    /// The group's parity envelopes, one per segment.
    pub(super) fn parity_envelopes(&self) -> Vec<Bytes> {
        let longest = self.datagrams.iter().map(Bytes::len).max().unwrap_or(0);
        let body_len = PARITY_HEADER_LEN + 2 + longest;
        (0..self.parity)
            .map(|index| {
                let mut envelope = BytesMut::with_capacity(ENVELOPE_HEADER_LEN + body_len);
                envelope.put_slice(PARITY_MAGIC);
                envelope.put_u32(body_len as u32);
                envelope.put_u32(self.first);
                envelope.put_slice(&[
                    self.datagrams.len() as u8,
                    self.parity as u8,
                    index as u8,
                    0,
                ]);
                let shard = envelope.len();
                envelope.put_bytes(0, 2 + longest);
                for (data, datagram) in self.datagrams.iter().enumerate() {
                    add_scaled_datagram(&mut envelope[shard..], coefficient(index, data), datagram);
                }
                envelope.freeze()
            })
            .collect()
    }
}

/// What the parity timer has to do next.
pub(super) enum Timer {
    Idle,
    Wait(Instant),
    /// A group whose parity is due.
    Send(Group),
}

struct OpenGroup {
    first: u32,
    datagrams: Vec<Bytes>,
    opened: Instant,
    latest: Instant,
}

impl OpenGroup {
    fn deadline(&self) -> Instant {
        (self.latest + PARITY_DELAY).min(self.opened + GROUP_SPAN)
    }
}

/// Sender half: collects groups, sizes their parity from the peer's reports
/// and says when it leaves.
#[derive(Default)]
pub(super) struct Sender {
    open: Option<OpenGroup>,
    /// Closed groups and when their parity is due, oldest first.
    closed: VecDeque<(Instant, Group)>,
    /// Smoothed share of ids the peer reports as never arrived.
    loss: f32,
    /// Longest reported run of such ids, decaying at the same pace.
    run: f32,
    last_report: Option<Instant>,
    /// The trial of the parity now flowing.
    trial: Option<Trial>,
    /// Trials failed in a row.
    failed_trials: u32,
    /// Parity that failed its trial sends none until then.
    resting_until: Option<Instant>,
    /// A rest that began and has not been logged yet.
    rest_begun: Option<Duration>,
    parity_sent: u64,
    reported: Loss,
}

/// What the peer reported of the ids sent since parity began to flow.
struct Trial {
    /// First id that parity covered.
    first: u32,
    started: Instant,
    wire_lost: u32,
    residual: u32,
}

impl Sender {
    /// Parity shards per data shard the path needs now.
    pub(super) fn ratio(&self, now: Instant) -> f32 {
        let heard = self
            .last_report
            .is_some_and(|last| now.duration_since(last) < REPORT_TIMEOUT);
        let resting = self.resting_until.is_some_and(|until| now < until);
        if !heard || resting || self.loss < CLEAN_LOSS {
            return 0.0;
        }
        (1.5 * self.loss + MIN_RATIO).clamp(MIN_RATIO, MAX_RATIO)
    }

    fn parity_count(&self, datagrams: usize, now: Instant) -> usize {
        let ratio = self.ratio(now);
        if ratio == 0.0 {
            return 0;
        }
        // A run of losses takes as many shards as it is long, whatever the
        // average loss says; half the group bounds what that may cost.
        let run = (self.run.round() as usize).min(datagrams / 2);
        ((datagrams as f32 * ratio).ceil() as usize).max(run).max(1)
    }

    /// Adds a datagram to the open group, opening one only while the path
    /// needs parity. The caller numbers datagrams under the lock that guards
    /// this sender, so a group covers consecutive ids. Returns whether the
    /// datagram opened a group, whose deadline the timer has to learn.
    pub(super) fn push(&mut self, id: u32, datagram: &[u8], now: Instant) -> bool {
        // The timer can run late. A group whose time is up closes here, so it
        // never grows into the next burst.
        self.close_due(now);
        let opened = self.open.is_none();
        if opened {
            if self.ratio(now) == 0.0 {
                // The ids that follow go without parity and say nothing
                // about what it rebuilds.
                self.trial = None;
                return false;
            }
            self.trial.get_or_insert(Trial {
                first: id,
                started: now,
                wire_lost: 0,
                residual: 0,
            });
        }
        let open = self.open.get_or_insert_with(|| OpenGroup {
            first: id,
            datagrams: Vec::with_capacity(GROUP_LEN),
            opened: now,
            latest: now,
        });
        open.latest = now;
        open.datagrams.push(Bytes::copy_from_slice(datagram));
        if open.datagrams.len() == GROUP_LEN {
            self.close(now);
        }
        opened
    }

    /// Closes the open group when its time is up and hands out the next group
    /// whose parity is due.
    pub(super) fn timer(&mut self, now: Instant) -> Timer {
        self.close_due(now);
        let due = self.closed.front().map(|(due, _)| *due);
        if due.is_some_and(|due| due <= now) {
            let (_, group) = self.closed.pop_front().unwrap();
            self.parity_sent += group.parity as u64;
            return Timer::Send(group);
        }
        let deadline = self.open.as_ref().map(OpenGroup::deadline);
        match due.into_iter().chain(deadline).min() {
            Some(next) => Timer::Wait(next),
            None => Timer::Idle,
        }
    }

    fn close_due(&mut self, now: Instant) {
        if self
            .open
            .as_ref()
            .is_some_and(|open| open.deadline() <= now)
        {
            self.close(now);
        }
    }

    fn close(&mut self, now: Instant) {
        let Some(open) = self.open.take() else {
            return;
        };
        let parity = self.parity_count(open.datagrams.len(), now);
        if parity != 0 {
            self.closed.push_back((
                (open.latest + PARITY_DELAY).max(now),
                Group {
                    first: open.first,
                    datagrams: open.datagrams,
                    parity,
                },
            ));
        }
    }

    /// Takes a report envelope body and returns the share of its ids that
    /// never arrived. A body that makes no sense is ignored.
    pub(super) fn on_report(&mut self, body: &[u8], now: Instant) -> Option<f32> {
        let report = Report::parse(body)?;
        let lost = report.wire_lost as f32 / report.ids as f32;
        self.loss += (lost - self.loss) * LOSS_SMOOTHING;
        self.run = (self.run * (1.0 - LOSS_SMOOTHING)).max(report.longest_run as f32);
        self.last_report = Some(now);
        self.reported.ids += u64::from(report.ids);
        self.reported.wire += u64::from(report.wire_lost);
        self.reported.residual += u64::from(report.residual);
        self.judge(&report, now);
        Some(lost)
    }

    /// Counts a report into the trial and ends the trial when it has run its
    /// time: parity that rebuilt too little of what the wire lost rests.
    fn judge(&mut self, report: &Report, now: Instant) {
        let Some(trial) = &mut self.trial else {
            return;
        };
        if !precedes(report.first, trial.first) {
            // The peer chose these numbers.
            trial.wire_lost = trial.wire_lost.saturating_add(report.wire_lost);
            trial.residual = trial.residual.saturating_add(report.residual);
        }
        if now.duration_since(trial.started) < TRIAL || trial.wire_lost < TRIAL_LOSSES {
            return;
        }
        let rebuilt = trial.wire_lost.saturating_sub(trial.residual);
        if rebuilt as f32 >= WORTHWHILE * trial.wire_lost as f32 {
            self.failed_trials = 0;
            trial.started = now;
            trial.wire_lost = 0;
            trial.residual = 0;
            return;
        }
        let rest = REST
            .saturating_mul(1 << self.failed_trials.min(16))
            .min(MAX_REST);
        self.failed_trials += 1;
        self.resting_until = Some(now + rest);
        self.rest_begun = Some(rest);
        self.trial = None;
    }

    /// The length of a rest that began since the last call.
    pub(super) fn take_rest(&mut self) -> Option<Duration> {
        self.rest_begun.take()
    }

    /// Parity shards sent and loss the peer reported since the last call.
    pub(super) fn take_stats(&mut self) -> (u64, Loss) {
        (
            std::mem::take(&mut self.parity_sent),
            std::mem::take(&mut self.reported),
        )
    }
}

struct ParityGroup {
    first: u32,
    datagrams: usize,
    /// Parity shards the sender made for the group.
    parity: usize,
    shard_len: usize,
    shards: Vec<(usize, Bytes)>,
    opened: Instant,
}

/// A datagram that waits for the ids before it.
struct Held {
    id: u32,
    datagram: Bytes,
    since: Instant,
    /// When it goes on whatever is still missing.
    until: Instant,
}

/// Receiver half: rebuilds lost datagrams, hands datagrams on in order while
/// parity may still fill a gap, and measures loss for the sender.
#[derive(Default)]
pub(super) struct Receiver {
    /// Ids that arrived on the wire. The socket's delivery window also holds
    /// the ids rebuilt from parity, and the difference is what FEC recovered.
    wire: RedundantWindow,
    ring: Vec<Option<(u32, Bytes)>>,
    /// Groups that hold parity and still miss datagrams, oldest first.
    groups: VecDeque<ParityGroup>,
    /// First id no report has covered yet.
    cursor: Option<u32>,
    /// Ids ending at the cursor that never arrived, so a run that straddles
    /// two reports is still measured whole.
    run: u32,
    last_report: Option<Instant>,
    /// The id after the newest one handed on in order.
    next: Option<u32>,
    /// Datagrams behind a gap, by id.
    held: VecDeque<Held>,
    /// Ids before this one are in groups that parity can no longer rebuild.
    given_up: Option<u32>,
    last_parity: Option<Instant>,
    recovered: u64,
    waited: u64,
    measured: Loss,
}

impl Receiver {
    fn datagram(&self, id: u32) -> Option<&Bytes> {
        match self.ring.get(id as usize % RING_LEN)? {
            Some((stored, datagram)) if *stored == id => Some(datagram),
            _ => None,
        }
    }

    fn store(&mut self, id: u32, datagram: Bytes) {
        if self.ring.is_empty() {
            self.ring.resize(RING_LEN, None);
        }
        self.ring[id as usize % RING_LEN] = Some((id, datagram));
    }

    /// Takes a numbered datagram off the wire. Appends to `out` what its
    /// arrival lets go on: the datagram itself if it is new and follows no gap
    /// worth waiting for, what it lets a waiting group rebuild, and the
    /// datagrams that waited for either.
    pub(super) fn on_datagram(
        &mut self,
        id: u32,
        datagram: &[u8],
        delivered: &mut RedundantWindow,
        now: Instant,
        out: &mut Vec<Bytes>,
    ) {
        self.wire.accept(id);
        if self.cursor.is_none() {
            self.cursor = Some(id);
            self.last_report = Some(now);
        }
        if !delivered.accept(id) {
            return;
        }
        let datagram = Bytes::copy_from_slice(datagram);
        self.store(id, datagram.clone());
        self.hand_on(id, datagram, now, out);
        let waiting = self
            .groups
            .iter()
            .position(|group| (id.wrapping_sub(group.first) as usize) < group.datagrams);
        if let Some(position) = waiting {
            self.rebuild(position, delivered, now, out);
        }
        self.release(now, out);
    }

    /// Takes a parity envelope body, appending to `out` the datagrams it lets
    /// its group rebuild. A body that makes no sense is ignored.
    pub(super) fn on_parity(
        &mut self,
        body: &[u8],
        delivered: &mut RedundantWindow,
        now: Instant,
        out: &mut Vec<Bytes>,
    ) {
        // The ring no longer holds the datagrams of a group this far back.
        let newest = self.wire.newest();
        let behind = |first: u32| {
            newest.is_some_and(|newest| newest.wrapping_sub(first) as i32 >= RING_LEN as i32)
        };
        self.groups.retain(|group| {
            now.duration_since(group.opened) <= GROUP_LIFETIME && !behind(group.first)
        });
        let Some((header, shard)) = body.split_at_checked(PARITY_HEADER_LEN) else {
            return;
        };
        let first = u32::from_be_bytes(header[..4].try_into().unwrap());
        let (datagrams, parity, index) = (
            usize::from(header[4]),
            usize::from(header[5]),
            usize::from(header[6]),
        );
        if datagrams == 0
            || index >= parity
            || datagrams > GROUP_LEN
            || parity > MAX_PARITY
            || shard.len() < 3
            || behind(first)
        {
            return;
        }
        self.last_parity = Some(now);
        let known = self.groups.iter().position(|group| group.first == first);
        let complete =
            (0..datagrams).all(|offset| self.datagram(first.wrapping_add(offset as u32)).is_some());
        if complete {
            if let Some(position) = known {
                self.groups.remove(position);
            }
            return;
        }
        let position = match known {
            Some(position) => {
                let group = &mut self.groups[position];
                if group.datagrams != datagrams
                    || group.shard_len != shard.len()
                    || group.shards.iter().any(|(held, _)| *held == index)
                {
                    return;
                }
                group.shards.push((index, Bytes::copy_from_slice(shard)));
                position
            }
            None => {
                if self.groups.len() >= MAX_GROUPS {
                    self.groups.pop_front();
                }
                self.groups.push_back(ParityGroup {
                    first,
                    datagrams,
                    parity,
                    shard_len: shard.len(),
                    shards: vec![(index, Bytes::copy_from_slice(shard))],
                    opened: now,
                });
                self.groups.len() - 1
            }
        };
        self.rebuild(position, delivered, now, out);
        self.release(now, out);
    }

    /// Rebuilds a waiting group once it holds as many shards as it misses
    /// datagrams, and gives up the ids of a group that misses more than its
    /// parity can rebuild.
    fn rebuild(
        &mut self,
        position: usize,
        delivered: &mut RedundantWindow,
        now: Instant,
        out: &mut Vec<Bytes>,
    ) {
        let group = &self.groups[position];
        let data: Vec<Option<&[u8]>> = (0..group.datagrams)
            .map(|offset| {
                self.datagram(group.first.wrapping_add(offset as u32))
                    .map(|datagram| &datagram[..])
            })
            .collect();
        let missing = data.iter().filter(|datagram| datagram.is_none()).count();
        if missing > group.parity {
            let end = group.first.wrapping_add(group.datagrams as u32);
            if self.given_up.is_none_or(|given_up| precedes(given_up, end)) {
                self.given_up = Some(end);
            }
            return;
        }
        if group.shards.len() < missing {
            return;
        }
        let shards: Vec<(usize, &[u8])> = group
            .shards
            .iter()
            .map(|(index, shard)| (*index, &shard[..]))
            .collect();
        let rebuilt = recover(&data, &shards).unwrap_or_default();
        let first = group.first;
        self.groups.remove(position);
        for (offset, datagram) in rebuilt {
            let id = first.wrapping_add(offset as u32);
            let datagram = Bytes::from(datagram);
            // Later parity of this group then finds it complete.
            self.store(id, datagram.clone());
            if delivered.accept(id) {
                self.recovered += 1;
                self.hand_on(id, datagram, now, out);
            }
        }
    }

    /// Hands a new datagram on, or holds it when ids before it are missing
    /// and parity is arriving that may rebuild them.
    fn hand_on(&mut self, id: u32, datagram: Bytes, now: Instant, out: &mut Vec<Bytes>) {
        let next = *self.next.get_or_insert(id);
        if precedes(id, next) {
            // Its successors went on already.
            out.push(datagram);
            return;
        }
        let parity_expected = self
            .last_parity
            .is_some_and(|last| now.duration_since(last) < PARITY_EXPECTED);
        if self.held.is_empty() && (id == next || !parity_expected) {
            self.next = Some(id.wrapping_add(1));
            out.push(datagram);
            return;
        }
        let position = self.held.partition_point(|held| precedes(held.id, id));
        // A datagram that comes to stand before others goes on when they
        // do, so none of them waits longer for its sake.
        let until = self
            .held
            .get(position)
            .map_or(now + HOLD, |held| held.until.min(now + HOLD));
        self.held.insert(
            position,
            Held {
                id,
                datagram,
                since: now,
                until,
            },
        );
    }

    /// Hands on, in id order, the held datagrams whose wait is over: the ids
    /// before them went on, cannot be rebuilt, or took longer than [`HOLD`].
    pub(super) fn release(&mut self, now: Instant, out: &mut Vec<Bytes>) {
        while let Some(held) = self.held.front() {
            let in_order = self.next == Some(held.id);
            let given_up = self
                .given_up
                .is_some_and(|given_up| !precedes(given_up, held.id));
            if !in_order && !given_up && now < held.until {
                return;
            }
            let held = self.held.pop_front().unwrap();
            self.waited += u64::from(now > held.since);
            self.next = Some(held.id.wrapping_add(1));
            out.push(held.datagram);
        }
    }

    /// When the oldest held datagram goes on whatever is still missing.
    pub(super) fn hold_deadline(&self) -> Option<Instant> {
        self.held.front().map(|held| held.until)
    }

    /// The report envelope to send now, if one is due and there are ids old
    /// enough to judge.
    pub(super) fn report(&mut self, delivered: &RedundantWindow, now: Instant) -> Option<Bytes> {
        if now.duration_since(self.last_report?) < REPORT_INTERVAL {
            return None;
        }
        self.last_report = Some(now);
        let end = self.wire.newest()?.wrapping_sub(REPORT_LAG - 1);
        let mut first = self.cursor?;
        let mut ids = end.wrapping_sub(first);
        if ids as i32 <= 0 {
            return None;
        }
        if ids > REPORT_REACH - REPORT_LAG {
            ids = REPORT_REACH - REPORT_LAG;
            first = end.wrapping_sub(ids);
            self.run = 0;
        }
        let mut report = Report {
            first,
            ids,
            wire_lost: 0,
            residual: 0,
            longest_run: 0,
        };
        for id in (0..ids).map(|offset| first.wrapping_add(offset)) {
            if self.wire.contains(id) {
                self.run = 0;
                continue;
            }
            self.run += 1;
            report.wire_lost += 1;
            report.longest_run = report.longest_run.max(self.run);
            if !delivered.contains(id) {
                report.residual += 1;
            }
        }
        self.cursor = Some(end);
        self.measured.ids += u64::from(report.ids);
        self.measured.wire += u64::from(report.wire_lost);
        self.measured.residual += u64::from(report.residual);
        Some(report.envelope())
    }

    /// Datagrams rebuilt, datagrams that waited for ids before them, and loss
    /// measured since the last call.
    pub(super) fn take_stats(&mut self) -> (u64, u64, Loss) {
        (
            std::mem::take(&mut self.recovered),
            std::mem::take(&mut self.waited),
            std::mem::take(&mut self.measured),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Repeatable payloads and erasure patterns.
    struct Noise(u64);

    impl Noise {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound as u64) as usize
        }

        fn datagrams(&mut self, count: usize, longest: usize) -> Vec<Vec<u8>> {
            (0..count)
                .map(|_| {
                    let length = 1 + self.below(longest);
                    (0..length).map(|_| self.next() as u8).collect()
                })
                .collect()
        }
    }

    /// Shift-and-add product modulo 0x11d, the definition the tables follow.
    fn slow_mul(mut a: u8, mut b: u8) -> u8 {
        let mut product = 0;
        while b != 0 {
            if b & 1 != 0 {
                product ^= a;
            }
            let carry = a & 0x80 != 0;
            a <<= 1;
            if carry {
                a ^= 0x1d;
            }
            b >>= 1;
        }
        product
    }

    #[test]
    fn field_tables_match_the_definition() {
        for a in 0..=255_u8 {
            assert_eq!(mul(a, 0), 0);
            assert_eq!(mul(a, 1), a);
            if a != 0 {
                assert_eq!(mul(a, INVERSE[usize::from(a)]), 1);
            }
            for b in 0..=255_u8 {
                assert_eq!(mul(a, b), slow_mul(a, b));
                assert_eq!(mul(a, b), mul(b, a));
                for c in (0..=255_u8).step_by(17) {
                    assert_eq!(mul(mul(a, b), c), mul(a, mul(b, c)));
                    assert_eq!(mul(a, b ^ c), mul(a, b) ^ mul(a, c));
                }
            }
        }
    }

    /// The parity shards of a group as (index, shard), checking the envelope
    /// around each.
    fn parity(datagrams: &[Vec<u8>], count: usize) -> Vec<(usize, Vec<u8>)> {
        let group = Group {
            first: 0x0102_0304,
            datagrams: datagrams
                .iter()
                .map(|datagram| Bytes::copy_from_slice(datagram))
                .collect(),
            parity: count,
        };
        let longest = datagrams.iter().map(Vec::len).max().unwrap();
        let envelopes = group.parity_envelopes();
        assert_eq!(envelopes.len(), count);
        envelopes
            .iter()
            .enumerate()
            .map(|(index, envelope)| {
                assert_eq!(&envelope[..8], b"ETFP\x03\0\0\0");
                assert_eq!(
                    u32::from_be_bytes(envelope[8..12].try_into().unwrap()) as usize,
                    envelope.len() - 12
                );
                assert_eq!(
                    envelope[12..20],
                    [
                        1,
                        2,
                        3,
                        4,
                        datagrams.len() as u8,
                        count as u8,
                        index as u8,
                        0
                    ]
                );
                assert_eq!(envelope.len(), 20 + 2 + longest);
                (index, envelope[20..].to_vec())
            })
            .collect()
    }

    /// Rebuilds a group from the shards outside `erased`, which numbers the
    /// data shards first and the parity shards after them.
    fn rebuild(
        datagrams: &[Vec<u8>],
        parity: &[(usize, Vec<u8>)],
        erased: &[usize],
    ) -> Option<Vec<(usize, Vec<u8>)>> {
        let data: Vec<Option<&[u8]>> = datagrams
            .iter()
            .enumerate()
            .map(|(position, datagram)| (!erased.contains(&position)).then_some(&datagram[..]))
            .collect();
        let parity: Vec<(usize, &[u8])> = parity
            .iter()
            .filter(|(index, _)| !erased.contains(&(datagrams.len() + index)))
            .map(|(index, shard)| (*index, &shard[..]))
            .collect();
        recover(&data, &parity)
    }

    fn assert_rebuilds(datagrams: &[Vec<u8>], parity: &[(usize, Vec<u8>)], erased: &[usize]) {
        let expected: Vec<(usize, Vec<u8>)> = erased
            .iter()
            .filter(|&&shard| shard < datagrams.len())
            .map(|&shard| (shard, datagrams[shard].clone()))
            .collect();
        assert_eq!(
            rebuild(datagrams, parity, erased),
            Some(expected),
            "k={} m={} erased={erased:?}",
            datagrams.len(),
            parity.len()
        );
    }

    #[test]
    fn every_erasure_pattern_within_the_parity_rebuilds() {
        let mut noise = Noise(0x9e37_79b9_7f4a_7c15);
        for (k, m) in [
            (1, 1),
            (1, 3),
            (2, 1),
            (3, 2),
            (4, 4),
            (5, 3),
            (8, 2),
            (7, 5),
        ] {
            let datagrams = noise.datagrams(k, 40);
            let parity = parity(&datagrams, m);
            for pattern in 0_u32..1 << (k + m) {
                if pattern.count_ones() as usize > m {
                    continue;
                }
                let erased: Vec<usize> = (0..k + m)
                    .filter(|&shard| (pattern >> shard) & 1 != 0)
                    .collect();
                assert_rebuilds(&datagrams, &parity, &erased);
            }
        }
    }

    #[test]
    fn sampled_erasures_of_a_full_group_rebuild() {
        let mut noise = Noise(0x2545_f491_4f6c_dd1d);
        let datagrams = noise.datagrams(16, 1400);
        let parity = parity(&datagrams, 6);
        for _ in 0..200 {
            let mut erased = Vec::new();
            let count = 1 + noise.below(6);
            while erased.len() < count {
                let shard = noise.below(22);
                if !erased.contains(&shard) {
                    erased.push(shard);
                }
            }
            erased.sort_unstable();
            assert_rebuilds(&datagrams, &parity, &erased);
        }
    }

    #[test]
    fn shards_pad_to_the_longest_datagram() {
        let datagrams = vec![vec![7], vec![1; 1400], vec![2; 3], vec![3; 300]];
        let parity = parity(&datagrams, 2);
        assert!(parity.iter().all(|(_, shard)| shard.len() == 2 + 1400));
        assert_rebuilds(&datagrams, &parity, &[0, 1]);
        assert_rebuilds(&datagrams, &parity, &[2, 3]);
        assert_rebuilds(&datagrams, &parity, &[1, 4]);
    }

    #[test]
    fn more_erasures_than_parity_do_not_rebuild() {
        let mut noise = Noise(0x1234_5678_9abc_def1);
        let datagrams = noise.datagrams(4, 40);
        let shards = parity(&datagrams, 2);
        assert_eq!(rebuild(&datagrams, &shards, &[0, 1, 2]), None);
        assert_eq!(rebuild(&datagrams, &shards, &[0, 1, 4]), None);
        assert_eq!(rebuild(&datagrams, &shards, &[0, 4, 5]), None);
        // A shard too short for a datagram it should cover is not the group's.
        let datagrams = vec![vec![1; 5], vec![2; 9]];
        let short = vec![(0, parity(&datagrams, 1)[0].1[..10].to_vec())];
        assert_eq!(rebuild(&datagrams, &short, &[0]), None);
    }

    fn report_body(ids: u32, wire_lost: u32, longest_run: u32) -> Vec<u8> {
        [0, ids, wire_lost, 0, longest_run]
            .iter()
            .flat_map(|field| field.to_be_bytes())
            .collect()
    }

    fn trial_report(first: u32, wire_lost: u32, residual: u32) -> Vec<u8> {
        [first, 1000, wire_lost, residual, 1]
            .iter()
            .flat_map(|field| field.to_be_bytes())
            .collect()
    }

    /// A sender whose peer has reported 10% loss for a while.
    fn lossy_sender(now: Instant) -> Sender {
        let mut sender = Sender::default();
        for _ in 0..50 {
            assert_eq!(sender.on_report(&report_body(1000, 100, 1), now), Some(0.1));
        }
        sender
    }

    #[test]
    fn parity_follows_reported_loss() {
        let start = Instant::now();
        let mut sender = Sender::default();
        assert_eq!(sender.ratio(start), 0.0);
        assert!(!sender.push(0, b"clean", start));
        assert!(matches!(sender.timer(start + GROUP_SPAN), Timer::Idle));
        // 0.2% stays under the clean threshold.
        for _ in 0..50 {
            sender.on_report(&report_body(1000, 2, 1), start);
        }
        assert_eq!(sender.ratio(start), 0.0);

        let mut sender = lossy_sender(start);
        assert!((sender.ratio(start) - 0.2).abs() < 0.005);
        assert_eq!(sender.parity_count(16, start), 4);
        assert_eq!(sender.parity_count(1, start), 1);
        // A reported run outweighs the average, up to half the group.
        sender.on_report(&report_body(1000, 100, 6), start);
        assert_eq!(sender.parity_count(16, start), 6);
        assert_eq!(sender.parity_count(4, start), 2);
        for _ in 0..50 {
            sender.on_report(&report_body(1000, 600, 1), start);
        }
        assert_eq!(sender.ratio(start), MAX_RATIO);
        assert_eq!(sender.parity_count(16, start), 6);
        // Reports that stopped say nothing about the path any more.
        assert_eq!(sender.ratio(start + REPORT_TIMEOUT), 0.0);
        assert_eq!(sender.parity_count(16, start + REPORT_TIMEOUT), 0);
        // Bodies that make no sense change nothing.
        assert_eq!(sender.on_report(&report_body(0, 0, 0), start), None);
        assert_eq!(sender.on_report(&report_body(10, 11, 1), start), None);
        assert_eq!(sender.on_report(&[0; 19], start), None);
        assert_eq!(sender.ratio(start), MAX_RATIO);
    }

    #[test]
    fn parity_leaves_behind_the_last_datagram_of_its_group() {
        let start = Instant::now();
        let at = |micros: u64| start + Duration::from_micros(micros);
        let mut sender = lossy_sender(start);
        let waits = |sender: &mut Sender, now: u64| match sender.timer(at(now)) {
            Timer::Wait(deadline) => Some(deadline),
            _ => None,
        };
        let sends = |sender: &mut Sender, now: u64| match sender.timer(at(now)) {
            Timer::Send(group) => Some((group.first, group.datagrams.len(), group.parity)),
            _ => None,
        };

        // A short burst closes 2 ms after its last datagram, and its parity
        // leaves then.
        for (id, micros) in [(0, 0), (1, 100), (2, 200)] {
            assert_eq!(sender.push(id, b"burst", at(micros)), id == 0);
        }
        assert_eq!(waits(&mut sender, 2_199), Some(at(2_200)));
        assert_eq!(sends(&mut sender, 2_200), Some((0, 3, 1)));
        assert!(matches!(sender.timer(at(2_300)), Timer::Idle));

        // A steady trickle closes 4 ms after its first datagram. Its parity
        // still waits for the last one, and the next group opens meanwhile.
        for step in 0..5 {
            let opened = sender.push(3 + step, b"trickle", at(10_000 + u64::from(step) * 900));
            assert_eq!(opened, step == 0);
        }
        assert_eq!(waits(&mut sender, 13_999), Some(at(14_000)));
        assert_eq!(waits(&mut sender, 14_000), Some(at(15_600)));
        assert!(sender.push(8, b"trickle", at(14_500)));
        assert_eq!(waits(&mut sender, 14_500), Some(at(15_600)));
        assert_eq!(sends(&mut sender, 15_600), Some((3, 5, 1)));
        assert_eq!(waits(&mut sender, 15_600), Some(at(16_500)));
        assert_eq!(sends(&mut sender, 16_500), Some((8, 1, 1)));

        // Sixteen datagrams close a group at once.
        for id in 9..25 {
            assert_eq!(sender.push(id, b"full", at(20_000)), id == 9);
        }
        assert!(sender.push(25, b"next", at(20_100)));
        assert_eq!(waits(&mut sender, 20_100), Some(at(22_000)));
        assert_eq!(sends(&mut sender, 22_000), Some((9, 16, 4)));
        assert_eq!(sends(&mut sender, 22_100), Some((25, 1, 1)));

        // A datagram that finds the deadline passed closes the group it would
        // have joined and opens the next. The late parity leaves at once.
        assert!(sender.push(26, b"late", at(30_000)));
        assert!(sender.push(27, b"next", at(34_000)));
        assert_eq!(sends(&mut sender, 34_000), Some((26, 1, 1)));
        assert_eq!(waits(&mut sender, 34_000), Some(at(36_000)));
    }

    #[test]
    fn reports_count_wire_loss_residual_and_runs() {
        let start = Instant::now();
        let payload = |id: u32| id.to_be_bytes().repeat(1 + id as usize % 3);
        let mut receiver = Receiver::default();
        let mut delivered = RedundantWindow::default();
        let mut out = Vec::new();
        let lost = [10, 11, 12, 40, 67, 68];
        for id in (0..100).filter(|id| !lost.contains(id)) {
            receiver.on_datagram(id, &payload(id), &mut delivered, start, &mut out);
        }
        assert_eq!(out.len(), 94);
        assert_eq!(receiver.report(&delivered, start), None);

        // Parity rebuilds 40 once, however much of it arrives.
        let group = Group {
            first: 32,
            datagrams: (32..48).map(|id| Bytes::from(payload(id))).collect(),
            parity: 2,
        };
        out.clear();
        for envelope in group.parity_envelopes() {
            receiver.on_parity(&envelope[12..], &mut delivered, start, &mut out);
        }
        assert_eq!(out, vec![Bytes::from(payload(40))]);

        // Ids up to 67 are old enough to judge.
        let report = receiver
            .report(&delivered, start + REPORT_INTERVAL)
            .unwrap();
        assert_eq!(&report[..12], b"ETFP\x04\0\0\0\0\0\0\x14");
        assert_eq!(
            Report::parse(&report[12..]),
            Some(Report {
                first: 0,
                ids: 68,
                wire_lost: 5,
                residual: 4,
                longest_run: 3,
            })
        );
        assert_eq!(receiver.report(&delivered, start + REPORT_INTERVAL), None);

        // The run 67-68 straddles the two reports and is measured whole.
        for id in 100..200 {
            receiver.on_datagram(id, &payload(id), &mut delivered, start, &mut out);
        }
        let report = receiver
            .report(&delivered, start + REPORT_INTERVAL * 2)
            .unwrap();
        assert_eq!(
            Report::parse(&report[12..]),
            Some(Report {
                first: 68,
                ids: 100,
                wire_lost: 1,
                residual: 1,
                longest_run: 2,
            })
        );
        assert_eq!(
            receiver.take_stats(),
            (
                1,
                0,
                Loss {
                    ids: 168,
                    wire: 6,
                    residual: 5,
                }
            )
        );
    }

    /// Feeds ids 0..`count` except `lost` to a receiver that has seen parity,
    /// one per 100 microseconds, and returns what went on in order.
    fn feed(
        receiver: &mut Receiver,
        delivered: &mut RedundantWindow,
        start: Instant,
        count: u32,
        lost: &[u32],
    ) -> Vec<Bytes> {
        let mut out = Vec::new();
        for id in (0..count).filter(|id| !lost.contains(id)) {
            let now = start + Duration::from_micros(100 * u64::from(id));
            receiver.on_datagram(id, &id.to_be_bytes(), delivered, now, &mut out);
        }
        out
    }

    fn group(first: u32, count: u32, parity: usize) -> Group {
        Group {
            first,
            datagrams: (first..first + count)
                .map(|id| Bytes::copy_from_slice(&id.to_be_bytes()))
                .collect(),
            parity,
        }
    }

    fn ids(datagrams: &[Bytes]) -> Vec<u32> {
        datagrams
            .iter()
            .map(|datagram| u32::from_be_bytes(datagram[..].try_into().unwrap()))
            .collect()
    }

    /// A receiver whose sender is adding parity: one group arrived whole.
    fn receiver_with_parity(start: Instant) -> (Receiver, RedundantWindow) {
        let mut receiver = Receiver::default();
        let mut delivered = RedundantWindow::default();
        assert_eq!(feed(&mut receiver, &mut delivered, start, 4, &[]).len(), 4);
        let mut out = Vec::new();
        for envelope in group(0, 4, 1).parity_envelopes() {
            receiver.on_parity(&envelope[12..], &mut delivered, start, &mut out);
        }
        assert!(out.is_empty());
        (receiver, delivered)
    }

    #[test]
    fn nothing_waits_while_no_parity_arrives() {
        let start = Instant::now();
        let mut receiver = Receiver::default();
        let mut delivered = RedundantWindow::default();
        let out = feed(&mut receiver, &mut delivered, start, 40, &[5, 6, 20]);
        assert_eq!(out.len(), 37);
        assert_eq!(receiver.hold_deadline(), None);
        assert_eq!(receiver.take_stats().1, 0);

        // Nor once the sender's parity has stopped.
        let (mut receiver, mut delivered) = receiver_with_parity(start);
        let later = start + PARITY_EXPECTED;
        let mut out = Vec::new();
        for id in [4, 6, 7] {
            receiver.on_datagram(id, &id.to_be_bytes(), &mut delivered, later, &mut out);
        }
        assert_eq!(ids(&out), [4, 6, 7]);
        assert_eq!(receiver.hold_deadline(), None);
    }

    #[test]
    fn datagrams_behind_a_gap_go_on_in_order_once_parity_fills_it() {
        let start = Instant::now();
        let (mut receiver, mut delivered) = receiver_with_parity(start);
        let at = |micros: u64| start + Duration::from_micros(micros);
        let mut out = Vec::new();
        for (id, micros) in [(4, 0), (6, 100), (7, 200)] {
            receiver.on_datagram(id, &id.to_be_bytes(), &mut delivered, at(micros), &mut out);
        }
        assert_eq!(ids(&out), [4]);
        assert_eq!(receiver.hold_deadline(), Some(at(100) + HOLD));

        for envelope in group(4, 4, 1).parity_envelopes() {
            receiver.on_parity(&envelope[12..], &mut delivered, at(3_000), &mut out);
        }
        assert_eq!(ids(&out), [4, 5, 6, 7]);
        assert_eq!(receiver.hold_deadline(), None);
        assert_eq!(receiver.take_stats().1, 2);
    }

    #[test]
    fn parity_that_rebuilds_little_rests() {
        let start = Instant::now();
        let mut sender = lossy_sender(start);
        assert!(sender.push(500, b"first with parity", start));
        // Ids sent before parity began say nothing about it.
        sender.on_report(&trial_report(499, 100, 100), start + TRIAL);
        assert!(sender.ratio(start + TRIAL) > 0.0);
        assert_eq!(sender.take_rest(), None);
        // Nine in ten of the lost ids stay lost.
        sender.on_report(&trial_report(500, 100, 90), start + TRIAL);
        assert_eq!(sender.take_rest(), Some(REST));
        assert_eq!(sender.take_rest(), None);
        let rested = start + TRIAL + REST;
        assert_eq!(sender.ratio(rested - Duration::from_millis(1)), 0.0);
        assert!(!sender.push(600, b"resting", rested - Duration::from_millis(1)));

        // The next trial starts with the first group after the rest, and a
        // second failure in a row rests twice as long.
        sender.on_report(&trial_report(600, 100, 100), rested);
        assert!(sender.ratio(rested) > 0.0);
        assert!(sender.push(700, b"second trial", rested));
        sender.on_report(&trial_report(700, 100, 90), rested + TRIAL);
        assert_eq!(sender.take_rest(), Some(REST * 2));
    }

    #[test]
    fn parity_that_rebuilds_most_keeps_flowing() {
        let start = Instant::now();
        let mut sender = lossy_sender(start);
        assert!(sender.push(500, b"first with parity", start));
        let mut now = start;
        for _ in 0..10 {
            now += TRIAL;
            sender.on_report(&trial_report(500, 100, 40), now);
            assert!(sender.ratio(now) > 0.0);
        }
        assert_eq!(sender.take_rest(), None);
        // Too few lost ids are no verdict, however long it takes.
        let mut sender = lossy_sender(start);
        assert!(sender.push(500, b"first with parity", start));
        sender.on_report(&trial_report(500, TRIAL_LOSSES - 1, TRIAL_LOSSES - 1), now);
        assert!(sender.ratio(now) > 0.0);
        sender.on_report(&trial_report(500, 1, 1), now);
        assert_eq!(sender.take_rest(), Some(REST));
    }

    #[test]
    fn a_held_datagram_goes_on_when_its_wait_is_over() {
        let start = Instant::now();
        let (mut receiver, mut delivered) = receiver_with_parity(start);
        let mut out = Vec::new();
        for id in [5, 6, 7] {
            receiver.on_datagram(id, &id.to_be_bytes(), &mut delivered, start, &mut out);
        }
        assert!(out.is_empty());
        receiver.release(start + HOLD - Duration::from_micros(1), &mut out);
        assert!(out.is_empty());
        receiver.release(start + HOLD, &mut out);
        assert_eq!(ids(&out), [5, 6, 7]);
        assert_eq!(receiver.hold_deadline(), None);

        // What is rebuilt after that still goes on, late.
        for envelope in group(4, 4, 1).parity_envelopes() {
            receiver.on_parity(&envelope[12..], &mut delivered, start + HOLD, &mut out);
        }
        assert_eq!(ids(&out), [5, 6, 7, 4]);
    }

    #[test]
    fn a_datagram_rebuilt_behind_a_gap_makes_no_one_wait_longer() {
        let start = Instant::now();
        let (mut receiver, mut delivered) = receiver_with_parity(start);
        let mut out = Vec::new();
        // 4 never comes. 6 waits for it, and 7 comes later.
        receiver.on_datagram(6, &6_u32.to_be_bytes(), &mut delivered, start, &mut out);
        let later = start + HOLD / 2;
        receiver.on_datagram(7, &7_u32.to_be_bytes(), &mut delivered, later, &mut out);
        for envelope in group(5, 3, 1).parity_envelopes() {
            receiver.on_parity(&envelope[12..], &mut delivered, later, &mut out);
        }
        // 5 is rebuilt and goes on when 6 does, not a full wait from now.
        assert!(out.is_empty());
        assert_eq!(receiver.hold_deadline(), Some(start + HOLD));
        receiver.release(start + HOLD, &mut out);
        assert_eq!(ids(&out), [5, 6, 7]);
        assert_eq!(receiver.hold_deadline(), None);
    }

    /// A parity envelope body that claims `k` datagrams and `m` shards.
    fn parity_body(first: u32, k: u8, m: u8, index: u8) -> Vec<u8> {
        let mut body = first.to_be_bytes().to_vec();
        body.extend_from_slice(&[k, m, index, 0]);
        body.extend_from_slice(&[1; 40]);
        body
    }

    #[test]
    fn parity_for_oversized_groups_is_refused() {
        let start = Instant::now();
        let mut receiver = Receiver::default();
        let mut delivered = RedundantWindow::default();
        let mut out = Vec::new();
        for (k, m, index) in [
            (GROUP_LEN as u8 + 1, 1, 0),
            (1, MAX_PARITY as u8 + 1, 0),
            (255, 1, 0),
            (128, 128, 127),
            (1, 255, 254),
            (0, 1, 0),
            (4, 2, 2),
        ] {
            receiver.on_parity(
                &parity_body(0, k, m, index),
                &mut delivered,
                start,
                &mut out,
            );
            assert!(receiver.groups.is_empty(), "k {k} m {m} index {index}");
        }
        receiver.on_parity(
            &parity_body(0, GROUP_LEN as u8, MAX_PARITY as u8, MAX_PARITY as u8 - 1),
            &mut delivered,
            start,
            &mut out,
        );
        assert_eq!(receiver.groups.len(), 1);
        assert!(out.is_empty());
    }

    #[test]
    fn groups_waiting_for_parity_are_capped() {
        let start = Instant::now();
        let mut receiver = Receiver::default();
        let mut delivered = RedundantWindow::default();
        let mut out = Vec::new();
        let groups = 4 * MAX_GROUPS as u32;
        for group in 0..groups {
            let body = parity_body(group * GROUP_LEN as u32, GROUP_LEN as u8, 2, 0);
            receiver.on_parity(&body, &mut delivered, start, &mut out);
            assert!(receiver.groups.len() <= MAX_GROUPS);
        }
        assert_eq!(receiver.groups.len(), MAX_GROUPS);
        // The oldest went first.
        let oldest = (groups - MAX_GROUPS as u32) * GROUP_LEN as u32;
        assert_eq!(receiver.groups.front().unwrap().first, oldest);
        // A further shard of a kept group still joins it.
        let body = parity_body(oldest, GROUP_LEN as u8, 2, 1);
        receiver.on_parity(&body, &mut delivered, start, &mut out);
        assert_eq!(receiver.groups.len(), MAX_GROUPS);
        assert_eq!(receiver.groups.front().unwrap().shards.len(), 2);
    }

    #[test]
    fn trial_sums_of_peer_reported_counts_cannot_overflow() {
        let start = Instant::now();
        let mut sender = lossy_sender(start);
        // Parity flows, so a trial runs from id 0.
        assert!(sender.push(0, b"datagram", start));
        let huge: Vec<u8> = [0, u32::MAX, u32::MAX, u32::MAX, 1]
            .iter()
            .flat_map(|field| field.to_be_bytes())
            .collect();
        for _ in 0..3 {
            assert_eq!(sender.on_report(&huge, start), Some(1.0));
        }
        let trial = sender.trial.as_ref().unwrap();
        assert_eq!((trial.wire_lost, trial.residual), (u32::MAX, u32::MAX));
        // Judged when its time is up: parity rebuilt nothing and rests.
        assert_eq!(sender.on_report(&huge, start + TRIAL), Some(1.0));
        assert!(sender.trial.is_none());
        assert_eq!(sender.take_rest(), Some(REST));
    }
}
