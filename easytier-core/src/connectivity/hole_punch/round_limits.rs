//! Limits on the rounds this node answers as a TCP or FakeTCP hole-punch
//! responder. Each round holds a port and a STUN mapping and, for FakeTCP,
//! raw capture handles while it dials. Without limits any peer that may punch,
//! or one that makes up peer ids, could make this node open them until it runs
//! out.
//!
//! A request takes its place in one step when it arrives, before the round
//! picks a port, holds a mapping or dials, and a request over a limit gets an
//! RPC error there. The place is a permit that the round holds until it ends,
//! on whatever path: a decline, an error, success, failure, the deadline,
//! cancellation or server stop all drop it.
//!
//! The limits count only rounds in flight. There is no per-peer rate or
//! backoff here: the peer id of a request is written by its sender, so a
//! per-peer record that outlives the round would let anyone make up a real
//! peer's id and hold off that peer's rounds (see `tcp::PunchBackoff`).
//!
//! Design from ft3b2's `round_limits` (agent/ft3b2-h1 faabfee3), without its
//! per-peer rate window, for the reason above.
#![cfg_attr(not(feature = "tcp-hole-punch"), allow(dead_code))]

use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use crate::config::PeerId;

/// Responder rounds that may run at once, for all peers together.
pub(crate) const RESPONDER_ROUNDS_TOTAL: usize = 16;
/// Responder rounds that may run at once for one peer id. An extra-punch
/// request runs several rounds with one peer at once, and a TCP fallback
/// request overlaps the FakeTCP round it replaces; four covers both while one
/// peer id still takes at most a quarter of the total.
pub(crate) const RESPONDER_ROUNDS_PER_PEER: usize = 4;
/// Dials of an ordinary FakeTCP responder round (simultaneous open). The dial
/// loop spaces dials 10-100 ms apart, 55 ms on average, so 200 dials cover its
/// 10 s window on average; a dial that goes unanswered takes 3 s. Sweep rounds
/// keep their own SWEEP_ATTEMPTS.
pub(crate) const RESPONDER_FAKETCP_DIALS: u32 = 200;
/// Dials of an ordinary TCP responder round, as upstream.
pub(crate) const RESPONDER_TCP_DIALS: u32 = 5;
/// Deadline of an ordinary TCP responder round: its 10 s dial window, one more
/// 3 s connect timeout and the tunnel handshake. FakeTCP rounds keep their
/// 15 s deadline.
pub(crate) const TCP_ROUND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Default)]
struct State {
    running: usize,
    running_per_peer: HashMap<PeerId, usize>,
}

fn lock(state: &Mutex<State>) -> MutexGuard<'_, State> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The responder rounds this node runs.
#[derive(Default)]
pub(crate) struct ResponderRounds {
    state: Arc<Mutex<State>>,
}

/// One admitted responder round. Dropping it, on whatever path the round
/// ends, frees its place.
pub(crate) struct ResponderRoundPermit {
    state: Arc<Mutex<State>>,
    peer_id: PeerId,
}

impl ResponderRounds {
    /// Admits a round with the peer, or declines it if a limit is reached.
    /// The check and the count happen under one lock, so simultaneous
    /// requests cannot all pass.
    pub(crate) fn admit(&self, peer_id: PeerId) -> anyhow::Result<ResponderRoundPermit> {
        let mut state = lock(&self.state);
        let running = state.running;
        let running_for_peer = state.running_per_peer.get(&peer_id).copied().unwrap_or(0);
        let reason = if running >= RESPONDER_ROUNDS_TOTAL {
            Some("too many rounds running")
        } else if running_for_peer >= RESPONDER_ROUNDS_PER_PEER {
            Some("too many rounds running with this peer")
        } else {
            None
        };
        if let Some(reason) = reason {
            tracing::info!(
                peer_id,
                running,
                running_for_peer,
                reason,
                "TCP hole-punch round declined"
            );
            anyhow::bail!("TCP hole-punch round declined: {reason}");
        }
        state.running += 1;
        *state.running_per_peer.entry(peer_id).or_default() += 1;
        Ok(ResponderRoundPermit {
            state: self.state.clone(),
            peer_id,
        })
    }

    /// Rounds running now.
    #[cfg(test)]
    pub(crate) fn running(&self) -> usize {
        lock(&self.state).running
    }
}

impl Drop for ResponderRoundPermit {
    fn drop(&mut self) {
        let mut state = lock(&self.state);
        state.running = state.running.saturating_sub(1);
        if let Entry::Occupied(mut entry) = state.running_per_peer.entry(self.peer_id) {
            *entry.get_mut() = entry.get().saturating_sub(1);
            if *entry.get() == 0 {
                entry.remove();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn responder_rounds_are_capped_in_total_and_per_peer() {
        let rounds = ResponderRounds::default();
        let mut permits: Vec<_> = (0..RESPONDER_ROUNDS_PER_PEER)
            .map(|_| rounds.admit(2).unwrap())
            .collect();
        let error = rounds.admit(2).err().unwrap();
        assert!(error.to_string().contains("with this peer"), "{error}");
        for peer_id in 3.. {
            if permits.len() == RESPONDER_ROUNDS_TOTAL {
                break;
            }
            permits.push(rounds.admit(peer_id).unwrap());
        }
        assert_eq!(rounds.running(), RESPONDER_ROUNDS_TOTAL);
        let error = rounds.admit(1000).err().unwrap();
        assert!(
            error.to_string().contains("too many rounds running"),
            "{error}"
        );
        drop(permits);
        assert_eq!(rounds.running(), 0);
        assert!(lock(&rounds.state).running_per_peer.is_empty());
        assert!(rounds.admit(2).is_ok());
    }
}
