//! One media clock per audio session. Producers never wait for the transport.
//! The event writer owns the timer, so the queue stays bounded even during a
//! blocked TLS write and no timer task can outlive a disconnected client.
use super::{RdpsndServerMessage, ServerEvent, mpsc};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

struct Block {
    at: Instant,
    duration: Duration,
    data: Vec<u8>,
    stamp: u32,
}

#[derive(Default)]
struct Queue {
    blocks: VecDeque<Block>,
    next: Option<Instant>,
    skipped: u64,
    last_period: Duration,
    wait: Duration,
}

#[derive(Default)]
pub struct LiveAudio(Mutex<Queue>);

impl std::fmt::Debug for LiveAudio {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LiveAudio")
    }
}

const MAX_AGE: Duration = Duration::from_millis(90);

impl LiveAudio {
    pub(super) fn deadline(&self) -> Option<Instant> {
        let q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if q.blocks.is_empty() { None } else { q.next }
    }

    pub fn wait_ms(&self) -> u32 {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).wait.as_millis() as u32
    }

    pub fn clear(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Queue::default();
    }

    pub fn push(
        self: &Arc<Self>,
        data: &[u8],
        stamp: u32,
        duration: Duration,
        sender: &mpsc::UnboundedSender<ServerEvent>,
    ) -> bool {
        if sender.is_closed() || duration.is_zero() || duration > MAX_AGE {
            return false;
        }
        let mut q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if q.blocks.is_empty() {
            // Prime by one negotiated packet to absorb callback coalescing.
            // Start a new epoch after silence, never chase the video ACK clock.
            if q.next
                .is_none_or(|t| now.saturating_duration_since(t) > MAX_AGE)
            {
                q.next = Some(now + duration);
            }
            if sender.send(ServerEvent::LiveAudio(self.clone())).is_err() {
                return false;
            }
        }
        if q.blocks.len() >= 8 {
            q.blocks.pop_front();
            q.skipped += 1;
        }
        q.blocks.push_back(Block {
            at: now,
            duration,
            data: data.to_vec(),
            stamp,
        });
        true
    }

    // A TLS write can complete after the next deadline. Space blocks at
    // completion as well as dequeue so the receiver never sees a catch-up train.
    pub(super) fn written(&self, now: Instant) {
        let mut q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(next) = q.next {
            let min_gap = q.last_period * 3 / 4;
            q.next = Some(next.max(now + min_gap));
        }
    }

    pub(super) fn poll(
        &self,
        now: Instant,
        events: &mut Vec<ServerEvent>,
    ) -> (Option<Instant>, u64) {
        let mut q = self.0.lock().unwrap_or_else(|e| e.into_inner());
        while q
            .blocks
            .front()
            .is_some_and(|b| now.saturating_duration_since(b.at) > MAX_AGE)
        {
            q.blocks.pop_front();
            q.skipped += 1;
        }
        let skipped = std::mem::take(&mut q.skipped);
        if q.blocks.is_empty() {
            q.next = None;
            return (None, skipped);
        }
        let due = q.next.unwrap_or(now);
        if now < due {
            return (Some(due), skipped);
        }
        let b = q.blocks.pop_front().unwrap();
        // Absolute cadence avoids accumulating timer rounding. After a stall
        // recover at most 1/8 of a packet per interval, never flush a burst.
        let next = (due + b.duration).max(now + b.duration - b.duration / 8);
        q.next = Some(next);
        q.last_period = b.duration;
        q.wait = now.saturating_duration_since(b.at);
        events.push(ServerEvent::Rdpsnd(RdpsndServerMessage::Wave(
            b.data, b.stamp,
        )));
        ((!q.blocks.is_empty()).then_some(next), skipped)
    }
}

#[derive(Default)]
pub(super) struct WriteStats {
    previous: Option<Instant>,
    count: u64,
    min_us: u128,
    max_us: u128,
    flush_us: u128,
    bursts: u64,
    stalls: u64,
}
impl WriteStats {
    pub(super) fn flushed(&mut self, start: Instant) {
        let now = Instant::now();
        self.count += 1;
        self.flush_us = self.flush_us.max(now.duration_since(start).as_micros());
        if let Some(last) = self.previous.replace(now) {
            let gap = now.duration_since(last).as_micros();
            if gap < 300_000 {
                self.min_us = if self.min_us == 0 {
                    gap
                } else {
                    self.min_us.min(gap)
                };
                self.max_us = self.max_us.max(gap);
                self.bursts += u64::from(gap < 5000);
                self.stalls += u64::from(gap > 35000);
            }
        }
        if self.count % 100 == 0 {
            tracing::info!(
                waves = self.count,
                min_us = self.min_us as u64,
                max_us = self.max_us as u64,
                flush_us = self.flush_us as u64,
                bursts = self.bursts,
                stalls = self.stalls,
                "RDPSND writer"
            );
            self.min_us = 0;
            self.max_us = 0;
            self.flush_us = 0;
            self.bursts = 0;
            self.stalls = 0;
        }
    }
}
