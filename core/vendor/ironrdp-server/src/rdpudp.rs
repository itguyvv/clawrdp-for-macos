//! Reliable MS-RDPEUDP version 2. The ordered byte stream carries EMT's TLS records.

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use crate::rdpudp2::{FeedOutcome, consts};

const ACK: u16 = 0x0004;
const DATA: u16 = 0x0008;
const FEC: u16 = 0x0010;
const ACK_OF_ACKS: u16 = 0x0100;
const HEADER_SIZE: usize = 8;
const MAX_ACK_RUNS: usize = 40;
const ACK_HISTORY: u32 = 256;
const RETRANSMIT: Duration = Duration::from_millis(300);
const SYN_RETRANSMIT: Duration = Duration::from_millis(800);

// FEC header, aligned ACK vector, ACK of ACKs, then the source header.
pub(crate) const DATA_OVERHEAD: usize = HEADER_SIZE + (2 + MAX_ACK_RUNS).next_multiple_of(4) + 4 + 8;

fn after(sequence: u32, reference: u32) -> bool {
    (sequence.wrapping_sub(reference) as i32) > 0
}

struct SourcePacket<'a> {
    coded: u32,
    source: u32,
    data: &'a [u8],
}

struct Datagram<'a> {
    highest: u32,
    window: u16,
    ack_vector: &'a [u8],
    ack_of_acks: Option<u32>,
    source: Option<SourcePacket<'a>>,
}

fn u32_field(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

impl<'a> Datagram<'a> {
    fn decode(datagram: &'a [u8]) -> Option<Self> {
        let (header, mut body) = datagram.split_at_checked(HEADER_SIZE)?;
        let flags = u16::from_be_bytes([header[6], header[7]]);
        if flags & ACK == 0 || flags & consts::FLAG_SYN != 0 {
            return None;
        }
        let length = u16::from_be_bytes(body.get(..2)?.try_into().ok()?) as usize;
        if length > 2048 {
            return None;
        }
        let ack_vector = body.get(2..2 + length)?;
        body = body.get((2 + length).next_multiple_of(4)..)?;
        let mut ack_of_acks = None;
        if flags & ACK_OF_ACKS != 0 {
            let (field, rest) = body.split_at_checked(4)?;
            ack_of_acks = Some(u32_field(field));
            body = rest;
        }
        if flags & consts::FLAG_CORRELATION_ID != 0 {
            body = body.get(32..)?;
        }
        // FEC is optional in reliable mode. If present, retransmission still recovers loss.
        let source = if flags & DATA != 0 && flags & FEC == 0 {
            let (field, data) = body.split_at_checked(8)?;
            if data.is_empty() {
                return None;
            }
            Some(SourcePacket { coded: u32_field(field), source: u32_field(&field[4..]), data })
        } else {
            None
        };
        Some(Self {
            highest: u32_field(header),
            window: u16::from_be_bytes([header[4], header[5]]),
            ack_vector,
            ack_of_acks,
            source,
        })
    }
}

struct Pending {
    source: u32,
    bytes: Vec<u8>,
    sent_at: Instant,
    retried: bool,
    retry_at: Instant,
    retry_delay: Duration,
}

pub(crate) struct ReliableUdp {
    peer_initial: u32,
    local_initial: u32,
    peer_window: u16,
    next_coded: u32,
    next_source: u32,
    pending: VecDeque<Pending>,
    timing: Option<(Duration, Duration)>,
    retry_gate: Option<Instant>,
    receive_next: u32,
    reorder: BTreeMap<u32, Vec<u8>>,
    highest_received: Option<u32>,
    ack_floor: u32,
    syn_ack: Option<(Vec<u8>, Instant)>,
}

impl ReliableUdp {
    pub(crate) fn accepted(peer_initial: u32, local_initial: u32, peer_window: u16, syn_ack: Vec<u8>) -> Self {
        Self {
            peer_initial,
            local_initial,
            peer_window: peer_window.min(consts::RECEIVE_WINDOW),
            next_coded: local_initial.wrapping_add(1),
            next_source: local_initial.wrapping_add(1),
            pending: VecDeque::new(),
            timing: None,
            retry_gate: None,
            receive_next: peer_initial.wrapping_add(1),
            reorder: BTreeMap::new(),
            highest_received: None,
            ack_floor: peer_initial.wrapping_add(1),
            syn_ack: Some((syn_ack, Instant::now() + SYN_RETRANSMIT)),
        }
    }

    pub(crate) fn unacked_count(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn can_send(&self) -> bool {
        self.syn_ack.is_none() && self.peer_window != 0 && self.pending.front().is_none_or(|first| {
            self.next_source.wrapping_sub(first.source) < u32::from(self.peer_window)
        })
    }

    pub(crate) fn keepalive(&self) -> Option<Vec<u8>> {
        self.syn_ack.is_none().then(|| self.encode(None))
    }

    fn encode(&self, source: Option<SourcePacket<'_>>) -> Vec<u8> {
        let mut flags = ACK | ACK_OF_ACKS;
        if source.is_some() {
            flags |= DATA;
        }
        let highest = self.highest_received.unwrap_or(self.peer_initial);
        let mut packet = Vec::new();
        packet.extend_from_slice(&highest.to_be_bytes());
        packet.extend_from_slice(&consts::RECEIVE_WINDOW.to_be_bytes());
        packet.extend_from_slice(&flags.to_be_bytes());
        let mut runs = Vec::new();
        if self.highest_received.is_some() && !after(self.ack_floor, highest) {
            for offset in 0..=highest.wrapping_sub(self.ack_floor).min(ACK_HISTORY - 1) {
                let sequence = highest.wrapping_sub(offset);
                let state = if after(self.receive_next, sequence) || self.reorder.contains_key(&sequence) {
                    0
                } else {
                    0xc0
                };
                if let Some(run) = runs.last_mut() && (*run & 0xc0) == state && (*run & 0x3f) < 63 {
                    *run += 1;
                } else {
                    if runs.len() == MAX_ACK_RUNS {
                        break;
                    }
                    runs.push(state);
                }
            }
        }
        packet.extend_from_slice(&(runs.len() as u16).to_be_bytes());
        packet.extend_from_slice(&runs);
        packet.resize(packet.len().next_multiple_of(4), 0);
        let oldest_pending = self.pending.front().map_or(self.next_source, |slot| slot.source);
        packet.extend_from_slice(&oldest_pending.wrapping_sub(1).to_be_bytes());
        if let Some(source) = source {
            packet.extend_from_slice(&source.coded.to_be_bytes());
            packet.extend_from_slice(&source.source.to_be_bytes());
            packet.extend_from_slice(source.data);
        }
        packet
    }

    pub(crate) fn send_data(&mut self, payload: &[u8]) -> Vec<u8> {
        let coded = self.next_coded;
        let source = self.next_source;
        self.next_coded = coded.wrapping_add(1);
        self.next_source = source.wrapping_add(1);
        let now = Instant::now();
        let timeout = self.timing.map_or(RETRANSMIT, |(mean, deviation)| {
            (mean + 4 * deviation).clamp(Duration::from_millis(90), Duration::from_secs(1))
        });
        self.pending.push_back(Pending {
            sent_at: now,
            retried: false,
            source,
            bytes: payload.to_vec(),
            retry_at: now + timeout,
            retry_delay: timeout,
        });
        self.encode(Some(SourcePacket { coded, source, data: payload }))
    }

    pub(crate) fn retransmit(&mut self, now: Instant) -> Vec<Vec<u8>> {
        if let Some((packet, deadline)) = &mut self.syn_ack {
            if now >= *deadline {
                *deadline = now + SYN_RETRANSMIT;
                return vec![packet.clone()];
            }
            return Vec::new();
        }
        // A whole flight can time out together. Repair oldest holes first
        // without replaying the entire send window in one Wi-Fi burst.
        if self.retry_gate.is_some_and(|deadline| now < deadline) {
            return Vec::new();
        }
        let mut due = Vec::new();
        for slot in &mut self.pending {
            if now >= slot.retry_at {
                slot.retried = true;
                let coded = self.next_coded;
                self.next_coded = coded.wrapping_add(1);
                slot.retry_delay = (2 * slot.retry_delay).min(Duration::from_secs(2));
                slot.retry_at = now + slot.retry_delay;
                due.push((coded, slot.source, slot.bytes.clone()));
                if due.len() == 4 {
                    self.retry_gate = Some(now + Duration::from_millis(2));
                    break;
                }
            }
        }
        due.iter().map(|(coded, source, data)| self.encode(Some(SourcePacket {
            coded: *coded, source: *source, data,
        }))).collect()
    }

    pub(crate) fn feed(&mut self, bytes: &[u8]) -> Option<FeedOutcome> {
        if let Some((packet, _)) = &self.syn_ack
            && crate::rdpudp2::parse_syn(bytes).is_ok_and(|syn| {
                syn.version == consts::PROTOCOL_VERSION_2 && syn.initial_sequence == self.peer_initial
            })
        {
            return Some(FeedOutcome { delivered: Vec::new(), transmit: vec![packet.clone()] });
        }
        let datagram = Datagram::decode(bytes)?;
        if self.syn_ack.is_some() {
            if datagram.highest != self.local_initial {
                return None;
            }
            self.syn_ack = None;
        }
        self.peer_window = datagram.window.min(consts::RECEIVE_WINDOW);
        self.acknowledge(&datagram);
        if let Some(floor) = datagram.ack_of_acks.map(|last| last.wrapping_add(1))
            && !after(floor, self.receive_next)
            && after(floor, self.ack_floor)
        {
            self.ack_floor = floor;
        }

        let mut outcome = FeedOutcome::default();
        if let Some(packet) = datagram.source {
            self.receive(packet, &mut outcome);
        }
        Some(outcome)
    }

    fn acknowledge(&mut self, datagram: &Datagram<'_>) {
        if datagram.ack_vector.is_empty() || !after(self.next_source, datagram.highest) {
            return;
        }
        // Count selectively acknowledged newer packets within this vector.
        // Repeated copies of the same ACK cannot manufacture fast loss.
        let now = Instant::now();
        let mut sample = None;
        let mut newer = 0;
        let mut offset = 0;
        for &run in datagram.ack_vector {
            let length = u32::from(run & 0x3f) + 1;
            let range = offset..offset + length;
            if run & 0xc0 == 0 {
                self.pending.retain(|slot| {
                    let acked = range.contains(&datagram.highest.wrapping_sub(slot.source));
                    if acked && !slot.retried && sample.is_none() {
                        sample = Some(now.saturating_duration_since(slot.sent_at));
                    }
                    !acked
                });
                newer += length;
            } else if run & 0xc0 == 0xc0 && newer >= 3 {
                for slot in &mut self.pending {
                    if !slot.retried && range.contains(&datagram.highest.wrapping_sub(slot.source)) {
                        // Allow brief Wi-Fi reordering before one early retry.
                        slot.retry_at = slot.retry_at.min(now + Duration::from_millis(12));
                    }
                }
            }
            offset += length;
        }
        // One RTT sample per ACK; retransmitted packets are ambiguous.
        if let Some(rtt) = sample {
            self.timing = Some(match self.timing {
                Some((mean, dev)) => ((7 * mean + rtt) / 8, (3 * dev + mean.abs_diff(rtt)) / 4),
                None => (rtt, rtt / 2),
            });
        }
    }

    fn receive(&mut self, packet: SourcePacket<'_>, outcome: &mut FeedOutcome) {
        if self.highest_received.is_none() && packet.source == self.peer_initial {
            self.receive_next = packet.source;
            self.ack_floor = packet.source;
        }
        let source_distance = packet.source.wrapping_sub(self.receive_next);
        if source_distance < u32::from(consts::RECEIVE_WINDOW) {
            self.reorder.entry(packet.source).or_insert_with(|| packet.data.to_vec());
            while let Some(chunk) = self.reorder.remove(&self.receive_next) {
                outcome.delivered.push(chunk);
                self.receive_next = self.receive_next.wrapping_add(1);
            }
        } else if after(packet.source, self.receive_next) {
            // Do not acknowledge a packet we cannot buffer.
            return;
        }
        if self.highest_received.is_none_or(|highest| after(packet.source, highest)) {
            self.highest_received = Some(packet.source);
            if packet.source.wrapping_sub(self.ack_floor) >= ACK_HISTORY {
                self.ack_floor = packet.source.wrapping_sub(ACK_HISTORY - 1);
            }
        }
        outcome.transmit.push(self.encode(None));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ack_of_acks_and_source_header_from_ms_rdpeudp_example() {
        let packet = [
            0xd6, 0xcf, 0x0a, 0xb8, 0x04, 0x00, 0x01, 0x0c, 0x00, 0x01, 0x04, 0x00,
            0xd6, 0xcf, 0x0a, 0xb8, 0xec, 0x47, 0x1a, 0xe4, 0xec, 0x47, 0x1a, 0xe4,
            0x17, 0x03, 0x03, 0x00,
        ];
        let datagram = Datagram::decode(&packet).unwrap();
        assert_eq!(datagram.window, 1024);
        assert_eq!(datagram.ack_of_acks, Some(0xd6cf0ab8));
        assert_eq!(datagram.ack_vector, &[4]);
        let source = datagram.source.unwrap();
        assert_eq!(source.coded, 0xec471ae4);
        assert_eq!(source.source, source.coded);
        assert_eq!(source.data, &[0x17, 0x03, 0x03, 0x00]);
    }

    #[test]
    fn recovery_batches_are_bounded_without_losing_the_tail() {
        let mut tx = ReliableUdp::accepted(110, 30, 64, Vec::new());
        tx.syn_ack = None;
        for n in 0..9 { tx.send_data(&[n]); }
        let now = Instant::now() + Duration::from_secs(1);
        assert_eq!(tx.retransmit(now).len(), 4);
        assert!(tx.retransmit(now).is_empty());
        assert_eq!(tx.retransmit(now + Duration::from_millis(2)).len(), 4);
        assert_eq!(tx.retransmit(now + Duration::from_millis(4)).len(), 1);
    }

    #[test]
    fn early_repair_needs_distinct_newer_sources_and_respects_backoff() {
        let mut tx = ReliableUdp::accepted(110, u32::MAX - 1, 64, Vec::new());
        let mut rx = ReliableUdp::accepted(u32::MAX - 1, 110, 64, Vec::new());
        tx.syn_ack = None;
        rx.syn_ack = None;
        tx.send_data(b"missing");
        for n in 1..=3 {
            let ack = rx.feed(&tx.send_data(&[n])).unwrap().transmit.remove(0);
            for _ in 0..4 { tx.feed(&ack).unwrap(); }
            let now = Instant::now();
            assert!(tx.retransmit(now).is_empty());
            let repair = tx.retransmit(now + Duration::from_millis(20));
            assert_eq!(repair.len(), usize::from(n == 3));
            assert!(tx.retransmit(now + Duration::from_millis(40)).is_empty());
        }
        assert_eq!(tx.unacked_count(), 1);
        tx.send_data(b"tail");
        let tail = tx.pending.back().unwrap();
        assert!(tail.retry_delay >= Duration::from_millis(90));
        assert!(tail.retry_delay < RETRANSMIT);
    }

    #[test]
    fn retransmits_missing_source_with_fresh_coded_sequence_and_delivers_in_order() {
        let mut sender = ReliableUdp::accepted(110, u32::MAX - 1, 64, Vec::new());
        let mut receiver = ReliableUdp::accepted(u32::MAX - 1, 110, 64, Vec::new());
        sender.syn_ack = None;
        receiver.syn_ack = None;

        let first = sender.send_data(b"first");
        let second = sender.send_data(b"second");
        let gap = receiver.feed(&second).unwrap();
        assert!(gap.delivered.is_empty());
        assert_eq!(Datagram::decode(&gap.transmit[0]).unwrap().ack_vector, &[0, 0xc0]);
        sender.feed(&gap.transmit[0]).unwrap();
        assert_eq!(sender.unacked_count(), 1);

        let retry = sender.retransmit(Instant::now() + Duration::from_secs(1));
        assert_eq!(retry.len(), 1);
        let original = Datagram::decode(&first).unwrap().source.unwrap();
        let resent = Datagram::decode(&retry[0]).unwrap().source.unwrap();
        assert_eq!(original.coded, u32::MAX);
        assert_eq!(resent.coded, 1);
        assert_eq!(original.source, resent.source);
        let filled = receiver.feed(&retry[0]).unwrap();
        assert_eq!(filled.delivered, vec![b"first".to_vec(), b"second".to_vec()]);
        sender.feed(&filled.transmit[0]).unwrap();
        assert_eq!(sender.unacked_count(), 0);
        assert!(receiver.feed(&first).unwrap().delivered.is_empty());
    }
}
