//! RDPUDP2/v3 reliable-datagram protocol core (MS-RDPEUDP2) — the wire format and
//! reliable-delivery state machine for the RDP UDP tunnel, ported from the FreeRDP
//! reference implementation (libfreerdp/core/rdpudp.c, archived in
//! `reference/ms-rdpeudp/`). Used by the ClawRDP UDP transport (server side).
//!
//! Scope of this implementation (documented simplifications against the reference):
//! - v3 only (mstsc negotiates version 0x0101; v1/v2 SYNs are refused, like FreeRDP).
//! - Reliable DATA with reorder buffer and cumulative short ACKs. The reference's ACK
//!   vectors for behind-window retransmits are deferred (a 6 ms path rarely needs them;
//!   the client retransmits anything we fail to ack).
//! - Fixed retransmission policy (call [`RdpUdp2Server::retransmit_all`] on a timer; no
//!   RTT research/congestion research yet).
//! - No FEC/lossy mode and no v1/v2 (server graphics stay on TCP until P4).
//! - Cookie validation is left to the caller (our server accepts the first v3 SYN after
//!   the client's Multitransport Request; the reference matches SYNs by cookie hash).
//!
//! Wire format ([MS-RDPEUDP2] 2.2.1, ported from `v3_packet_init`/`v3_send_packet`):
//! datagram = prefix byte + (header u16 LE + payload), then bytes 0 and 7 swap places.
//! prefix = (shortLength << 5) | ((packetType & 0xF) << 1); short packets are zero-padded
//! to 7 bytes after the prefix. header = flags(12 bits) | (log2 window 4 bits << 12).
//! SYN/SYNACK datagrams use a different (big-endian, MTU-padded) layout without the swap.

/// Flags in the packet header (low 12 bits).
pub mod flags {
    pub const ACK: u16 = 0x001;
    pub const DATA: u16 = 0x004;
    pub const ACKVEC: u16 = 0x008;
    pub const AOA: u16 = 0x010;
    pub const OVERHEADSIZE: u16 = 0x040;
    pub const DELAYACKINFO: u16 = 0x100;
    pub const NOACK: u16 = 0x200;
    /// header = flags | (window << 12); window = log2(receive window) = 15 in FreeRDP.
    pub const WINDOW_LOG: u16 = 15;
    pub const WINDOW: u16 = 1 << WINDOW_LOG;
}

/// Packet types carried in the prefix byte.
pub mod packet_type {
    pub const STANDARD: u8 = 0;
    pub const DUMMY: u8 = 8;
}

/// [MS-RDPEUDP2] constants ported from the reference.
pub mod consts {
    pub const PROTOCOL_VERSION_3: u16 = 0x0101;
    pub const VERSION_INFO_VALID: u16 = 0x0001;
    /// SYN is padded to at least this size.
    pub const MIN_MTU: u16 = 1132;
    /// Reference default MTU.
    pub const MTU: u16 = 1232;
    /// Peer receive window announced in SYN/SYNACK (FreeRDP: 64).
    pub const RECEIVE_WINDOW: u16 = 64;
    /// Initial outgoing sequence number (FreeRDP: 100, avoiding the -1 ISN sentinel).
    pub const INITIAL_SEQUENCE: u16 = 100;
    /// Server SYNACK is exactly MTU bytes (zero-padded).
    pub const SYNACK_SIZE: usize = MTU as usize;
    /// A datagram shorter than this is never a SYN.
    pub const SYN_MIN_LEN: usize = MIN_MTU as usize;
    /// SYN flag bits (FEC header `flags` field, big endian).
    pub const FLAG_SYN: u16 = 0x0001;
    pub const FLAG_CORRELATION_ID: u16 = 0x0800;
    pub const FLAG_SYNEX: u16 = 0x1000;
}

/// 16-bit serial-number arithmetic (RFC 1982 style), ported from the reference helpers.
pub mod seq16 {
    pub fn add(a: u16, n: usize) -> u16 {
        a.wrapping_add(n as u16)
    }
    pub fn after(a: u16, b: u16) -> bool {
        let d = a.wrapping_sub(b);
        d != 0 && d < 0x8000
    }
    pub fn diff(a: u16, b: u16) -> usize {
        a.wrapping_sub(b) as usize
    }
}

/// Parses a v3 datagram: undoes the byte 0/7 swap, validates the prefix and returns
/// `(packet_type, header_flags, payload)` where `payload` excludes the 2-byte header.
/// The slice is modified in place (the swap). Returns `None` for dummy/unparseable
/// datagrams (the reference skips them silently).
pub fn parse(datagram: &mut [u8]) -> Option<(u8, u16, &[u8])> {
    if datagram.len() < 8 {
        return None;
    }
    // Undo the first/eighth byte swap ([MS-RDPEUDP2] 2.2.1), in place.
    datagram.swap(0, 7);
    let prefix = datagram[0];
    if prefix & 0x01 != 0 {
        return None;
    }
    let short_length = prefix >> 5;
    let packet_type = (prefix >> 1) & 0x0F;
    if packet_type != packet_type::STANDARD && packet_type != packet_type::DUMMY {
        return None;
    }
    // A packet shorter than 7 bytes was padded; trim to the real length (shortLength == 7
    // means "at least 7", no trim — matches the reference condition).
    if short_length > 0 && short_length < 7 {
        let end = 1 + short_length as usize;
        if end > datagram.len() {
            return None;
        }
        let payload = &datagram[1..end];
        if payload.len() < 2 {
            return None;
        }
        let flags = u16::from_le_bytes([payload[0], payload[1]]) & 0x0FFF;
        return Some((packet_type, flags, &payload[2..]));
    }
    let payload = &datagram[1..];
    if payload.len() < 2 {
        return None;
    }
    let flags = u16::from_le_bytes([payload[0], payload[1]]) & 0x0FFF;
    Some((packet_type, flags, &payload[2..]))
}

/// Builds a v3 datagram: prefix byte + header (flags | window<<12) + payload, zero-padded
/// to 7 bytes after the prefix when short, with the 0/7 byte swap applied
/// (`v3_packet_init` + `v3_send_packet` in the reference).
pub fn build(packet_type: u8, flags: u16, payload: &[u8]) -> Vec<u8> {
    let layout = 2 + payload.len();
    let short_length: u8 = if layout < 7 { layout as u8 } else { 7 };
    let total = 1 + layout.max(7);
    let mut d = vec![0u8; total];
    let header = flags | (flags::WINDOW_LOG << 12);
    d[1] = header as u8;
    d[2] = (header >> 8) as u8;
    d[3..3 + payload.len()].copy_from_slice(payload);
    let prefix = (short_length << 5) | ((packet_type & 0x0F) << 1);
    d[0] = prefix;
    d.swap(0, 7);
    d
}

/// SYN flag bits (FEC-header `flags` field, big endian).
pub mod syn_flags {
    pub const SYN: u16 = 0x0001;
    pub const CORRELATION_ID: u16 = 0x0800;
    pub const SYNEX: u16 = 0x1000;
}

/// True when the datagram is a SYN ([MS-RDPEUDP] 3.1.5.1.1: the SYN is padded to the MTU
/// and the SYN flag is set; matches `is_syn` in the reference — no swap on SYN packets).
pub fn is_syn(datagram: &[u8]) -> bool {
    if datagram.len() < consts::SYN_MIN_LEN {
        return false;
    }
    let flags = u16::from_be_bytes([datagram[6], datagram[7]]);
    flags & syn_flags::SYN != 0
}

/// Builds the SYN+ACK datagram for an accepted v3 client SYN (`build_syn_ack` in the
/// reference): big-endian fields, zero-padded to MTU.
/// Returns `(datagram, negotiated_mtu)` or `None` when the SYN is not a valid v3 SYN.
pub fn build_syn_ack(
    syn: &[u8],
    server_initial_sequence: u32,
    server_receive_window: u16,
) -> Option<(Vec<u8>, u16)> {
    let n = syn.len();
    if n < consts::SYN_MIN_LEN {
        return None;
    }
    // RDPUDP_FEC_HEADER
    let window = u16::from_be_bytes([syn[4], syn[5]]);
    let flags = u16::from_be_bytes([syn[6], syn[7]]);
    // RDPUDP_SYNDATA_PAYLOAD
    let client_initial = u32::from_be_bytes([syn[8], syn[9], syn[10], syn[11]]);
    let up_mtu = u16::from_be_bytes([syn[12], syn[13]]);
    let down_mtu = u16::from_be_bytes([syn[14], syn[15]]);
    let _ = window;

    // Optional correlation id (32 bytes) after the SYNDATA payload.
    let mut pos = 16usize;
    if flags & syn_flags::CORRELATION_ID != 0 {
        pos += 32;
    }
    // RDPUDP_SYNDATAEX_PAYLOAD: synExFlags(2 BE) + version(2 BE).
    let mut version = 0u16;
    if flags & syn_flags::SYNEX != 0 && pos + 4 <= n {
        version = u16::from_be_bytes([syn[pos + 2], syn[pos + 3]]);
    }
    if version != consts::PROTOCOL_VERSION_3 {
        return None; // like the reference: only v3 is implemented server-side
    }

    // Neither end sends more than the smaller of the two MTUs, clamped to [MIN, MTU].
    let mut mtu = up_mtu.min(down_mtu);
    if mtu > consts::MTU {
        mtu = consts::MTU;
    }
    if mtu < consts::MIN_MTU {
        mtu = consts::MIN_MTU;
    }
    // A SYN shorter than the negotiated MTU is rejected (possible spoof).
    if (n as u16) < mtu {
        return None;
    }

    // SYNACK: big-endian fields, zero-padded to exactly MTU bytes (`build_syn_ack`).
    let mut out = vec![0u8; consts::SYNACK_SIZE];
    out[0..4].copy_from_slice(&client_initial.to_be_bytes()); // snSourceAck
    out[4..6].copy_from_slice(&server_receive_window.to_be_bytes());
    let ack_flags: u16 =
        syn_flags::SYN | syn_flags::CORRELATION_ID | syn_flags::SYNEX;
    out[6..8].copy_from_slice(&ack_flags.to_be_bytes());
    out[8..12].copy_from_slice(&server_initial_sequence.to_be_bytes());
    out[12..14].copy_from_slice(&mtu.to_be_bytes()); // upstream MTU
    out[14..16].copy_from_slice(&mtu.to_be_bytes()); // downstream MTU
    out[16..18].copy_from_slice(&consts::VERSION_INFO_VALID.to_be_bytes());
    out[18..20].copy_from_slice(&consts::PROTOCOL_VERSION_3.to_be_bytes());
    Some((out, mtu))
}

/// Reliable-datagram server state for one established UDP tunnel (v3). This is the
/// simplified port described in the module docs: reorder + cumulative short ACKs for the
/// client's DATA, sequence-numbered DATA sends with retransmission, no FEC/lossy mode.
pub struct RdpUdp2Server {
    pub mtu: u16,
    /// Client receive window (from SYN).
    pub peer_window: u16,
    /// Next client sequence number we expect.
    pub expected: u16,
    base_known: bool,
    /// Our next outgoing channel sequence number.
    out_seq: u16,
    /// Oldest unacked outgoing sequence number.
    out_base: u16,
    /// Unacked outgoing datagrams by channel sequence number (for retransmission).
    pending: std::collections::BTreeMap<u16, Vec<u8>>,
    /// Out-of-order received DATA chunks (by client sequence number).
    reorder: std::collections::BTreeMap<u16, Vec<u8>>,
    /// In-order received chunks ready for delivery.
    delivery: std::collections::VecDeque<Vec<u8>>,
    /// Next client sequence number expected for delivery.
    next_client_seq: u16,
    /// True once the client's initial sequence number is known.
    client_seq_known: bool,
}

/// What the caller should do after feeding a datagram.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct FeedOutcome {
    /// In-order payload chunks delivered (DVC data for the session).
    pub delivered: Vec<Vec<u8>>,
    /// Datagrams to send now (ACKs / retransmissions).
    pub transmit: Vec<Vec<u8>>,
}

impl RdpUdp2Server {
    /// Creates the server state after accepting a v3 SYN (`rdpudp_accept` semantics:
    /// initial sequence numbers and windows mirror the reference).
    pub fn accepted(mtu: u16, peer_window: u16) -> Self {
        Self {
            mtu,
            peer_window,
            expected: consts::INITIAL_SEQUENCE,
            base_known: false,
            out_seq: consts::INITIAL_SEQUENCE,
            out_base: consts::INITIAL_SEQUENCE,
            pending: std::collections::BTreeMap::new(),
            reorder: std::collections::BTreeMap::new(),
            delivery: std::collections::VecDeque::new(),
            next_client_seq: 0,
            client_seq_known: false,
        }
    }

    /// Feeds one datagram received from the client (post-DTLS plaintext, swap undone by
    /// [`parse`] inside). Returns the outcome; `transmit` datagrams must be sent on the
    /// same UDP path.
    pub fn feed(&mut self, datagram: &mut [u8]) -> FeedOutcome {
        let mut outcome = FeedOutcome::default();
        let Some((packet_type, flags, payload)) = parse(datagram) else {
            return outcome;
        };
        let mut payload = payload;

        // Client ACK of our DATA: payload = OverheadSize value (1) + SeqNum (2 LE) +
        // receivedTS (2) + sendAckTimeGap (2) + numDelayedAcks (1).
        if flags & flags::ACK != 0 && flags & flags::ACKVEC == 0 {
            if payload.len() >= 4 {
                let ack = u16::from_le_bytes([payload[1], payload[2]]);
                // Drop everything acked (seq16 semantics: ack is the next expected seq).
                while let Some((&oldest, _)) = self.pending.iter().next() {
                    if ack == oldest || seq16::after(ack, oldest) {
                        self.pending.remove(&oldest);
                        self.out_base = seq16::add(self.out_base, 1);
                    } else {
                        break;
                    }
                }
            }
            outcome.transmit.extend(self.retransmit_all());
            return outcome;
        }

        // Client DATA: payload = channel seq (u16 LE) + chunk.
        if flags & flags::DATA != 0 {
            if payload.len() < 2 {
                return outcome;
            }
            let channel_seq = u16::from_le_bytes([payload[0], payload[1]]);
            let chunk = payload[2..].to_vec();

            if !self.client_seq_known {
                self.client_seq_known = true;
                self.next_client_seq = channel_seq;
            }
            let ahead = seq16::diff(channel_seq, self.next_client_seq);
            let behind = ahead >= 0x8000;
            if behind {
                // Retransmission of something we already delivered: re-ack it.
                let ack = self.build_short_ack(self.next_client_seq);
                outcome.transmit.push(ack);
                return outcome;
            }
            if ahead == 0 {
                self.delivery.push_back(chunk);
                self.next_client_seq = seq16::add(self.next_client_seq, 1);
                // Drain any in-order chunks waiting in the reorder buffer.
                while let Some((&seq, data)) = self.reorder.iter().next() {
                    if seq == self.next_client_seq {
                        self.delivery.push_back(data.clone());
                        self.reorder.remove(&seq);
                        self.next_client_seq = seq16::add(self.next_client_seq, 1);
                    } else {
                        break;
                    }
                }
            } else if ahead < flags::WINDOW as usize && ahead < consts::RECEIVE_WINDOW as usize {
                // Out of order: buffer for in-order delivery.
                self.reorder.entry(channel_seq).or_insert(chunk);
            } else {
                // Beyond the window: drop.
                return outcome;
            }
            // Cumulative short ACK: next expected sequence number.
            let ack = self.build_short_ack(self.next_client_seq);
            outcome.transmit.push(ack);
            outcome.delivered = self.delivery.drain(..).collect();
            return outcome;
        }

        let _ = packet_type;
        outcome
    }

    /// Packages a payload for reliable send: one datagram per call, tracked for
    /// retransmission until the client acks its channel sequence number.
    pub fn send_data(&mut self, payload: &[u8]) -> Vec<u8> {
        let seq = self.out_seq;
        self.out_seq = seq16::add(self.out_seq, 1);
        let mut body = Vec::with_capacity(2 + payload.len());
        body.extend_from_slice(&seq.to_le_bytes());
        body.extend_from_slice(payload);
        let d = build(packet_type::STANDARD, flags::DATA, &body);
        self.pending.insert(seq, d.clone());
        d
    }

    /// Datagrams awaiting acknowledgement (for the retransmission timer).
    pub fn unacked_count(&self) -> usize {
        self.pending.len()
    }

    /// Retransmits every unacked datagram (fixed-RTO policy; call on the timer).
    pub fn retransmit_all(&mut self) -> Vec<Vec<u8>> {
        self.pending.values().cloned().collect()
    }

    /// Builds the cumulative short ACK datagram for `next_expected`
    /// (`v3_send_ack` in the reference: OVERHEADSIZE|ACK flags + SeqNum + timestamps).
    pub fn build_short_ack(&self, next_expected: u16) -> Vec<u8> {
        let mut payload = Vec::with_capacity(10);
        payload.push(10); // OverheadSize value (the parser skips this byte)
        payload.extend_from_slice(&next_expected.to_le_bytes());
        payload.extend_from_slice(&0u16.to_le_bytes()); // received timestamp
        payload.extend_from_slice(&0u16.to_le_bytes()); // send ack time gap
        payload.push(0u8); // num delayed acks (+ additions)
        build(packet_type::STANDARD, flags::ACK | flags::OVERHEADSIZE, &payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packet_round_trip_with_padding_and_swap() {
        // Short packet: layout 4 (<7) → padded, prefix carries shortLength=4, byte 0/7 swap.
        let payload = [0xAA, 0xBB];
        let d = build(packet_type::STANDARD, flags::DATA, &payload);
        assert_eq!(d.len(), 8);
        // prefix: shortLength=4 <<5 | type 0 <<1 → 0x80; header LE: DATA=0x004, window 15<<12
        // after swap d[0]<->d[7]: d[0] = swapped value, d[7] = prefix
        assert_eq!(d[7], 0x80, "prefix moved to byte 7 by the swap");
        let mut copy = d.clone();
        let (ptype, flags, parsed) = parse(&mut copy).expect("parses");
        assert_eq!(ptype, packet_type::STANDARD);
        assert_eq!(flags, flags::DATA);
        assert_eq!(parsed, &[0xAA, 0xBB]);
    }

    #[test]
    fn long_packet_round_trip() {
        let payload: Vec<u8> = (0..64).map(|i| (i * 7 % 251) as u8).collect();
        let d = build(packet_type::STANDARD, flags::DATA, &payload);
        assert_eq!(d.len(), 1 + 2 + 64);
        let mut copy = d.clone();
        let (ptype, flags, parsed) = parse(&mut copy).expect("parses");
        assert_eq!(ptype, packet_type::STANDARD);
        assert_eq!(flags, flags::DATA);
        assert_eq!(parsed, &payload[..]);
    }

    #[test]
    fn syn_ack_round_trip_v3() {
        // Client SYN per MS-RDPEUDP 3.1.5.1.1: FEC header + SYNDATA + SYNEX, padded to MTU.
        let mut syn = vec![0u8; consts::MTU as usize];
        syn[0..4].copy_from_slice(&(-1i32).to_be_bytes()); // snSourceAck = -1
        syn[4..6].copy_from_slice(&consts::RECEIVE_WINDOW.to_be_bytes());
        let flags = syn_flags::SYN | syn_flags::CORRELATION_ID | syn_flags::SYNEX;
        syn[6..8].copy_from_slice(&flags.to_be_bytes());
        syn[8..12].copy_from_slice(&900u32.to_be_bytes()); // client initial sequence
        syn[12..14].copy_from_slice(&consts::MTU.to_be_bytes());
        syn[14..16].copy_from_slice(&consts::MTU.to_be_bytes());
        let corr = 16..48;
        for i in corr.clone() {
            syn[i] = 0x5A;
        }
        let pos = 48;
        syn[pos..pos + 2].copy_from_slice(&consts::VERSION_INFO_VALID.to_be_bytes());
        syn[pos + 2..pos + 4].copy_from_slice(&consts::PROTOCOL_VERSION_3.to_be_bytes());

        let (synack, mtu) =
            build_syn_ack(&syn, consts::INITIAL_SEQUENCE as u32, consts::RECEIVE_WINDOW)
                .expect("v3 SYN accepted");
        assert_eq!(mtu, consts::MTU);
        assert_eq!(synack.len(), consts::SYNACK_SIZE);
        // snSourceAck echoes the client initial sequence
        assert_eq!(
            u32::from_be_bytes([synack[0], synack[1], synack[2], synack[3]]),
            900
        );
        let ack_flags = u16::from_be_bytes([synack[6], synack[7]]);
        assert_eq!(
            ack_flags,
            syn_flags::SYN | syn_flags::CORRELATION_ID | syn_flags::SYNEX
        );
        assert_eq!(
            u16::from_be_bytes([synack[16], synack[17]]),
            consts::VERSION_INFO_VALID
        );
        assert_eq!(
            u16::from_be_bytes([synack[18], synack[19]]),
            consts::PROTOCOL_VERSION_3
        );
    }

    #[test]
    fn syn_wrong_version_rejected() {
        let mut syn = vec![0u8; consts::SYN_MIN_LEN as usize];
        syn[4..6].copy_from_slice(&consts::RECEIVE_WINDOW.to_be_bytes());
        let flags = syn_flags::SYN | syn_flags::SYNEX;
        syn[6..8].copy_from_slice(&flags.to_be_bytes());
        syn[8..12].copy_from_slice(&900u32.to_be_bytes());
        syn[12..14].copy_from_slice(&consts::MTU.to_be_bytes());
        syn[14..16].copy_from_slice(&consts::MTU.to_be_bytes());
        let pos = 16;
        syn[pos..pos + 2].copy_from_slice(&consts::VERSION_INFO_VALID.to_be_bytes());
        syn[pos + 2..pos + 4].copy_from_slice(&0x0001u16.to_be_bytes()); // v1
        assert!(build_syn_ack(&syn, 100, 64).is_none(), "v1 SYN refused");
    }

    #[test]
    fn reliable_delivery_in_order_and_reorder() {
        let mut s = RdpUdp2Server::accepted(consts::MTU, consts::RECEIVE_WINDOW);
        // Build client DATA datagrams for channel seq 100, 101, 103 (103 early).
        let mut mk = |seq: u16, body: &[u8]| -> Vec<u8> {
            let mut p = vec![0u8; 2 + body.len()];
            p[0] = seq as u8;
            p[1] = (seq >> 8) as u8;
            p[2..].copy_from_slice(body);
            build(packet_type::STANDARD, flags::DATA, &p)
        };
        let mut d100 = mk(100, b"hello");
        let o1 = s.feed(&mut d100);
        assert_eq!(o1.delivered, vec![b"hello".to_vec()]);
        assert!(!o1.transmit.is_empty(), "every DATA is acked");

        let mut d102 = mk(102, b"world");
        let o2 = s.feed(&mut d102);
        assert!(o2.delivered.is_empty(), "ahead of window: buffered");
        assert!(!o2.transmit.is_empty());

        let mut d101 = mk(101, b"brave");
        let o3 = s.feed(&mut d101);
        assert_eq!(
            o3.delivered,
            vec![b"brave".to_vec(), b"world".to_vec()],
            "reorder delivers 101 then 102"
        );
    }

    #[test]
    fn retransmit_and_ack_cleanup() {
        let mut s = RdpUdp2Server::accepted(consts::MTU, consts::RECEIVE_WINDOW);
        let d = s.send_data(b"payload");
        assert_eq!(d.len() > 8, true);
        assert_eq!(s.unacked_count(), 1);
        // Client ACK (short form) for next-expected seq = 101 (acked 100).
        let ack_payload = {
            let mut p = vec![10u8]; // OverheadSize value
            p.extend_from_slice(&101u16.to_le_bytes());
            p.extend_from_slice(&0u16.to_le_bytes());
            p.extend_from_slice(&0u16.to_le_bytes());
            p.push(0u8);
            build(packet_type::STANDARD, flags::ACK | flags::OVERHEADSIZE, &p)
        };
        let mut ack_datagram = ack_payload;
        let o = s.feed(&mut ack_datagram);
        assert_eq!(s.unacked_count(), 0, "acked datagram dropped");
        assert!(o.transmit.is_empty(), "nothing left to retransmit");
    }
}
