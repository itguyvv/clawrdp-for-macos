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
    /// ACK flag for the SYNACK FEC header (reference: FLAG_SYN|FLAG_ACK|FLAG_SYNEX).
    pub const FLAG_ACK: u16 = 0x0004;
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
    let ack_flags: u16 = consts::FLAG_SYN | consts::FLAG_ACK | consts::FLAG_SYNEX;
    out[6..8].copy_from_slice(&ack_flags.to_be_bytes());
    out[8..12].copy_from_slice(&server_initial_sequence.to_be_bytes());
    out[12..14].copy_from_slice(&mtu.to_be_bytes()); // upstream MTU
    out[14..16].copy_from_slice(&mtu.to_be_bytes()); // downstream MTU
    out[16..18].copy_from_slice(&consts::VERSION_INFO_VALID.to_be_bytes());
    out[18..20].copy_from_slice(&consts::PROTOCOL_VERSION_3.to_be_bytes());
    Some((out, mtu))
}

/// Parsed v3 SYN info (mirrors `rdpudp_accept` + `rdpudp_get_syn_cookie_hash`).
pub struct SynInfo {
    pub mtu: u16,
    pub peer_window: u16,
    /// The 32-byte cookie hash (SHA-256 of the Multitransport Request's
    /// securityCookie) carried by mstsc's SYN. `None` when absent.
    pub cookie_hash: Option<[u8; 32]>,
}

/// Parses a v3 SYN per the reference wire layout:
/// snSourceAck(4BE) window(2BE) flags(2BE) initial(4BE) upMtu(2BE) downMtu(2BE)
/// [correlationId(32) if CORRELATION_ID] synExFlags(2BE) version(2BE) [cookieHash(32)].
/// The cookieHash position depends on the CORRELATION_ID flag, exactly like
/// `rdpudp_get_syn_cookie_hash` (freerdp_rdpudp.c:3411).
pub fn parse_syn(datagram: &[u8]) -> Option<SynInfo> {
    if !is_syn(datagram) || datagram.len() < consts::SYN_MIN_LEN {
        return None;
    }
    let flags = u16::from_be_bytes([datagram[6], datagram[7]]);
    let window = u16::from_be_bytes([datagram[4], datagram[5]]);
    let up_mtu = u16::from_be_bytes([datagram[12], datagram[13]]);
    let down_mtu = u16::from_be_bytes([datagram[14], datagram[15]]);

    let mut pos = 16usize;
    let mut cookie_hash = None;
    if flags & syn_flags::CORRELATION_ID != 0 {
        // 2.2.2.9: mstsc carries the cookieHash as the SYN correlation id.
        if pos + 32 > datagram.len() {
            return None;
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&datagram[pos..pos + 32]);
        cookie_hash = Some(h);
        pos += 32;
    }
    if pos + 4 > datagram.len() {
        return None;
    }
    let syn_ex_flags = u16::from_be_bytes([datagram[pos], datagram[pos + 1]]);
    let version = u16::from_be_bytes([datagram[pos + 2], datagram[pos + 3]]);
    pos += 4;
    if syn_ex_flags & consts::VERSION_INFO_VALID == 0 || version != consts::PROTOCOL_VERSION_3 {
        return None;
    }
    // Without the CORRELATION_ID flag the cookieHash follows the SYNEX payload.
    if cookie_hash.is_none() {
        if pos + 32 > datagram.len() {
            return None;
        }
        let mut h = [0u8; 32];
        h.copy_from_slice(&datagram[pos..pos + 32]);
        cookie_hash = Some(h);
    }

    let mut mtu = up_mtu.min(down_mtu);
    if mtu > consts::MTU {
        mtu = consts::MTU;
    }
    if mtu < consts::MIN_MTU {
        mtu = consts::MIN_MTU;
    }
    if (datagram.len() as u16) < mtu {
        return None; // shorter than the negotiated MTU: possible spoof
    }
    Some(SynInfo { mtu, peer_window: window, cookie_hash })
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


