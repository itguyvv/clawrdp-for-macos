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

/// Reliable datagram state for one IPv4 RDPUDP2/v3 tunnel. Packet sequence numbers
/// drive ACKs; channel sequence numbers independently order the TLS byte stream.
pub struct RdpUdp2Server {
    pub mtu: u16,
    pub peer_window: u16,
    receive_base: Option<u16>,
    received: std::collections::BTreeSet<u16>,
    out_seq: u16,
    out_channel: u16,
    pending: std::collections::BTreeMap<u16, Vec<u8>>,
    reorder: std::collections::BTreeMap<u16, Vec<u8>>,
    next_channel: u16,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct FeedOutcome {
    pub delivered: Vec<Vec<u8>>,
    pub transmit: Vec<Vec<u8>>,
}

fn read_u16(input: &mut &[u8]) -> Option<u16> {
    let (field, rest) = input.split_at_checked(2)?;
    *input = rest;
    Some(u16::from_le_bytes(field.try_into().ok()?))
}

fn next_channel(sequence: u16) -> u16 {
    sequence.wrapping_add(1).max(1)
}

/// Parse the optional headers in RDPEUDP2 order before locating the channel payload.
struct WireData<'a> {
    ack: Option<u16>,
    ack_vector: Option<(u16, &'a [u8])>,
    ack_of_acks: Option<u16>,
    data_seq: Option<u16>,
    payload: &'a [u8],
}

impl<'a> WireData<'a> {
    fn decode(flags: u16, mut payload: &'a [u8]) -> Option<Self> {
        if flags & flags::ACK != 0 && flags & flags::ACKVEC != 0 {
            return None;
        }
        let ack = if flags & flags::ACK != 0 {
            let seq = read_u16(&mut payload)?;
            let delayed = usize::from(*payload.get(4)? & 0x0f);
            payload = payload.get(5 + delayed..)?;
            Some(seq)
        } else { None };
        if flags & flags::OVERHEADSIZE != 0 { payload = payload.get(1..)?; }
        if flags & flags::DELAYACKINFO != 0 { payload = payload.get(3..)?; }
        let ack_of_acks = if flags & flags::AOA != 0 { Some(read_u16(&mut payload)?) } else { None };
        let data_seq = if flags & flags::DATA != 0 { Some(read_u16(&mut payload)?) } else { None };
        let ack_vector = if flags & flags::ACKVEC != 0 {
            let base = read_u16(&mut payload)?;
            let control = *payload.first()?;
            let offset = if control & 0x80 != 0 { 5 } else { 1 };
            let end = offset + usize::from(control & 0x7f);
            let entries = payload.get(offset..end)?;
            payload = payload.get(end..)?;
            Some((base, entries))
        } else { None };
        Some(Self { ack, ack_vector, ack_of_acks, data_seq, payload })
    }
}

impl RdpUdp2Server {
    pub fn accepted(mtu: u16, peer_window: u16) -> Self {
        Self {
            mtu,
            peer_window,
            receive_base: None,
            received: Default::default(),
            out_seq: consts::INITIAL_SEQUENCE,
            out_channel: 1,
            pending: Default::default(),
            reorder: Default::default(),
            next_channel: 1,
        }
    }

    fn apply_ack(&mut self, ack: u16) {
        let last = self.out_seq.wrapping_sub(1);
        if !seq16::after(ack, last) {
            self.pending.retain(|&seq, _| seq16::after(seq, ack));
        }
    }

    fn apply_ack_vector(&mut self, base: u16, entries: &[u8]) {
        let mut offset = 0;
        let mut received = Vec::new();
        for &entry in entries {
            if entry & 0x80 != 0 {
                let length = usize::from(entry & 0x3f);
                if entry & 0x40 != 0 { received.extend(offset..offset + length); }
                offset += length;
            } else {
                received.extend((0..7).filter(|bit| entry & (1 << bit) != 0).map(|bit| offset + bit));
                offset += 7;
            }
        }
        let last = self.out_seq.wrapping_sub(1);
        if seq16::after(base.wrapping_sub(1), last)
            || received.iter().any(|&idx| seq16::after(seq16::add(base, idx), last))
        {
            return;
        }
        if received.first() != Some(&0) {
            self.apply_ack(base.wrapping_sub(1));
        }
        for offset in received {
            self.pending.remove(&seq16::add(base, offset));
        }
    }

    pub fn feed(&mut self, datagram: &mut [u8]) -> FeedOutcome {
        let mut outcome = FeedOutcome::default();
        let Some((packet_type, flags, payload)) = parse(datagram) else { return outcome };
        let Some(mut wire) = WireData::decode(flags, payload) else { return outcome };
        if let Some(ack) = wire.ack { self.apply_ack(ack); }
        if let Some((base, entries)) = wire.ack_vector { self.apply_ack_vector(base, entries); }
        let Some(data_seq) = wire.data_seq else { return outcome };

        let Some(mut base) = self.receive_base.or(wire.ack_of_acks) else { return outcome };
        if let Some(announced) = wire.ack_of_acks
            && seq16::after(announced, base) && seq16::diff(announced, base) <= usize::from(consts::RECEIVE_WINDOW)
        {
            base = announced;
            self.received.retain(|&seq| !seq16::after(base, seq));
        }
        let ahead = seq16::diff(data_seq, base);
        if ahead >= usize::from(consts::RECEIVE_WINDOW) && ahead < 0x8000 { return outcome; }
        if packet_type != packet_type::DUMMY {
            let Some(channel) = read_u16(&mut wire.payload) else { return outcome };
            let ahead = seq16::diff(channel, self.next_channel);
            if channel == 0 || wire.payload.len() > usize::from(consts::MTU)
                || (ahead >= usize::from(consts::RECEIVE_WINDOW) && ahead < 0x8000)
            {
                return outcome;
            }
            if ahead < 0x8000 {
                self.reorder.entry(channel).or_insert_with(|| wire.payload.to_vec());
            }
            while let Some(chunk) = self.reorder.remove(&self.next_channel) {
                outcome.delivered.push(chunk);
                self.next_channel = next_channel(self.next_channel);
            }
        }
        if ahead < 0x8000 { self.received.insert(data_seq); }
        while self.received.remove(&base) { base = base.wrapping_add(1); }
        self.receive_base = Some(base);
        // Report only contiguous receipt. Gaps remain unacknowledged until the timer resends them.
        outcome.transmit.push(short_ack(base.wrapping_sub(1)));
        outcome
    }

    pub fn send_data(&mut self, payload: &[u8]) -> Vec<u8> {
        let seq = self.out_seq;
        let base = self.pending.keys().copied().max_by_key(|&pending| seq16::diff(seq, pending)).unwrap_or(seq);
        let dgram = data_datagram(seq, self.out_channel, base, payload);
        self.out_seq = seq.wrapping_add(1);
        self.out_channel = next_channel(self.out_channel);
        self.pending.insert(seq, dgram.clone());
        dgram
    }

    pub fn unacked_count(&self) -> usize { self.pending.len() }

    pub fn retransmit_all(&self) -> Vec<Vec<u8>> { self.pending.values().cloned().collect() }
}

pub(crate) fn data_datagram(seq: u16, channel: u16, base: u16, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(9 + payload.len());
    body.extend_from_slice(&[1, 20, 0]); // delayed ACK count and timeout (ms)
    body.extend_from_slice(&base.to_le_bytes());
    body.extend_from_slice(&seq.to_le_bytes());
    body.extend_from_slice(&channel.to_le_bytes());
    body.extend_from_slice(payload);
    build(packet_type::STANDARD, flags::DATA | flags::NOACK | flags::DELAYACKINFO | flags::AOA, &body)
}

pub(crate) fn short_ack(last_received: u16) -> Vec<u8> {
    let mut payload = [0u8; 8];
    payload[..2].copy_from_slice(&last_received.to_le_bytes());
    payload[7] = 10; // OverheadSize follows the ACK header.
    build(packet_type::STANDARD, flags::ACK | flags::OVERHEADSIZE, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_style_optional_headers_and_distinct_sequences_deliver_in_order() {
        let mut server = RdpUdp2Server::accepted(consts::MTU, 20);
        let mut second = build(packet_type::STANDARD, flags::ACK | flags::DELAYACKINFO | flags::AOA | flags::DATA,
            &[99, 0, 0, 0, 0, 0, 1, 7, 1, 20, 0, 220, 0, 221, 0, 2, 0, b'B']);
        assert!(server.feed(&mut second).delivered.is_empty());
        let mut first = data_datagram(220, 1, 220, b"A");
        let outcome = server.feed(&mut first);
        assert_eq!(outcome.delivered, vec![b"A".to_vec(), b"B".to_vec()]);
        assert_eq!(outcome.transmit, vec![short_ack(221)]);
    }

    #[test]
    fn selective_ack_leaves_the_missing_packet_in_the_send_window() {
        let mut server = RdpUdp2Server::accepted(consts::MTU, 20);
        let first = server.send_data(b"first");
        server.send_data(b"second");
        server.send_data(b"third");
        let mut ack = build(packet_type::STANDARD, flags::ACKVEC, &[100, 0, 1, 0b0000110]);
        server.feed(&mut ack);
        assert_eq!(server.retransmit_all(), vec![first]);
        server.feed(&mut short_ack(102));
        assert_eq!(server.unacked_count(), 0);
    }
}
