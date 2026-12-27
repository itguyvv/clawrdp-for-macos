//! Reliable UDP tunnel for RDP multitransport — [MS-RDPEMT] over [MS-RDPEUDP2].
//!
//! This is the UDPFECR ("reliable") transport mstsc requests, and its wire flow is
//! fundamentally different from what one might assume from the DTLS-based lossy
//! transport ([MS-RDPEUDP] FECL). Verified against the FreeRDP reference
//! (`knowledge/reference/freerdp_rdpemt.c`, `freerdp_rdpudp.c`) after the
//! 2026-12-27 white-screen incident (see knowledge/08-udp-incident-postmortem.md):
//!
//! 1. The client dials our UDP port and sends a **plaintext RDPUDP2 SYN** whose
//!    correlation id is `cookieHash = SHA-256(securityCookie)` of the Multitransport
//!    Request we sent on TCP. No DTLS anywhere in this transport.
//! 2. We validate the hash and answer the SYNACK (raw UDP).
//! 3. **TLS** (stream TLS with the main connection's certificate, memory BIOs) runs
//!    on top of the RDPUDP2 reliable channel.
//! 4. Inside TLS: RDPTUNNEL framing. The client sends RDP_TUNNEL_CREATEREQUEST
//!    (requestId + reserved + securityCookie); we validate both against the TCP-side
//!    request and answer RDP_TUNNEL_CREATERESPONSE (hrResponse = S_OK).
//! 5. The experimental graphics route passes DVC data through RDP_TUNNEL_DATA.
//!    Windows interoperability also depends on completing DVC Soft-Sync and
//!    keeping each channel ordered when a tunnel becomes unavailable.
//!
//! Failure of any step only ends this tunnel; the TCP session never depends on it.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use openssl::pkey::PKey;
use openssl::ssl::{Ssl, SslContext, SslMethod, SslStream, SslVersion};
use openssl::x509::X509;
use tracing::{debug, info, warn};

use crate::rdpudp2::{build_syn_ack, consts, is_syn, parse_syn, RdpUdp2Server};

// ---------------------------------------------------------------------------
// Tunnel identity: the requestId + securityCookie of the last Multitransport
// Request we sent on TCP (server.rs). The tunnel accepts only a SYN whose
// cookieHash matches, and only a TunnelCreateRequest echoing both.
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct ExpectedTunnel {
    request_id: u32,
    cookie: [u8; 16],
    tunnel: Arc<Tunnel>,
}

static EXPECTED_TUNNEL: Mutex<Option<ExpectedTunnel>> = Mutex::new(None);
static LISTENING: AtomicBool = AtomicBool::new(false);
const DVC_LIMIT_BYTES: usize = 4 * 1024 * 1024;
const RETRANSMIT_INTERVAL: Duration = Duration::from_millis(300);

#[derive(Debug, Default, PartialEq, Eq, Copy, Clone)]
pub(crate) enum TunnelState {
    #[default]
    Connecting,
    Ready,
    Closed,
}

#[derive(Default)]
struct TunnelQueues {
    state: TunnelState,
    outbound: VecDeque<Vec<u8>>,
    outbound_bytes: usize,
    inbound: Vec<Vec<u8>>,
    inbound_bytes: usize,
}

#[derive(Default)]
pub(crate) struct Tunnel(Mutex<TunnelQueues>);

impl Tunnel {
    pub(crate) fn state(&self) -> TunnelState {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).state
    }

    pub(crate) fn mark_ready(&self) -> Result<(), String> {
        let mut queue = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if queue.state != TunnelState::Connecting {
            return Err("UDP tunnel is no longer connecting".into());
        }
        queue.state = TunnelState::Ready;
        Ok(())
    }

    pub(crate) fn close(&self) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = TunnelQueues {
            state: TunnelState::Closed,
            ..Default::default()
        };
    }

    /// Enqueue all raw DVC fragments of one graphics update, or reject the whole update.
    pub(crate) fn send(&self, packets: Vec<Vec<u8>>) -> bool {
        let mut queue = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let size: usize = packets.iter().map(Vec::len).sum();
        if queue.state != TunnelState::Ready || size > DVC_LIMIT_BYTES - queue.outbound_bytes {
            return false;
        }
        queue.outbound_bytes += size;
        queue.outbound.extend(packets);
        true
    }

    pub(crate) fn take_outbound(&self) -> Vec<Vec<u8>> {
        let mut queue = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut batch = Vec::new();
        let mut bytes = 0;
        while bytes < 128 * 1024 {
            let Some(packet) = queue.outbound.pop_front() else { break };
            bytes += packet.len();
            batch.push(packet);
        }
        queue.outbound_bytes -= bytes;
        batch
    }

    pub(crate) fn take_inbound(&self) -> Vec<Vec<u8>> {
        let mut queue = self.0.lock().unwrap_or_else(|e| e.into_inner());
        queue.inbound_bytes = 0;
        std::mem::take(&mut queue.inbound)
    }

    fn push_inbound(&self, packet: Vec<u8>) -> Result<(), String> {
        let mut queue = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if queue.state != TunnelState::Ready || packet.len() > DVC_LIMIT_BYTES - queue.inbound_bytes {
            return Err("unexpected UDP data or inbound queue overflow".into());
        }
        queue.inbound_bytes += packet.len();
        queue.inbound.push(packet);
        Ok(())
    }
}

pub(crate) fn listener_ready() -> bool {
    LISTENING.load(Ordering::Acquire)
}

/// Publish the offer for the active TCP session. Replacing it cancels the old tunnel and queues.
pub(crate) fn expect_tunnel(request_id: u32, cookie: [u8; 16]) -> Arc<Tunnel> {
    let tunnel = Arc::new(Tunnel::default());
    let mut expected = EXPECTED_TUNNEL.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(previous) = expected.replace(ExpectedTunnel { request_id, cookie, tunnel: Arc::clone(&tunnel) }) {
        previous.tunnel.close();
    }
    tunnel
}

// ---------------------------------------------------------------------------
// TLS context: stream TLS with the main connection certificate
// ---------------------------------------------------------------------------

fn build_tls_context(cert_der: &[u8], key_der: &[u8]) -> Result<SslContext, String> {
    let cert = X509::from_der(cert_der).map_err(|e| format!("cert parse: {e}"))?;
    let key = PKey::private_key_from_der(key_der).map_err(|e| format!("key parse: {e}"))?;
    let mut b = SslContext::builder(SslMethod::tls()).map_err(|e| format!("TLS ctx: {e}"))?;
    b.set_certificate(&cert).map_err(|e| format!("set cert: {e}"))?;
    b.set_private_key(&key).map_err(|e| format!("set key: {e}"))?;
    b.set_min_proto_version(Some(SslVersion::TLS1_2)).map_err(|e| format!("min ver: {e}"))?;
    Ok(b.build())
}

// ---------------------------------------------------------------------------
// Tunnel server
// ---------------------------------------------------------------------------

pub struct TunnelServer;

impl TunnelServer {
    /// Binds `port`/udp and spawns the accept thread. One tunnel at a time (our
    /// server has one active session); a fresh valid SYN replaces the old tunnel.
    pub fn spawn(port: u16, cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<(), String> {
        let ctx = build_tls_context(&cert_der, &key_der)?;
        let socket =
            UdpSocket::bind(("0.0.0.0", port)).map_err(|e| format!("bind {port}/udp: {e}"))?;
        socket.set_nonblocking(true).map_err(|e| e.to_string())?;

        std::thread::Builder::new()
            .name("clawrdp-udp".into())
            .spawn(move || accept_loop(socket, ctx))
            .map_err(|e| format!("spawn: {e}"))?;
        LISTENING.store(true, Ordering::Release);
        info!(port, "UDP tunnel listener started (MS-RDPEMT: RDPUDP2 + TLS)");
        Ok(())
    }
}

fn accept_loop(socket: UdpSocket, ctx: SslContext) {
    loop {
        match run_tunnel(&socket, &ctx) {
            Ok(()) => info!("UDP tunnel ended normally"),
            Err(e) => info!(error = %e, "UDP tunnel ended"),
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Waits for a SYN whose cookieHash matches the expected tunnel, answers the
/// SYNACK and drives the tunnel to completion. Blocks until the tunnel ends.
fn run_tunnel(socket: &UdpSocket, ctx: &SslContext) -> Result<(), String> {
    let expected = loop {
        let candidate = EXPECTED_TUNNEL.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Some(expected) = candidate.filter(|expected| expected.tunnel.state() == TunnelState::Connecting) {
            break expected;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let result = run_expected_tunnel(socket, ctx, &expected);
    expected.tunnel.close();
    result
}

fn run_expected_tunnel(socket: &UdpSocket, ctx: &SslContext, expected: &ExpectedTunnel) -> Result<(), String> {
    let digest = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), &expected.cookie)
        .map_err(|e| format!("sha256: {e}"))?;
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(&digest);

    // -- Phase 1: wait for the client's plaintext SYN and validate it.
    let started = Instant::now();
    let (peer, syn_bytes, syn) = loop {
        if expected.tunnel.state() == TunnelState::Closed || started.elapsed() > Duration::from_secs(20) {
            return Err("UDP SYN wait canceled or timed out".into());
        }
        let mut buf = [0u8; 2048];
        let (n, peer) = match socket.recv_from(&mut buf) {
            Ok(r) => r,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            Err(e) => return Err(format!("recv: {e}")),
        };
        let datagram = &buf[..n];
        if !is_syn(datagram) {
            debug!(n, "ignoring non-SYN datagram while waiting for SYN");
            continue;
        }
        let Some(syn) = parse_syn(datagram) else {
            debug!(n, "rejecting malformed/non-v3 SYN");
            continue;
        };
        match syn.cookie_hash {
            Some(h) if h == expected_hash => break (peer, datagram.to_vec(), syn),
            _ => {
                warn!(n, "SYN cookieHash mismatch — ignoring");
                continue;
            }
        }
    };
    info!(%peer, mtu = syn.mtu, "UDP tunnel: SYN accepted (cookieHash verified)");

    // -- Phase 2: SYNACK (raw UDP, per the reference `build_syn_ack`).
    let (synack, mtu) = build_syn_ack(
        &syn_bytes,
        consts::INITIAL_SEQUENCE as u32,
        consts::RECEIVE_WINDOW,
    )
    .ok_or("SYN not buildable")?;
    socket.send_to(&synack, peer).map_err(|e| format!("send SYNACK: {e}"))?;

    let mut rudp = RdpUdp2Server::accepted(mtu, syn.peer_window.clamp(1, consts::RECEIVE_WINDOW));
    let handshake_started = Instant::now();
    let mut next_retransmit = handshake_started + RETRANSMIT_INTERVAL;

    // -- Phase 3: TLS over the reliable channel (stream TLS, memory-BIO bridging).
    let io = TunnelIo::new(mtu);
    let ssl = Ssl::new(ctx).map_err(|e| format!("SSL_new: {e}"))?;
    let mut tls = SslStream::new(ssl, io).map_err(|e| format!("SslStream: {e}"))?;

    // Handshake: the loop drives accept(); WANT_READ is the normal "waiting for
    // the client's next flight" state (the first call must not abort on it).
    loop {
        match tls.accept() {
            Ok(()) => break,
            Err(ref e) if e.code() == openssl::ssl::ErrorCode::WANT_READ => {}
            Err(e) => return Err(format!("TLS handshake failed: {e}")),
        }
        tls.flush().map_err(|e| format!("flush: {e}"))?;
        flush_outbound(socket, peer, &mut rudp, tls.get_mut());
        pump_socket(
            socket,
            peer,
            &mut rudp,
            tls.get_mut(),
            &mut next_retransmit,
            Duration::from_millis(100),
        )?;
        if expected.tunnel.state() == TunnelState::Closed || handshake_started.elapsed() > Duration::from_secs(20) {
            return Err("TLS handshake timeout (RDPEMT_SETUP_TIMEOUT)".into());
        }
    }
    info!("UDP tunnel: TLS established ({})", tls.ssl().version_str());

    // -- Phase 4: tunnel PDUs. Validate the client's TunnelCreateRequest, answer
    // S_OK, then carry DVC traffic both ways (EGFX routing is the point of P4).
    let mut pdu_buf: Vec<u8> = Vec::new();
    let mut create_done = false;
    let mut last_rx = Instant::now();
    let mut last_send_progress = Instant::now();
    let mut logged_data = false;
    let mut sent_dvc = false;
    let drop_marker = std::env::var_os("CLAWRDP_UDP_TEST_DROP_FILE").map(std::path::PathBuf::from);
    loop {
        if expected.tunnel.state() == TunnelState::Closed {
            return Err("UDP tunnel canceled".into());
        }
        if logged_data && drop_marker.as_ref().is_some_and(|path| path.is_file()) {
            return Err("test requested UDP tunnel disconnect".into());
        }
        if create_done && tls.get_ref().outbound.is_empty() {
            for packet in expected.tunnel.take_outbound() {
                // A tunnel DATA PDU carries a single unwrapped DVC PDU.
                let mut pdu = Vec::with_capacity(RDPTUNNEL_HEADER_LENGTH + packet.len());
                pdu.push(RDPTUNNEL_ACTION_DATA);
                pdu.extend_from_slice(&u16::try_from(packet.len()).map_err(|_| "DVC PDU too large")?.to_le_bytes());
                pdu.push(RDPTUNNEL_HEADER_LENGTH as u8);
                pdu.extend_from_slice(&packet);
                tls.write_all(&pdu).map_err(|e| format!("TLS write DVC: {e}"))?;
                sent_dvc = true;
            }
            tls.flush().map_err(|e| format!("flush: {e}"))?;
        }
        let sent = flush_outbound(socket, peer, &mut rudp, tls.get_mut());
        if sent > 0 && sent_dvc && !logged_data {
            info!(%peer, request_id = expected.request_id, "UDP tunnel sent DVC data to peer");
            logged_data = true;
        }

        let mut buf = [0u8; 4096];
        match tls.ssl_read(&mut buf) {
            Ok(0) => return Err("TLS closed by peer".into()),
            Ok(n) => {
                pdu_buf.extend_from_slice(&buf[..n]);
                process_tunnel_pdus(
                    &mut pdu_buf,
                    expected,
                    &mut create_done,
                    |resp| {
                        tls.ssl_write(resp)
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    },
                )?;
                tls.flush().map_err(|e| format!("flush: {e}"))?;
                flush_outbound(socket, peer, &mut rudp, tls.get_mut());
            }
            Err(ref e) if e.code() == openssl::ssl::ErrorCode::WANT_READ => {}
            Err(e) => return Err(format!("TLS read failed: {e}")),
        }

        let pending_before = rudp.unacked_count();
        // Deliver any datagrams that arrived while we processed TLS.
        if pump_socket(
            socket,
            peer,
            &mut rudp,
            tls.get_mut(),
            &mut next_retransmit,
            Duration::from_millis(20),
        )? {
            last_rx = Instant::now();
        }

        if rudp.unacked_count() == 0 || rudp.unacked_count() < pending_before {
            last_send_progress = Instant::now();
        } else if last_send_progress.elapsed() > Duration::from_secs(3) {
            return Err("UDP tunnel delivery timeout (no ACK progress)".into());
        }
        if last_rx.elapsed() > Duration::from_secs(30) {
            return Err("idle timeout".into());
        }
    }
}

// ---------------------------------------------------------------------------
// RDPTUNNEL framing ([MS-RDPEMT] 2.2.1.1): byte0 = action(4)|flags(4),
// u16 LE PayloadLength, u8 HeaderLength (4 + subheaders).
// ---------------------------------------------------------------------------

const RDPTUNNEL_ACTION_CREATEREQUEST: u8 = 0x0;
#[allow(dead_code)]
const RDPTUNNEL_ACTION_CREATERESPONSE: u8 = 0x1;
#[allow(dead_code)]
const RDPTUNNEL_ACTION_DATA: u8 = 0x2;
const RDPTUNNEL_HEADER_LENGTH: usize = 4;

fn process_tunnel_pdus(
    buf: &mut Vec<u8>,
    expected: &ExpectedTunnel,
    create_done: &mut bool,
    mut send: impl FnMut(&[u8]) -> Result<(), String>,
) -> Result<(), String> {
    // Consume as many complete PDUs as the buffer holds.
    loop {
        if buf.len() < RDPTUNNEL_HEADER_LENGTH {
            break;
        }
        let action = buf[0] & 0x0F;
        let payload_len = u16::from_le_bytes([buf[1], buf[2]]) as usize;
        let header_len = buf[3] as usize;
        if header_len < RDPTUNNEL_HEADER_LENGTH {
            return Err("invalid RDP_TUNNEL_HEADER".into());
        }
        let total = header_len + payload_len;
        if buf.len() < total {
            break; // wait for the rest of the PDU
        }
        let payload = buf[header_len..total].to_vec();
        buf.drain(..total);

        match action {
            RDPTUNNEL_ACTION_CREATEREQUEST => {
                // requestId u32 + reserved u32 + securityCookie 16B
                if *create_done || payload.len() != 8 + 16 {
                    return Err("TunnelCreateRequest too short".into());
                }
                let request_id =
                    u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                let cookie = &payload[8..24];
                let valid =
                    request_id == expected.request_id && cookie == &expected.cookie[..];
                info!(
                    request_id,
                    valid, "UDP tunnel: RDP_TUNNEL_CREATEREQUEST validated"
                );
                let hr: u32 = if valid { 0 } else { 0x8000_4004 }; // S_OK : E_ABORT
                let mut resp = Vec::with_capacity(RDPTUNNEL_HEADER_LENGTH + 4);
                resp.push(RDPTUNNEL_ACTION_CREATERESPONSE);
                resp.extend_from_slice(&4u16.to_le_bytes());
                resp.push(RDPTUNNEL_HEADER_LENGTH as u8);
                resp.extend_from_slice(&hr.to_le_bytes());
                send(&resp)?;
                if !valid {
                    return Err("TunnelCreateRequest requestId/cookie mismatch".into());
                }
                *create_done = true;
                expected.tunnel.mark_ready()?;
                info!(request_id, "UDP tunnel established; waiting for Soft-Sync");
            }
            RDPTUNNEL_ACTION_DATA => {
                // DVC PDU from the client (EGFX acks etc.) → injected into the
                // session's DRDYNVC processor by server.rs.
                if !payload.is_empty() {
                    expected.tunnel.push_inbound(payload)?;
                }
            }
            other => {
                debug!(action = other, "UDP tunnel: ignoring tunnel PDU action");
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TunnelIo: Read/Write bridge between the TLS stream and the RDPUDP2 channel.
// ---------------------------------------------------------------------------

struct TunnelIo {
    /// Bytes from the client (delivered RDPUDP2 chunks) that TLS will read.
    inbox: Vec<u8>,
    /// TLS record bytes to send, segmented into RDPUDP2 DATA on flush.
    pending_out: Vec<u8>,
    /// Datagrams ready to hit the UDP socket.
    outbound: VecDeque<Vec<u8>>,
    mtu: u16,
}

impl TunnelIo {
    fn new(mtu: u16) -> Self {
        Self {
            inbox: Vec::new(),
            pending_out: Vec::new(),
            outbound: VecDeque::new(),
            mtu,
        }
    }

    fn push_inbound(&mut self, chunk: &[u8]) {
        self.inbox.extend_from_slice(chunk);
    }
}

impl Read for TunnelIo {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.inbox.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WouldBlock,
                "no tunnel data yet",
            ));
        }
        let n = buf.len().min(self.inbox.len());
        buf[..n].copy_from_slice(&self.inbox[..n]);
        self.inbox.drain(..n);
        Ok(n)
    }
}

impl Write for TunnelIo {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        // Always accept: TLS record bytes are buffered and segmented on flush.
        self.pending_out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        // Segment into RDPUDP2 DATA datagrams (2-byte channel seq prefix inside).
        let chunk = (self.mtu as usize).saturating_sub(16).max(64);
        while !self.pending_out.is_empty() {
            let n = chunk.min(self.pending_out.len());
            let piece: Vec<u8> = self.pending_out.drain(..n).collect();
            self.outbound.push_back(piece);
        }
        Ok(())
    }
}

/// Sends everything queued by TunnelIo through the RDPUDP2 reliable channel.
fn flush_outbound(
    socket: &UdpSocket,
    peer: SocketAddr,
    rudp: &mut RdpUdp2Server,
    io: &mut TunnelIo,
) -> usize {
    let mut sent = 0;
    while rudp.unacked_count() < usize::from(rudp.peer_window) {
        let Some(piece) = io.outbound.pop_front() else { break };
        let dgram = rudp.send_data(&piece);
        if socket.send_to(&dgram, peer).is_ok() {
            sent += 1;
        }
    }
    sent
}

/// Polls the peer for up to `wait` and drives the tunnel's persistent retransmission timer.
/// Returns true when a peer datagram arrived and false when the poll elapsed.
fn pump_socket(
    socket: &UdpSocket,
    peer: SocketAddr,
    rudp: &mut RdpUdp2Server,
    io: &mut TunnelIo,
    next_retransmit: &mut Instant,
    wait: Duration,
) -> Result<bool, String> {
    let deadline = Instant::now() + wait;
    loop {
        let now = Instant::now();
        if now >= *next_retransmit {
            for dgram in rudp.retransmit_all() {
                socket.send_to(&dgram, peer).ok();
            }
            *next_retransmit = now + RETRANSMIT_INTERVAL;
        }
        let mut buf = [0u8; 2048];
        match socket.recv_from(&mut buf) {
            Ok((n, from)) if from == peer => {
                let outcome = rudp.feed(&mut buf[..n]);
                for dgram in &outcome.transmit {
                    socket.send_to(dgram, peer).ok();
                }
                for chunk in &outcome.delivered {
                    io.push_inbound(chunk);
                }
                return Ok(true);
            }
            Ok(_) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(format!("recv: {e}")),
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdpudp2::{data_datagram, seq16, short_ack};
    use std::net::{SocketAddr, UdpSocket};

    #[test]
    fn idle_udp_polls_do_not_reset_the_retransmit_deadline() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let peer = client.local_addr().unwrap();
        let mut rudp = RdpUdp2Server::accepted(consts::MTU, consts::RECEIVE_WINDOW);
        let mut io = TunnelIo::new(consts::MTU);
        let lost_packet = rudp.send_data(b"simulated dropped datagram");
        let mut retry_at = Instant::now() + Duration::from_secs(5);
        let original_deadline = retry_at;

        for _ in 0..2 {
            let received = pump_socket(&socket, peer, &mut rudp, &mut io, &mut retry_at, Duration::ZERO).unwrap();
            assert!(!received);
            assert_eq!(retry_at, original_deadline);
        }

        retry_at = Instant::now();
        let received = pump_socket(&socket, peer, &mut rudp, &mut io, &mut retry_at, Duration::ZERO).unwrap();
        assert!(!received);
        let mut buf = [0u8; 2048];
        let (n, from) = client.recv_from(&mut buf).unwrap();
        assert_eq!(from, socket.local_addr().unwrap());
        assert_eq!(&buf[..n], lost_packet);

        client.send_to(&lost_packet, from).unwrap();
        let received = pump_socket(
            &socket, peer, &mut rudp, &mut io, &mut retry_at, Duration::from_secs(1),
        ).unwrap();
        assert!(received);
        assert_eq!(io.inbox, b"simulated dropped datagram");
    }

    /// Self-signed test identity (DER), same openssl lib as the tunnel.
    fn test_identity() -> (Vec<u8>, Vec<u8>) {
        use openssl::bn::BigNum;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::{X509Builder, X509NameBuilder};

        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut b = X509Builder::new().unwrap();
        b.set_version(2).unwrap();
        let sn = BigNum::from_u32(1).unwrap();
        b.set_serial_number(&sn.to_asn1_integer().unwrap()).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "clawrdp-udp-test").unwrap();
        let name = name.build();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_not_before(&openssl::asn1::Asn1Time::days_from_now(0).unwrap()).unwrap();
        b.set_not_after(&openssl::asn1::Asn1Time::days_from_now(1).unwrap()).unwrap();
        b.set_pubkey(&pkey).unwrap();
        b.sign(&pkey, MessageDigest::sha256()).unwrap();
        let cert = b.build();
        (cert.to_der().unwrap(), pkey.private_key_to_der().unwrap())
    }

    /// mstsc-style SYN: SYN|CORRELATION_ID|SYNEX flags, correlationId = cookieHash,
    /// SYNEX{VERSION_INFO_VALID, v3}, MTU-padded. Layout per
    /// `rdpudp_get_syn_cookie_hash` (freerdp_rdpudp.c:3411).
    fn client_syn(cookie: &[u8; 16]) -> Vec<u8> {
        let cookie_hash = openssl::hash::hash(openssl::hash::MessageDigest::sha256(), cookie)
            .unwrap()
            .to_vec();
        let mut syn = vec![0u8; consts::MTU as usize];
        syn[0..4].copy_from_slice(&(-1i32).to_be_bytes());
        syn[4..6].copy_from_slice(&consts::RECEIVE_WINDOW.to_be_bytes());
        let flags = crate::rdpudp2::syn_flags::SYN
            | crate::rdpudp2::syn_flags::CORRELATION_ID
            | crate::rdpudp2::syn_flags::SYNEX;
        syn[6..8].copy_from_slice(&flags.to_be_bytes());
        syn[8..12].copy_from_slice(&900u32.to_be_bytes()); // client ISN
        syn[12..14].copy_from_slice(&consts::MTU.to_be_bytes());
        syn[14..16].copy_from_slice(&consts::MTU.to_be_bytes());
        syn[16..48].copy_from_slice(&cookie_hash); // correlation id = cookieHash
        let syn_ex_flags = consts::VERSION_INFO_VALID;
        syn[48..50].copy_from_slice(&syn_ex_flags.to_be_bytes());
        syn[50..52].copy_from_slice(&consts::PROTOCOL_VERSION_3.to_be_bytes());
        // [52..84] would be the cookieHash without CORRELATION_ID; with it set the
        // server reads it from the correlation id (see parse_syn).
        syn
    }

    /// Minimal reliable-channel client for the test: segments bytes into DATA
    /// datagrams, ACKs the server's DATA, reassembles inbound payloads in order.
    struct MiniClient {
        socket: UdpSocket,
        peer: SocketAddr,
        out_seq: u16,
        in_next: u16,
        inbox: Vec<u8>,
    }

    impl MiniClient {
        fn send_data(&mut self, payload: &[u8]) {
            let seq = self.out_seq;
            self.out_seq = seq16::add(self.out_seq, 1);
            let d = data_datagram(seq, seq, 1, payload);
            self.socket.send_to(&d, self.peer).unwrap();
        }

        /// Receives datagrams for up to `wait`, ACKing server DATA and appending
        /// in-order payloads to `inbox`. Returns false on timeout.
        fn pump(&mut self, wait: Duration) -> bool {
            let deadline = Instant::now() + wait;
            self.socket.set_read_timeout(Some(Duration::from_millis(20))).unwrap();
            loop {
                let mut buf = [0u8; 2048];
                match self.socket.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        self.peer = from;
                        let (ptype, flags, payload) =
                            crate::rdpudp2::parse(&mut buf[..n]).expect("parse datagram");
                        if ptype != crate::rdpudp2::packet_type::STANDARD {
                            continue;
                        }
                        if flags & crate::rdpudp2::flags::DATA != 0 && payload.len() >= 9 {
                            assert_eq!(flags & (crate::rdpudp2::flags::AOA | crate::rdpudp2::flags::DELAYACKINFO),
                                crate::rdpudp2::flags::AOA | crate::rdpudp2::flags::DELAYACKINFO);
                            let seq = u16::from_le_bytes([payload[5], payload[6]]);
                            if seq == self.in_next {
                                self.in_next = seq16::add(self.in_next, 1);
                                self.inbox.extend_from_slice(&payload[9..]);
                            }
                            let d = short_ack(self.in_next.wrapping_sub(1));
                            self.socket.send_to(&d, self.peer).unwrap();
                            return true;
                        }
                    }
                    Err(_) if Instant::now() < deadline => continue,
                    Err(_) => return false,
                }
            }
        }
    }

    impl Read for MiniClient {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.inbox.is_empty() {
                if !self.pump(Duration::from_millis(100)) {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "no data",
                    ));
                }
                if self.inbox.is_empty() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "no data",
                    ));
                }
            }
            let n = buf.len().min(self.inbox.len());
            buf[..n].copy_from_slice(&self.inbox[..n]);
            self.inbox.drain(..n);
            Ok(n)
        }
    }

    impl Write for MiniClient {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            for piece in buf.chunks((consts::MTU as usize).saturating_sub(16).max(64)) {
                self.send_data(piece);
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Full mstsc-simulation: SYN(cookieHash) → SYNACK → TLS → TunnelCreate → S_OK.
    #[test]
    fn udp_tunnel_end_to_end() {
        let (cert_der, key_der) = test_identity();
        let ctx = build_tls_context(&cert_der, &key_der).expect("tls ctx");

        let request_id: u32 = 77_1234;
        let cookie: [u8; 16] = *b"clawrdp-testckey";
        let tunnel = expect_tunnel(request_id, cookie);

        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let server_addr = server.local_addr().unwrap();

        let srv_thread = std::thread::spawn(move || {
            let _ = run_tunnel(&server, &ctx);
        });

        std::thread::sleep(Duration::from_millis(50));

        // Phase 1: SYN → SYNACK.
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        let syn = client_syn(&cookie);
        client.send_to(&syn, server_addr).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 2048];
        let (n, from) = client.recv_from(&mut buf).expect("recv SYNACK");
        assert_eq!(n, consts::SYNACK_SIZE, "SYNACK is MTU-padded");
        let ack_flags = u16::from_be_bytes([buf[6], buf[7]]);
        assert_eq!(
            ack_flags,
            crate::rdpudp2::consts::FLAG_SYN
                | crate::rdpudp2::consts::FLAG_ACK
                | crate::rdpudp2::consts::FLAG_SYNEX,
            "SYNACK flags per the reference"
        );

        let mut client_io = MiniClient {
            socket: client,
            peer: from,
            out_seq: 1,
            in_next: consts::INITIAL_SEQUENCE,
            inbox: Vec::new(),
        };

        // Phase 2: TLS client handshake over the reliable channel.
        let tls_ctx = {
            let mut b = openssl::ssl::SslContext::builder(openssl::ssl::SslMethod::tls())
                .unwrap();
            b.set_verify(openssl::ssl::SslVerifyMode::NONE);
            b.set_min_proto_version(Some(SslVersion::TLS1_2)).unwrap();
            b.build()
        };
        let ssl = openssl::ssl::Ssl::new(&tls_ctx).unwrap();
        let mut tls = SslStream::new(ssl, &mut client_io).unwrap();
        // Drive the handshake: WANT_READ/WANT_WRITE are the normal async semantics.
        let started = Instant::now();
        loop {
            match tls.connect() {
                Ok(()) => break,
                Err(ref e)
                    if e.code() == openssl::ssl::ErrorCode::WANT_READ
                        || e.code() == openssl::ssl::ErrorCode::WANT_WRITE => {}
                Err(e) => panic!("TLS handshake failed: {e}"),
            }
            assert!(started.elapsed() < Duration::from_secs(10), "TLS handshake timeout");
        }
        println!("TLS: {}", tls.ssl().version_str());

        // Phase 3: RDP_TUNNEL_CREATEREQUEST → CREATERESPONSE(S_OK).
        let mut pdu = Vec::new();
        pdu.push(RDPTUNNEL_ACTION_CREATEREQUEST);
        pdu.extend_from_slice(&24u16.to_le_bytes());
        pdu.push(RDPTUNNEL_HEADER_LENGTH as u8);
        pdu.extend_from_slice(&request_id.to_le_bytes());
        pdu.extend_from_slice(&0u32.to_le_bytes());
        pdu.extend_from_slice(&cookie);
        tls.write_all(&pdu).unwrap();
        tls.flush().unwrap();

        let mut resp = [0u8; 64];
        let rn = tls.ssl_read(&mut resp).expect("recv CREATERESPONSE");
        assert_eq!(resp[0] & 0x0F, RDPTUNNEL_ACTION_CREATERESPONSE, "response action");
        let plen = u16::from_le_bytes([resp[1], resp[2]]) as usize;
        assert_eq!(plen, 4);
        let hstart = resp[3] as usize;
        let hr = u32::from_le_bytes([resp[hstart], resp[hstart + 1], resp[hstart + 2], resp[hstart + 3]]);
        assert_eq!(hr, 0, "hrResponse S_OK");

        // Phase 4: DVC routing.
        // Server→client: queue an "EGFX frame" and expect it inside a
        // RDP_TUNNEL_DATA PDU (TLS-decrypted).
        assert_eq!(tunnel.state(), TunnelState::Ready);
        let frame = b"egfx-frame-payload".to_vec();
        assert!(tunnel.send(vec![frame.clone()]));
        let deadline = Instant::now() + Duration::from_secs(5);
        let dvc_payload = loop {
            let mut rbuf = [0u8; 4096];
            match tls.ssl_read(&mut rbuf) {
                Ok(n) if n > 0 => {
                    let mut got = None;
                    let mut stream = rbuf[..n].to_vec();
                    while stream.len() >= RDPTUNNEL_HEADER_LENGTH {
                        let action = stream[0] & 0x0F;
                        let plen = u16::from_le_bytes([stream[1], stream[2]]) as usize;
                        let hlen = stream[3] as usize;
                        if stream.len() < hlen + plen {
                            break;
                        }
                        if action == RDPTUNNEL_ACTION_DATA {
                            got = Some(stream[hlen..hlen + plen].to_vec());
                        }
                        stream.drain(..hlen + plen);
                    }
                    if let Some(p) = got {
                        break p;
                    }
                }
                Ok(_) => {}
                Err(ref e)
                    if e.code() == openssl::ssl::ErrorCode::WANT_READ
                        || e.code() == openssl::ssl::ErrorCode::WANT_WRITE => {}
                Err(e) => panic!("client TLS read failed: {e}"),
            }
            assert!(Instant::now() < deadline, "server→client DVC frame never arrived");
        };
        assert_eq!(dvc_payload, frame, "EGFX frame intact over the tunnel");

        // Client→server: tunnel PDU DATA → lands in the inbound DVC queue.
        let mut out = Vec::new();
        out.push(RDPTUNNEL_ACTION_DATA);
        out.extend_from_slice(&15u16.to_le_bytes());
        out.push(RDPTUNNEL_HEADER_LENGTH as u8);
        out.extend_from_slice(b"dvc-from-client");
        tls.write_all(&out).unwrap();
        tls.flush().unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        let inbound = loop {
            let v = tunnel.take_inbound();
            if !v.is_empty() {
                break v;
            }
            assert!(Instant::now() < deadline, "client→server DVC never arrived");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(inbound[0], b"dvc-from-client", "client DVC payload intact");

        println!("MS-RDPEMT tunnel E2E PASS");
        drop(tls);
        drop(client_io);
        tunnel.close();
        srv_thread.join().unwrap();
    }
}
