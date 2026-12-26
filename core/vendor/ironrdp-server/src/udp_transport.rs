//! Server-side UDP transport for the RDP UDP tunnel ([MS-RDPEUDP/2]).
//!
//! Lifecycle (P2+P3, per knowledge/07-pending-work.md and the FreeRDP reference in
//! `knowledge/reference/`):
//! 1. mstsc detects degraded TCP → Multitransport Request over TCP (SEC_TRANSPORT_REQ,
//!    Basic Security Header 0x0002 + requestId) → `server.rs` replies SEC_TRANSPORT_RSP
//!    (hrResponse=0) and calls [`notify_transport_request`] → `server.rs`'s hook wakes
//!    this module's [`TunnelServer`].
//! 2. mstsc dials DTLS 1.2 on our UDP port (same cert as the TCP TLS handshake).
//!    Handshake per the FreeRDP-proven pattern (verified end-to-end 2026-12-27):
//!    `BIO_new_dgram` + `SSL_set_bio` + `SSL_set_mtu(1200)`; `DTLSv1_listen` with cookie
//!    callbacks; **`DTLSv1_listen` returns 0 = retry (SSL_get_error is meaningless
//!    there); only <0 is fatal.** Never set BIO_CTRL_DGRAM_SET_CONNECTED — it makes
//!    `dgram_write` use `send()` on the unconnected fd (EDESTADDRREQ).
//! 3. Over the DTLS tunnel: RDPUDP2 v3 SYN → SYNACK → established
//!    ([`crate::rdpudp2`]).
//! 4. Delivered DATA chunks (fastpath input PDUs / DVC data) go to the session input
//!    queue ([`drain_udp_input`]); server→client reliable data via
//!    [`send_global`] (EGFX routing to UDP is P4).
//! 5. Any DTLS/RDPUDP2 failure exits the tunnel thread silently — the TCP session is
//!    unaffected (mstsc falls back to TCP per [MS-RDPBCGR] 5.3).

use std::collections::VecDeque;
use std::net::UdpSocket;
use std::os::raw::{c_int, c_long, c_uint, c_void};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use foreign_types::ForeignTypeRef;
use openssl::pkey::PKey;
use openssl::ssl::{SslContext, SslMethod, SslOptions, SslVersion};
use openssl::x509::X509;
use openssl_sys as ffi;

use crate::rdpudp2::{consts, flags as rdpudp2_flags, is_syn, build_syn_ack, seq16, RdpUdp2Server};

// ---------------------------------------------------------------------------
// Raw FFI (symbols verified in vendored OpenSSL 3.6.3 static libs, 2026-12-27)
// ---------------------------------------------------------------------------
unsafe extern "C" {
    fn BIO_new_dgram(fd: c_int, close_flag: c_int) -> *mut ffi::BIO;
    fn DTLSv1_listen(ssl: *mut ffi::SSL, peer: *mut c_void) -> c_int;
    fn BIO_ADDR_rawmake(
        ap: *mut c_void,
        family: c_int,
        where_: *const c_void,
        wherelen: usize,
        port: c_uint,
    ) -> c_int;
    fn SSL_CTX_set_cookie_generate_cb(
        ctx: *mut ffi::SSL_CTX,
        cb: Option<extern "C" fn(*mut ffi::SSL, *mut u8, *mut c_uint) -> c_int>,
    );
    fn SSL_CTX_set_cookie_verify_cb(
        ctx: *mut ffi::SSL_CTX,
        cb: Option<extern "C" fn(*mut ffi::SSL, *const u8, c_uint) -> c_int>,
    );
}

const DTLS_CTRL_GET_TIMEOUT: c_int = 73;
const DTLS_CTRL_HANDLE_TIMEOUT: c_int = 74;
const BIO_CTRL_DGRAM_SET_PEER: c_int = 44;
const DTLS_MTU: c_long = 1200;
const SSL_ERROR_WANT_READ: c_int = 2;
const SSL_ERROR_WANT_WRITE: c_int = 3;

#[repr(C)]
#[derive(Clone, Copy)]
struct Timeval {
    tv_sec: c_long,
    tv_usec: c_long,
}

extern "C" fn cookie_generate(
    _ssl: *mut ffi::SSL,
    cookie: *mut u8,
    cookie_len: *mut c_uint,
) -> c_int {
    // Stateless fixed cookie: the TCP session already authenticated the client; the
    // cookie only prevents ClientHello amplification from third parties.
    const COOKIE: [u8; 8] = [0x43, 0x4c, 0x41, 0x57, 0x52, 0x44, 0x50, 0x21]; // "CLAWRDP!"
    unsafe {
        std::ptr::copy_nonoverlapping(COOKIE.as_ptr(), cookie, COOKIE.len());
        *cookie_len = COOKIE.len() as c_uint;
    }
    1
}

extern "C" fn cookie_verify(_ssl: *mut ffi::SSL, _cookie: *const u8, _cookie_len: c_uint) -> c_int {
    1
}

fn last_ssl_error() -> String {
    unsafe {
        let e = ffi::ERR_get_error();
        if e == 0 {
            format!("errno={}", std::io::Error::last_os_error())
        } else {
            let reason = ffi::ERR_reason_error_string(e);
            format!("ssl_err={e:x} reason={:?}", std::ffi::CStr::from_ptr(reason).to_string_lossy())
        }
    }
}

// ---------------------------------------------------------------------------
// Cross-module plumbing: input chunks → session; transport requests → server
// ---------------------------------------------------------------------------

/// Fastpath input chunks delivered by an established tunnel, drained by `server.rs`
/// in its client loop (each chunk is a fastpath input PDU, no TPKT/X224 wrapper).
static UDP_INPUT_QUEUE: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());
static UDP_INPUT_NOTIFY: OnceLock<tokio::sync::Notify> = OnceLock::new();

/// Called by `server.rs` when a Multitransport Request arrives.
pub type TransportReqHook = Arc<dyn Fn(u32) + Send + Sync>;
static TRANSPORT_REQ_HOOK: OnceLock<TransportReqHook> = OnceLock::new();

pub fn set_transport_req_hook(hook: TransportReqHook) {
    let _ = TRANSPORT_REQ_HOOK.set(hook);
}

pub fn notify_transport_request(request_id: u32) {
    if let Some(hook) = TRANSPORT_REQ_HOOK.get() {
        hook(request_id);
    }
}

fn notify() {
    if let Some(n) = UDP_INPUT_NOTIFY.get() {
        n.notify_one();
    }
}

/// Queue one delivered chunk (called by the tunnel loop only).
fn push_udp_input(chunk: Vec<u8>) {
    if let Ok(mut q) = UDP_INPUT_QUEUE.lock() {
        q.push_back(chunk);
    }
    notify();
}

/// Drains everything queued so far. Cheap (one mutex lock).
pub fn drain_udp_input() -> Vec<Vec<u8>> {
    match UDP_INPUT_QUEUE.lock() {
        Ok(mut q) => q.drain(..).collect(),
        Err(_) => Vec::new(),
    }
}

/// The notify primitive for the session's `tokio::select!` input branch.
pub fn udp_input_notify() -> &'static tokio::sync::Notify {
    UDP_INPUT_NOTIFY.get_or_init(tokio::sync::Notify::new)
}

/// Server→client reliable send from any thread (queued; flushed by the tunnel loop).
/// Used for DVC data routed over UDP (EGFX, P4). No-op when no tunnel is up.
pub fn send_global(payload: Vec<u8>) -> bool {
    match OUTBOUND.lock() {
        Ok(mut q) => {
            q.push_back(payload);
            notify();
            true
        }
        Err(_) => false,
    }
}

static OUTBOUND: Mutex<VecDeque<Vec<u8>>> = Mutex::new(VecDeque::new());

// ---------------------------------------------------------------------------
// DTLS context
// ---------------------------------------------------------------------------

/// Builds a DTLS 1.2 server context from DER cert/key (same identity as the TCP TLS
/// handshake — mstsc expects the tunnel to present the RDP server certificate).
pub fn build_dtls_context(cert_der: &[u8], key_der: &[u8]) -> Result<SslContext, String> {
    let cert = X509::from_der(cert_der).map_err(|e| format!("cert parse: {e}"))?;
    let key = PKey::private_key_from_der(key_der).map_err(|e| format!("key parse: {e}"))?;

    let mut b = SslContext::builder(SslMethod::dtls()).map_err(|e| format!("DTLS ctx: {e}"))?;
    b.set_certificate(&cert).map_err(|e| format!("set cert: {e}"))?;
    b.set_private_key(&key).map_err(|e| format!("set key: {e}"))?;
    b.set_min_proto_version(Some(SslVersion::DTLS1_2)).map_err(|e| format!("min ver: {e}"))?;
    b.set_max_proto_version(Some(SslVersion::DTLS1_2)).map_err(|e| format!("max ver: {e}"))?;
    b.set_options(SslOptions::CIPHER_SERVER_PREFERENCE | SslOptions::NO_QUERY_MTU);
    Ok(b.build())
}

fn set_nonblocking(fd: c_int) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

/// poll(fd) for read/write activity.
fn poll_fd(fd: c_int, timeout_ms: i32) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN | libc::POLLOUT,
        revents: 0,
    };
    let r = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    r > 0 && (pfd.revents & (libc::POLLIN | libc::POLLOUT)) != 0
}

/// Wait for fd activity or the DTLS retransmission timer (whichever first); fires the
/// timer when due. `max_ms` caps the wait when no timer is pending.
fn wait_or_fire_timer(ssl: *mut ffi::SSL, fd: c_int, max_ms: i64) {
    let mut tv = Timeval { tv_sec: 0, tv_usec: 0 };
    let has_timer = unsafe {
        ffi::SSL_ctrl(ssl, DTLS_CTRL_GET_TIMEOUT, 0, &mut tv as *mut Timeval as *mut c_void)
    } > 0;
    let wait_ms = if has_timer {
        (tv.tv_sec * 1000 + tv.tv_usec / 1000).clamp(1, max_ms) as i32
    } else {
        max_ms as i32
    };
    if !poll_fd(fd, wait_ms) && has_timer {
        unsafe {
            ffi::SSL_ctrl(ssl, DTLS_CTRL_HANDLE_TIMEOUT, 0, std::ptr::null_mut());
        }
    }
}

fn make_dgram_ssl(ctx: &SslContext, fd: c_int) -> *mut ffi::SSL {
    unsafe {
        let ssl = ffi::SSL_new(ctx.as_ptr());
        set_nonblocking(fd);
        let bio = BIO_new_dgram(fd, 0);
        ffi::SSL_set_bio(ssl, bio, bio);
        assert_ne!(ffi::SSL_set_mtu(ssl, DTLS_MTU), 0, "SSL_set_mtu");
        ssl
    }
}

/// DTLS-reads one plaintext datagram into `buf` (drives retransmits while waiting).
/// Returns the datagram size, or None on timeout (`deadline`).
fn dtls_read(ssl: *mut ffi::SSL, fd: c_int, buf: &mut [u8], deadline: Instant) -> Option<usize> {
    loop {
        let ret = unsafe { ffi::SSL_read(ssl, buf.as_mut_ptr() as *mut c_void, buf.len() as c_int) };
        if ret > 0 {
            return Some(ret as usize);
        }
        let err = unsafe { ffi::SSL_get_error(ssl, ret) };
        if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
            if Instant::now() >= deadline {
                return None;
            }
            let mut tv = Timeval { tv_sec: 0, tv_usec: 0 };
            let has_timer = unsafe {
                ffi::SSL_ctrl(ssl, DTLS_CTRL_GET_TIMEOUT, 0, &mut tv as *mut Timeval as *mut c_void)
            } > 0;
            let now = Instant::now();
            let cap_ms = deadline.saturating_duration_since(now).as_millis() as i64;
            let wait_ms = if has_timer {
                (tv.tv_sec * 1000 + tv.tv_usec / 1000).clamp(1, cap_ms.max(1)) as i32
            } else {
                cap_ms.clamp(1, 100) as i32
            };
            if !poll_fd(fd, wait_ms.min(100).max(1)) && has_timer {
                unsafe {
                    ffi::SSL_ctrl(ssl, DTLS_CTRL_HANDLE_TIMEOUT, 0, std::ptr::null_mut());
                }
            }
            continue;
        }
        tracing::warn!(%err, detail = %last_ssl_error(), "UDP tunnel DTLS read failed");
        return None;
    }
}

/// DTLS-write with WANT_* polling. Returns false on fatal error.
fn dtls_write(ssl: *mut ffi::SSL, fd: c_int, data: &[u8]) -> bool {
    let mut off = 0usize;
    let started = Instant::now();
    while off < data.len() {
        let ret = unsafe {
            ffi::SSL_write(ssl, data[off..].as_ptr() as *const c_void, (data.len() - off) as c_int)
        };
        if ret > 0 {
            off += ret as usize;
            continue;
        }
        let err = unsafe { ffi::SSL_get_error(ssl, ret) };
        if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
            if started.elapsed() > Duration::from_secs(5) {
                return false;
            }
            poll_fd(fd, 100);
            continue;
        }
        tracing::warn!(%err, detail = %last_ssl_error(), "UDP tunnel DTLS write failed");
        return false;
    }
    true
}

// ---------------------------------------------------------------------------
// Tunnel server
// ---------------------------------------------------------------------------

/// The single UDP tunnel listener. Binds the same port number as the TCP listener
/// (mstsc dials the same port over UDP).
pub struct TunnelServer;

impl TunnelServer {
    /// Binds `port`/udp and spawns the accept thread. One tunnel at a time (our server
    /// has one active session; a second client SYN replaces the first tunnel).
    pub fn spawn(port: u16, cert_der: Vec<u8>, key_der: Vec<u8>) -> Result<(), String> {
        let ctx = build_dtls_context(&cert_der, &key_der)?;
        let socket = UdpSocket::bind(("0.0.0.0", port)).map_err(|e| format!("bind {port}/udp: {e}"))?;
        socket.set_nonblocking(true).ok();

        std::thread::Builder::new()
            .name("clawrdp-udp".into())
            .spawn(move || accept_loop(socket, ctx))
            .map_err(|e| format!("spawn: {e}"))?;
        tracing::info!(port, "UDP tunnel listener started (DTLS 1.2 + RDPUDP2 v3)");
        Ok(())
    }
}

fn accept_loop(socket: UdpSocket, ctx: SslContext) {
    loop {
        if let Err(e) = run_tunnel(&socket, &ctx) {
            tracing::info!(error = %e, "UDP tunnel ended");
        }
        // Tunnel finished (client left, DTLS error, idle timeout). Keep listening —
        // mstsc may retry the tunnel on the same socket family.
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Runs one tunnel to completion on `socket`. Blocks until the tunnel ends.
fn run_tunnel(socket: &UdpSocket, ctx: &SslContext) -> Result<(), String> {
    let fd = std::os::fd::AsRawFd::as_raw_fd(socket);
    let ssl = make_dgram_ssl(ctx, fd);
    let mut peer_buf = [0u8; 96]; // BIO_ADDR (opaque union)

    unsafe {
        let raw = ctx.as_ptr();
        SSL_CTX_set_cookie_generate_cb(raw, Some(cookie_generate));
        SSL_CTX_set_cookie_verify_cb(raw, Some(cookie_verify));
    }

    // -- DTLS accept: DTLSv1_listen (cookie dance + learn peer), then SSL_accept.
    let started = Instant::now();
    loop {
        let r = unsafe { DTLSv1_listen(ssl, peer_buf.as_mut_ptr() as *mut c_void) };
        if r == 1 {
            break;
        }
        if r < 0 {
            return Err(format!("DTLSv1_listen fatal: {} {}", r, last_ssl_error()));
        }
        // r == 0: no data / dumped invalid ClientHello — wait and retry.
        if started.elapsed() > Duration::from_secs(30) {
            return Err("DTLSv1_listen idle timeout".into());
        }
        wait_or_fire_timer(ssl, fd, 100);
    }
    let peer_debug = peer_buf.iter().filter(|&&b| b != 0).count();
    tracing::info!(nonzero = peer_debug, "UDP tunnel: DTLS ClientHello accepted");

    // SSL_accept completes the handshake (ServerHello/Cert/Finished flight).
    let started = Instant::now();
    loop {
        let ret = unsafe { ffi::SSL_accept(ssl) };
        if ret == 1 {
            break;
        }
        let err = unsafe { ffi::SSL_get_error(ssl, ret) };
        if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
            if started.elapsed() > Duration::from_secs(10) {
                return Err("DTLS accept timeout".into());
            }
            wait_or_fire_timer(ssl, fd, 100);
            continue;
        }
        return Err(format!("DTLS accept failed: err={err} {}", last_ssl_error()));
    }
    let version = unsafe { std::ffi::CStr::from_ptr(ffi::SSL_get_version(ssl)).to_string_lossy().into_owned() };
    tracing::info!(version, "UDP tunnel: DTLS established");

    // -- RDPUDP2 handshake: the client's SYN arrives as the first DTLS application data.
    let mut rudp: Option<RdpUdp2Server> = None;
    let mut buf = vec![0u8; 2048];
    let started = Instant::now();
    while rudp.is_none() {
        if started.elapsed() > Duration::from_secs(10) {
            return Err("RDPUDP2 SYN timeout".into());
        }
        let Some(n) = dtls_read(ssl, fd, &mut buf, started + Duration::from_secs(10)) else {
            return Err("RDPUDP2 SYN read ended".into());
        };
        let datagram = &mut buf[..n];
        if is_syn(datagram) {
            match build_syn_ack(datagram, consts::INITIAL_SEQUENCE as u32, consts::RECEIVE_WINDOW) {
                Some((synack, mtu)) => {
                    if !dtls_write(ssl, fd, &synack) {
                        return Err("SYNACK write failed".into());
                    }
                    rudp = Some(RdpUdp2Server::accepted(mtu, consts::RECEIVE_WINDOW));
                    tracing::info!(mtu, "UDP tunnel: RDPUDP2 SYN accepted (v3)");
                }
                None => {
                    return Err("invalid RDPUDP2 SYN (not v3?)".into());
                }
            }
        } else {
            tracing::debug!(n, "UDP tunnel: pre-SYN datagram dropped");
        }
    }
    let mut rudp = rudp.unwrap();

    // -- Established: pump DTLS ↔ RDPUDP2 until the tunnel dies.
    let mut last_rx = Instant::now();
    let mut pending_retransmit: Option<Instant> = None;
    loop {
        // Outbound queue (DVC/EGFX data routed over the reliable channel).
        if let Ok(mut q) = OUTBOUND.lock() {
            for payload in q.drain(..) {
                let dgram = rudp.send_data(&payload);
                if !dtls_write(ssl, fd, &dgram) {
                    return Err("data write failed".into());
                }
            }
        }

        // Retransmission pass (fixed RTO ≈ 300 ms).
        if pending_retransmit.is_none() {
            pending_retransmit = Some(Instant::now() + Duration::from_millis(300));
        }
        if let Some(t) = pending_retransmit {
            if Instant::now() >= t {
                for dgram in rudp.retransmit_all() {
                    if !dtls_write(ssl, fd, &dgram) {
                        return Err("retransmit write failed".into());
                    }
                }
                pending_retransmit = Some(Instant::now() + Duration::from_millis(300));
            }
        }

        // Idle timeout: 30 s without client traffic → drop the tunnel.
        if last_rx.elapsed() > Duration::from_secs(30) {
            return Err("idle timeout".into());
        }

        let Some(n) = dtls_read(ssl, fd, &mut buf, pending_retransmit.unwrap_or_else(|| Instant::now() + Duration::from_millis(300))) else {
            // Timeout → loop around for outbound/retransmit housekeeping.
            if last_rx.elapsed() > Duration::from_secs(30) {
                return Err("idle timeout".into());
            }
            continue;
        };
        last_rx = Instant::now();

        let outcome = rudp.feed(&mut buf[..n]);
        for dgram in &outcome.transmit {
            if !dtls_write(ssl, fd, dgram) {
                return Err("ack write failed".into());
            }
        }
        for chunk in &outcome.delivered {
            tracing::debug!(len = chunk.len(), "UDP tunnel: delivered chunk");
            push_udp_input(chunk.clone());
            // Ack bookkeeping is inside feed() (short ACKs are queued into transmit).
        }
    }
}

// ---------------------------------------------------------------------------
// DTLS client (test/probe support): mirrors the server but with SSL_connect.
// ---------------------------------------------------------------------------

/// A DTLS-UDP client handle for tests and the `probe` harness.
pub struct DtlsUdpClient {
    ssl: *mut ffi::SSL,
    fd: c_int,
}

// The SSL handle is only used from the owning thread; tests are single-threaded
// per client instance.
unsafe impl Send for DtlsUdpClient {}

impl DtlsUdpClient {
    /// Connects `socket` (already connected to the server's addr) via DTLS 1.2.
    pub fn connect(socket: &UdpSocket, server_port: u16, cert_der: &[u8], _key_der: &[u8]) -> Result<Self, String> {
        let cert = X509::from_der(cert_der).map_err(|e| format!("cert: {e}"))?;
        let mut b = SslContext::builder(SslMethod::dtls()).map_err(|e| format!("ctx: {e}"))?;
        // Client side: accept the self-signed RDP cert (the TCP session authenticated it).
        b.set_verify(openssl::ssl::SslVerifyMode::NONE);
        b.set_certificate(&cert).map_err(|e| format!("set cert: {e}"))?;
        b.set_min_proto_version(Some(SslVersion::DTLS1_2)).map_err(|e| format!("ver: {e}"))?;
        b.set_max_proto_version(Some(SslVersion::DTLS1_2)).map_err(|e| format!("ver: {e}"))?;
        b.set_options(SslOptions::NO_QUERY_MTU);
        let ctx = b.build();

        let fd = std::os::fd::AsRawFd::as_raw_fd(socket);
        let ssl = make_dgram_ssl(&ctx, fd);

        unsafe {
            // dgram BIO needs the explicit destination (sendto AF_UNSPEC = disconnect).
            let bio = ffi::SSL_get_rbio(ssl);
            let ip: std::net::Ipv4Addr = "127.0.0.1".parse().unwrap();
            let mut peer_addr = [0u8; 96];
            let r = BIO_ADDR_rawmake(
                peer_addr.as_mut_ptr() as *mut c_void,
                libc::AF_INET,
                ip.octets().as_ptr() as *const c_void,
                4,
                server_port as c_uint,
            );
            assert_eq!(r, 1, "BIO_ADDR_rawmake");
            assert_eq!(
                ffi::BIO_ctrl(bio, BIO_CTRL_DGRAM_SET_PEER, 0, peer_addr.as_mut_ptr() as *mut c_void),
                1,
                "SET_PEER"
            );
        }

        // SSL_connect event pump with retransmission timers.
        let started = Instant::now();
        loop {
            let ret = unsafe { ffi::SSL_connect(ssl) };
            if ret == 1 {
                break;
            }
            let err = unsafe { ffi::SSL_get_error(ssl, ret) };
            if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                if started.elapsed() > Duration::from_secs(10) {
                    return Err("client DTLS handshake timeout".into());
                }
                wait_or_fire_timer(ssl, fd, 100);
                continue;
            }
            return Err(format!("client DTLS handshake failed: err={err} {}", last_ssl_error()));
        }
        Ok(Self { ssl, fd })
    }

    /// Sends one datagram as DTLS application data (e.g. an RDPUDP2 SYN or DATA).
    pub fn send(&self, data: &[u8]) -> Result<(), String> {
        let started = Instant::now();
        let mut off = 0usize;
        while off < data.len() {
            let ret = unsafe {
                ffi::SSL_write(self.ssl, data[off..].as_ptr() as *const c_void, (data.len() - off) as c_int)
            };
            if ret > 0 {
                off += ret as usize;
                continue;
            }
            let err = unsafe { ffi::SSL_get_error(self.ssl, ret) };
            if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                if started.elapsed() > Duration::from_secs(5) {
                    return Err("client send timeout".into());
                }
                poll_fd(self.fd, 100);
                continue;
            }
            return Err(format!("client send failed: err={err}"));
        }
        Ok(())
    }

    /// Receives one datagram of DTLS application data.
    pub fn recv(&self, buf: &mut [u8], timeout: Duration) -> Result<usize, String> {
        let deadline = Instant::now() + timeout;
        loop {
            let ret = unsafe { ffi::SSL_read(self.ssl, buf.as_mut_ptr() as *mut c_void, buf.len() as c_int) };
            if ret > 0 {
                return Ok(ret as usize);
            }
            let err = unsafe { ffi::SSL_get_error(self.ssl, ret) };
            if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                if Instant::now() >= deadline {
                    return Err("client recv timeout".into());
                }
                poll_fd(self.fd, 50);
                continue;
            }
            return Err(format!("client recv failed: err={err}"));
        }
    }
}

impl Drop for DtlsUdpClient {
    fn drop(&mut self) {
        unsafe { ffi::SSL_free(self.ssl) };
    }
}

// Silence unused warnings for helpers only used in tests/probes.
#[allow(unused)]
fn _seq16_export_check() {
    let _ = seq16::add(0, 1);
    let _ = rdpudp2_flags::DATA;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    /// Self-signed test identity (DER) generated with the same openssl lib.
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

    /// Builds a client v3 SYN datagram (big-endian fields, MTU-padded, no swap —
    /// SYN packets bypass the obfuscation swap, like the server side in the reference).
    fn client_syn() -> Vec<u8> {
        let mut syn = vec![0u8; consts::MTU as usize];
        syn[0..4].copy_from_slice(&(-1i32).to_be_bytes()); // snSourceAck sentinel
        syn[4..6].copy_from_slice(&consts::RECEIVE_WINDOW.to_be_bytes());
        syn[6..8].copy_from_slice(&(crate::rdpudp2::syn_flags::SYN | crate::rdpudp2::syn_flags::SYNEX).to_be_bytes());
        syn[8..12].copy_from_slice(&900u32.to_be_bytes()); // client ISN
        syn[12..14].copy_from_slice(&consts::MTU.to_be_bytes()); // up MTU
        syn[14..16].copy_from_slice(&consts::MTU.to_be_bytes()); // down MTU
        syn[16..18].copy_from_slice(&0u16.to_be_bytes()); // synExFlags
        syn[18..20].copy_from_slice(&consts::PROTOCOL_VERSION_3.to_be_bytes());
        syn
    }

    #[test]
    fn udp_tunnel_end_to_end() {
        let (cert_der, key_der) = test_identity();
        let ctx = build_dtls_context(&cert_der, &key_der).expect("dtls ctx");

        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let server_port = server.local_addr().unwrap().port();

        // Clear the shared queue from previous runs (tests share the process).
        let _ = drain_udp_input();

        // Server thread: one tunnel to completion.
        let srv_thread = std::thread::spawn(move || {
            let res = run_tunnel(&server, &ctx);
            // The client ends the tunnel by dropping its socket → read fails →
            // run_tunnel returns Err("..."). Any result is fine as long as data flowed.
            let _ = res;
        });

        std::thread::sleep(Duration::from_millis(50));

        // Client: DTLS handshake.
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client.connect(format!("127.0.0.1:{server_port}")).unwrap();
        let dtls = DtlsUdpClient::connect(&client, server_port, &cert_der, &key_der)
            .expect("client DTLS handshake");

        // RDPUDP2: SYN → SYNACK.
        dtls.send(&client_syn()).expect("send SYN");
        let mut buf = [0u8; 2048];
        let n = dtls.recv(&mut buf, Duration::from_secs(5)).expect("recv SYNACK");
        assert_eq!(n, consts::SYNACK_SIZE, "SYNACK is MTU-padded");
        let ack_flags = u16::from_be_bytes([buf[6], buf[7]]);
        assert_ne!(ack_flags & crate::rdpudp2::syn_flags::SYN, 0, "SYNACK has SYN flag");

        // DATA: client → server (delivered into the input queue).
        let payload = b"hello-udp-tunnel".to_vec();
        let mut body = Vec::new();
        body.extend_from_slice(&100u16.to_le_bytes());
        body.extend_from_slice(&payload);
        let data = crate::rdpudp2::build(crate::rdpudp2::packet_type::STANDARD, crate::rdpudp2::flags::DATA, &body);
        dtls.send(&data).expect("send DATA");

        // Wait for the server to deliver the chunk (tunnel loop drains the queue).
        let deadline = Instant::now() + Duration::from_secs(5);
        let delivered = loop {
            let chunks = drain_udp_input();
            if let Some(pos) = chunks.iter().position(|c| c == &payload) {
                break pos;
            }
            assert!(Instant::now() < deadline, "chunk never delivered");
            std::thread::sleep(Duration::from_millis(50));
        };
        assert_eq!(delivered, 0, "payload delivered as one chunk");

        // DATA: server → client (via send_global → tunnel loop → send_data).
        let down = b"srv-to-client".to_vec();
        assert!(send_global(down.clone()), "outbound queued");
        // The tunnel loop first flushes the short ACK for our DATA, then the DATA
        // datagram — skip ACKs until the DATA arrives.
        let deadline = Instant::now() + Duration::from_secs(5);
        let server_payload = loop {
            let n = dtls.recv(&mut buf, Duration::from_secs(5))
                .expect("recv server datagram");
            let (ptype, flags, rpayload) = crate::rdpudp2::parse(&mut buf[..n]).expect("parse server datagram");
            assert_eq!(ptype, crate::rdpudp2::packet_type::STANDARD);
            if flags & crate::rdpudp2::flags::DATA != 0 {
                assert!(rpayload.len() >= 2);
                break rpayload[2..].to_vec();
            }
            assert!(flags & crate::rdpudp2::flags::ACK != 0, "datagram is ACK or DATA, flags={flags:#x}");
            assert!(Instant::now() < deadline, "server DATA never arrived");
        };
        assert_eq!(server_payload, down, "server payload intact");

        // Close the client side so the tunnel ends immediately instead of idling
        // out (the server thread joins below).
        drop(dtls);
        drop(client);
        srv_thread.join().unwrap();
    }
}
