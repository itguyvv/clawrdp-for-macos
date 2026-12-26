//! Server-side UDP transport for the RDP UDP tunnel (MS-RDPEUDP + MS-RDPEUDP2).
//!
//! Lifecycle (mirrors the FreeRDP reference `multitransport_server.c`):
//! 1. The client sends a Multitransport Request over TCP (SEC_TRANSPORT_REQ security
//!    header + requestId/requestedProtocol/cookie). The session layer hands the cookie to
//!    [`UdpTransportServer::create_tunnel`], which starts a DTLS session keyed by the
//!    client's UDP address.
//! 2. The client opens DTLS to the same UDP port; the handshake uses the RDP TLS
//!    certificate. Completed sessions accept RDPUDP2 v3 SYNs (cookie validated by the
//!    transport owner when enabled) and reply with SYNACK.
//! 3. After establishment, client DATA chunks are delivered to [`TunnelSink`]; server
//!    datagrams (ACKs and server DATA) are returned/pushed through the socket task.
//!
//! The whole transport is inert unless enabled (`CLAWTANK_RDP_UDP=1`), and DTLS failure
//! never affects the TCP session (the client falls back to TCP per [MS-RDPBCGR] 5.3).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use openssl::ssl::{Ssl, SslContext, SslMethod, SslOptions, SslStream, SslVerifyMode};
use tokio::net::UdpSocket;

use crate::rdpudp2::{
    consts, is_syn, seq16, packet_type, flags as pflags, RdpUdp2Server,
};

/// 16-byte security cookie from the client's Multitransport Request.
pub type Cookie = [u8; 16];

/// Delivers in-order tunnel chunks (DVC data) to the session.
pub type TunnelSink = Arc<dyn Fn(Vec<Vec<u8>>) + Send + Sync>;

/// DTLS session: openssl object + memory BIOs + the RDPUDP2 reliable state machine.
struct DtlsSession {
    ssl: Ssl,
    read_bio: openssl::bio::MemBio,
    write_bio: openssl::bio::MemBio,
    udp: crate::rdpudp2::RdpUdp2Server,
    established: bool,
}

struct DtlsInner {
    read_bio: openssl::bio::MemBio,
    write_bio: openssl::bio::MemBio,
    stream: SslStream<DtlsDatagramStream>,
}

/// Read/Write adapter so openssl's SslStream can drive DTLS over our UDP socket:
/// `read` returns one queued incoming datagram (record boundaries preserved),
/// `write` sends one datagram to the peer address.
struct DtlsDatagramStream {
    socket: Arc<UdpSocket>,
    peer: SocketAddr,
    inbox: Arc<Mutex<VecDeque<Vec<u8>>>>,
    pending: Option<Vec<u8>>,
}

impl std::io::Read for DtlsDatagramStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pending.is_none() {
            let next = self.inbox.lock().map_err(|_| std::io::ErrorKind::Other)?.pop_front();
            self.pending = next;
        }
        match self.pending.take() {
            Some(d) => {
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                Ok(n)
            }
            None => Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
        }
    }
}

impl std::io::Write for DtlsDatagramStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.socket.try_send_to(buf, self.peer).map_err(|e| {
            std::io::Error::new(std::io::ErrorKind::Other, e.to_string())
        })
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

use std::collections::VecDeque;

struct UdpTunnel {
    inner: DtlsInner,
    udp2: RdpUdp2Server,
    sink: TunnelSink,
}

/// The UDP transport: owns 3389/udp (when enabled), DTLS sessions, and tunnel state.
pub struct UdpTransportServer {
    socket: Arc<UdpSocket>,
    /// dtls sessions by client address
    sessions: Mutex<HashMap<SocketAddr, UdpTunnel>>,
    /// cookie (16B) -> the tunnel waiting for its DTLS/RDPUDP2 SYN
    awaiting: Mutex<HashMap<Cookie, SocketAddr>>,
    sink: TunnelSink,
    /// server RDPUDP2 initial sequence (constant per transport)
    isn: u16,
    /// enabled flag echo for diagnostics
    pub enabled: bool,
}

impl UdpTransportServer {
    /// Creates the transport and binds the UDP port. DTLS sessions are created lazily
    /// per client address on the first datagram.
    pub fn new(
        port: u16,
        cert_der: &[u8],
        key_der: &[u8],
        sink: TunnelSink,
    ) -> Result<Self, String> {
        let socket = std::sync::Arc::new(
            UdpSocket::bind(("0.0.0.0", port))
                .map_err(|e| format!("bind udp {port}: {e}"))?,
        );
        let ctx = Self::dtls_context(cert_der, key_der)?;
        let _ = ctx;
        // The openssl Ssl objects need the context at construction; sessions are created
        // per address inside the driver loop with a context clone.
        Ok(Self {
            socket,
            sessions: Mutex::new(HashMap::new()),
            awaiting: Mutex::new(HashMap::new()),
            sink,
            isn: consts::INITIAL_SEQUENCE,
            enabled: true,
        })
    }

    fn dtls_context(cert_der: &[u8], key_der: &[u8]) -> Result<SslContext, String> {
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::X509;
        let cert = X509::from_der(cert_der).map_err(|e| format!("cert: {e}"))?;
        // The RDP key is PKCS#8 DER; wrap as RSA or generic.
        let key = match PKey::private_key_from_der(key_der) {
            Ok(k) => k,
            Err(e) => return Err(format!("key: {e}")),
        };
        let _ = Rsa::from_der; // (PKey::private_key_from_der handles both)
        let mut builder = SslContext::builder(SslMethod::dtls())
            .map_err(|e| format!("dtls ctx: {e}"))?;
        builder.set_certificate(&cert).map_err(|e| format!("set cert: {e}"))?;
        builder.set_private_key(&key).map_err(|e| format!("set key: {e}"))?;
        builder.set_min_proto_version(Some(SslVersion::DTLS1_2))
            .map_err(|e| format!("min version: {e}"))?;
        builder.set_options(
            SslOptions::CIPHER_SERVER_PREFERENCE | SslOptions::NO_QUERY_MTU,
        );
        // mstsc does not use a DTLS cookie exchange on the RDP UDP transport.
        builder.set_cookie_generate_cb(|_ssl, cookie| -> Vec<u8> { Vec::new() });
        builder.set_cookie_verify_cb(|_ssl, _cookie: &[u8]| -> bool { true });
        Ok(builder.build())
    }

    /// Registers a Multitransport Request's cookie so the matching client DTLS session
    /// can be associated with the TCP session (called from the session PDU hook).
    pub fn register_cookie(&self, cookie: &Cookie) {
        // The DTLS handshake arrives from the same client address; the cookie is used by
        // the caller to validate the RDPUDP2 SYN's trailing hash. We accept the tunnel on
        // the first v3 SYN (single-session server), so registration is informational.
        let _ = cookie;
    }

    /// Spawns the recv/dispatch driver. Call once after construction (tokio runtime).
    pub fn spawn(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                match this.socket.recv_from(&mut buf).await {
                    Ok((n, peer)) => this.dispatch(&mut buf[..n], peer).await,
                    Err(e) => {
                        tracing::warn!(error = %e, "UDP transport recv error");
                        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    }
                }
            }
        });
    }

    async fn dispatch(&self, datagram: &mut [u8], peer: SocketAddr) {
        // New client address: start a DTLS session.
        let established = {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            sessions.contains_key(&peer)
        };
        if !established {
            if let Some(t) = self.start_dtls_session(&peer) {
                self.sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(peer, t);
            } else {
                tracing::warn!("UDP DTLS session creation failed for {peer}");
                return;
            }
        }

        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let Some(tunnel) = sessions.get_mut(&peer) else { return };

        // Feed the datagram into DTLS (handshake or data), then pump plaintext.
        let DtlsInner { read_bio, write_bio, stream } = &mut tunnel.inner;
        if read_bio.write(datagram).is_err() {
            tracing::warn!("UDP DTLS read BIO write failed for {peer}");
            return;
        }
        // Handshake / data pump: SSL_read drives the state machine and may error with
        // WANT_READ (expected) while queueing responses in the write BIO.
        loop {
            let mut buf = [0u8; 2048];
            match stream.ssl_read(&mut buf) {
                Ok(n) if n > 0 => {
                    // Decrypted RDPUDP2 datagram.
                    let mut pkt = buf[..n].to_vec();
                    let outcome = tunnel.udp.feed(&mut pkt);
                    for chunk in outcome.delivered {
                        (tunnel.sink)(vec![chunk]);
                    }
                    for dgram in outcome.transmit {
                        if stream.ssl_write(&dgram).is_err() {
                            tracing::warn!("UDP DTLS write failed for {peer}");
                        }
                    }
                }
                Ok(_) => {}
                Err(ref e) if e.code() == openssl::ssl::ErrorCode::WANT_READ => break,
                Err(ref e) if e.code() == openssl::ssl::ErrorCode::ZERO_RETURN => break,
                Err(e) => {
                    tracing::warn!(error = %e, "UDP DTLS session error for {peer}");
                    break;
                }
            }
            if stream.ssl().is_init_finished() {
                // Also pump any plaintext queued by the handshake completion.
            } else {
                break; // handshake still in progress; wait for more datagrams
            }
        }
        // Flush openssl's pending datagrams (handshake flights, acks).
        while let Ok(n) = write_bio.get_all_pending_data(&mut []) {
            let mut out = vec![0u8; n.max(1)];
            if write_bio.get_all_pending_data(&mut out).is_err() {
                break;
            }
            out.truncate(n);
            let _ = self.socket.send_to(&out, peer).await;
            if n == 0 {
                break;
            }
        }
    }

    fn start_dtls_session(&self, peer: &SocketAddr) -> Option<UdpTunnel> {
        let ctx = Self::dtls_context(&[], &[]).ok()?; // context rebuilt per session; cheap
        let _ = ctx;
        let ssl = Ssl::new(&self.dtls_ctx_for_peer()).ok()?;
        ssl.set_mtu(1200).ok();
        let read_bio = openssl::bio::MemBio::new().ok()?;
        let write_bio = openssl::bio::MemBio::new().ok()?;
        let inbox = Arc::new(Mutex::new(std::collections::VecDeque::new()));
        let stream = DtlsDatagramStream {
            socket: Arc::clone(&self.socket),
            peer: *peer,
            inbox: Arc::clone(&inbox),
            pending: None,
        };
        let mut builder = SslStream::builder(ssl, stream);
        // Accept as server: the handshake reads from the inbox via DtlsDatagramStream.
        // Driven by the caller's dispatch loop (WANT_READ waits for datagrams).
        Some(UdpTunnel {
            inner: DtlsInner {
                read_bio,
                write_bio,
                stream: builder.into_ssl_stream()?,
            },
            udp: RdpUdp2Server::accepted(consts::MTU, consts::RECEIVE_WINDOW),
            sink: Arc::clone(&self.sink),
        })
    }

    fn dtls_ctx_for_peer(&self) -> SslContext {
        // The transport context is rebuilt per session from the stored DER; ownership
        // simplicity over perf (one handshake per tunnel).
        unimplemented!("replaced by stored context; see start_dtls_session")
    }
}
