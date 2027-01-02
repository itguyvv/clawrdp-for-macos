// Shared by several test binaries and an example; each uses a different subset.
#![allow(dead_code)]

//! Minimal RDP client built on IronRDP's client crates, shared by the integration tests and
//! the `probe` example. It connects with TLS + NLA, optionally joins the EGFX graphics
//! pipeline (recording the H.264 bitstreams it receives instead of decoding them), and either
//! reads legacy updates until the image matches ClawRDP's test pattern or pumps the session.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clawrdp_core::test_pattern::expected_rgb;
use clawrdp_core::tls::TlsIdentity;
use ironrdp_async::FramedWrite as _;
use ironrdp_connector::{ClientConnector, ConnectionResult, Credentials};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_egfx::client::{GraphicsPipelineClient, GraphicsPipelineHandler};
use ironrdp_egfx::decode::{DecodedFrame, DecoderResult, H264Decoder};
use ironrdp_egfx::pdu::{
    CapabilitiesV8Flags, CapabilitiesV81Flags, CapabilitiesV107Flags, CapabilitySet, Codec1Type,
    GfxPdu,
};
use ironrdp_graphics::dwt;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_graphics::progressive::decode_first_pass;
use ironrdp_pdu::codecs::rfx::progressive::{
    ComponentCodecQuant, ProgressiveBlock, ProgressiveTile, decode_progressive_stream,
};
use ironrdp_pdu::gcc::KeyboardType;
use ironrdp_pdu::geometry::ExclusiveRectangle;
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStageBuilder, ActiveStageOutput};
use ironrdp_tokio::reqwest::ReqwestNetworkClient;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls;

/// Max per-channel difference accepted between sent and decoded pixels (the server may pick a
/// lossy codec such as RemoteFX).
pub const CODEC_TOLERANCE: u8 = 8;

pub type Session = ironrdp_tokio::TokioFramed<TlsStream<TcpStream>>;

pub fn client_config(
    user: &str,
    password: &str,
    width: u16,
    height: u16,
) -> ironrdp_connector::Config {
    client_config_with(user, password, width, height, false)
}

/// `server_pointer`: ask the server for cursor shapes (client-side cursor rendering).
pub fn client_config_with(
    user: &str,
    password: &str,
    width: u16,
    height: u16,
    server_pointer: bool,
) -> ironrdp_connector::Config {
    ironrdp_connector::Config {
        desktop_size: ironrdp_connector::DesktopSize { width, height },
        desktop_scale_factor: 0,
        enable_tls: false,
        enable_credssp: true,
        credentials: Credentials::UsernamePassword {
            username: user.to_owned(),
            password: password.to_owned(),
        },
        domain: None,
        client_build: 0,
        client_name: "clawrdp-probe".to_owned(),
        keyboard_type: KeyboardType::IbmEnhanced,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        ime_file_name: String::new(),
        bitmap: None,
        dig_product_id: String::new(),
        client_dir: String::new(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        platform: MajorPlatformType::MACINTOSH,
        hardware_id: None,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: None,
        enable_server_pointer: server_pointer,
        pointer_software_rendering: !server_pointer,
        multitransport_flags: None,
    }
}

/// A ClearCodec update: destination rectangle and bitmap stream.
pub type ClearTile = (ExclusiveRectangle, Vec<u8>);

/// What the EGFX side of the client observed. Cheap to clone; shared with the channel.
#[derive(Clone, Default)]
pub struct EgfxRecorder {
    /// Accept replacement DVCs on the same connection for recovery tests.
    pub reopen: bool,
    /// The first few AVC420 bitstreams received (Annex-B bytes as sent by the server).
    pub bitstreams: Arc<Mutex<Vec<Vec<u8>>>>,
    pub bytes: Arc<AtomicU64>,
    /// EndFrame count (frames fully delivered, whatever the codec).
    pub frames: Arc<AtomicU64>,
    /// Optional startup delay before the first frame acknowledgement, for the live probe.
    pub first_ack_delay: Duration,
    /// Size from the last ResetGraphics.
    pub reset_size: Arc<Mutex<Option<(u32, u32)>>>,
    /// Capability sets to advertise instead of IronRDP's default (e.g. with `AVC_DISABLED`,
    /// like the Windows App on Android/iOS).
    pub advertise: Option<Vec<CapabilitySet>>,
    /// Capability set the server confirmed.
    pub confirmed: Arc<Mutex<Option<CapabilitySet>>>,
    /// ClearCodec `WireToSurface1` payloads received (destination, bitmap stream).
    pub clear_tiles: Arc<Mutex<Vec<ClearTile>>>,
    /// RemoteFX Progressive `WireToSurface2` payloads received (codec context id, stream).
    pub progressive_tiles: Arc<Mutex<Vec<(u32, Vec<u8>)>>>,
}

impl EgfxRecorder {
    pub fn frame_count(&self) -> u64 {
        self.frames.load(Ordering::Acquire)
    }

    pub fn byte_count(&self) -> u64 {
        self.bytes.load(Ordering::Acquire)
    }
}

struct RecordingHandler(EgfxRecorder);

impl ironrdp_dvc::DvcChannelListener for EgfxRecorder {
    fn channel_name(&self) -> &str { ironrdp_egfx::CHANNEL_NAME }
    fn create(&mut self, _: u32) -> Option<Box<dyn ironrdp_dvc::DvcProcessor>> {
        Some(Box::new(GraphicsPipelineClient::new(
            Box::new(RecordingHandler(self.clone())),
            Some(Box::new(RecordingDecoder(self.clone()))),
        )))
    }
}

impl GraphicsPipelineHandler for RecordingHandler {
    fn capabilities(&self) -> Vec<CapabilitySet> {
        self.0.advertise.clone().unwrap_or_else(|| {
            // IronRDP's default.
            vec![
                CapabilitySet::V10_7 {
                    flags: CapabilitiesV107Flags::SMALL_CACHE,
                },
                CapabilitySet::V8_1 {
                    flags: CapabilitiesV81Flags::AVC420_ENABLED | CapabilitiesV81Flags::SMALL_CACHE,
                },
                CapabilitySet::V8 {
                    flags: CapabilitiesV8Flags::SMALL_CACHE,
                },
            ]
        })
    }

    fn on_capabilities_confirmed(&mut self, caps: &CapabilitySet) {
        *self.0.confirmed.lock().unwrap() = Some(caps.clone());
    }

    fn on_unhandled_pdu(&mut self, pdu: &GfxPdu) {
        // The IronRDP client doesn't decode ClearCodec; keep the streams for the test.
        if let GfxPdu::WireToSurface1(wire) = pdu
            && wire.codec_id == Codec1Type::ClearCodec
        {
            self.0
                .clear_tiles
                .lock()
                .unwrap()
                .push((wire.destination_rectangle.clone(), wire.bitmap_data.clone()));
        }
    }

    fn on_wire_to_surface2(&mut self, pdu: &ironrdp_egfx::pdu::WireToSurface2Pdu) {
        // RemoteFX Progressive: keep the raw stream so tests can decode it themselves.
        self.0
            .progressive_tiles
            .lock()
            .unwrap()
            .push((pdu.codec_context_id, pdu.bitmap_data.clone()));
    }

    fn on_reset_graphics(&mut self, width: u32, height: u32) {
        *self.0.reset_size.lock().unwrap() = Some((width, height));
    }

    fn on_frame_complete(&mut self, _frame_id: u32) {
        if self.0.frames.fetch_add(1, Ordering::AcqRel) == 0 && !self.0.first_ack_delay.is_zero() {
            std::thread::sleep(self.0.first_ack_delay);
        }
    }
}

/// Stands in for an H.264 decoder: records the bitstream and returns a blank frame.
struct RecordingDecoder(EgfxRecorder);

impl H264Decoder for RecordingDecoder {
    fn decode(&mut self, data: &[u8]) -> DecoderResult<DecodedFrame> {
        self.0.bytes.fetch_add(data.len() as u64, Ordering::AcqRel);
        let mut streams = self.0.bitstreams.lock().unwrap();
        // Keep memory bounded on long probe runs: only the first few are kept for inspection.
        if streams.len() < 8 {
            streams.push(data.to_vec());
        }
        let (w, h) = self.0.reset_size.lock().unwrap().unwrap_or((8192, 8192));
        let (w, h) = (w.div_ceil(16) * 16, h.div_ceil(16) * 16);
        Ok(DecodedFrame::new(vec![0; (w * h * 4) as usize], w, h))
    }

    fn reset(&mut self) {}
}

/// YCbCr (11.5 fixed point, as decoded from RemoteFX Progressive) to 8-bit RGB, matching
/// FreeRDP's `general_yCbCrToRGB_16s8u_P3AC4R` (ycbcr_constants[16] = 91916, 46819, 22527,
/// 115992). Y is signed around -128, scaled by 32, so the 4096 offset and >> 21 cancel out.
fn ycbcr_scaled_to_rgb(y: i16, cb: i16, cr: i16) -> [u8; 3] {
    let yy = (i32::from(y) + 4096) << 16;
    let cb = i32::from(cb);
    let cr = i32::from(cr);
    let r = (cr * 91_916 + yy) >> 21;
    let g = (yy - cb * 22_527 - cr * 46_819) >> 21;
    let b = (cb * 115_992 + yy) >> 21;
    [
        r.clamp(0, 255) as u8,
        g.clamp(0, 255) as u8,
        b.clamp(0, 255) as u8,
    ]
}

/// Decodes a RemoteFX Progressive stream the way MS-RDPEGFX clients do (FreeRDP/Windows):
/// RLGR1, inverse quantization, inverse DWT, then the fixed-point YCbCr→RGB conversion.
/// IronRDP's own `ProgressiveDecoder` skips the 11.5 fixed-point scaling, so tests use this
/// reference decoder instead. Returns `(x_idx, y_idx, RGBA 64×64)` per `TILE_SIMPLE`.
pub fn decode_progressive_spec(bitmap_data: &[u8]) -> anyhow::Result<Vec<(u16, u16, Vec<u8>)>> {
    let blocks = decode_progressive_stream(bitmap_data)?;
    let mut out = Vec::new();
    for block in &blocks {
        let ProgressiveBlock::Region(region) = block else {
            continue;
        };
        for tile in &region.tiles {
            let ProgressiveTile::Simple(tile) = tile else {
                anyhow::bail!("only TILE_SIMPLE is expected from the hybrid encoder");
            };
            let quant_for = |idx: u8| -> anyhow::Result<&ComponentCodecQuant> {
                region
                    .quant_vals
                    .get(usize::from(idx))
                    .ok_or_else(|| anyhow::anyhow!("quant index {idx} out of range"))
            };
            let quants = [
                quant_for(tile.quant_idx_y)?,
                quant_for(tile.quant_idx_cb)?,
                quant_for(tile.quant_idx_cr)?,
            ];
            let streams = [tile.y_data, tile.cb_data, tile.cr_data];
            let lossless = ComponentCodecQuant::LOSSLESS;
            let mut comps = [[0i16; 4096]; 3];
            let mut sign = [0i8; 4096];
            for c in 0..3 {
                decode_first_pass(
                    streams[c],
                    quants[c],
                    &lossless,
                    false,
                    &mut comps[c],
                    &mut sign,
                )?;
                let mut temp = [0i16; 4096];
                dwt::decode(&mut comps[c], &mut temp);
            }
            let mut pixels = vec![0u8; 64 * 64 * 4];
            for i in 0..4096 {
                let [r, g, b] = ycbcr_scaled_to_rgb(comps[0][i], comps[1][i], comps[2][i]);
                pixels[i * 4] = r;
                pixels[i * 4 + 1] = g;
                pixels[i * 4 + 2] = b;
                pixels[i * 4 + 3] = 0xFF;
            }
            out.push((tile.x_idx, tile.y_idx, pixels));
        }
    }
    Ok(out)
}

/// Connects with TLS + NLA. Returns the negotiated session and the server certificate DER.
/// With `egfx`, the client also offers the Graphics Pipeline (AVC420) and records into it.
pub async fn connect(
    addr: SocketAddr,
    user: &str,
    password: &str,
    width: u16,
    height: u16,
    egfx: Option<&EgfxRecorder>,
) -> anyhow::Result<(ConnectionResult, Session, Vec<u8>)> {
    connect_with(addr, client_config(user, password, width, height), egfx).await
}

/// Like [`connect`], with a caller-built configuration.
pub async fn connect_with(
    addr: SocketAddr,
    config: ironrdp_connector::Config,
    egfx: Option<&EgfxRecorder>,
) -> anyhow::Result<(ConnectionResult, Session, Vec<u8>)> {
    connect_with_channels(addr, config, egfx, |_| {}).await
}

/// Like [`connect_with`]; `attach` can add more static channels (audio, clipboard, …).
pub async fn connect_with_channels(
    addr: SocketAddr,
    config: ironrdp_connector::Config,
    egfx: Option<&EgfxRecorder>,
    attach: impl FnOnce(&mut ClientConnector),
) -> anyhow::Result<(ConnectionResult, Session, Vec<u8>)> {
    let server_name = "clawrdp-server";
    let tcp = TcpStream::connect(addr).await?;
    // Like real RDP clients: small PDUs (input, file-range requests) must not wait for Nagle.
    tcp.set_nodelay(true)?;
    let client_addr = tcp.local_addr()?;
    let mut framed = ironrdp_tokio::TokioFramed::new(tcp);
    let mut connector = ClientConnector::new(config, client_addr);
    if let Some(recorder) = egfx {
        let channels = DrdynvcClient::new();
        let channels = if recorder.reopen {
            channels.with_listener(recorder.clone())
        } else {
            channels.with_dynamic_channel(GraphicsPipelineClient::new(
                Box::new(RecordingHandler(recorder.clone())),
                Some(Box::new(RecordingDecoder(recorder.clone()))),
            ))
        };
        // Display Control too, so tests can request resizes (ActiveStage::encode_resize).
        let display_control = DisplayControlClient::new(|_| Ok(Vec::new()));
        connector.attach_static_channel(
            channels.with_dynamic_channel(display_control),
        );
    }

    attach(&mut connector);
    let should_upgrade = ironrdp_async::connect_begin(&mut framed, &mut connector).await?;
    let tcp = framed.into_inner_no_leftover();

    let tls_config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .dangerous()
    .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
    .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls_config))
        .connect(server_name.try_into()?, tcp)
        .await?;
    let cert_der = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| anyhow::anyhow!("no server certificate"))?
        .to_vec();
    let server_public_key = TlsIdentity {
        cert_der: cert_der.clone(),
        key_pkcs8_der: Vec::new(),
    }
    .public_key()
    .map_err(|e| anyhow::anyhow!("{e}"))?;

    let upgraded = ironrdp_async::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = ironrdp_tokio::TokioFramed::new(tls);
    let result = ironrdp_async::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut ReqwestNetworkClient::new(),
        server_name.into(),
        server_public_key,
        None,
    )
    .await?;
    Ok((result, framed, cert_der))
}

pub fn active_stage(result: ConnectionResult) -> ironrdp_session::ActiveStage {
    ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: None,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build()
}

/// Drives the session (answering the server, feeding channels) until `done()` returns true,
/// the server ends the session, or `timeout` passes. Returns whether `done()` was reached.
pub async fn pump_until(
    result: ConnectionResult,
    framed: &mut Session,
    timeout: Duration,
    mut done: impl FnMut() -> bool,
) -> anyhow::Result<bool> {
    let (width, height) = (result.desktop_size.width, result.desktop_size.height);
    let mut stage = active_stage(result);
    let mut image = DecodedImage::new(PixelFormat::RgbA32, width, height);
    let deadline = Instant::now() + timeout;
    while !done() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Ok(false);
        }
        // Wake periodically so `done()` is re-checked even when the server is quiet.
        let read =
            tokio::time::timeout(remaining.min(Duration::from_millis(200)), framed.read_pdu())
                .await;
        let Ok(read) = read else { continue };
        let (action, payload) = read?;
        for out in stage.process(&mut image, action, &payload)? {
            match out {
                ActiveStageOutput::ResponseFrame(frame) => framed.write_all(&frame).await?,
                ActiveStageOutput::Terminate(reason) => {
                    anyhow::bail!("server terminated: {reason:?}")
                }
                _ => {}
            }
        }
    }
    Ok(true)
}

/// Reads graphics updates until the image matches the test pattern, or `timeout` passes.
/// On timeout the error describes the sampled pixels. Returns the decoded RGBA image.
pub async fn receive_test_pattern(
    result: ConnectionResult,
    framed: &mut Session,
    timeout: Duration,
) -> anyhow::Result<DecodedImage> {
    let (width, height) = (result.desktop_size.width, result.desktop_size.height);
    let mut stage = active_stage(result);
    let mut image = DecodedImage::new(PixelFormat::RgbA32, width, height);
    let mut updates = 0u32;

    let outcome = tokio::time::timeout(timeout, async {
        loop {
            let (action, payload) = framed.read_pdu().await?;
            for out in stage.process(&mut image, action, &payload)? {
                match out {
                    ActiveStageOutput::ResponseFrame(frame) => framed.write_all(&frame).await?,
                    ActiveStageOutput::GraphicsUpdate(_) => {
                        updates += 1;
                        if frame_matches(&image) {
                            return anyhow::Ok(());
                        }
                    }
                    ActiveStageOutput::Terminate(reason) => {
                        anyhow::bail!("server terminated: {reason:?}")
                    }
                    _ => {}
                }
            }
        }
    })
    .await;
    match outcome {
        Ok(Ok(())) => Ok(image),
        Ok(Err(e)) => Err(e),
        Err(_) => anyhow::bail!(
            "no matching frame within {timeout:?} after {updates} graphics updates; sampled: {}",
            describe_samples(&image)
        ),
    }
}

fn sample_points(w: u32, h: u32) -> [(u32, u32); 6] {
    [
        (5, 5),
        (w / 2, h / 3),
        (w - 5, 10),
        (10, h - 5),
        (w / 2, h - 5),
        (w - 5, h - 5),
    ]
}

pub fn frame_matches(image: &DecodedImage) -> bool {
    let (w, h) = (u32::from(image.width()), u32::from(image.height()));
    let (data, stride) = (image.data(), image.stride());
    sample_points(w, h).into_iter().all(|(x, y)| {
        let i = y as usize * stride + x as usize * 4;
        let (r, g, b) = expected_rgb(x, y, w, h);
        data[i..i + 3]
            .iter()
            .zip([r, g, b])
            .all(|(&got, want)| got.abs_diff(want) <= CODEC_TOLERANCE)
    })
}

/// "(x,y) got [r,g,b,a] want (r,g,b)" for each sample point, to diagnose mismatches.
pub fn describe_samples(image: &DecodedImage) -> String {
    let (w, h) = (u32::from(image.width()), u32::from(image.height()));
    let (data, stride) = (image.data(), image.stride());
    sample_points(w, h)
        .into_iter()
        .map(|(x, y)| {
            let i = y as usize * stride + x as usize * 4;
            format!(
                "({x},{y}) got {:?} want {:?}",
                &data[i..i + 4],
                expected_rgb(x, y, w, h)
            )
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Trusts the self-signed server certificate (real clients prompt the user instead).
#[derive(Debug)]
pub struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let algs = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls12_signature(message, cert, dss, &algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        let algs = rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, cert, dss, &algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
