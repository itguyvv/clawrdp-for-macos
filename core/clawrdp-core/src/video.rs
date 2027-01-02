//! Bridge between the host's H.264 encoder and the EGFX graphics pipeline (MS-RDPEGFX AVC420).
//!
//! The host (VideoToolbox) submits Annex-B access units with [`VideoHub::submit_h264`]. We
//! create the EGFX surface lazily on the first keyframe, queue the frame on IronRDP's
//! `GraphicsPipelineServer`, drain its output and post it to the session loop.
//!
//! Two rules keep the decoder healthy:
//! - A frame that can't be sent (backpressure) is dropped, and every following frame is
//!   refused until the host sends a keyframe. A dropped P-frame would break the reference
//!   chain.
//! - Lock order is always `inner` then the pipeline mutex. IronRDP calls our
//!   `GraphicsPipelineHandler` while holding the pipeline mutex, so handler callbacks only
//!   touch atomics (never `inner`).
//!
//! Clients that negotiate EGFX without AVC (`AVC_DISABLED`: the Windows App on Android and
//! iOS, and clients that confirm EGFX caps with an empty flag set) can't decode H.264. For
//! them [`VideoHub::codec`] reports [`VideoCodec::Raw`] and the host submits raw BGRA frames
//! with [`VideoHub::submit_bgra`] instead. We diff them against the last frame the client
//! received and send only the changed 64×64 tiles, losslessly encoded with ClearCodec
//! (MS-RDPEGFX 2.2.4.1) — the configuration verified working on real Windows App and mstsc
//! clients.
//!
//! A RemoteFX Progressive hybrid (busy tiles as `TILE_SIMPLE`, MS-RDPEGFX 2.2.4.2) exists in
//! this module and is covered by unit tests, but is disabled by default: shipped builds must
//! use the proven ClearCodec-only path. Set `CLAWRDP_RAW_PROGRESSIVE=1` to experiment with
//! the hybrid; do not enable it in production until its byte stream has been byte-verified
//! against a reference implementation on real clients.

use crate::raw_flow::RawFlow;
use crate::raw_diff::{CtRawStats, Frame};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ironrdp_egfx::pdu::Avc420Region;
use ironrdp_egfx::server::{GraphicsPipelineServer, MixedTilePayload};
use ironrdp_graphics::clearcodec::ClearCodecEncoder;
use ironrdp_graphics::{dwt, subband_reconstruction};
use ironrdp_graphics::progressive::{COEFFICIENTS_PER_COMPONENT, rgba_to_ycbcr};
use ironrdp_pdu::codecs::rfx::RfxRectangle;
use ironrdp_pdu::codecs::rfx::progressive::{
    ComponentCodecQuant, ProgressiveBlock, ProgressiveContextPdu, ProgressiveFrameBeginPdu,
    ProgressiveFrameEndPdu, ProgressiveRegion, ProgressiveSyncPdu, ProgressiveTile, TileSimple,
    encode_progressive_stream,
};
use ironrdp_pdu::gcc::{Monitor, MonitorFlags};
use ironrdp_pdu::geometry::ExclusiveRectangle;
use ironrdp_server::{EgfxServerMessage, GfxServerHandle, ServerEvent};
use ironrdp_svc::ChannelFlags;
use tokio::sync::mpsc::UnboundedSender;
use tracing::{debug, info, warn};

use crate::events::{CoreEvent, EventSink};

/// Outcome of [`VideoHub::submit_h264`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitResult {
    /// Queued to the client.
    Sent,
    /// No EGFX session yet (or it closed); nothing was sent and nothing is owed.
    NotReady,
    /// Not sent; the host must send a keyframe next.
    NeedKeyframe,
}

/// How the host must feed video for the current session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoCodec {
    /// H.264 access units via [`VideoHub::submit_h264`] (EGFX AVC420).
    H264,
    /// Raw BGRA frames via [`VideoHub::submit_bgra`] (EGFX ClearCodec tiles); the client
    /// negotiated EGFX with AVC disabled.
    Raw,
}

/// Tile edge for the raw/hybrid path. The 64×64 grid is what RemoteFX Progressive requires;
/// ClearCodec works on the same grid, and every full tile is > 1024 pixels so IronRDP's
/// ClearCodec encoder never touches its glyph cache for them (see `submit_bgra`).
pub(crate) const TILE: usize = 64;
/// Tiles at or below this many pixels use ClearCodec only: the encoder would use its
/// glyph cache for them, which is state the client has to keep in sync with our encoder.
const MIN_PROGRESSIVE_AREA: usize = 1024;
/// ClearCodec bitmap streams larger than this are photographic/high-motion tiles that
/// RemoteFX Progressive encodes much more cheaply. Text and UI tiles compress far below it
/// and stay lossless.
const CLEAR_TILE_LIMIT: usize = 3_072;

/// The RemoteFX Progressive hybrid is on by default: its RLGR1 encoder is now byte-identical
/// to FreeRDP's reference implementation (parity fixture in tests/fixtures). The remaining
/// production constraint is the single persistent ClearCodec encoder for every tile — the
/// mixed-encoder variant rendered black on real clients. Set `CLAWRDP_RAW_PROGRESSIVE=0` to
/// force the ClearCodec-only path if a client misbehaves.
fn progressive_enabled() -> bool {
    use std::sync::OnceLock;
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("CLAWRDP_RAW_PROGRESSIVE").map(|v| v != "0").unwrap_or(true)
    })
}
/// RLGR1 scratch space per component. A worst-case 4096-coefficient component needs well
/// under 48 KiB; our RLGR1 writer reports overflow instead of panicking anyway.
const RLGR_SCRATCH: usize = 48 * 1024;
/// EGFX codec context id for RemoteFX Progressive (0, matching the CONTEXT block's ctxId).
const PROGRESSIVE_CONTEXT: u32 = 0;

/// RemoteFX Progressive base quantization tables for the hybrid path, from highest fidelity
/// (tier 0) to lowest. Each nibble is a quantization exponent; after the color conversion's
/// fixed-point scaling (see `ProgressiveScratch::encode_tile`) a subband is right-shifted by
/// `q - 1` bits. Every value stays in 6..=15: RDP clients (FreeRDP checks this explicitly)
/// reject base quantization outside that range.
///
/// Tier 0 keeps every band at the finest legal value (6), so even full-amplitude
/// high-frequency detail stays close to the source. Tier 1 is the default table Microsoft's
/// RDP server and FreeRDP use for RemoteFX; the congestion tiers trade detail for bytes.
const RAW_QUALITY_TIERS: [ComponentCodecQuant; 4] = [
    // LL3, HL3, LH3, HH3, HL2, LH2, HH2, HL1, LH1, HH1
    ComponentCodecQuant { ll3: 6, hl3: 6, lh3: 6, hh3: 6, hl2: 6, lh2: 6, hh2: 6, hl1: 6, lh1: 6, hh1: 6 },
    ComponentCodecQuant { ll3: 6, hl3: 6, lh3: 6, hh3: 6, hl2: 7, lh2: 7, hh2: 8, hl1: 8, lh1: 8, hh1: 9 },
    ComponentCodecQuant { ll3: 7, hl3: 7, lh3: 7, hh3: 7, hl2: 8, lh2: 8, hh2: 9, hl1: 9, lh1: 9, hh1: 10 },
    ComponentCodecQuant { ll3: 8, hl3: 8, lh3: 8, hh3: 8, hl2: 9, lh2: 9, hh2: 10, hl1: 10, lh1: 10, hh1: 11 },
];

/// Human-readable quality tier names for logs and the host's stats readout.
pub const RAW_QUALITY_NAMES: [&str; 4] = ["ultra", "high", "medium", "low"];

/// Congestion-driven quality tier for the hybrid raw path, shaped like `AdaptiveBitrate` on
/// the host: back off quickly (one tier per congested second), recover one tier after five
/// healthy seconds. Congestion is inferred from frames dropped for backpressure, frames in
/// flight, and ack latency relative to the best latency seen this session (so a slow but
/// steady link is not mistaken for a congested one).
#[derive(Debug)]
struct RawQuality {
    tier: usize,
    best_ack_us: u32,
    healthy_since: Option<Instant>,
    dropped_at_eval: u64,
    evaluated_at: Option<Instant>,
}

impl RawQuality {
    const MAX_TIER: usize = RAW_QUALITY_TIERS.len() - 1;
    const EVAL_INTERVAL: Duration = Duration::from_secs(1);
    const RECOVER_AFTER: Duration = Duration::from_secs(5);

    fn new() -> Self {
        Self {
            tier: 0,
            best_ack_us: 0,
            healthy_since: None,
            dropped_at_eval: 0,
            evaluated_at: None,
        }
    }

    /// Feeds the session's current counters; returns the new tier if it changed.
    fn update(&mut self, now: Instant, in_flight: u32, ack_latency_us: u32, dropped: u64) -> Option<usize> {
        if ack_latency_us > 0 && (self.best_ack_us == 0 || ack_latency_us < self.best_ack_us) {
            self.best_ack_us = ack_latency_us;
        }
        let Some(last) = self.evaluated_at else {
            self.evaluated_at = Some(now);
            self.dropped_at_eval = dropped;
            return None;
        };
        if now.saturating_duration_since(last) < Self::EVAL_INTERVAL {
            return None;
        }
        self.evaluated_at = Some(now);
        let new_drops = dropped.saturating_sub(self.dropped_at_eval);
        self.dropped_at_eval = dropped;
        let latency_limit = self.best_ack_us.saturating_mul(3).max(250_000);
        let congested = new_drops > 0 || in_flight > 4 || ack_latency_us > latency_limit;
        let previous = self.tier;
        if congested {
            self.tier = (self.tier + 1).min(Self::MAX_TIER);
            self.healthy_since = None;
        } else if self.tier > 0 {
            match self.healthy_since {
                None => self.healthy_since = Some(now),
                Some(since) if now.saturating_duration_since(since) >= Self::RECOVER_AFTER => {
                    self.tier -= 1;
                    self.healthy_since = Some(now);
                }
                Some(_) => {}
            }
        }
        (self.tier != previous).then_some(self.tier)
    }
}

/// Counters for the stats readout. All monotonic within a session.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct VideoStats {
    pub frames_sent: u64,
    pub bytes_sent: u64,
    pub frames_dropped: u64,
    pub frames_acked: u64,
    pub frames_in_flight: u32,
    /// Smoothed time from sending a frame to the client acknowledging it (decode included),
    /// in microseconds; 0 until the first ack. The main congestion signal for adaptive bitrate.
    pub ack_latency_us: u32,
    /// Raw/hybrid path: current RemoteFX Progressive quality tier (index into
    /// [`RAW_QUALITY_NAMES`]); 0 (ultra) on the H.264 path and before any congestion.
    pub raw_tier: u8,
    pub pressure: u8,
    pub audio_active: u8,
    pub bitmap: u8,
}

// ---------------------------------------------------------------------------
// RemoteFX Progressive first-pass encoder (DWT + base quantization + RLGR1)
// ---------------------------------------------------------------------------
//
// IronRDP 0.9.0 ships the DWT, the coefficient layout and the RLGR1 *decoder*, but its
// `encode_first_pass` routes through an RLGR1 encoder that desynchronises from the
// decoder after the first zero coefficient in Golomb-Rice mode: it adapts `kp` with
// UP_GR (4) where MS-RDPRFX and every decoder (FreeRDP's `rlgr_decode`, IronRDP's own
// `rlgr::decode`) use UQ_GR (3) (fixed upstream in IronRDP master). Streams from it are
// undecodable, so the hybrid path encodes the three components itself, mirroring
// FreeRDP's `rfx_encode_component` / `progressive_encode_component`:

const RLGR_KP_MAX: u32 = 80;
const RLGR_LS_GR: u32 = 3;
const RLGR_UP_GR: u32 = 4;
const RLGR_DN_GR: u32 = 6;
const RLGR_UQ_GR: u32 = 3;
const RLGR_DQ_GR: u32 = 3;

/// `(offset, count)` of each subband in the standard 64×64 DWT layout, in
/// `ComponentCodecQuant::for_band` order: HL1, LH1, HH1, HL2, LH2, HH2, HL3, LH3, HH3, LL3.
const PROGRESSIVE_BANDS: [(usize, usize); 10] = [
    (0, 1024),
    (1024, 1024),
    (2048, 1024),
    (3072, 256),
    (3328, 256),
    (3584, 256),
    (3840, 64),
    (3904, 64),
    (3968, 64),
    (4032, 64),
];

/// MSB-first bit writer into a fixed buffer. Once the buffer is full it keeps counting
/// the bits that would be needed (so the caller can report failure without panicking).
struct RlgrBitWriter<'a> {
    buf: &'a mut [u8],
    bit_len: usize,
    overflow: bool,
}

impl<'a> RlgrBitWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        buf.fill(0);
        Self {
            buf,
            bit_len: 0,
            overflow: false,
        }
    }

    fn put_bit(&mut self, bit: bool) {
        if self.bit_len < self.buf.len() * 8 {
            if bit {
                self.buf[self.bit_len / 8] |= 1 << (7 - (self.bit_len % 8));
            }
        } else {
            self.overflow = true;
        }
        self.bit_len += 1;
    }

    fn put_bits(&mut self, count: usize, value: u32) {
        for shift in (0..count).rev() {
            self.put_bit((value >> shift) & 1 != 0);
        }
    }

    fn put_ones(&mut self, count: usize) {
        for _ in 0..count {
            self.put_bit(true);
        }
    }

    fn bytes(&self) -> usize {
        self.bit_len.div_ceil(8)
    }
}

fn rlgr_code_gr(bits: &mut RlgrBitWriter<'_>, krp: &mut u32, value: u32) {
    let kr = *krp >> RLGR_LS_GR;
    let quotient = value >> kr;
    bits.put_ones(quotient as usize);
    bits.put_bit(false);
    if kr != 0 {
        bits.put_bits(kr as usize, value & ((1 << kr) - 1));
    }
    if quotient == 0 {
        *krp = krp.saturating_sub(2);
    } else if quotient > 1 {
        *krp = (*krp + quotient).min(RLGR_KP_MAX);
    }
}

/// RLGR1 entropy coding (MS-RDPRFX 2.2.3.1.7) of 4096 coefficients. Returns the encoded
/// byte count, or `None` if `out` is too small.
fn rlgr1_encode(input: &[i16], out: &mut [u8]) -> Option<usize> {
    let mut k: u32 = 1;
    let mut kp: u32 = k << RLGR_LS_GR;
    let mut krp: u32 = 1 << RLGR_LS_GR;
    let mut bits = RlgrBitWriter::new(out);
    let mut i = 0;
    while i < input.len() {
        if k != 0 {
            // Run-length mode: count zeros, then code the non-zero value that ends the run.
            // FreeRDP reference behaviour (rfx_rlgr.c): a zero run that reaches the end of the
            // input still emits the terminator, the k-bit remainder and a trailing "0" symbol
            // (sign 0 + GR code 0) — "otherwise mstsc will crash".
            let mut zeros: u32 = 0;
            while i < input.len() && input[i] == 0 {
                zeros += 1;
                i += 1;
            }
            let mut run_max: u32 = 1 << k;
            while zeros >= run_max {
                bits.put_bit(false);
                zeros -= run_max;
                kp = (kp + RLGR_UP_GR).min(RLGR_KP_MAX);
                k = kp >> RLGR_LS_GR;
                run_max = 1 << k;
            }
            bits.put_bit(true);
            bits.put_bits(k as usize, zeros);
            // The value that ended the run: the next unconsumed coefficient, or the phantom
            // zero at end of stream.
            let value = if i < input.len() {
                let value = input[i];
                i += 1;
                value
            } else {
                0
            };
            let magnitude = u32::from(value.unsigned_abs());
            bits.put_bit(value < 0);
            rlgr_code_gr(&mut bits, &mut krp, magnitude.saturating_sub(1));
            kp = kp.saturating_sub(RLGR_DN_GR);
            k = kp >> RLGR_LS_GR;
        } else {
            // Golomb-Rice mode: one value at a time.
            let value = input[i];
            i += 1;
            let two_mag_sign = u32::from(value.unsigned_abs()) * 2 - u32::from(value < 0);
            rlgr_code_gr(&mut bits, &mut krp, two_mag_sign);
            if two_mag_sign == 0 {
                kp = (kp + RLGR_UQ_GR).min(RLGR_KP_MAX);
            } else {
                kp = kp.saturating_sub(RLGR_DQ_GR);
            }
            k = kp >> RLGR_LS_GR;
        }
    }
    if bits.overflow {
        None
    } else {
        Some(bits.bytes())
    }
}

/// Encodes one 4096-coefficient component: forward DWT, base quantization (right-shift
/// toward zero by `q - 1` per band), LL3 delta coding and RLGR1. The progressive quality
/// pass is lossless (BitPos 0 for every band), so `TILE_SIMPLE` carries the full detail
/// left after base quantization and needs no upgrade passes.
fn encode_progressive_component(
    coefficients: &mut [i16],
    out: &mut [u8],
    base_quant: &ComponentCodecQuant,
) -> Option<usize> {
    let mut temp = [0i16; COEFFICIENTS_PER_COMPONENT];
    dwt::encode(coefficients, &mut temp);
    for (band_idx, &(offset, count)) in PROGRESSIVE_BANDS.iter().enumerate() {
        let shift = base_quant.for_band(band_idx).saturating_sub(1);
        if shift == 0 {
            continue;
        }
        for coeff in &mut coefficients[offset..offset + count] {
            let value = i32::from(*coeff);
            let shifted = if value >= 0 { value >> shift } else { -((-value) >> shift) };
            *coeff = shifted as i16;
        }
    }
    subband_reconstruction::encode(&mut coefficients[4032..]);
    rlgr1_encode(coefficients, out)
}

/// One changed 64×64 tile encoded as a RemoteFX Progressive `TILE_SIMPLE`: three RLGR1
/// component streams plus the pixel rect the client may blit (edge tiles are smaller).
struct ProgressiveTileData {
    x_idx: u16,
    y_idx: u16,
    rect: RfxRectangle,
    y: Vec<u8>,
    cb: Vec<u8>,
    cr: Vec<u8>,
}

/// Reusable buffers for encoding one progressive tile at a time (no per-tile allocations
/// besides the three output streams that end up on the wire).
struct ProgressiveScratch {
    rgba: Vec<u8>,
    y: Vec<i16>,
    cb: Vec<i16>,
    cr: Vec<i16>,
    out_y: Vec<u8>,
    out_cb: Vec<u8>,
    out_cr: Vec<u8>,
}

impl ProgressiveScratch {
    fn new() -> Self {
        Self {
            rgba: vec![0u8; TILE * TILE * 4],
            y: vec![0i16; COEFFICIENTS_PER_COMPONENT],
            cb: vec![0i16; COEFFICIENTS_PER_COMPONENT],
            cr: vec![0i16; COEFFICIENTS_PER_COMPONENT],
            out_y: vec![0u8; RLGR_SCRATCH],
            out_cb: vec![0u8; RLGR_SCRATCH],
            out_cr: vec![0u8; RLGR_SCRATCH],
        }
    }

    /// Encodes a `tw`×`th` BGRA tile (tightly packed, top-left of the 64×64 grid cell) as
    /// `TILE_SIMPLE` at base quantization `quant` and full progressive quality. Pixels outside
    /// the valid rect are edge-replicated so the DWT sees no artificial cliff; the client
    /// clips the blit to `rect` anyway.
    fn encode_tile(
        &mut self,
        tile: &[u8],
        tw: usize,
        th: usize,
        x_idx: u16,
        y_idx: u16,
        quant: &ComponentCodecQuant,
    ) -> Option<ProgressiveTileData> {
        if tw == 0 || th == 0 || tile.len() < tw * th * 4 {
            return None;
        }
        for y in 0..TILE {
            let sy = y.min(th - 1);
            for x in 0..TILE {
                let sx = x.min(tw - 1);
                let src = (sy * tw + sx) * 4;
                let dst = (y * TILE + x) * 4;
                // BGRA in, RGBA out (`rgba_to_ycbcr` reads R, G, B at offsets 0, 1, 2).
                self.rgba[dst] = tile[src + 2];
                self.rgba[dst + 1] = tile[src + 1];
                self.rgba[dst + 2] = tile[src];
                self.rgba[dst + 3] = 0xFF;
            }
        }
        rgba_to_ycbcr(&self.rgba, &mut self.y, &mut self.cb, &mut self.cr);
        // MS-RDPEGFX progressive coefficients are 11.5 fixed point: the color conversion
        // produces signed 8-bit Y/Cb/Cr and the DWT/quantization work on values scaled by 32
        // (FreeRDP's yCbCrToRGB_16s8u shifts by 5; the base quant table's 6..=15 range maps to
        // right-shifts of q - 6 after that scaling). IronRDP's `rgba_to_ycbcr` leaves the
        // samples unscaled, so scale them here to stay wire-compatible with real clients.
        for sample in self.y.iter_mut().chain(self.cb.iter_mut()).chain(self.cr.iter_mut()) {
            *sample = sample.saturating_mul(32);
        }
        let y_len = encode_progressive_component(&mut self.y, &mut self.out_y, quant)?;
        let cb_len = encode_progressive_component(&mut self.cb, &mut self.out_cb, quant)?;
        let cr_len = encode_progressive_component(&mut self.cr, &mut self.out_cr, quant)?;
        Some(ProgressiveTileData {
            x_idx,
            y_idx,
            rect: RfxRectangle {
                x: x_idx * TILE as u16,
                y: y_idx * TILE as u16,
                width: tw as u16,
                height: th as u16,
            },
            y: self.out_y[..y_len].to_vec(),
            cb: self.out_cb[..cb_len].to_vec(),
            cr: self.out_cr[..cr_len].to_vec(),
        })
    }
}

/// Builds one RemoteFX Progressive bitmap stream for a frame: SYNC, CONTEXT, FRAME_BEGIN,
/// one REGION holding every `TILE_SIMPLE` tile with its rect and the shared quant table, and
/// FRAME_END. `TILE_SIMPLE` is self-contained per tile (no dependency on earlier frames), so
/// a dropped frame can never leave the client's progressive state stale.
fn build_progressive_stream(
    tiles: &[ProgressiveTileData],
    quant: &ComponentCodecQuant,
    frame_index: u32,
) -> Option<Vec<u8>> {
    let mut rects = Vec::with_capacity(tiles.len());
    let mut region_tiles = Vec::with_capacity(tiles.len());
    for tile in tiles {
        rects.push(tile.rect.clone());
        region_tiles.push(ProgressiveTile::Simple(TileSimple {
            quant_idx_y: 0,
            quant_idx_cb: 0,
            quant_idx_cr: 0,
            x_idx: tile.x_idx,
            y_idx: tile.y_idx,
            flags: 0,
            y_data: &tile.y,
            cb_data: &tile.cb,
            cr_data: &tile.cr,
            tail_data: &[],
        }));
    }
    let region = ProgressiveRegion {
        tile_size: TILE as u8,
        rects,
        quant_vals: vec![*quant],
        quant_prog_vals: Vec::new(),
        flags: 0,
        tiles: region_tiles,
    };
    let blocks = [
        ProgressiveBlock::Sync(ProgressiveSyncPdu),
        ProgressiveBlock::Context(ProgressiveContextPdu {
            context_id: PROGRESSIVE_CONTEXT as u8,
            tile_size: TILE as u16,
            flags: 0,
        }),
        ProgressiveBlock::FrameBegin(ProgressiveFrameBeginPdu {
            frame_index,
            region_count: 1,
        }),
        ProgressiveBlock::Region(region),
        ProgressiveBlock::FrameEnd(ProgressiveFrameEndPdu),
    ];
    match encode_progressive_stream(&blocks) {
        Ok(stream) => Some(stream),
        Err(error) => {
            warn!(%error, "Failed to encode RemoteFX Progressive stream");
            None
        }
    }
}

/// Shared between the EGFX factory/handler (IronRDP side) and the FFI (host side).
pub struct VideoSession {
    sink: EventSink,
    inner: Mutex<Inner>,
    // Touched from handler callbacks (pipeline mutex held): atomics only.
    channel_open: AtomicBool,
    pub(crate) ack_suspended: AtomicBool,
    pressure: std::sync::atomic::AtomicU8,
    last_audio: Mutex<Option<Instant>>,
    audio_pressure: Mutex<Option<Instant>>,
    session_size: AtomicU32,
    frames_acked: AtomicU64,
    pub(crate) suppressed: Arc<AtomicBool>,
    /// Send time per in-flight frame id. Its own lock: taken from the handler (pipeline mutex
    /// held) and from `submit_h264` *after* the pipeline mutex is released, never nested.
    send_times: Mutex<HashMap<u32, Instant>>,
    ack_latency_us: AtomicU32,
    /// Whether the negotiated EGFX capabilities allow AVC420 (set before `VideoStart`).
    avc: AtomicBool,
}

struct Inner {
    handle: Option<GfxServerHandle>,
    bitmap: Option<tokio::sync::mpsc::Sender<ironrdp_server::DisplayUpdate>>,
    bitmap_due: Option<Instant>,
    sender: Option<UnboundedSender<ServerEvent>>,
    surface: Option<u16>,
    need_keyframe: bool,
    foreground_repaint: bool,
    started: Instant,
    frames_sent: u64,
    bytes_sent: u64,
    frames_dropped: u64,
    /// Raw path: what the client's surface currently shows (tightly packed BGRA at the session
    /// size), or empty if the next frame must be sent whole.
    shown: Vec<u8>,
    clear: ClearCodecEncoder,
    /// Input-latency governor state: true while the EGFX in-flight cap is lowered to one
    /// frame because the client acks slowly (software decode of near-lossless tiles).
    /// Current in-flight cap (sized from ack latency; see submit_bgra).
    inflight_cap: u32,
    raw_flow: RawFlow,
    /// Per-session codec mix: Progressive tiles are DWT-heavy for software decoders, so
    /// when the client acks slowly at low traffic (decode-bound), the session drops them
    /// and serves pure ClearCodec (near-trivial to decode). True = hybrid allowed.
    progressive_allowed: bool,
    /// Consecutive high-latency submissions while hybrid is on (decode-bound detector).
    slow_hybrid_frames: u32,
    last_hybrid_ack: u64,
    /// Next ClearCodec `seqNumber`; advanced only for streams actually sent.
    clear_seq: u8,
    /// Raw path: congestion-driven RemoteFX Progressive quality tier.
    raw_quality: RawQuality,
    /// Raw path: next progressive `frameIndex`; advanced only for streams actually sent.
    progressive_frame: u32,
}

fn pack(width: u16, height: u16) -> u32 {
    (u32::from(width) << 16) | u32::from(height)
}

fn unpack(v: u32) -> (u16, u16) {
    ((v >> 16) as u16, (v & 0xffff) as u16)
}

impl VideoSession {
    pub fn new(sink: EventSink) -> Self {
        Self {
            sink,
            inner: Mutex::new(Inner {
                handle: None,
                bitmap: None,
                bitmap_due: None,
                sender: None,
                surface: None,
                need_keyframe: true,
                foreground_repaint: false,
                started: Instant::now(),
                frames_sent: 0,
                bytes_sent: 0,
                frames_dropped: 0,
                shown: Vec::new(),
                clear: ClearCodecEncoder::new(),
                inflight_cap: 3,
                raw_flow: RawFlow::default(),
                progressive_allowed: true,
                slow_hybrid_frames: 0,
                last_hybrid_ack: 0,
                clear_seq: 0,
                raw_quality: RawQuality::new(),
                progressive_frame: 0,
            }),
            channel_open: AtomicBool::new(false),
            ack_suspended: AtomicBool::new(false),
            pressure: Default::default(),
            last_audio: Mutex::new(None),
            audio_pressure: Mutex::new(None),
            session_size: AtomicU32::new(pack(1920, 1080)),
            frames_acked: AtomicU64::new(0),
            suppressed: Arc::new(AtomicBool::new(false)),
            send_times: Mutex::new(HashMap::new()),
            ack_latency_us: AtomicU32::new(0),
            avc: AtomicBool::new(true),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The session loop's event sender (set once when the server is built).
    pub fn set_sender(&self, sender: UnboundedSender<ServerEvent>) {
        self.lock().sender = Some(sender);
    }

    /// Desktop size negotiated for the current session; the EGFX surface uses it.
    pub fn set_session_size(&self, width: u16, height: u16) {
        self.session_size
            .store(pack(width, height), Ordering::Release);
    }

    pub fn session_size(&self) -> (u16, u16) {
        unpack(self.session_size.load(Ordering::Acquire))
    }

    pub(crate) fn set_pressure(&self, level: u8) {
        self.pressure.store(level, Ordering::Relaxed);
    }

    // Only use transport-level feedback here. A slow client mixer is
    // not network congestion and must never lower the graphics budget.
    pub(crate) fn note_audio_pressure(&self) {
        *self.audio_pressure.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    fn link_pressure(&self) -> u8 {
        if self.audio_pressure.lock().unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| t.elapsed() < Duration::from_millis(750)) {
            return 2;
        }
        self.pressure.load(Ordering::Relaxed)
    }

    pub(crate) fn note_audio(&self) {
        *self.last_audio.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    pub(crate) fn invalidate_desktop(&self) {
        let mut inner = self.lock();
        inner.need_keyframe = true;
        inner.shown.clear();
    }

    pub(crate) fn bitmap_output(&self) -> tokio::sync::mpsc::Receiver<ironrdp_server::DisplayUpdate> {
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        self.lock().bitmap = Some(tx);
        rx
    }

    pub(crate) fn streaming(&self) -> bool {
        self.channel_open.load(Ordering::Acquire)
    }

    pub(crate) fn start_bitmap(&self) {
        self.on_close();
        {
            let mut inner = self.lock();
            inner.handle = None;
            inner.surface = None;
            inner.shown.clear();
            inner.bitmap_due = Some(Instant::now());
            inner.frames_sent = 0;
            inner.frames_dropped = 0;
            inner.bytes_sent = 0;
        }
        self.frames_acked.store(0, Ordering::Release);
        self.ack_latency_us.store(0, Ordering::Release);
        self.send_times.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.avc.store(false, Ordering::Release);
        self.channel_open.store(true, Ordering::Release);
        let (width, height) = self.session_size();
        warn!(width, height, "TCP bitmap recovery active");
        (self.sink)(CoreEvent::VideoStart { width, height });
    }

    // A static desktop has no outstanding frame. A minimized desktop must
    // keep playing audio even though the client deliberately stopped video.
    pub(crate) fn video_behind(&self) -> bool {
        !self.ack_suspended.load(Ordering::Acquire) && !self.suppressed.load(Ordering::Acquire) &&
            self.send_times.lock().unwrap_or_else(|e| e.into_inner()).values()
                .any(|sent| sent.elapsed() > Duration::from_secs(2))
    }

    /// A new connection built its pipeline: forget the previous session's state.
    pub fn attach(&self, handle: GfxServerHandle) {
        {
            let mut inner = self.lock();
            inner.inflight_cap = 3;
            inner.raw_flow = RawFlow::default();
            inner.progressive_allowed = true;
            inner.last_hybrid_ack = 0;
            inner.slow_hybrid_frames = 0;
        }
        let mut inner = self.lock();
        self.ack_suspended.store(false, Ordering::Release);
        inner.handle = Some(handle);
        inner.bitmap_due = None;
        inner.surface = None;
        inner.need_keyframe = true;
        inner.foreground_repaint = false;
        inner.started = Instant::now();
        inner.frames_sent = 0;
        inner.bytes_sent = 0;
        inner.frames_dropped = 0;
        inner.shown.clear();
        inner.clear = ClearCodecEncoder::new();
        inner.clear_seq = 0;
        inner.raw_quality = RawQuality::new();
        inner.progressive_frame = 0;
        self.avc.store(true, Ordering::Release);
        self.frames_acked.store(0, Ordering::Release);
        self.ack_latency_us.store(0, Ordering::Release);
        self.send_times
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// The client asked for a new desktop size (Display Control). The next keyframe at that size
    /// recreates the surface (ResetGraphics); frames still arriving at the old size are refused.
    pub fn request_resize(&self, width: u16, height: u16, scale_percent: u32) {
        if self.session_size() == (width, height) {
            return;
        }
        self.set_session_size(width, height);
        {
            let mut inner = self.lock();
            inner.surface = None;
            inner.need_keyframe = true;
            inner.shown.clear();
        }
        if self.channel_open.load(Ordering::Acquire) {
            info!(width, height, scale_percent, "Resizing video");
            (self.sink)(CoreEvent::VideoResize {
                width,
                height,
                scale_percent,
            });
        }
    }

    /// Handler callback: capabilities negotiated, frames may flow. `avc` says whether the
    /// client accepts AVC420; the host reads it back through [`Self::codec`] on `VideoStart`.
    pub(crate) fn on_ready(&self, avc: bool) {
        let (w, h) = self.session_size();
        self.avc.store(avc, Ordering::Release);
        if !self.channel_open.swap(true, Ordering::AcqRel) {
            info!(width = w, height = h, avc, "EGFX ready; requesting video");
            (self.sink)(CoreEvent::VideoStart {
                width: w,
                height: h,
            });
        }
    }

    /// Handler callback: the client acknowledged a frame. Frame ids are sequential per
    /// session and the ack is CUMULATIVE (MS-RDPEGFX 2.2.4.1: "last frame decoded"), so
    /// the acked count is the high-water mark, not a PDU counter — otherwise batched acks
    /// inflate `in_flight` and every congestion signal misfires.
    pub(crate) fn on_frame_ack(&self, frame_id: u32) {
        // Frame ids are 0-based and sequential, so "everything up to frame_id" is
        // frame_id + 1 frames.

        let sent_at = {
            let mut times = self.send_times.lock().unwrap_or_else(|e| e.into_inner());
            let sent = times.remove(&frame_id);
            if sent.is_some() { times.retain(|id, _| *id > frame_id); }
            sent
        };
        if let Some(sent_at) = sent_at {
            self.frames_acked.fetch_max(u64::from(frame_id) + 1, Ordering::AcqRel);
            if frame_id == 0 { info!(elapsed_ms = ?sent_at.elapsed().as_millis(), "First desktop frame acknowledged"); }
            let sample = u32::try_from(sent_at.elapsed().as_micros()).unwrap_or(u32::MAX);
            if sample >= 1_000_000 {
                info!(frame_id, ack_ms = sample / 1000, "Delayed EGFX frame acknowledgement");
            }
            // EWMA with alpha 1/8: smooth enough to ignore single hiccups, quick enough to react.
            let old = self.ack_latency_us.load(Ordering::Acquire);
            let new = if old == 0 {
                sample
            } else {
                old - old / 8 + sample / 8
            };
            self.ack_latency_us.store(new, Ordering::Release);
        }
    }

    /// Handler callback, or session end: the graphics channel is gone.
    pub(crate) fn on_close(&self) {
        if self.channel_open.swap(false, Ordering::AcqRel) {
            info!("EGFX closed; stopping video");
            (self.sink)(CoreEvent::VideoStop);
        }
    }

    /// Called by the accept loop when a connection ends.
    pub fn session_ended(&self) {
        self.on_close();
        {
            let mut inner = self.lock();
            inner.inflight_cap = 3;
        }
        let mut inner = self.lock();
        inner.handle = None;
        inner.surface = None;
        inner.need_keyframe = true;
        inner.shown.clear();
    }

    /// How the host must submit frames for the current session.
    pub fn codec(&self) -> VideoCodec {
        if self.avc.load(Ordering::Acquire) {
            VideoCodec::H264
        } else {
            VideoCodec::Raw
        }
    }

    /// Cheap check the host can make before spending time encoding.
    pub fn can_accept(&self) -> bool {
        if !self.channel_open.load(Ordering::Acquire) {
            return false;
        }
        let mut inner = self.lock();
        if let Some(due) = inner.bitmap_due {
            return Instant::now() >= due && inner.bitmap.as_ref().is_some_and(|tx| tx.capacity() > 0);
        }
        let Some(handle) = inner.handle.clone() else { return false };
        let Ok(gfx) = handle.try_lock() else { return false };
        if !gfx.is_ready() { return false; }
        if self.avc.load(Ordering::Acquire) {
            // With live audio, avoid feeding three more frames into a
            // stalled reliable UDP stream. Preserve foreground IDR credit.
            if !inner.foreground_repaint && !self.ack_suspended.load(Ordering::Acquire)
                && self.link_pressure() >= 2 && gfx.frames_in_flight() >= 1
                && self.last_audio.lock().unwrap_or_else(|e| e.into_inner())
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
                return false;
            }
            // A minimized client may still owe ACKs for the old desktop. Reserve
            // at most one extra slot for its first foreground IDR.
            return !gfx.should_backpressure()
                || (inner.foreground_repaint && gfx.frames_in_flight() < inner.inflight_cap + 1);
        }
        self.raw_allowed(&mut inner, &gfx)
    }

    fn raw_allowed(&self, inner: &mut Inner, gfx: &GraphicsPipelineServer) -> bool {
        inner.raw_flow.poll(
            Instant::now(),
            self.frames_acked.load(Ordering::Acquire),
            gfx.frames_in_flight(),
            gfx.should_backpressure(),
            self.suppressed.load(Ordering::Relaxed),
            gfx.client_queue_depth(),
        )
    }

    pub fn stats(&self) -> VideoStats {
        let inner = self.lock();
        let acked = self.frames_acked.load(Ordering::Acquire);
        VideoStats {
            frames_sent: inner.frames_sent,
            bytes_sent: inner.bytes_sent,
            frames_dropped: inner.frames_dropped,
            frames_acked: acked,
            frames_in_flight: u32::try_from(inner.frames_sent.saturating_sub(acked))
                .unwrap_or(u32::MAX),
            ack_latency_us: self.ack_latency_us.load(Ordering::Acquire),
            raw_tier: u8::try_from(inner.raw_quality.tier).unwrap_or(u8::MAX),
            pressure: self.link_pressure(),
            audio_active: u8::from(self.last_audio.lock().unwrap_or_else(|e| e.into_inner())
                .is_some_and(|at| at.elapsed() < Duration::from_secs(1))),
            bitmap: u8::from(inner.bitmap_due.is_some()),
        }
    }

    /// Queues one H.264 access unit (Annex-B, with SPS/PPS on keyframes) encoded for a
    /// `width`×`height` desktop. Frames for any other size (in flight across a resize) are
    /// refused with `NotReady`, since they would not fit the client's surface.
    pub fn submit_h264(
        &self,
        data: &[u8],
        keyframe: bool,
        width: u16,
        height: u16,
    ) -> SubmitResult {
        if data.is_empty() || !self.channel_open.load(Ordering::Acquire) {
            return SubmitResult::NotReady;
        }
        if !self.avc.load(Ordering::Acquire) {
            // The client can't decode H.264; sending it is what makes it disconnect.
            return SubmitResult::NotReady;
        }
        if (width, height) != self.session_size() {
            debug!(width, height, session = ?self.session_size(), "Dropping frame for a stale size");
            return SubmitResult::NotReady;
        }
        let mut inner = self.lock();
        let (Some(handle), Some(sender)) = (inner.handle.clone(), inner.sender.clone()) else {
            return SubmitResult::NotReady;
        };
        if inner.need_keyframe && !keyframe {
            inner.frames_dropped += 1;
            return SubmitResult::NeedKeyframe;
        }

        let (w, h) = self.session_size();
        let timestamp_ms = u32::try_from(inner.started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let (frame_id, channel_id, messages) = {
            let mut gfx = handle.lock().unwrap_or_else(|e| e.into_inner());
            if !gfx.is_ready() {
                return SubmitResult::NotReady;
            }
            let Some(surface) = Self::ensure_surface(&mut inner, &mut gfx, w, h) else {
                return SubmitResult::NotReady;
            };
            let region = Avc420Region {
                left: 0,
                top: 0,
                right: w.saturating_sub(1),
                bottom: h.saturating_sub(1),
                quantization_parameter: 22,
                quality: 100,
            };
            let extra = inner.foreground_repaint && keyframe && gfx.should_backpressure()
                && gfx.frames_in_flight() == inner.inflight_cap;
            if extra {
                gfx.set_max_frames_in_flight(inner.inflight_cap + 1);
            }
            let frame_id = gfx.send_avc420_frame(surface, data, &[region], timestamp_ms);
            if extra {
                gfx.set_max_frames_in_flight(inner.inflight_cap);
            }
            (frame_id, gfx.channel_id(), gfx.drain_output())
        };
        let sent = frame_id.is_some();
        if let Some(frame_id) = frame_id {
            self.record_send(frame_id);
        }

        Self::post(&sender, channel_id, messages);

        if sent {
            inner.need_keyframe = false;
            inner.foreground_repaint = false;
            inner.frames_sent += 1;
            inner.bytes_sent += data.len() as u64;
            SubmitResult::Sent
        } else {
            inner.need_keyframe = true;
            inner.frames_dropped += 1;
            SubmitResult::NeedKeyframe
        }
    }

    /// The EGFX surface for the session size, creating it (ResetGraphics with one primary
    /// monitor, then a surface mapped at (0,0)) if there is none yet.
    fn ensure_surface(
        inner: &mut Inner,
        gfx: &mut GraphicsPipelineServer,
        w: u16,
        h: u16,
    ) -> Option<u16> {
        if let Some(id) = inner.surface {
            return Some(id);
        }
        let monitor = Monitor {
            left: 0,
            top: 0,
            right: i32::from(w) - 1,
            bottom: i32::from(h) - 1,
            flags: MonitorFlags::PRIMARY,
        };
        gfx.resize_with_monitors(w, h, vec![monitor]);
        let Some(id) = gfx.create_surface(w, h) else {
            warn!("EGFX surface creation failed");
            return None;
        };
        gfx.map_surface_to_output(id, 0, 0);
        debug!(surface = id, w, h, "EGFX surface ready");
        inner.surface = Some(id);
        // A new surface starts blank: the raw path must repaint everything.
        inner.shown.clear();
        Some(id)
    }

    fn record_send(&self, frame_id: u32) {
        let mut times = self.send_times.lock().unwrap_or_else(|e| e.into_inner());
        // Bounded: a client that stops acking must not grow this forever.
        if times.len() > 256 {
            times.clear();
        }
        times.insert(frame_id, Instant::now());
    }

    /// Posts drained EGFX output to the session loop.
    fn post(
        sender: &UnboundedSender<ServerEvent>,
        channel_id: Option<u32>,
        messages: Vec<ironrdp_dvc::DvcMessage>,
    ) {
        if !messages.is_empty()
            && let Some(channel_id) = channel_id
        {
            match ironrdp_dvc::encode_dvc_messages(
                channel_id,
                messages,
                ChannelFlags::SHOW_PROTOCOL,
            ) {
                Ok(messages) => {
                    let _ = sender.send(ServerEvent::Egfx(EgfxServerMessage::SendMessages {
                        channel_id,
                        messages,
                    }));
                }
                Err(e) => warn!(error = %e, "Failed to encode EGFX messages"),
            }
        }
    }

    /// Queues one raw frame for a client without AVC (see [`VideoCodec::Raw`]): `data` is
    /// 32-bit BGRA (alpha ignored), rows top-down, `stride` bytes apart; only the top-left
    /// `width`×`height` pixels are read. Frames for any size other than the session size are
    /// refused with `NotReady`, as is everything while the session uses H.264.
    ///
    /// Only tiles that differ from what the client already shows are encoded. A frame that
    /// can't be sent (backpressure) is simply dropped: the next one is diffed against what the
    /// client really has, so nothing is lost. `Sent` is also returned when nothing changed.
    pub fn submit_bgra(&self, data: &[u8], width: u16, height: u16, stride: usize) -> SubmitResult {
        self.submit_damage(
            data,
            width,
            height,
            stride,
            &[],
            false,
            &mut CtRawStats::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn submit_damage(
        &self,
        data: &[u8],
        width: u16,
        height: u16,
        stride: usize,
        mask: &[u8],
        audit: bool,
        stats: &mut CtRawStats,
    ) -> SubmitResult {
        if !self.channel_open.load(Ordering::Acquire) || self.avc.load(Ordering::Acquire) {
            return SubmitResult::NotReady;
        }
        if (width, height) != self.session_size() {
            debug!(width, height, session = ?self.session_size(), "Dropping frame for a stale size");
            return SubmitResult::NotReady;
        }
        let (w, h) = (usize::from(width), usize::from(height));
        let row = w * 4;
        if w == 0
            || h == 0
            || stride < row
            || data.len() < stride.saturating_mul(h - 1).saturating_add(row)
        {
            warn!(
                width,
                height,
                stride,
                len = data.len(),
                "Raw frame has a bad layout"
            );
            return SubmitResult::NotReady;
        }

        let mut inner = self.lock();
        if let Some(due) = inner.bitmap_due {
            // The legacy bitmap path is a last resort. Bound both the number
            // of queued frames and the rate, and only commit accepted damage.
            let Some(tx) = inner.bitmap.clone() else { return SubmitResult::NotReady };
            if Instant::now() < due { return SubmitResult::NotReady; }
            let Ok(slot) = tx.try_reserve() else { return SubmitResult::NotReady };
            let frame = Frame { data, width: w, height: h, stride };
            let changes = frame.changes(&inner.shown, &[], false, stats);
            inner.bitmap_due = Some(Instant::now() + Duration::from_millis(200));
            if changes.is_empty() { return SubmitResult::Sent; }
            let (mut left, mut top, mut right, mut bottom) = (w, h, 0, 0);
            for &(x, y) in &changes {
                left = left.min(x);
                top = top.min(y);
                right = right.max((x + TILE).min(w));
                bottom = bottom.max((y + TILE).min(h));
            }
            let pitch = (right - left) * 4;
            let mut pixels = Vec::with_capacity(pitch * (bottom - top));
            for y in top..bottom {
                pixels.extend_from_slice(&data[y * stride + left * 4..y * stride + right * 4]);
            }
            inner.bytes_sent += pixels.len() as u64;
            inner.frames_sent += 1;
            slot.send(ironrdp_server::DisplayUpdate::Bitmap(ironrdp_server::BitmapUpdate {
                x: left as u16, y: top as u16,
                width: std::num::NonZeroU16::new((right - left) as u16).unwrap(),
                height: std::num::NonZeroU16::new((bottom - top) as u16).unwrap(),
                format: ironrdp_server::PixelFormat::BgrA32, data: pixels.into(),
                stride: std::num::NonZeroUsize::new(pitch).unwrap(),
            }));
            stats.copied = frame.commit(&mut inner.shown, &changes);
            return SubmitResult::Sent;
        }
        let (Some(handle), Some(sender)) = (inner.handle.clone(), inner.sender.clone()) else {
            return SubmitResult::NotReady;
        };
        if inner.surface.is_none() {
            inner.shown.clear();
        }

        // Congestion-driven quality tier for the progressive tiles in this frame.
        {
            let now = Instant::now();
            let acked = self.frames_acked.load(Ordering::Acquire);
            let in_flight = u32::try_from(inner.frames_sent.saturating_sub(acked)).unwrap_or(u32::MAX);
            let latency = self.ack_latency_us.load(Ordering::Acquire);
            let dropped = inner.frames_dropped;
            if let Some(tier) = inner.raw_quality.update(now, in_flight, latency, dropped) {
                let name = RAW_QUALITY_NAMES.get(tier).copied().unwrap_or("?");
                info!(tier, name, "Raw video quality tier changed");
            }
            // In-flight cap sized to SUSTAIN the frame rate at the observed ack latency.
            // The old governor dropped the cap to ONE frame when acks were slower than
            // 150 ms — but ack latency is mostly the client's intrinsic decode+present
            // time; starving the pipeline to one frame per round-trip does not reduce
            // that latency, it just collapses the frame rate to 1/ack_latency (the
            // chronic "choppy" feel). A pipeline that is `latency × fps` frames deep
            // delivers a steady stream at the same per-frame latency.
            let cap = inner.raw_flow.cap(now, latency);
            if inner.inflight_cap != cap {
                if let Some(gfx) = inner.handle.as_ref() {
                    gfx.lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .set_max_frames_in_flight(cap);
                    inner.inflight_cap = cap;
                    info!(cap, latency_us = latency, "EGFX in-flight cap sized to ack latency");
                }
            }
            // Decode-bound detector: when the client acks slowly while we send little data,
            // its software decoder can't keep up with RemoteFX Progressive tiles (inverse
            // DWT per 64x64 tile is expensive on phones). Fall back to ClearCodec-only for
            // this session - trivial to decode, slightly higher traffic. The client wins.
            // Ignore startup and never count one slow acknowledgement multiple times.
            if inner.progressive_allowed && acked >= 12 && acked != inner.last_hybrid_ack {
                inner.last_hybrid_ack = acked;
                if latency > 120_000 && in_flight <= 12 {
                    inner.slow_hybrid_frames += 1;
                    if inner.slow_hybrid_frames >= 6 {
                        inner.progressive_allowed = false;
                        inner.slow_hybrid_frames = 0;
                        warn!(
                            latency_us = latency,
                            "Sustained slow acknowledgements - serving ClearCodec only for this session"
                        );
                    }
                } else {
                    inner.slow_hybrid_frames = 0;
                }
            }
        }
        let quant = RAW_QUALITY_TIERS[inner.raw_quality.tier.min(RawQuality::MAX_TIER)];

        // Encode changed 64×64 tiles before taking the pipeline lock (encoding is the slow
        // part). Tiles ClearCodec compresses well stay lossless; photographic/high-motion
        // tiles are collected and encoded as one RemoteFX Progressive stream below.
        let mut tiles = Vec::new();
        let mut progressive = Vec::new();
        let mut clear_fallback = Vec::new();
        let frame = Frame {
            data,
            width: w,
            height: h,
            stride,
        };
        let changes = frame.changes(&inner.shown, mask, audit, stats);
        if changes.is_empty() {
            return SubmitResult::Sent;
        }
        let mut scratch = None;
        let mut bytes = 0usize;
        let mut tile_buf = Vec::with_capacity(TILE * TILE * 4);
        for &(tx, ty) in &changes {
            let th = TILE.min(h - ty);
            let tw = TILE.min(w - tx);
            tile_buf.clear();
            for y in ty..ty + th {
                tile_buf.extend_from_slice(&data[y * stride + tx * 4..y * stride + (tx + tw) * 4]);
            }
            let area = tw * th;
            // Tile sizes are bounded by the u16 session size.
            let (tw16, th16) = (tw as u16, th as u16);
            let destination = ExclusiveRectangle {
                left: tx as u16,
                top: ty as u16,
                right: (tx + tw) as u16,
                bottom: (ty + th) as u16,
            };
            // One persistent encoder for every tile, like the proven production path:
            // its output references the client-side ClearCodec cache state, and mixing
            // encoders (a throwaway per small tile) desynced that state on real clients
            // and rendered black surfaces.
            let bitmap_data = inner.clear.encode(&tile_buf, tw16, th16);
            if progressive_enabled()
                && inner.progressive_allowed
                && area > MIN_PROGRESSIVE_AREA
                && bitmap_data.len() > CLEAR_TILE_LIMIT
            {
                let x_idx = (tx / TILE) as u16;
                let y_idx = (ty / TILE) as u16;
                if let Some(encoded) = scratch
                    .get_or_insert_with(ProgressiveScratch::new)
                    .encode_tile(&tile_buf, tw, th, x_idx, y_idx, &quant)
                {
                    progressive.push(encoded);
                    clear_fallback.push((destination, bitmap_data));
                    continue;
                }
            }
            bytes += bitmap_data.len();
            tiles.push(MixedTilePayload::ClearCodec {
                destination,
                bitmap_data,
            });
        }
        let mut progressive_sent = false;
        if !progressive.is_empty() {
            let frame_index = inner.progressive_frame;
            if let Some(stream) = build_progressive_stream(&progressive, &quant, frame_index) {
                bytes += stream.len();
                tiles.push(MixedTilePayload::RemoteFxProgressive {
                    codec_context_id: PROGRESSIVE_CONTEXT,
                    progressive_data: stream,
                });
                progressive_sent = true;
            } else {
                // Keep the frame whole: fall back to the lossless ClearCodec payloads.
                for (destination, bitmap_data) in clear_fallback {
                    bytes += bitmap_data.len();
                    tiles.push(MixedTilePayload::ClearCodec {
                        destination,
                        bitmap_data,
                    });
                }
            }
        }
        if tiles.is_empty() {
            return SubmitResult::Sent;
        }
        // ClearCodec streams carry a sequence number the client checks for continuity. The
        // encoder bumps its own counter even for frames we end up dropping, so we number the
        // streams ourselves and only commit the counter once the frame is queued.
        let mut seq = inner.clear_seq;
        for tile in &mut tiles {
            if let MixedTilePayload::ClearCodec { bitmap_data, .. } = tile {
                if bitmap_data.len() > 1 {
                    bitmap_data[1] = seq;
                    seq = seq.wrapping_add(1);
                }
            }
        }

        let timestamp_ms = u32::try_from(inner.started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let (frame_id, channel_id, messages) = {
            let mut gfx = handle.lock().unwrap_or_else(|e| e.into_inner());
            if !gfx.is_ready() || !self.raw_allowed(&mut inner, &gfx) {
                return SubmitResult::NotReady;
            }
            // No surface yet implies `full` (`shown` was cleared above under the same lock).
            let Some(surface) = Self::ensure_surface(&mut inner, &mut gfx, width, height) else {
                return SubmitResult::NotReady;
            };
            // Temporarily permit exactly one additional *real* frame. Hold the
            // pipeline lock until the old cap is restored and never forge an ACK.
            let probe = gfx.should_backpressure();
            if probe {
                let limit = gfx.frames_in_flight() + 1;
                gfx.set_max_frames_in_flight(limit);
            }
            let frame_id = gfx.send_mixed_frame(surface, tiles, timestamp_ms);
            if probe {
                gfx.set_max_frames_in_flight(inner.inflight_cap);
                if frame_id.is_some() { inner.raw_flow.probe_sent(); }
            }
            (frame_id, gfx.channel_id(), gfx.drain_output())
        };
        if let Some(frame_id) = frame_id {
            self.record_send(frame_id);
        }
        Self::post(&sender, channel_id, messages);

        if frame_id.is_some() {
            inner.clear_seq = seq;
            if progressive_sent {
                inner.progressive_frame = inner.progressive_frame.wrapping_add(1);
            }
            stats.copied = frame.commit(&mut inner.shown, &changes);
            inner.frames_sent += 1;
            inner.bytes_sent += bytes as u64;
            SubmitResult::Sent
        } else {
            inner.frames_dropped += 1;
            SubmitResult::NotReady
        }
    }
}

/// Stable host-facing handle to the *current* video session's state.
///
/// Every connection builds its own [`VideoSession`]; the server swaps it in only after the
/// connection has authenticated. The host (FFI, tests) keeps this handle for the lifetime of
/// the server and always talks to the active session, never to a half-open handshake.
pub struct VideoHub {
    sink: EventSink,
    current: Mutex<Option<Arc<VideoSession>>>,
}

impl VideoHub {
    pub fn new(sink: EventSink) -> Self {
        Self {
            sink,
            current: Mutex::new(None),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Arc<VideoSession>>> {
        self.current.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Builds the per-connection state for a new RDP connection.
    pub fn session(&self) -> Arc<VideoSession> {
        Arc::new(VideoSession::new(self.sink.clone()))
    }

    /// Makes `session` the active one (called when its connection authenticates).
    pub fn set_current(&self, session: Arc<VideoSession>) {
        *self.lock() = Some(session);
    }

    /// Forgets the active session if it is `session` (called when that connection ends).
    pub fn clear_if(&self, session: &Arc<VideoSession>) {
        let mut current = self.lock();
        if current.as_ref().is_some_and(|c| Arc::ptr_eq(c, session)) {
            *current = None;
        }
    }

    fn with<R>(&self, f: impl FnOnce(&VideoSession) -> R, default: R) -> R {
        let session = self.lock().clone();
        match session {
            Some(session) => f(&session),
            None => default,
        }
    }

    /// Read SuppressOutput independently of capture (including while capture is stopped).
    pub(crate) fn output_suppressed(&self) -> bool {
        self.with(|s| s.suppressed.load(Ordering::Acquire), false)
    }

    /// Repaint after refocus. Keep the EGFX surface, sequence numbers and ACK state intact.
    pub(crate) fn request_repaint(&self) {
        self.with(|s| {
            let mut inner = s.lock();
            inner.shown.clear();
            inner.need_keyframe = true;
            inner.foreground_repaint = s.avc.load(Ordering::Acquire);
        }, ());
    }

    pub fn submit_h264(&self, data: &[u8], keyframe: bool, width: u16, height: u16) -> SubmitResult {
        self.with(|s| s.submit_h264(data, keyframe, width, height), SubmitResult::NotReady)
    }

    pub fn submit_bgra(&self, data: &[u8], width: u16, height: u16, stride: usize) -> SubmitResult {
        self.submit_damage(
            data,
            width,
            height,
            stride,
            &[],
            false,
            &mut CtRawStats::default(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn submit_damage(
        &self,
        data: &[u8],
        width: u16,
        height: u16,
        stride: usize,
        mask: &[u8],
        audit: bool,
        stats: &mut CtRawStats,
    ) -> SubmitResult {
        self.with(
            |s| s.submit_damage(data, width, height, stride, mask, audit, stats),
            SubmitResult::NotReady,
        )
    }

    pub fn can_accept(&self) -> bool {
        self.with(VideoSession::can_accept, false)
    }

    pub fn codec(&self) -> VideoCodec {
        self.with(VideoSession::codec, VideoCodec::H264)
    }

    pub fn stats(&self) -> VideoStats {
        self.with(VideoSession::stats, VideoStats::default())
    }

    pub fn session_size(&self) -> (u16, u16) {
        self.with(VideoSession::session_size, (1920, 1080))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_rescue_keeps_latest_damage_and_bounds_queue() {
        let session = VideoSession::new(Arc::new(|_| {}));
        session.set_session_size(128, 64);
        let mut rx = session.bitmap_output();
        session.start_bitmap();
        assert!(session.can_accept());
        let mut pixels = vec![80; 128 * 64 * 4];
        assert!(matches!(session.submit_bgra(&pixels, 128, 64, 512), SubmitResult::Sent));
        assert!(!session.can_accept());
        let Some(ironrdp_server::DisplayUpdate::Bitmap(first)) = rx.try_recv().ok() else { panic!() };
        assert_eq!(first.data.as_ref(), &pixels);
        pixels[300] = 1;
        session.lock().bitmap_due = Some(Instant::now());
        assert!(matches!(session.submit_bgra(&pixels, 128, 64, 512), SubmitResult::Sent));
        let Some(ironrdp_server::DisplayUpdate::Bitmap(second)) = rx.try_recv().ok() else { panic!() };
        assert_eq!(second.x, 64);
        assert_eq!(second.data[44], 1);
    }

    #[test]
    fn transport_audio_pressure_expires_without_masking_udp() {
        let session = VideoSession::new(Arc::new(|_| {}));
        session.set_pressure(1);
        session.note_audio_pressure();
        assert_eq!(session.stats().pressure, 2);
        *session.audio_pressure.lock().unwrap() = Some(Instant::now() - Duration::from_secs(1));
        assert_eq!(session.stats().pressure, 1);
    }

    #[test]
    fn stale_ack_cannot_hide_a_stall_or_block_minimized_audio() {
        let session = VideoSession::new(Arc::new(|_| {}));
        session.send_times.lock().unwrap().insert(0, Instant::now() - Duration::from_secs(1));
        session.on_frame_ack(235);
        assert_eq!(session.stats().frames_acked, 0);
        assert!(!session.video_behind(), "short video stalls must not mute audio");
        session.send_times.lock().unwrap().insert(0, Instant::now() - Duration::from_secs(3));
        assert!(session.video_behind());
        session.suppressed.store(true, Ordering::Release);
        assert!(!session.video_behind());
        session.on_frame_ack(0);
        assert_eq!(session.stats().frames_acked, 1);
    }

    #[test]
    fn suppress_and_repaint_preserve_session_state() {
        let hub = VideoHub::new(Arc::new(|_| {}));
        let session = hub.session();
        hub.set_current(Arc::clone(&session));
        session.suppressed.store(true, Ordering::Release);
        assert!(hub.output_suppressed());
        {
            let mut inner = session.lock();
            inner.shown = vec![1, 2, 3, 4];
            inner.need_keyframe = false;
            inner.clear_seq = 89;
            inner.frames_sent = 45;
        }
        session.suppressed.store(false, Ordering::Release);
        assert!(!hub.output_suppressed());
        hub.request_repaint();
        {
            let inner = session.lock();
            assert!(inner.shown.is_empty() && inner.need_keyframe && inner.foreground_repaint);
            assert_eq!((inner.clear_seq, inner.frames_sent), (89, 45));
        }
        session.suppressed.store(true, Ordering::Release);
        hub.clear_if(&session);
        assert!(!hub.output_suppressed());
    }

    use ironrdp_graphics::progressive::decode_first_pass;
    use ironrdp_pdu::codecs::rfx::progressive::decode_progressive_stream;

    fn spec_rgb(y: i16, cb: i16, cr: i16) -> [u8; 3] {
        let yy = (i32::from(y) + 4096) << 16;
        let (cb, cr) = (i32::from(cb), i32::from(cr));
        [
            ((cr * 91_916 + yy) >> 21).clamp(0, 255) as u8,
            ((yy - cb * 22_527 - cr * 46_819) >> 21).clamp(0, 255) as u8,
            ((cb * 115_992 + yy) >> 21).clamp(0, 255) as u8,
        ]
    }

    /// A progressive TILE_SIMPLE from our encoder must decode cleanly with a stock
    /// MS-RDPRFX decoder (RLGR1 + dequantization + inverse DWT + 11.5 fixed-point YCbCr
    /// to RGB) and reconstruct the source tile within quantization noise.
    #[test]
    fn rlgr1_matches_freerdp_reference() {
        // Byte-parity fixture: generated by compiling FreeRDP's official RLGR1 encoder
        // (libfreerdp/codec/rfx_rlgr.c, the reference used by real-world servers) and feeding
        // it deterministic coefficient vectors (all-zero, sparse, alternating, DWT-like,
        // extremes, long runs). Our encoder must reproduce its output byte for byte.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/rlgr1_freerdp_vectors.txt");
        let text = std::fs::read_to_string(&path).expect("parity fixture present");
        let mut checked = 0usize;
        let mut lines = text.lines();
        while let Some(header) = lines.next() {
            if !header.starts_with("V ") {
                continue;
            }
            let input_line = lines.next().expect("input line");
            assert!(input_line.starts_with("I "), "malformed fixture: {input_line}");
            let input: Vec<i16> = input_line[2..]
                .split(' ')
                .filter(|x| !x.is_empty())
                .map(|x| x.parse().expect("coefficient"))
                .collect();
            let output_line = lines.next().expect("output line");
            // Worst case: 4096 coefficients each with a ~2047-bit unary Golomb prefix.
            let mut out = vec![0u8; input.len() * 2048 + 64];
            let len = rlgr1_encode(&input, &mut out)
                .expect("our RLGR1 encoder must encode every vector");
            match output_line.strip_prefix("O ") {
                Some(rest) => {
                    let mut parts = rest.split(' ');
                    let rc: usize = parts.next().unwrap().parse().unwrap();
                    let expected: Vec<u8> = parts
                        .filter(|x| !x.is_empty())
                        .map(|x| x.parse().expect("byte"))
                        .collect();
                    assert_eq!(rc, expected.len());
                    assert_eq!(len, expected.len(), "encoded length differs from FreeRDP");
                    if out[..len] != expected[..] {
                        panic!(
                            "vector #{checked} (n={} kind={}): encoded bytes differ from FreeRDP\n ours:   {:02x?}\n freeRDP: {:02x?}",
                            input.len(),
                            {
                                let mut lines = text.lines().skip(1).collect::<Vec<_>>();
                                let _ = &mut lines;
                                header
                            },
                            &out[..len],
                            &expected
                        );
                    }
                }
                None => panic!("FreeRDP failed to encode; ours must not succeed either"),
            }
            checked += 1;
        }
        assert!(checked >= 30, "fixture should contain at least 30 vectors");
    }

    #[test]
    fn progressive_round_trip_matches_spec_scaling() {
        let mut source = vec![0u8; 64 * 64 * 4];
        for y in 0..64usize {
            for x in 0..64usize {
                let o = (y * 64 + x) * 4;
                source[o] = (x * 4) as u8;
                source[o + 1] = (y * 4) as u8;
                source[o + 2] = ((x + y) * 2) as u8;
                source[o + 3] = 0xFF;
            }
        }
        let mut scratch = ProgressiveScratch::new();
        let quant = RAW_QUALITY_TIERS[0];
        let encoded = scratch.encode_tile(&source, 64, 64, 0, 0, &quant).unwrap();
        let stream = build_progressive_stream(&[encoded], &quant, 0).unwrap();
        let blocks = decode_progressive_stream(&stream).unwrap();
        let mut max_err = 0i32;
        let mut sum_sq = 0f64;
        let mut count = 0usize;
        let mut worst = (0usize, [0u8; 3], [0u8; 3]);
        for block in &blocks {
            let ProgressiveBlock::Region(region) = block else { continue };
            for tile in &region.tiles {
                let ProgressiveTile::Simple(t) = tile else { panic!("not simple") };
                let q = region.quant_vals[0];
                let mut comps = [[0i16; 4096]; 3];
                let mut sign = [0i8; 4096];
                for (c, data) in [t.y_data, t.cb_data, t.cr_data].into_iter().enumerate() {
                    decode_first_pass(data, &q, &ComponentCodecQuant::LOSSLESS, false, &mut comps[c], &mut sign).unwrap();
                    let mut temp = [0i16; 4096];
                    ironrdp_graphics::dwt::decode(&mut comps[c], &mut temp);
                }
                for i in 0..4096 {
                    let got = spec_rgb(comps[0][i], comps[1][i], comps[2][i]);
                    let want = [source[i * 4 + 2], source[i * 4 + 1], source[i * 4]];
                    for c in 0..3 {
                        let e = (i32::from(got[c]) - i32::from(want[c])).abs();
                        if e > max_err { max_err = e; worst = (i, got, want); }
                        sum_sq += f64::from(e * e);
                        count += 1;
                    }
                }
            }
        }
        let mse = sum_sq / count as f64;
        let psnr = 10.0 * (255.0 * 255.0 / mse).log10();
        eprintln!("max round-trip error {max_err} at {worst:?}, PSNR {psnr:.2} dB");
        assert!(max_err <= 16, "max error {max_err} at {worst:?}");
        assert!(psnr >= 42.0, "PSNR {psnr:.2} dB");
    }
}
