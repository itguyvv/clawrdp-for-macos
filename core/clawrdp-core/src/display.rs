//! Legacy (non-EGFX) display source: one static test frame per connection. With EGFX the
//! live H.264 stream (see `video.rs`) replaces it as soon as the first frame arrives.
//!
//! The frame is sized to the client's requested desktop (clamped) and sent once, so an idle
//! session costs no bandwidth. Live capture replaces this in Phase 2.
//!
//! After the frame, the same stream carries cursor shapes from [`PointerHub`].
//!
//! IronRDP calls [`RdpServerDisplay::updates`] only after the client has authenticated and
//! finished capability exchange, so that call doubles as our "session started" signal.

use std::num::{NonZeroU16, NonZeroUsize};
use std::sync::Arc;

use bytes::Bytes;
use ironrdp_displaycontrol::pdu::DisplayControlMonitorLayout;
use ironrdp_server::{
    BitmapUpdate, DesktopSize, DisplayUpdate, PixelFormat, RdpServerDisplay,
    RdpServerDisplayUpdates,
};
use tracing::info;

use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

use crate::pointer::PointerHub;
use crate::test_pattern;
use crate::video::VideoSession;

const DEFAULT_SIZE: DesktopSize = DesktopSize {
    width: 1920,
    height: 1080,
};
// RDP limits (MS-RDPBCGR 2.2.1.3.2). We only clamp sizes no valid client sends, so the size we
// report always matches what the acceptor negotiated (see `with_honor_client_desktop_size`).
const MAX_WIDTH: u16 = 8192;
const MAX_HEIGHT: u16 = 8192;
const MIN_SIDE: u16 = 200;

/// Serves the static test pattern.
pub struct TestPatternDisplay {
    size: DesktopSize,
    connection: u64,
    /// Makes this connection the active session (idempotent; called on authentication).
    promote: Arc<dyn Fn() + Send + Sync>,
    video: Arc<VideoSession>,
    pointer: Arc<PointerHub>,
}

impl TestPatternDisplay {
    pub fn new(
        connection: u64,
        promote: Arc<dyn Fn() + Send + Sync>,
        video: Arc<VideoSession>,
        pointer: Arc<PointerHub>,
    ) -> Self {
        Self {
            size: DEFAULT_SIZE,
            connection,
            promote,
            video,
            pointer,
        }
    }
}

/// Session size limit for the H.264 (AVC420) path only. RDP AVC420 decoders in mstsc
/// top out around 1080p: at Retina sizes (2560x1600) H.264 rendered NOTHING (black /
/// frozen test pattern, measured 2026-12-27), so requests are scaled down
/// proportionally (2560x1600 -> 1728x1080).
///
/// The RAW path has no such limit and must keep the client's native size: clamping a
/// 2560x1600 client to 1728x1080 showed a small desktop centred in the client window
/// (black bars all round, observed 2026-12-27). Therefore the ceiling is OFF by
/// default; it applies when the H.264 path is forced (`CLAWRDP_FORCE_AVC=1`) or when
/// `CLAWRDP_MAX_SESSION_WIDTH` / `CLAWRDP_MAX_SESSION_HEIGHT` are set explicitly.
fn codec_ceiling() -> (u32, u32) {
    fn env_u32(key: &str) -> Option<u32> {
        std::env::var(key).ok().and_then(|v| v.parse().ok())
    }
    let forced_avc = std::env::var("CLAWRDP_FORCE_AVC").as_deref() == Ok("1");
    let default_w = if forced_avc { 1920 } else { u32::from(MAX_WIDTH) };
    let default_h = if forced_avc { 1080 } else { u32::from(MAX_HEIGHT) };
    let w = env_u32("CLAWRDP_MAX_SESSION_WIDTH")
        .unwrap_or(default_w)
        .clamp(640, u32::from(MAX_WIDTH));
    let h = env_u32("CLAWRDP_MAX_SESSION_HEIGHT")
        .unwrap_or(default_h)
        .clamp(480, u32::from(MAX_HEIGHT));
    (w, h)
}

fn clamp_size(size: DesktopSize) -> DesktopSize {
    let width = size.width.clamp(MIN_SIDE, MAX_WIDTH);
    let height = size.height.clamp(MIN_SIDE, MAX_HEIGHT);
    let (max_w, max_h) = codec_ceiling();
    let (w, h) = (u32::from(width), u32::from(height));
    if w <= max_w && h <= max_h {
        return DesktopSize { width, height };
    }
    let scale = (f64::from(max_w) / f64::from(w)).min(f64::from(max_h) / f64::from(h));
    let nw = ((f64::from(w) * scale).floor() as u32).clamp(u32::from(MIN_SIDE), max_w) & !1;
    let nh = ((f64::from(h) * scale).floor() as u32).clamp(u32::from(MIN_SIDE), max_h) & !1;
    DesktopSize {
        width: u16::try_from(nw).unwrap_or(width),
        height: u16::try_from(nh).unwrap_or(height),
    }
}

#[async_trait::async_trait]
impl RdpServerDisplay for TestPatternDisplay {
    async fn size(&mut self) -> DesktopSize {
        self.size
    }

    async fn request_initial_size(&mut self, client_size: DesktopSize) -> DesktopSize {
        self.size = clamp_size(client_size);
        self.video
            .set_session_size(self.size.width, self.size.height);
        info!(?client_size, chosen = ?self.size, "Client requested desktop size");
        self.size
    }

    /// Display Control (MS-RDPEDISP): the client window was resized or moved to another monitor.
    /// We follow the primary monitor; the host resizes its virtual display and restarts video.
    fn request_layout(&mut self, layout: DisplayControlMonitorLayout) {
        let Some(monitor) = layout
            .monitors()
            .iter()
            .find(|m| m.is_primary())
            .or_else(|| layout.monitors().first())
        else {
            return;
        };
        let (width, height) = monitor.dimensions();
        let requested = DesktopSize {
            // MS-RDPEDISP 2.2.2.2.1: width must be even.
            width: u16::try_from(width & !1).unwrap_or(MAX_WIDTH),
            height: u16::try_from(height).unwrap_or(MAX_HEIGHT),
        };
        let size = clamp_size(requested);
        let scale = monitor.desktop_scale_factor().unwrap_or(100);
        info!(?size, scale, "Client requested new layout");
        self.size = size;
        self.video.request_resize(size.width, size.height, scale);
    }

    async fn updates(&mut self) -> anyhow::Result<Box<dyn RdpServerDisplayUpdates>> {
        (self.promote)();
        let (tx, rx) = unbounded_channel();
        self.pointer.attach(self.connection, tx);
        Ok(Box::new(TestPatternUpdates {
            size: self.size,
            sent: false,
            video: Arc::clone(&self.video),
            bitmap: self.video.bitmap_output(),
            initial: tokio::time::Instant::now() + std::time::Duration::from_millis(
                // Large desktops can take longer to negotiate. A legacy
                // full-screen bitmap competes with the initial TCP IDR.
                if u32::from(self.size.width) * u32::from(self.size.height) >= 3_000_000 { 3000 } else { 650 }
            ),
            pointer: rx,
        }))
    }
}

struct TestPatternUpdates {
    size: DesktopSize,
    sent: bool,
    video: Arc<VideoSession>,
    bitmap: tokio::sync::mpsc::Receiver<DisplayUpdate>,
    initial: tokio::time::Instant,
    pointer: UnboundedReceiver<DisplayUpdate>,
}

impl TestPatternUpdates {
    fn frame(&self) -> DisplayUpdate {
        let (w, h) = (self.size.width, self.size.height);
        let data = test_pattern::render_bgra(w, h);
        DisplayUpdate::Bitmap(BitmapUpdate {
            x: 0,
            y: 0,
            width: NonZeroU16::new(w).expect("clamped to >= MIN_SIDE"),
            height: NonZeroU16::new(h).expect("clamped to >= MIN_SIDE"),
            format: PixelFormat::BgrA32,
            data: Bytes::from(data),
            stride: NonZeroUsize::new(usize::from(w) * 4).expect("non-zero width"),
        })
    }
}

#[async_trait::async_trait]
impl RdpServerDisplayUpdates for TestPatternUpdates {
    async fn next_update(&mut self) -> anyhow::Result<Option<DisplayUpdate>> {
        // Allow EGFX to initialize before sending a full legacy bitmap.
        // Otherwise the initial bitmap competes with the first IDR on TCP.
        loop {
            tokio::select! {
                Some(update) = self.pointer.recv() => return Ok(Some(update)),
                Some(update) = self.bitmap.recv() => return Ok(Some(update)),
                _ = tokio::time::sleep_until(self.initial), if !self.sent => {
                    self.sent = true;
                    if !self.video.streaming() {
                        info!("No EGFX desktop yet; sending legacy preview");
                        return Ok(Some(self.frame()));
                    }
                }
                else => return std::future::pending().await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_are_clamped() {
        let s = clamp_size(DesktopSize {
            width: 9000,
            height: 10,
        });
        assert_eq!((s.width, s.height), (MAX_WIDTH, MIN_SIDE));
        let s = clamp_size(DesktopSize {
            width: 1512,
            height: 982,
        });
        assert_eq!((s.width, s.height), (1512, 982));
    }
}
