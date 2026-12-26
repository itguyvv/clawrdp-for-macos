//! End-to-end test for clients without H.264 (the Windows App on Android/iOS advertises EGFX
//! with `AVC_DISABLED`). The server must keep the flag in the confirmed capabilities, never
//! send AVC420, report `VideoCodec::Raw`, and deliver raw frames as a hybrid of lossless
//! With `CLAWTANK_RAW_PROGRESSIVE=1`: ClearCodec tiles (flat UI/text areas) and RemoteFX
//! Progressive `TILE_SIMPLE` tiles (busy
//! areas) that reconstruct the submitted picture, sending only changed tiles afterwards.

#[path = "support/client.rs"]
mod client;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use clawtank_core::events::CoreEvent;
use clawtank_core::server::{self, ServerConfig};
use clawtank_core::tls::TlsIdentity;
use clawtank_core::video::{SubmitResult, VideoCodec};
use ironrdp_egfx::pdu::{
    CapabilitiesV8Flags, CapabilitiesV10Flags, CapabilitiesV81Flags, CapabilitiesV104Flags,
    CapabilitySet,
};
use ironrdp_graphics::clearcodec::ClearCodecDecoder;

const USER: &str = "tester";
const PASSWORD: &str = "raw-video-test-password";
const W: u16 = 640;
const H: u16 = 400;
/// Row padding, like a CVPixelBuffer's bytesPerRow.
const STRIDE: usize = W as usize * 4 + 64;

const FAKE_IDR: &[u8] = &[0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00];

/// BGRA test image with row padding; `marker` paints a small square near (300, 200).
fn frame(marker: bool) -> Vec<u8> {
    let mut data = vec![0xEE; STRIDE * H as usize];
    for y in 0..H as usize {
        for x in 0..W as usize {
            let o = y * STRIDE + x * 4;
            let px = if marker && (300..310).contains(&x) && (200..205).contains(&y) {
                [0x10, 0x20, 0xF0, 0xFF]
            } else if x < 200 {
                [0x80, 0x40, 0x20, 0xFF] // flat area: long runs
            } else {
                [x as u8, y as u8, (x ^ y) as u8, 0xFF] // busy area
            };
            data[o..o + 4].copy_from_slice(&px);
        }
    }
    data
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn avc_disabled_client_gets_clearcodec_frames() {
    // The hybrid path is production-disabled; this end-to-end test exercises it explicitly.
    // SAFETY: single-threaded test setup, before any threads read the value.
    unsafe { std::env::set_var("CLAWTANK_RAW_PROGRESSIVE", "1") };
    let events: Arc<Mutex<Vec<CoreEvent>>> = Arc::default();
    let log = Arc::clone(&events);
    let config = ServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        username: USER.to_owned(),
        password: PASSWORD.to_owned(),
        identity: TlsIdentity::generate("raw-video-test.local").unwrap(),
        policy: clawtank_core::access::AccessPolicy::lan_only(),
    };
    let server = server::start(
        config,
        Arc::new(move |e| log.lock().unwrap().push(e)),
        Arc::new(|_| {}),
    )
    .unwrap();
    let video = Arc::clone(server.video());

    // What the Windows App on Android/iOS advertises: AVC disabled everywhere.
    let recorder = client::EgfxRecorder {
        advertise: Some(vec![
            CapabilitySet::V8 {
                flags: CapabilitiesV8Flags::SMALL_CACHE,
            },
            CapabilitySet::V8_1 {
                flags: CapabilitiesV81Flags::SMALL_CACHE,
            },
            CapabilitySet::V10 {
                flags: CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED,
            },
            CapabilitySet::V10_4 {
                flags: CapabilitiesV104Flags::SMALL_CACHE | CapabilitiesV104Flags::AVC_DISABLED,
            },
        ]),
        ..Default::default()
    };
    let (result, mut session, _cert) =
        client::connect(server.local_addr(), USER, PASSWORD, W, H, Some(&recorder))
            .await
            .expect("connect with EGFX");

    let started = {
        let events = Arc::clone(&events);
        move || {
            events.lock().unwrap().iter().any(|e| {
                matches!(
                    e,
                    CoreEvent::VideoStart {
                        width: W,
                        height: H
                    }
                )
            })
        }
    };
    let first = frame(false);
    let second = frame(true);
    let ok = client::pump_until(result, &mut session, Duration::from_secs(15), {
        let video = Arc::clone(&video);
        let recorder = recorder.clone();
        let second = second.clone();
        let mut step = 0;
        move || {
            if !started() {
                return false;
            }
            match step {
                0 => {
                    assert_eq!(video.codec(), VideoCodec::Raw);
                    assert_eq!(
                        video.submit_h264(FAKE_IDR, true, W, H),
                        SubmitResult::NotReady,
                        "H.264 must never reach a client that disabled AVC"
                    );
                    assert_eq!(
                        video.submit_bgra(&first, W + 2, H, STRIDE),
                        SubmitResult::NotReady,
                        "stale size"
                    );
                    if video.submit_bgra(&first, W, H, STRIDE) == SubmitResult::Sent {
                        step = 1;
                    }
                    false
                }
                1 if recorder.frame_count() >= 1 => {
                    if video.submit_bgra(&second, W, H, STRIDE) == SubmitResult::Sent {
                        step = 2;
                    }
                    false
                }
                2 if recorder.frame_count() >= 2 => {
                    // Nothing changed: nothing to send, nothing owed.
                    assert_eq!(video.submit_bgra(&second, W, H, STRIDE), SubmitResult::Sent);
                    true
                }
                _ => false,
            }
        }
    })
    .await
    .expect("session");
    assert!(ok, "timed out; events: {:?}", events.lock().unwrap());

    assert_eq!(
        *recorder.confirmed.lock().unwrap(),
        Some(CapabilitySet::V10 {
            flags: CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED
        }),
        "AVC_DISABLED must survive negotiation"
    );
    assert!(
        recorder.bitstreams.lock().unwrap().is_empty(),
        "no AVC420 sent"
    );
    assert_eq!(
        *recorder.reset_size.lock().unwrap(),
        Some((W.into(), H.into()))
    );

    // Rebuild the picture from both tile codecs and compare with the last submitted frame.
    let tiles = recorder.clear_tiles.lock().unwrap().clone();
    let progressive = recorder.progressive_tiles.lock().unwrap().clone();
    let (cols, rows) = (W as usize / 64, (H as usize).div_ceil(64)); // 10×7
    let mut surface = vec![0u8; W as usize * H as usize * 4];

    // Lossless ClearCodec tiles: the flat left block (3 columns × 6 rows) and the 16-pixel
    // bottom strip (area ≤ 1024, so it always stays on ClearCodec). The second frame changes
    // only the busy marker tile, so no ClearCodec tile is re-sent.
    let flat_tiles = 3 * 6;
    let strip_tiles = cols;
    assert_eq!(
        tiles.len(),
        flat_tiles + strip_tiles,
        "first frame sends flat + strip tiles as ClearCodec; the change is progressive"
    );
    let mut decoder = ClearCodecDecoder::new();
    for (i, (rect, data)) in tiles.iter().enumerate() {
        assert_eq!(
            usize::from(data[1]),
            i % 256,
            "ClearCodec seqNumber continuity"
        );
        let (tw, th) = (rect.right - rect.left, rect.bottom - rect.top);
        let pixels = decoder
            .decode(data, tw, th)
            .expect("valid ClearCodec stream");
        for row in 0..usize::from(th) {
            let dst = ((usize::from(rect.top) + row) * W as usize + usize::from(rect.left)) * 4;
            let src = row * usize::from(tw) * 4;
            surface[dst..dst + usize::from(tw) * 4]
                .copy_from_slice(&pixels[src..src + usize::from(tw) * 4]);
        }
    }
    for (i, (rect, _)) in tiles.iter().enumerate() {
        let (tx, ty) = (usize::from(rect.left) / 64, usize::from(rect.top) / 64);
        if i < flat_tiles {
            assert!(tx < 3 && ty < 6, "flat tile ({tx}, {ty}) stays ClearCodec");
        } else {
            assert_eq!(ty, 6, "bottom strip tile stays ClearCodec");
        }
    }

    // RemoteFX Progressive: the remaining busy 64×64 cells of the first frame go out as one
    // stream, then the changed marker cell as a second stream.
    assert_eq!(progressive.len(), 2, "busy cells + changed cell");
    let mut progressive_tiles = 0usize;
    for (ctx, stream) in &progressive {
        assert_eq!(*ctx, 0, "progressive codec context id");
        let decoded = client::decode_progressive_spec(stream)
            .expect("valid MS-RDPEGFX RemoteFX Progressive stream");
        for (x_idx, y_idx, pixels) in decoded {
            let x0 = usize::from(x_idx) * 64;
            let y0 = usize::from(y_idx) * 64;
            let tw = (W as usize - x0).min(64);
            let th = (H as usize - y0).min(64);
            assert!(x_idx < cols as u16 && y_idx < rows as u16);
            for row in 0..th {
                for col in 0..tw {
                    let src = (row * 64 + col) * 4;
                    let dst = ((y0 + row) * W as usize + x0 + col) * 4;
                    // Decoder yields RGBA; the surface/test frame are BGRA.
                    surface[dst] = pixels[src + 2];
                    surface[dst + 1] = pixels[src + 1];
                    surface[dst + 2] = pixels[src];
                    surface[dst + 3] = 0xFF;
                }
            }
            progressive_tiles += 1;
        }
    }
    assert_eq!(
        progressive_tiles,
        7 * 6 + 1,
        "42 busy cells on frame one (columns 3..=9, rows 0..=5) and the changed cell"
    );

    // Flat regions and the bottom strip must be pixel-exact (lossless ClearCodec). Busy
    // regions went through the highest RemoteFX Progressive tier; measure the error there.
    let (mut max_err, mut sq_err, mut busy_px) = (0u32, 0f64, 0u64);
    for y in 0..H as usize {
        for x in 0..W as usize {
            let got = &surface[(y * W as usize + x) * 4..][..3];
            let want = &second[y * STRIDE + x * 4..][..3];
            let exact_region = x < 192 || y >= 384;
            if exact_region {
                assert_eq!(got, want, "pixel ({x}, {y}) must be lossless");
            } else {
                for c in 0..3 {
                    let err = u32::from(got[c].abs_diff(want[c]));
                    max_err = max_err.max(err);
                    sq_err += f64::from(err * err);
                }
                busy_px += 1;
            }
        }
    }
    let mse = sq_err / (busy_px as f64 * 3.0);
    let psnr = 10.0 * (255.0f64 * 255.0 / mse.max(f64::EPSILON)).log10();
    eprintln!("hybrid raw: max channel error {max_err}, PSNR {psnr:.2} dB");
    assert!(
        max_err <= u32::from(client::CODEC_TOLERANCE) * 3,
        "progressive error {max_err} exceeds visual-lossless bound"
    );
    assert!(psnr >= 38.0, "PSNR {psnr:.2} dB below high-quality bound");

    // Bandwidth: payload bytes for two frames (full + one changed tile) versus raw BGRA.
    let raw_frame = W as usize * H as usize * 4;
    let sent = video.stats().bytes_sent as usize;
    eprintln!(
        "hybrid raw: sent {sent} payload bytes for 2 frames (raw would be {})",
        raw_frame * 2
    );
    assert!(
        sent < raw_frame,
        "hybrid encoding must beat one raw frame: sent {sent}, raw {raw_frame}"
    );

    drop(session);
    server.stop();
}
