//! End-to-end EGFX test: an IronRDP client that offers the Graphics Pipeline connects, the
//! core reports `VideoStart`, and H.264 submitted through `VideoHub` reaches the client as
//! AVC420 byte-for-byte. Also checks the keyframe rule (no P-frames before the first IDR).

#[path = "support/client.rs"]
mod client;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use clawrdp_core::events::CoreEvent;
use clawrdp_core::server::{self, ServerConfig};
use clawrdp_core::tls::TlsIdentity;
use clawrdp_core::video::SubmitResult;

const USER: &str = "tester";
const PASSWORD: &str = "video-test-password";

/// Not decodable H.264, just Annex-B-shaped bytes (SPS, PPS, IDR slice); the server treats the
/// payload as opaque, and the test client records rather than decodes.
const FAKE_IDR: &[u8] = &[
    0, 0, 0, 1, 0x67, 0x4d, 0x00, 0x2a, 0xab, //
    0, 0, 0, 1, 0x68, 0xee, 0x3c, 0x80, //
    0, 0, 0, 1, 0x65, 0x88, 0x84, 0x00, 0x33, 0xff,
];
const FAKE_P: &[u8] = &[0, 0, 0, 1, 0x41, 0x9a, 0x02, 0x04];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn submitted_h264_reaches_an_egfx_client() {
    let events: Arc<Mutex<Vec<CoreEvent>>> = Arc::default();
    let log = Arc::clone(&events);
    let config = ServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        username: USER.to_owned(),
        password: PASSWORD.to_owned(),
        identity: TlsIdentity::generate("video-test.local").unwrap(),
        policy: clawrdp_core::access::AccessPolicy::lan_only(),
    };
    let server = server::start(
        config,
        Arc::new(move |e| log.lock().unwrap().push(e)),
        Arc::new(|_| {}),
    )
    .unwrap();
    let video = Arc::clone(server.video());
    assert_eq!(
        video.submit_h264(FAKE_IDR, true, 1512, 982),
        SubmitResult::NotReady,
        "no session yet"
    );

    let recorder = client::EgfxRecorder::default();
    let (result, mut session, _) = client::connect(
        server.local_addr(),
        USER,
        PASSWORD,
        1512,
        982,
        Some(&recorder),
    )
    .await
    .expect("connect with EGFX");

    // Pump until the server reports the pipeline ready (capability exchange runs over DVC).
    let started = {
        let events = Arc::clone(&events);
        move || {
            events.lock().unwrap().iter().any(|e| {
                matches!(
                    e,
                    CoreEvent::VideoStart {
                        width: 1512,
                        height: 982
                    }
                )
            })
        }
    };
    // `pump_until` consumes the connection result, so build a stage once and keep pumping.
    let ok = client::pump_until(result, &mut session, Duration::from_secs(15), {
        let video = Arc::clone(&video);
        let recorder = recorder.clone();
        let mut submitted = false;
        move || {
            if !started() {
                return false;
            }
            if !submitted {
                // The decoder chain must start at an IDR.
                assert_eq!(
                    video.submit_h264(FAKE_P, false, 1512, 982),
                    SubmitResult::NeedKeyframe
                );
                assert_eq!(
                    video.submit_h264(FAKE_IDR, true, 1512, 982),
                    SubmitResult::Sent
                );
                assert_eq!(
                    video.submit_h264(FAKE_P, false, 1512, 982),
                    SubmitResult::Sent
                );
                submitted = true;
            }
            recorder.frame_count() >= 2
        }
    })
    .await
    .expect("session");
    assert!(ok, "timed out; events: {:?}", events.lock().unwrap());

    let streams = recorder.bitstreams.lock().unwrap().clone();
    assert_eq!(
        streams,
        vec![FAKE_IDR.to_vec(), FAKE_P.to_vec()],
        "bitstreams must arrive unchanged"
    );
    assert_eq!(*recorder.reset_size.lock().unwrap(), Some((1512, 982)));
    // Acks drive adaptive bitrate: the client acknowledges each frame and we time it.
    // The client sent its acks while pumping above; give the server a moment to process them.
    let mut ok = false;
    for _ in 0..100 {
        if video.stats().frames_acked >= 2 {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let stats = video.stats();
    assert!(ok, "client acknowledged frames: {stats:?}");
    assert_eq!((stats.frames_sent, stats.frames_dropped), (2, 1));
    assert!(stats.ack_latency_us > 0, "ack latency measured: {stats:?}");

    drop(session);
    for _ in 0..100 {
        if events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, CoreEvent::VideoStop))
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, CoreEvent::VideoStop))
    );
    assert_eq!(
        video.submit_h264(FAKE_IDR, true, 1512, 982),
        SubmitResult::NotReady,
        "session is gone"
    );
    server.stop();
}

/// A client that opens EGFX but never acknowledges its first frame must
/// receive real pixels over legacy TCP, then be able to negotiate EGFX anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_first_ack_recovers_pixels_and_reconnects() {
    use ironrdp_async::FramedWrite as _;
    use ironrdp_graphics::image_processing::PixelFormat;
    use ironrdp_session::{ActiveStageOutput, image::DecodedImage};
    let config = ServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        username: USER.to_owned(),
        password: PASSWORD.to_owned(),
        identity: TlsIdentity::generate("fallback.local").unwrap(),
        policy: clawrdp_core::access::AccessPolicy::lan_only(),
    };
    let server = server::start(config, Arc::new(|_| {}), Arc::new(|_| {})).unwrap();
    let video = Arc::clone(server.video());
    for attempt in 0..3 {
        let recorder = client::EgfxRecorder { reopen: true, ..Default::default() };
        let (result, mut stream, _) = client::connect(server.local_addr(), USER, PASSWORD, 800, 600, Some(&recorder))
            .await.unwrap();
        let mut stage = client::active_stage(result);
        let mut image = DecodedImage::new(PixelFormat::RgbA32, 800, 600);
        let mut idr = false;
        let mut bitmap = false;
        let mut pixels_seen = false;
        let mut upgraded = false;
        tokio::time::timeout(Duration::from_secs(14), async {
            loop {
                if video.can_accept() && !idr {
                    assert_eq!(video.stats().bitmap, 0);
                    assert_eq!(video.stats().frames_acked, 0);
                    assert_eq!(video.submit_h264(FAKE_P, false, 800, 600), SubmitResult::NeedKeyframe);
                    assert_eq!(video.submit_h264(FAKE_IDR, true, 800, 600), SubmitResult::Sent);
                    idr = true;
                }
                if pixels_seen && !upgraded && video.stats().bitmap == 0 && video.can_accept() {
                    assert_eq!(video.submit_h264(FAKE_P, false, 800, 600), SubmitResult::NeedKeyframe);
                    assert_eq!(video.submit_h264(FAKE_IDR, true, 800, 600), SubmitResult::Sent);
                    upgraded = true;
                }
                if upgraded && video.stats().frames_acked > 0 {
                    assert_eq!(recorder.frame_count(), 2);
                    assert_eq!(recorder.bitstreams.lock().unwrap()[1], FAKE_IDR);
                    break;
                }
                if attempt > 0 && video.stats().frames_acked > 0 {
                    assert_eq!(recorder.frame_count(), 1);
                    assert_eq!(*recorder.reset_size.lock().unwrap(), Some((800, 600)));
                    break;
                }
                if video.stats().bitmap == 1 && !bitmap {
                    assert_eq!(attempt, 0);
                    assert_eq!(video.submit_bgra(&vec![73; 800 * 600 * 4], 800, 600, 3200), SubmitResult::Sent);
                    bitmap = true;
                }
                let Ok(pdu) = tokio::time::timeout(Duration::from_millis(50), stream.read_pdu()).await else { continue };
                let (action, payload) = pdu.unwrap();
                for out in stage.process(&mut image, action, &payload).unwrap() {
                    match out {
                        ActiveStageOutput::ResponseFrame(frame) if attempt != 0 || !idr || bitmap => stream.write_all(&frame).await.unwrap(),
                        ActiveStageOutput::GraphicsUpdate(_) if bitmap => {
                            let i = 550 * image.stride() + 700 * 4;
                            if image.data()[i..i + 3].iter().all(|v| v.abs_diff(73) <= 3) { pixels_seen = true; }
                        }
                        ActiveStageOutput::Terminate(reason) => panic!("{reason:?}"),
                        _ => {}
                    }
                }
            }
        }).await.expect("desktop recovery deadline");
        drop(stream);
    }
    server.stop();
}
