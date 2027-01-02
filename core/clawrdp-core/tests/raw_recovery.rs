//! Pause a real EGFX loopback client after its first ACK. Validate that one
//! additional frame is delivered, the window stays bounded and ACKs reopen it.
#[path = "support/client.rs"]
mod client;

use clawrdp_core::server::{self, ServerConfig};
use clawrdp_core::tls::TlsIdentity;
use clawrdp_core::video::{SubmitResult, VideoCodec};
use ironrdp_egfx::pdu::{CapabilitiesV10Flags, CapabilitySet};
use std::sync::Arc;
use std::time::Duration;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_ack_pause_and_resume() {
    let config = ServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        username: "tester".to_owned(),
        password: "recovery-loopback".to_owned(),
        identity: TlsIdentity::generate("raw-recovery.local").unwrap(),
        policy: clawrdp_core::access::AccessPolicy::lan_only(),
    };
    let server = server::start(config, Arc::new(|_| {}), Arc::new(|_| {})).unwrap();
    let video = Arc::clone(server.video());
    let recorder = client::EgfxRecorder {
        advertise: Some(vec![CapabilitySet::V10 {
            flags: CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED,
        }]),
        ..Default::default()
    };
    let (result, mut session, _) = client::connect(
        server.local_addr(),
        "tester",
        "recovery-loopback",
        640,
        400,
        Some(&recorder),
    )
    .await
    .unwrap();
    let mut frame = vec![255u8; 640 * 400 * 4];
    let mut sent = 0;
    let mut paused = false;
    let mut resumed = false;
    let done = client::pump_until(result, &mut session, Duration::from_secs(30), || {
        if video.codec() != VideoCodec::Raw {
            return false;
        }
        let mut send = || {
            frame[0] = frame[0].wrapping_sub(1);
            assert_eq!(
                video.submit_bgra(&frame, 640, 400, 640 * 4),
                SubmitResult::Sent
            );
        };
        if sent == 0 && video.can_accept() {
            send();
            sent += 1;
        } else if !paused && video.stats().frames_acked == 1 {
            // Stop pumping the reader so no more ACKs can be produced.
            while video.can_accept() {
                send();
                sent += 1;
                assert!(sent <= 17);
            }
            let pending = video.stats().frames_in_flight;
            assert!((3..16).contains(&pending));
            std::thread::sleep(Duration::from_millis(825));
            assert!(video.can_accept());
            send();
            sent += 1;
            assert_eq!(video.stats().frames_in_flight, pending + 1);
            assert_eq!(video.stats().frames_acked, 1);
            assert!(!video.can_accept());
            if std::env::var_os("CLAWRDP_TEST_LONG_PAUSE").is_some() {
                for _ in 0..122 {
                    std::thread::sleep(Duration::from_millis(100));
                    assert!(!video.can_accept(), "no more probes while ACKs remain stalled");
                }
                assert_eq!(video.stats().frames_acked, 1);
                assert_eq!(video.stats().frames_in_flight, pending + 1);
            }
            paused = true;
        } else if paused && video.stats().frames_acked == sent && video.can_accept() {
            if resumed {
                return recorder.frame_count() == sent;
            }
            send();
            sent += 1;
            resumed = true;
        }
        false
    })
    .await
    .unwrap();
    assert!(done && resumed);
    assert_eq!(video.stats().frames_dropped, 0);
    drop(session);
    server.stop();
}
