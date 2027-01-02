//! IronRDP EGFX glue: the factory that builds a graphics pipeline per connection and the
//! handler that reports pipeline state to the [`VideoHub`].
//!
//! The handler runs with IronRDP's pipeline mutex held, so it only calls `VideoHub`'s
//! atomic-only callbacks (see the lock-order note in `video.rs`).

use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, Ordering};

use ironrdp_egfx::pdu::{
    CapabilitiesAdvertisePdu, CapabilitiesV8Flags, CapabilitiesV10Flags, CapabilitiesV81Flags,
    CapabilitiesV103Flags, CapabilitiesV104Flags, CapabilitiesV107Flags, CapabilitySet,
};
use ironrdp_egfx::server::{GraphicsPipelineHandler, GraphicsPipelineServer};
use ironrdp_server::{
    GfxDvcBridge, GfxServerFactory, GfxServerHandle, ServerEvent, ServerEventSender,
};
use tokio::sync::mpsc::UnboundedSender;
use tracing::{debug, info};

use crate::video::VideoSession;

pub struct GfxFactory {
    probe: Option<Arc<AtomicBool>>,
    hub: Arc<VideoSession>,
}

impl GfxFactory {
    pub fn new(hub: Arc<VideoSession>) -> Self {
        Self { hub, probe: None }
    }
}

impl ServerEventSender for GfxFactory {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        self.hub.set_sender(sender);
    }
}

impl GfxServerFactory for GfxFactory {
    fn set_transport_pressure(&self, level: u8) { self.hub.set_pressure(level); }

    fn refresh_desktop(&self) { self.hub.invalidate_desktop(); }

    fn start_bitmap_recovery(&self) { self.hub.start_bitmap(); }

    fn build_probe(&mut self) -> Option<(GfxDvcBridge, GfxServerHandle)> {
        let active = Arc::new(AtomicBool::new(false));
        self.probe = Some(Arc::clone(&active));
        let handler = GfxHandler { hub: Arc::clone(&self.hub), active };
        let server = Arc::new(Mutex::new(GraphicsPipelineServer::new(Box::new(handler))));
        Some((GfxDvcBridge::new(Arc::clone(&server)), server))
    }

    fn activate_probe(&mut self, handle: GfxServerHandle) -> bool {
        let Some(active) = self.probe.take() else { return false };
        let avc = handle.lock().is_ok_and(|gfx| {
            gfx.is_ready() && gfx.negotiated_capabilities().is_some_and(avc420_allowed)
        });
        if !avc { return false; }
        // Serialized by the server loop. Never take the producer lock
        // while holding the graphics mutex in a DVC callback.
        self.hub.on_close();
        self.hub.attach(handle);
        active.store(true, Ordering::Release);
        self.hub.on_ready(true);
        true
    }

    fn build_gfx_handler(&self) -> Box<dyn GraphicsPipelineHandler> {
        Box::new(GfxHandler {
            active: Arc::new(AtomicBool::new(true)),
            hub: Arc::clone(&self.hub),
        })
    }

    fn build_server_with_handle(&self) -> Option<(GfxDvcBridge, GfxServerHandle)> {
        let server: GfxServerHandle = Arc::new(Mutex::new(GraphicsPipelineServer::new(
            self.build_gfx_handler(),
        )));
        self.hub.attach(Arc::clone(&server));
        Some((GfxDvcBridge::new(Arc::clone(&server)), server))
    }
}

struct GfxHandler {
    active: Arc<AtomicBool>,
    hub: Arc<VideoSession>,
}

/// Capability sets we offer. IronRDP 0.3 confirms `client & server` flags of the best common
/// version, so `AVC_DISABLED` must be in our set for it to survive: clients such as the
/// Windows App / Microsoft Remote Desktop on Android and iOS advertise `AVC_DISABLED`
/// (no H.264 decoder), and if the flag is dropped we confirm AVC and send AVC420 frames,
/// which those clients answer with a "protocol error" disconnect.
/// For clients that don't set it (mstsc, Windows App on macOS/Windows) the result is unchanged.
/// The version ladder is IronRDP's default; only the flags differ.
pub(crate) fn preferred_capabilities() -> Vec<CapabilitySet> {
    vec![
        CapabilitySet::V10_7 {
            flags: CapabilitiesV107Flags::SMALL_CACHE | CapabilitiesV107Flags::AVC_DISABLED,
        },
        CapabilitySet::V10 {
            flags: CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED,
        },
        CapabilitySet::V8_1 {
            flags: CapabilitiesV81Flags::AVC420_ENABLED | CapabilitiesV81Flags::SMALL_CACHE,
        },
        CapabilitySet::V8 {
            flags: CapabilitiesV8Flags::SMALL_CACHE,
        },
    ]
}

/// Whether the confirmed capability set lets us send AVC420 (H.264) frames.
/// Mirrors MS-RDPEGFX 2.2.3: V8 has no AVC, V8.1 needs `AVC420_ENABLED`, and V10.x supports
/// AVC420 unless `AVC_DISABLED` is set. `flags == 0` on V10.x therefore means "AVC not
/// disabled" (this is what Windows mstsc advertises; it decodes hardware H.264), not "no
/// codecs". Clients without an H.264 decoder (Windows App on Android/iOS) set `AVC_DISABLED`
/// and keep getting the raw ClearCodec + RemoteFX Progressive path.
///
/// `CLAWRDP_DISABLE_AVC=1` forces the raw path for every client: a runtime kill switch so a
/// bad H.264 session can be rolled back with `launchctl setenv` + restart, no rebuild.
pub(crate) fn avc420_allowed(caps: &CapabilitySet) -> bool {
    if std::env::var("CLAWRDP_DISABLE_AVC").as_deref() == Ok("1") {
        return false;
    }
    match caps {
        CapabilitySet::V8 { .. } => false,
        CapabilitySet::V8_1 { flags } => flags.contains(CapabilitiesV81Flags::AVC420_ENABLED),
        CapabilitySet::V10 { flags } | CapabilitySet::V10_2 { flags } => {
            !flags.contains(CapabilitiesV10Flags::AVC_DISABLED)
        }
        CapabilitySet::V10_1 => true,
        CapabilitySet::V10_3 { flags } => !flags.contains(CapabilitiesV103Flags::AVC_DISABLED),
        CapabilitySet::V10_4 { flags }
        | CapabilitySet::V10_5 { flags }
        | CapabilitySet::V10_6 { flags }
        | CapabilitySet::V10_6Err { flags } => {
            !flags.contains(CapabilitiesV104Flags::AVC_DISABLED)
        }
        CapabilitySet::V10_7 { flags } => !flags.contains(CapabilitiesV107Flags::AVC_DISABLED),
    }
}

impl GraphicsPipelineHandler for GfxHandler {
    fn capabilities_advertise(&mut self, pdu: &CapabilitiesAdvertisePdu) {
        debug!(?pdu, "Client EGFX capabilities");
    }

    fn preferred_capabilities(&self) -> Vec<CapabilitySet> {
        preferred_capabilities()
    }

    fn on_ready(&mut self, negotiated: &CapabilitySet) {
        if !self.active.load(Ordering::Acquire) { return; }
        let avc = avc420_allowed(negotiated);
        info!(?negotiated, avc, "EGFX capabilities negotiated");
        self.hub.on_ready(avc);
    }

    fn on_frame_ack(&mut self, frame_id: u32, queue_depth: u32, total_frames_decoded: u32) {
        if !self.active.load(Ordering::Acquire) { return; }
        self.hub.ack_suspended.store(queue_depth == u32::MAX, std::sync::atomic::Ordering::Release);
        if frame_id < 3 || frame_id % 300 == 0 {
            info!(frame_id, queue_depth, total_frames_decoded, "Client EGFX decode report");
        }
        self.hub.on_frame_ack(frame_id);
    }

    fn on_close(&mut self) {
        if !self.active.load(Ordering::Acquire) { return; }
        self.hub.on_close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failed_probe_preserves_bitmap_until_avc_is_negotiated() {
        use ironrdp_dvc::DvcProcessor;
        use ironrdp_egfx::pdu::GfxPdu;
        let hub = Arc::new(VideoSession::new(Arc::new(|_| {})));
        hub.set_session_size(128, 64);
        let _rx = hub.bitmap_output();
        let mut factory = GfxFactory::new(Arc::clone(&hub));
        factory.start_bitmap_recovery();
        let (mut failed, _) = factory.build_probe().unwrap();
        failed.start(5).unwrap();
        failed.close(5);
        assert!(hub.streaming() && hub.can_accept());
        let (mut bridge, handle) = factory.build_probe().unwrap();
        bridge.start(6).unwrap();
        let caps = CapabilitiesAdvertisePdu::from_typed(&[CapabilitySet::V10 { flags: CapabilitiesV10Flags::empty() }]);
        bridge.process(6, &ironrdp_core::encode_vec(&GfxPdu::CapabilitiesAdvertise(caps)).unwrap()).unwrap();
        assert!(hub.streaming() && hub.can_accept());
        assert!(factory.activate_probe(handle));
        failed.close(5);
        assert!(hub.streaming());
        assert!(matches!(hub.codec(), crate::video::VideoCodec::H264));
        bridge.close(6);
        assert!(!hub.streaming());
    }

    /// IronRDP 0.3's negotiation (`negotiate_capabilities`, private there): our versions in
    /// priority order, first one the client also offers, flags intersected.
    fn negotiate(client: &[CapabilitySet]) -> Option<CapabilitySet> {
        let ours = preferred_capabilities();
        ours.iter()
            .find_map(|s| {
                client
                    .iter()
                    .find(|c| c.version() == s.version())
                    .map(|c| (s, c))
            })
            .map(|(s, c)| match (c, s) {
                (CapabilitySet::V10_7 { flags: cf }, CapabilitySet::V10_7 { flags: sf }) => {
                    CapabilitySet::V10_7 { flags: *cf & *sf }
                }
                (CapabilitySet::V10 { flags: cf }, CapabilitySet::V10 { flags: sf }) => {
                    CapabilitySet::V10 { flags: *cf & *sf }
                }
                (CapabilitySet::V8_1 { flags: cf }, CapabilitySet::V8_1 { flags: sf }) => {
                    CapabilitySet::V8_1 { flags: *cf & *sf }
                }
                (CapabilitySet::V8 { flags: cf }, CapabilitySet::V8 { flags: sf }) => {
                    CapabilitySet::V8 { flags: *cf & *sf }
                }
                _ => s.clone(),
            })
    }

    #[test]
    fn android_client_keeps_avc_disabled() {
        // What the Windows App on Android/iOS advertises (no V10.7, AVC disabled).
        let client = [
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
        ];
        let negotiated = negotiate(&client).expect("common version");
        assert_eq!(
            negotiated,
            CapabilitySet::V10 {
                flags: CapabilitiesV10Flags::SMALL_CACHE | CapabilitiesV10Flags::AVC_DISABLED
            }
        );
        assert!(!avc420_allowed(&negotiated));
    }

    #[test]
    fn empty_v10_flags_mean_avc_not_disabled() {
        // Windows mstsc confirms V10_7 with flags == 0: per MS-RDPEGFX that means AVC_DISABLED
        // is not set, so it gets the hardware H.264 path (V10.x AVC420 is implied).
        let negotiated = CapabilitySet::V10_7 {
            flags: CapabilitiesV107Flags::empty(),
        };
        assert!(avc420_allowed(&negotiated));
        let negotiated = CapabilitySet::V10 {
            flags: CapabilitiesV10Flags::empty(),
        };
        assert!(avc420_allowed(&negotiated));
    }

    #[test]
    fn desktop_client_still_gets_avc() {
        let client = [
            CapabilitySet::V10 {
                flags: CapabilitiesV10Flags::SMALL_CACHE,
            },
            CapabilitySet::V10_7 {
                flags: CapabilitiesV107Flags::SMALL_CACHE,
            },
        ];
        let negotiated = negotiate(&client).expect("common version");
        assert_eq!(
            negotiated,
            CapabilitySet::V10_7 {
                flags: CapabilitiesV107Flags::SMALL_CACHE
            }
        );
        assert!(avc420_allowed(&negotiated));
    }

    #[test]
    fn avc_rules_per_version() {
        assert!(!avc420_allowed(&CapabilitySet::V8 {
            flags: CapabilitiesV8Flags::SMALL_CACHE
        }));
        assert!(!avc420_allowed(&CapabilitySet::V8_1 {
            flags: CapabilitiesV81Flags::SMALL_CACHE
        }));
        assert!(avc420_allowed(&CapabilitySet::V8_1 {
            flags: CapabilitiesV81Flags::AVC420_ENABLED
        }));
        assert!(avc420_allowed(&CapabilitySet::V10_1));
        assert!(!avc420_allowed(&CapabilitySet::V10_7 {
            flags: CapabilitiesV107Flags::AVC_DISABLED
        }));
    }
}
