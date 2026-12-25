//! MS-RDPEI wire test: the server opens the `Microsoft::Windows::RDS::Input` dynamic virtual
//! channel, sends SC_READY (V200), accepts CS_READY, and decodes touch contact PDUs into
//! `InputEvent::Touch` events for the host.

#[path = "support/client.rs"]
mod client;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clawtank_core::access::AccessPolicy;
use clawtank_core::input::InputEvent;
use clawtank_core::server::{self, ServerConfig};
use clawtank_core::tls::TlsIdentity;
use ironrdp_async::FramedWrite as _;
use ironrdp_core::{Encode, EncodeResult, WriteCursor, impl_as_any};
use ironrdp_dvc::{
    DrdynvcClient, DvcClientProcessor, DvcEncode, DvcMessage, DvcProcessor, encode_dvc_messages,
};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_pdu::PduResult;
use ironrdp_session::ActiveStageOutput;
use ironrdp_session::image::DecodedImage;
use ironrdp_svc::ChannelFlags;

const USER: &str = "tester";
const PASSWORD: &str = "touch-test-password";
const RDPEI_CHANNEL: &str = "Microsoft::Windows::RDS::Input";

#[derive(Clone, Default)]
struct RdpeiState {
    channel_id: Arc<Mutex<Option<u32>>>,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
}

struct RdpeiProbe(RdpeiState);

impl_as_any!(RdpeiProbe);

impl DvcProcessor for RdpeiProbe {
    fn channel_name(&self) -> &str {
        RDPEI_CHANNEL
    }

    fn start(&mut self, channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        *self.0.channel_id.lock().unwrap() = Some(channel_id);
        Ok(Vec::new())
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        self.0.received.lock().unwrap().push(payload.to_vec());
        Ok(Vec::new())
    }
}

impl DvcClientProcessor for RdpeiProbe {}

struct RawPdu(Vec<u8>);

impl Encode for RawPdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        dst.write_slice(&self.0);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "TEST_RDPEI_PDU"
    }

    fn size(&self) -> usize {
        self.0.len()
    }
}

impl DvcEncode for RawPdu {}

fn put_two_byte_unsigned(out: &mut Vec<u8>, v: u16) {
    if v <= 0x7F {
        out.push(v as u8);
    } else {
        out.push(0x80 | ((v >> 8) & 0x7F) as u8);
        out.push((v & 0xFF) as u8);
    }
}

fn put_two_byte_signed(out: &mut Vec<u8>, v: i16) {
    let neg = v < 0;
    let mag = v.unsigned_abs();
    let sign = if neg { 0x40 } else { 0 };
    if mag <= 0x3F {
        out.push(sign | mag as u8);
    } else {
        out.push(0x80 | sign | ((mag >> 8) & 0x3F) as u8);
        out.push((mag & 0xFF) as u8);
    }
}

fn put_four_byte_unsigned(out: &mut Vec<u8>, v: u32) {
    if v <= 0x3F {
        out.push(v as u8);
    } else if v <= 0x3FFF {
        out.push(0x40 | ((v >> 8) & 0x3F) as u8);
        out.push((v & 0xFF) as u8);
    } else if v <= 0x3F_FFFF {
        out.push(0x80 | ((v >> 16) & 0x3F) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push((v & 0xFF) as u8);
    } else {
        out.push(0xC0 | ((v >> 24) & 0x3F) as u8);
        out.push(((v >> 16) & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push((v & 0xFF) as u8);
    }
}

fn put_four_byte_signed(out: &mut Vec<u8>, v: i32) {
    let neg = v < 0;
    let mag = v.unsigned_abs();
    let sign = if neg { 0x20 } else { 0 };
    if mag <= 0x1F {
        out.push(sign | mag as u8);
    } else if mag <= 0x1FFF {
        out.push(0x40 | sign | ((mag >> 8) & 0x1F) as u8);
        out.push((mag & 0xFF) as u8);
    } else if mag <= 0x1F_FFFF {
        out.push(0x80 | sign | ((mag >> 16) & 0x1F) as u8);
        out.push(((mag >> 8) & 0xFF) as u8);
        out.push((mag & 0xFF) as u8);
    } else {
        out.push(0xC0 | sign | ((mag >> 24) & 0x1F) as u8);
        out.push(((mag >> 16) & 0xFF) as u8);
        out.push(((mag >> 8) & 0xFF) as u8);
        out.push((mag & 0xFF) as u8);
    }
}

#[derive(Clone, Copy)]
struct Contact {
    id: u8,
    x: i32,
    y: i32,
    flags: u32,
    rect: Option<[i16; 4]>,
}

fn rdpei_pdu(event_id: u16, payload: &[u8]) -> Vec<u8> {
    let mut pdu = Vec::with_capacity(6 + payload.len());
    pdu.extend_from_slice(&event_id.to_le_bytes());
    pdu.extend_from_slice(&((6 + payload.len()) as u32).to_le_bytes());
    pdu.extend_from_slice(payload);
    pdu
}

fn cs_ready() -> Vec<u8> {
    let mut payload = Vec::new();
    payload.extend_from_slice(&1u32.to_le_bytes()); // SHOW_TOUCH_VISUALS
    payload.extend_from_slice(&0x0002_0000u32.to_le_bytes()); // V200
    payload.extend_from_slice(&10u16.to_le_bytes()); // maxTouchContacts
    rdpei_pdu(0x0002, &payload)
}

/// A TOUCH_EVENT PDU with one frame carrying `contacts`.
fn touch_pdu(contacts: &[Contact]) -> Vec<u8> {
    let mut payload = Vec::new();
    put_four_byte_unsigned(&mut payload, 0); // encodeTime
    put_two_byte_unsigned(&mut payload, 1); // frameCount
    put_two_byte_unsigned(&mut payload, contacts.len() as u16); // contactCount
    put_two_byte_unsigned(&mut payload, 0); // frameOffset (eight byte -> one byte for 0)
    for c in contacts {
        payload.push(c.id);
        put_two_byte_unsigned(&mut payload, if c.rect.is_some() { 0x0001 } else { 0 });
        put_four_byte_signed(&mut payload, c.x);
        put_four_byte_signed(&mut payload, c.y);
        put_four_byte_unsigned(&mut payload, c.flags);
        if let Some([l, t, r, b]) = c.rect {
            put_two_byte_signed(&mut payload, l);
            put_two_byte_signed(&mut payload, t);
            put_two_byte_signed(&mut payload, r);
            put_two_byte_signed(&mut payload, b);
        }
    }
    rdpei_pdu(0x0003, &payload)
}

fn dismiss_pdu(contact_id: u8) -> Vec<u8> {
    rdpei_pdu(0x0006, &[contact_id])
}

struct Harness {
    framed: client::Session,
    stage: ironrdp_session::ActiveStage,
    image: DecodedImage,
    rdpei: RdpeiState,
    inputs: Arc<Mutex<Vec<InputEvent>>>,
}

impl Harness {
    /// Reads and processes frames until `done()` is true or `timeout` passes.
    async fn pump(&mut self, timeout: Duration, mut done: impl FnMut(&Self) -> bool) -> anyhow::Result<bool> {
        let deadline = Instant::now() + timeout;
        while !done(self) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Ok(false);
            }
            let read = tokio::time::timeout(
                remaining.min(Duration::from_millis(200)),
                self.framed.read_pdu(),
            )
            .await;
            let Ok(read) = read else { continue };
            let (action, payload) = read?;
            for out in self.stage.process(&mut self.image, action, &payload)? {
                match out {
                    ActiveStageOutput::ResponseFrame(frame) => {
                        self.framed.write_all(&frame).await?;
                    }
                    ActiveStageOutput::Terminate(reason) => anyhow::bail!("server terminated: {reason:?}"),
                    _ => {}
                }
            }
        }
        Ok(true)
    }

    async fn send_rdpei(&mut self, pdu: Vec<u8>) -> anyhow::Result<()> {
        let channel_id = *self
            .rdpei
            .channel_id
            .lock()
            .unwrap()
            .as_ref()
            .expect("RDPEI channel open");
        let messages = encode_dvc_messages(channel_id, vec![Box::new(RawPdu(pdu))], ChannelFlags::empty())?;
        let frame = self.stage.encode_dvc_messages(messages)?;
        self.framed.write_all(&frame).await?;
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rdpei_channel_negotiates_and_delivers_touch_contacts() {
    let rdpei = RdpeiState::default();
    let inputs: Arc<Mutex<Vec<InputEvent>>> = Arc::default();
    let sink_inputs = Arc::clone(&inputs);
    let config = ServerConfig {
        bind: "127.0.0.1:0".parse().unwrap(),
        username: USER.to_owned(),
        password: PASSWORD.to_owned(),
        identity: TlsIdentity::generate("touch-test.local").unwrap(),
        policy: AccessPolicy::lan_only(),
    };
    let server = server::start(
        config,
        Arc::new(|_| {}),
        Arc::new(move |event| sink_inputs.lock().unwrap().push(event)),
    )
    .unwrap();
    let addr = server.local_addr();

    let probe = RdpeiProbe(rdpei.clone());
    let (result, framed, _) = client::connect_with_channels(
        addr,
        client::client_config(USER, PASSWORD, 800, 600),
        None,
        |connector| {
            connector.attach_static_channel(DrdynvcClient::new().with_dynamic_channel(probe));
        },
    )
    .await
    .expect("connect with RDPEI client");
    let width = result.desktop_size.width;
    let height = result.desktop_size.height;
    let mut harness = Harness {
        framed,
        stage: client::active_stage(result),
        image: DecodedImage::new(PixelFormat::RgbA32, width, height),
        rdpei,
        inputs,
    };

    // The server must open the RDPEI DVC and send SC_READY (V200, 10 bytes).
    let got_sc_ready = harness
        .pump(Duration::from_secs(10), |h| {
            h.rdpei
                .received
                .lock()
                .unwrap()
                .iter()
                .any(|p| p == &[0x01, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00])
        })
        .await
        .expect("session");
    assert!(
        got_sc_ready,
        "SC_READY V200 not received; channel={:?} received={:?}",
        harness.rdpei.channel_id.lock().unwrap(),
        harness.rdpei.received.lock().unwrap()
    );
    assert!(harness.rdpei.channel_id.lock().unwrap().is_some());

    // CS_READY is accepted without closing the channel; then a one-finger down arrives.
    harness.send_rdpei(cs_ready()).await.expect("send CS_READY");
    harness
        .send_rdpei(touch_pdu(&[Contact {
            id: 1,
            x: 100,
            y: 200,
            flags: 0x19,
            rect: None,
        }]))
        .await
        .expect("send DOWN");
    let got_down = harness
        .pump(Duration::from_secs(5), |h| h.inputs.lock().unwrap().len() >= 1)
        .await
        .expect("session");
    assert!(got_down, "touch DOWN reached the host; inputs={:?}", harness.inputs.lock().unwrap());

    // One frame with two contacts: contact 1 moves (with an optional contact rect that must
    // be skipped), contact 2 goes down at a negative x.
    harness
        .send_rdpei(touch_pdu(&[
            Contact {
                id: 1,
                x: 110,
                y: 210,
                flags: 0x1A,
                rect: Some([-5, -6, 5, 6]),
            },
            Contact {
                id: 2,
                x: -40,
                y: 300,
                flags: 0x19,
                rect: None,
            },
        ]))
        .await
        .expect("send UPDATE+DOWN");
    let got_two = harness
        .pump(Duration::from_secs(5), |h| h.inputs.lock().unwrap().len() >= 3)
        .await
        .expect("session");
    assert!(got_two, "multi-contact frame reached the host: {:?}", harness.inputs.lock().unwrap());

    // DismissHovering is parsed and ignored; then both contacts lift.
    harness.send_rdpei(dismiss_pdu(1)).await.expect("send dismiss");
    harness
        .send_rdpei(touch_pdu(&[
            Contact {
                id: 1,
                x: 110,
                y: 210,
                flags: 0x0C,
                rect: None,
            },
            Contact {
                id: 2,
                x: -40,
                y: 300,
                flags: 0x0C,
                rect: None,
            },
        ]))
        .await
        .expect("send UP");
    let got_up = harness
        .pump(Duration::from_secs(5), |h| h.inputs.lock().unwrap().len() >= 5)
        .await
        .expect("session");
    assert!(got_up, "UP contacts reached the host: {:?}", harness.inputs.lock().unwrap());

    let events = harness.inputs.lock().unwrap().clone();
    assert_eq!(
        events,
        vec![
            InputEvent::Touch { contact_id: 1, flags: 0x19, x: 100, y: 200 },
            InputEvent::Touch { contact_id: 1, flags: 0x1A, x: 110, y: 210 },
            InputEvent::Touch { contact_id: 2, flags: 0x19, x: -40, y: 300 },
            InputEvent::Touch { contact_id: 1, flags: 0x0C, x: 110, y: 210 },
            InputEvent::Touch { contact_id: 2, flags: 0x0C, x: -40, y: 300 },
        ]
    );

    drop(harness);
    drop(server);
}
