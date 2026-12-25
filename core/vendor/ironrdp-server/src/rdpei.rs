//! MS-RDPEI (Input Virtual Channel Extension) touch input server.
//!
//! ClawTank patch: implements the touch subset of [MS-RDPEI] needed by the Windows App
//! (Android/iOS) touch clients. The server advertises an RDPEI V200 endpoint on the
//! `Microsoft::Windows::RDS::Input` dynamic virtual channel; when the channel opens it sends
//! `SC_READY`, and decodes incoming `CS_READY`, `TOUCH` and `DISMISS_HOVERING_TOUCH_CONTACT`
//! PDUs into [`TouchEvent`]s delivered to the configured [`RdpServerInputHandler`].
//!
//! [MS-RDPEI]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-rdpei/1aab43bf-cab8-4f0a-9eb3-b83b8365e237

use std::sync::{Arc, Mutex};

use ironrdp_core::{Encode, EncodeResult, WriteCursor, impl_as_any};
use ironrdp_dvc::{DvcEncode, DvcMessage, DvcProcessor, DvcServerProcessor};
use ironrdp_pdu::{PduResult, pdu_other_err};
use tracing::{debug, trace, warn};

use crate::handler::{RdpServerInputHandler, TouchEvent};

/// Dynamic virtual channel name ([MS-RDPEI] 2.1).
pub const CHANNEL_NAME: &str = "Microsoft::Windows::RDS::Input";

pub const RDPINPUT_EVENTID_SC_READY: u16 = 0x0001;
pub const RDPINPUT_EVENTID_CS_READY: u16 = 0x0002;
pub const RDPINPUT_EVENTID_TOUCH: u16 = 0x0003;
pub const RDPINPUT_EVENTID_SUSPEND_INPUT: u16 = 0x0004;
pub const RDPINPUT_EVENTID_RESUME_INPUT: u16 = 0x0005;
pub const RDPINPUT_EVENTID_DISMISS_HOVERING_TOUCH_CONTACT: u16 = 0x0006;
pub const RDPINPUT_EVENTID_PEN: u16 = 0x0008;

/// Protocol version V200 (touch + pen, no multipen injection).
const RDPINPUT_PROTOCOL_VERSION_V200: u32 = 0x0002_0000;

const RDPINPUT_HEADER_SIZE: usize = 6;

/// `SC_READY` ([MS-RDPEI] 2.2.3.1), 10 bytes (version V200 without optional features).
struct ScReadyPdu;

impl Encode for ScReadyPdu {
    fn encode(&self, dst: &mut WriteCursor<'_>) -> EncodeResult<()> {
        dst.write_u16(RDPINPUT_EVENTID_SC_READY);
        dst.write_u32((RDPINPUT_HEADER_SIZE + 4) as u32);
        dst.write_u32(RDPINPUT_PROTOCOL_VERSION_V200);
        Ok(())
    }

    fn name(&self) -> &'static str {
        "RDPINPUT_SC_READY_PDU"
    }

    fn size(&self) -> usize {
        RDPINPUT_HEADER_SIZE + 4
    }
}

impl DvcEncode for ScReadyPdu {}

/// Bounds-checked reader for the MS-RDPEI variable-length integer encodings (2.2.2).
struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> PduResult<&'a [u8]> {
        if self.remaining() < n {
            return Err(pdu_other_err!("RDPEI", "truncated PDU"));
        }
        let slice = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    fn u8(&mut self) -> PduResult<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16_le(&mut self) -> PduResult<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32_le(&mut self) -> PduResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    /// TWO_BYTE_UNSIGNED_INTEGER ([MS-RDPEI] 2.2.2.1).
    fn two_byte_unsigned(&mut self) -> PduResult<u16> {
        let first = self.u8()?;
        if first & 0x80 == 0 {
            Ok(u16::from(first))
        } else {
            let second = self.u8()?;
            Ok((u16::from(first & 0x7F) << 8) | u16::from(second))
        }
    }

    /// TWO_BYTE_SIGNED_INTEGER ([MS-RDPEI] 2.2.2.2).
    fn two_byte_signed(&mut self) -> PduResult<i16> {
        let first = self.u8()?;
        let negative = first & 0x40 != 0;
        let magnitude = if first & 0x80 != 0 {
            let second = self.u8()?;
            (u16::from(first & 0x3F) << 8) | u16::from(second)
        } else {
            u16::from(first & 0x3F)
        };
        let magnitude = i16::try_from(magnitude).map_err(|_| pdu_other_err!("RDPEI", "varint overflow"))?;
        Ok(if negative { -magnitude } else { magnitude })
    }

    /// FOUR_BYTE_UNSIGNED_INTEGER ([MS-RDPEI] 2.2.2.3).
    fn four_byte_unsigned(&mut self) -> PduResult<u32> {
        let first = self.u8()?;
        let extra = usize::from(first >> 6);
        let mut value = u32::from(first & 0x3F);
        for _ in 0..extra {
            value = (value << 8) | u32::from(self.u8()?);
        }
        Ok(value)
    }

    /// FOUR_BYTE_SIGNED_INTEGER ([MS-RDPEI] 2.2.2.4).
    fn four_byte_signed(&mut self) -> PduResult<i32> {
        let first = self.u8()?;
        let extra = usize::from(first >> 6);
        let negative = first & 0x20 != 0;
        let mut magnitude = u32::from(first & 0x1F);
        for _ in 0..extra {
            magnitude = (magnitude << 8) | u32::from(self.u8()?);
        }
        let magnitude = i32::try_from(magnitude).map_err(|_| pdu_other_err!("RDPEI", "varint overflow"))?;
        Ok(if negative { -magnitude } else { magnitude })
    }

    /// EIGHT_BYTE_UNSIGNED_INTEGER ([MS-RDPEI] 2.2.2.5).
    fn eight_byte_unsigned(&mut self) -> PduResult<u64> {
        let first = self.u8()?;
        let extra = usize::from(first >> 5);
        let mut value = u64::from(first & 0x1F);
        for _ in 0..extra {
            value = (value << 8) | u64::from(self.u8()?);
        }
        Ok(value)
    }
}

/// Why a client contact is being reported ([MS-RDPEI] 2.2.3.3.1.1 `contactFlags`).
pub const TOUCH_CONTACT_DOWN: u32 = 0x0001;
pub const TOUCH_CONTACT_UPDATE: u32 = 0x0002;
pub const TOUCH_CONTACT_UP: u32 = 0x0004;
pub const TOUCH_CONTACT_INRANGE: u32 = 0x0008;
pub const TOUCH_CONTACT_INCONTACT: u32 = 0x0010;
pub const TOUCH_CONTACT_CANCELED: u32 = 0x0020;

fn decode_touch(reader: &mut Reader<'_>, handler: &Arc<Mutex<Box<dyn RdpServerInputHandler>>>) -> PduResult<()> {
    let encode_time = reader.four_byte_unsigned()?;
    let frame_count = reader.two_byte_unsigned()?;
    trace!(encode_time, frame_count, "RDPEI TOUCH");
    for _ in 0..frame_count {
        let contact_count = reader.two_byte_unsigned()?;
        let frame_offset = reader.eight_byte_unsigned()?;
        trace!(contact_count, frame_offset, "RDPEI TOUCH frame");
        // Cap contacts per frame the same way the PDU length bounds the payload: each contact
        // needs at least 5 bytes, so a corrupt count cannot spin for long.
        if usize::from(contact_count) > reader.remaining() {
            return Err(pdu_other_err!("RDPEI", "contact count exceeds PDU size"));
        }
        let mut contacts = Vec::with_capacity(usize::from(contact_count));
        for _ in 0..contact_count {
            let contact_id = reader.u8()?;
            let fields_present = reader.two_byte_unsigned()?;
            let x = reader.four_byte_signed()?;
            let y = reader.four_byte_signed()?;
            let flags = reader.four_byte_unsigned()?;
            // Optional fields (contact rect, orientation, pressure) are decoded only to
            // advance the cursor; touch injection itself only needs position and flags.
            if fields_present & 0x0001 != 0 {
                for _ in 0..4 {
                    reader.two_byte_signed()?;
                }
            }
            if fields_present & 0x0002 != 0 {
                reader.four_byte_unsigned()?;
            }
            if fields_present & 0x0004 != 0 {
                reader.four_byte_unsigned()?;
            }
            contacts.push(TouchEvent {
                contact_id,
                x,
                y,
                flags,
            });
        }
        let mut guard = handler.lock().unwrap_or_else(|e| e.into_inner());
        for contact in contacts {
            guard.touch(contact);
        }
    }
    Ok(())
}

/// MS-RDPEI server endpoint for one connection's dynamic virtual channel.
pub struct RdpeiServer {
    handler: Arc<Mutex<Box<dyn RdpServerInputHandler>>>,
}

impl RdpeiServer {
    pub fn new(handler: Arc<Mutex<Box<dyn RdpServerInputHandler>>>) -> Self {
        Self { handler }
    }
}

impl_as_any!(RdpeiServer);

impl DvcProcessor for RdpeiServer {
    fn channel_name(&self) -> &str {
        CHANNEL_NAME
    }

    fn start(&mut self, _channel_id: u32) -> PduResult<Vec<DvcMessage>> {
        debug!("Sending RDPEI SC_READY (V200)");
        Ok(vec![Box::new(ScReadyPdu)])
    }

    fn process(&mut self, _channel_id: u32, payload: &[u8]) -> PduResult<Vec<DvcMessage>> {
        let mut reader = Reader::new(payload);
        let event_id = reader.u16_le()?;
        let pdu_length = reader.u32_le()?;
        if (pdu_length as usize) < RDPINPUT_HEADER_SIZE || (pdu_length as usize) > payload.len() {
            return Err(pdu_other_err!("RDPEI", "invalid pduLength"));
        }
        match event_id {
            RDPINPUT_EVENTID_CS_READY => {
                // flags u32, protocolVersion u32, maxTouchContacts u16
                let flags = reader.u32_le()?;
                let version = reader.u32_le()?;
                let max_contacts = reader.u16_le()?;
                debug!(flags, version = format_args!("{version:#010x}"), max_contacts, "RDPEI CS_READY");
            }
            RDPINPUT_EVENTID_TOUCH => {
                decode_touch(&mut reader, &self.handler)?;
            }
            RDPINPUT_EVENTID_DISMISS_HOVERING_TOUCH_CONTACT => {
                let contact_id = reader.u8()?;
                trace!(contact_id, "RDPEI dismiss hovering touch contact");
            }
            RDPINPUT_EVENTID_SUSPEND_INPUT | RDPINPUT_EVENTID_RESUME_INPUT => {
                trace!(event_id, "RDPEI input flow control");
            }
            RDPINPUT_EVENTID_SC_READY | RDPINPUT_EVENTID_PEN | _ => {
                warn!(event_id, "Ignoring unsupported RDPEI PDU from client");
            }
        }
        Ok(Vec::new())
    }
}

impl DvcServerProcessor for RdpeiServer {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sc_ready_encodes_v200_header() {
        let mut buf = [0u8; 10];
        let n = ironrdp_core::encode(&ScReadyPdu, &mut buf).unwrap();
        assert_eq!(n, 10);
        assert_eq!(buf, [0x01, 0x00, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00]);
    }

    #[test]
    fn varints_decode_spec_examples() {
        let mut r = Reader::new(&[0x9A, 0x1B]);
        assert_eq!(r.two_byte_unsigned().unwrap(), 0x1A1B);
        let mut r = Reader::new(&[0xDA, 0x1B]);
        assert_eq!(r.two_byte_signed().unwrap(), -0x1A1B);
        let mut r = Reader::new(&[0x9A, 0x1B, 0x1C]);
        assert_eq!(r.four_byte_unsigned().unwrap(), 0x001A_1B1C);
        let mut r = Reader::new(&[0xBA, 0x1B, 0x1C]);
        assert_eq!(r.four_byte_signed().unwrap(), -0x001A_1B1C);
        let mut r = Reader::new(&[0xDA, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x2A]);
        assert_eq!(r.eight_byte_unsigned().unwrap(), 0x001A_1B1C_1D1E_1F2A);
    }

    struct Collect(std::sync::mpsc::Sender<TouchEvent>);
    impl RdpServerInputHandler for Collect {
        fn keyboard(&mut self, _: crate::KeyboardEvent) {}
        fn mouse(&mut self, _: crate::MouseEvent) {}
        fn touch(&mut self, event: TouchEvent) {
            let _ = self.0.send(event);
        }
    }

    #[test]
    fn decodes_down_update_up_touch_pdu() {
        // One TOUCH PDU, one frame, three contacts with 1-byte varints where possible.
        let mut pdu = vec![0x03, 0x00];
        let payload = [
            0x00u8, // encodeTime = 0
            0x01,   // frameCount = 1
            0x03,   // contactCount = 3
            0x00,   // frameOffset = 0
            // contact 1: id=1, no optional fields, x=10, y=20, DOWN|INRANGE|INCONTACT
            0x01, 0x00, 0x0A, 0x14, 0x19,
            // contact 2: id=2, x=-1 (0x21), y=5, UPDATE|INRANGE|INCONTACT
            0x02, 0x00, 0x21, 0x05, 0x1A,
            // contact 3: id=3, x=7, y=8, UP|INRANGE
            0x03, 0x00, 0x07, 0x08, 0x0C,
        ];
        let len = (2 + 4 + payload.len()) as u32;
        pdu.extend_from_slice(&len.to_le_bytes());
        pdu.extend_from_slice(&payload);

        let (tx, rx) = std::sync::mpsc::channel();
        let handler: Arc<Mutex<Box<dyn RdpServerInputHandler>>> = Arc::new(Mutex::new(Box::new(Collect(tx))));
        let mut server = RdpeiServer::new(handler);
        server.process(0, &pdu).unwrap();
        let events: Vec<_> = rx.try_iter().collect();
        assert_eq!(
            events,
            vec![
                TouchEvent { contact_id: 1, x: 10, y: 20, flags: 0x19 },
                TouchEvent { contact_id: 2, x: -1, y: 5, flags: 0x1A },
                TouchEvent { contact_id: 3, x: 7, y: 8, flags: 0x0C },
            ]
        );
    }
}
