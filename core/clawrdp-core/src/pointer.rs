//! Cursor shapes from the host → client, so the client draws the pointer locally (no
//! cursor baked into the video, no round-trip lag when moving the mouse).
//!
//! The host pushes the current shape whenever it changes. The hub remembers the latest one so
//! a session that starts later gets it immediately, and forwards updates to the active
//! session's display stream (see `display.rs`). Only the authenticated session receives it.

use std::sync::Mutex;

use ironrdp_pdu::pointer::PointerPositionAttribute;
use ironrdp_server::{DisplayUpdate, RGBAPointer};
use tokio::sync::mpsc::UnboundedSender;

/// Largest shape every client accepts without the Large Pointer capability.
pub const MAX_POINTER_SIDE: u16 = 96;

#[derive(Clone, Copy)]
enum PointerSlot {
    Shape,
    Position,
}

#[derive(Default)]
pub struct PointerHub {
    inner: Mutex<Inner>,
}

#[derive(Default)]
struct Inner {
    /// Connection id and display stream of the active session.
    session: Option<(u64, UnboundedSender<DisplayUpdate>)>,
    /// Latest cursor shape (RGBAPointer / HidePointer / CachedPointer).
    shape: Option<DisplayUpdate>,
    /// Latest cursor position in session coordinates.
    position: Option<DisplayUpdate>,
}

impl PointerHub {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A session's display stream started; it receives the current shape and position
    /// right away so the client's local cursor is correct from the first frame.
    pub fn attach(&self, connection: u64, session: UnboundedSender<DisplayUpdate>) {
        let mut inner = self.lock();
        if let Some(shape) = inner.shape.clone() {
            let _ = session.send(shape);
        }
        if let Some(position) = inner.position.clone() {
            let _ = session.send(position);
        }
        inner.session = Some((connection, session));
    }

    /// Detaches `connection` if it is the one currently receiving pointer updates.
    pub fn detach(&self, connection: u64) {
        let mut inner = self.lock();
        if inner.session.as_ref().is_some_and(|(id, _)| *id == connection) {
            inner.session = None;
        }
    }

    fn publish_to_slot(&self, update: DisplayUpdate, slot: PointerSlot) {
        let mut inner = self.lock();
        if let Some((_, session)) = &inner.session
            && session.send(update.clone()).is_err()
        {
            inner.session = None;
        }
        match slot {
            PointerSlot::Shape => inner.shape = Some(update),
            PointerSlot::Position => inner.position = Some(update),
        }
    }

    fn publish(&self, update: DisplayUpdate) {
        self.publish_to_slot(update, PointerSlot::Shape);
    }

    /// Sets the shape. `bgra` is 32 bpp BGRA with straight alpha, rows bottom-up (Windows DIB
    /// order, as MS-RDPBCGR pointer updates use). Returns false for invalid input.
    pub fn set(&self, bgra: &[u8], width: u16, height: u16, hot_x: u16, hot_y: u16) -> bool {
        let valid = width > 0
            && height > 0
            && width <= MAX_POINTER_SIDE
            && height <= MAX_POINTER_SIDE
            && hot_x < width
            && hot_y < height
            && bgra.len() == usize::from(width) * usize::from(height) * 4;
        if !valid {
            return false;
        }
        self.publish(DisplayUpdate::RGBAPointer(RGBAPointer {
            cache_index: 0,
            width,
            height,
            hot_x,
            hot_y,
            data: bgra.to_vec(),
        }));
        true
    }

    /// Hides the pointer (e.g. the app hid it while typing).
    pub fn hide(&self) {
        self.publish(DisplayUpdate::HidePointer);
    }

    /// Publishes the pointer position in session coordinates. This is what makes the
    /// client's local cursor follow the hand instantly (a ~10-byte PDU) instead of
    /// waiting for a full video frame of the screen around the cursor.
    pub fn set_position(&self, x: u16, y: u16) {
        self.publish_to_slot(
            DisplayUpdate::PointerPosition(PointerPositionAttribute { x, y }),
            PointerSlot::Position,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_shapes_and_replays_current_to_new_sessions() {
        let hub = PointerHub::default();
        assert!(!hub.set(&[0; 16], 2, 2, 2, 0), "hotspot outside");
        assert!(!hub.set(&[0; 15], 2, 2, 0, 0), "wrong length");
        assert!(!hub.set(&vec![0; 97 * 97 * 4], 97, 97, 0, 0), "too large");
        assert!(hub.set(&[0; 16], 2, 2, 1, 1));

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        hub.attach(1, tx);
        assert!(matches!(rx.try_recv(), Ok(DisplayUpdate::RGBAPointer(p)) if p.hot_x == 1));
        hub.hide();
        assert!(matches!(rx.try_recv(), Ok(DisplayUpdate::HidePointer)));
    }
}
