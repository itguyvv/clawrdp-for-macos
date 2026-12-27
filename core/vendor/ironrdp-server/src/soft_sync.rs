//! Reliable UDP migration of the graphics DVC (MS-RDPEDYC 3.1.5.3).

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::udp_transport::{Tunnel, TunnelState};

pub(crate) const RESPONSE: u8 = 0x90;
const RELIABLE_UDP: u32 = 1;
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) fn request(channel: u32) -> [u8; 20] {
    // Length is measured from the Length field, omitting the command and padding.
    let mut pdu = [0; 20];
    pdu[..16].copy_from_slice(&[0x80, 0, 18, 0, 0, 0, 3, 0, 1, 0, 1, 0, 0, 0, 1, 0]);
    pdu[16..].copy_from_slice(&channel.to_le_bytes());
    pdu
}

pub(crate) fn response_uses_udp(pdu: &[u8]) -> Option<bool> {
    if !pdu.starts_with(&[RESPONSE, 0]) {
        return None;
    }
    let count = u32::from_le_bytes(pdu.get(2..6)?.try_into().ok()?);
    let tunnels = pdu.get(6..)?;
    if tunnels.len() % 4 != 0 || tunnels.len() / 4 != usize::try_from(count).ok()? {
        return None;
    }
    Some(tunnels.chunks_exact(4).any(|id| id == RELIABLE_UDP.to_le_bytes()))
}

#[derive(Debug, PartialEq, Eq)]
enum Phase {
    Tcp,
    Requested { channel: u32, deadline: Instant },
    Udp { channel: u32, receive_on_udp: bool },
    Fallback { retired: u32 },
}

pub(crate) struct GraphicsTransport {
    pub(crate) request_id: u32,
    pub(crate) tunnel: Arc<Tunnel>,
    client_confirmed: bool,
    logged_inbound: bool,
    phase: Phase,
}

impl GraphicsTransport {
    pub(crate) fn new(request_id: u32, tunnel: Arc<Tunnel>) -> Self {
        Self { request_id, tunnel, client_confirmed: false, logged_inbound: false, phase: Phase::Tcp }
    }

    pub(crate) fn confirm_tunnel(&mut self, request_id: u32, result: u32) {
        if request_id == self.request_id && self.phase == Phase::Tcp {
            if result == 0 {
                self.client_confirmed = true;
            } else {
                self.tunnel.close();
            }
        }
    }

    pub(crate) fn can_request(&self) -> bool {
        self.phase == Phase::Tcp && self.client_confirmed && self.tunnel.state() == TunnelState::Ready
    }

    pub(crate) fn requested(&mut self, channel: u32, now: Instant) {
        self.phase = Phase::Requested { channel, deadline: now + RESPONSE_TIMEOUT };
    }

    pub(crate) fn confirm_soft_sync(&mut self, receive_on_udp: bool) -> Option<u32> {
        let Phase::Requested { channel, .. } = self.phase else { return None };
        self.phase = Phase::Udp { channel, receive_on_udp };
        Some(channel)
    }

    pub(crate) fn outgoing_udp(&self) -> Option<u32> {
        match self.phase {
            Phase::Requested { channel, .. } | Phase::Udp { channel, .. } => Some(channel),
            _ => None,
        }
    }

    pub(crate) fn incoming_udp(&self) -> Option<u32> {
        match self.phase { Phase::Udp { channel, receive_on_udp: true } => Some(channel), _ => None }
    }

    pub(crate) fn record_inbound(&mut self) {
        if !std::mem::replace(&mut self.logged_inbound, true) {
            tracing::info!(request_id = self.request_id, channel = self.incoming_udp(), "Received EGFX traffic over reliable UDP");
        }
    }

    pub(crate) fn retired_channel(&self) -> Option<u32> {
        match self.phase { Phase::Fallback { retired } => Some(retired), _ => None }
    }

    pub(crate) fn failed(&self, now: Instant) -> bool {
        match self.phase {
            Phase::Requested { deadline, .. } => now >= deadline || self.tunnel.state() == TunnelState::Closed,
            Phase::Udp { .. } => self.tunnel.state() == TunnelState::Closed,
            _ => false,
        }
    }

    pub(crate) fn fallback(&mut self) -> Option<u32> {
        let channel = match self.phase {
            Phase::Requested { channel, .. } | Phase::Udp { channel, .. } => channel,
            _ => return None,
        };
        self.phase = Phase::Fallback { retired: channel };
        self.tunnel.close();
        Some(channel)
    }
}

impl Drop for GraphicsTransport {
    fn drop(&mut self) {
        self.tunnel.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_and_response_use_reliable_udp_for_one_dvc() {
        assert_eq!(request(0x1234), [0x80, 0, 18, 0, 0, 0, 3, 0, 1, 0, 1, 0, 0, 0, 1, 0, 0x34, 0x12, 0, 0]);
        assert_eq!(response_uses_udp(&[0x90, 0, 1, 0, 0, 0, 1, 0, 0, 0]), Some(true));
        assert_eq!(response_uses_udp(&[0x90, 0, 0, 0, 0, 0]), Some(false));
        assert_eq!(response_uses_udp(&[0x90, 0, 1, 0, 0, 0]), None);
    }

    #[test]
    fn graphics_wait_for_both_confirmations_and_retire_the_old_channel_on_loss() {
        let tunnel = Arc::new(Tunnel::default());
        let mut graphics = GraphicsTransport::new(42, Arc::clone(&tunnel));
        tunnel.mark_ready().unwrap();
        graphics.confirm_tunnel(99, 0);
        assert!(!graphics.can_request());
        graphics.confirm_tunnel(42, 0);
        assert!(graphics.can_request());
        let now = Instant::now();
        graphics.requested(7, now);
        assert_eq!(graphics.outgoing_udp(), Some(7));
        assert_eq!(graphics.incoming_udp(), None);
        assert!(graphics.failed(now + RESPONSE_TIMEOUT));
        assert_eq!(graphics.confirm_soft_sync(true), Some(7));
        assert_eq!(graphics.outgoing_udp(), Some(7));
        assert_eq!(graphics.incoming_udp(), Some(7));
        tunnel.close();
        assert!(graphics.failed(now));
        assert_eq!(graphics.fallback(), Some(7));
        assert_eq!(graphics.retired_channel(), Some(7));
        assert_eq!(graphics.outgoing_udp(), None);
        assert_eq!(graphics.confirm_soft_sync(true), None);
    }
}
