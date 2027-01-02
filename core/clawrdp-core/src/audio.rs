//! System audio → client (MS-RDPEA / RDPSND).
//!
//! We offer Microsoft ADPCM and 16-bit PCM stereo. IronRDP negotiates with the client
//! and calls [`SoundHandler::start`] with the chosen format, which we report to the host as
//! `AudioStart`. The host then submits interleaved PCM chunks via [`AudioHub::submit_pcm`].
//! IronRDP itself drops stale chunks when the session falls behind, so latency can't grow.

use std::sync::{Arc, Mutex};
use std::time::Instant;

use ironrdp_rdpsnd::pdu::{AudioFormat, WaveFormat};
use ironrdp_rdpsnd::server::{NegotiatedFormat, RdpsndError, RdpsndServerHandler};
use ironrdp_server::{LiveAudio, ServerEvent, ServerEventSender, SoundServerFactory};
use tokio::sync::mpsc::UnboundedSender;
use tracing::{debug, info};

use crate::events::{CoreEvent, EventSink};

// Estimate outstanding media for diagnostics and video backpressure only.
// A client may acknowledge after mixing, batch acknowledgements, or never
// send a second report. None of these is permission to cut PCM samples.
struct PlaybackWindow {
    ends: [u64; 256],
    produced: u64,
    delivered: u64,
    consumed: u64,
    echoes: u32,
    reports: u32,
    last_echo: Option<Instant>,
    last_report: Option<Instant>,
    last_input: Option<Instant>,
    pressure_samples: u64,
}

impl Default for PlaybackWindow {
    fn default() -> Self {
        Self { ends: [0; 256], produced: 0, delivered: 0, consumed: 0,
            echoes: 0, reports: 0, last_echo: None, last_report: None,
            last_input: None, pressure_samples: 0 }
    }
}

impl PlaybackWindow {
    fn sent(&mut self, index: usize, frames: usize) {
        self.produced += frames as u64;
        self.ends[index] = self.produced;
    }

    fn progress(&mut self, index: usize, now: Instant, playback: bool) {
        let end = self.ends[index];
        if end > self.delivered {
            self.delivered = end;
            self.last_echo = Some(now);
            self.echoes = self.echoes.saturating_add(1);
        }
        if playback && end > self.consumed {
            self.consumed = end;
            self.last_report = Some(now);
            self.reports = self.reports.saturating_add(1);
        }
    }

    fn observe(&mut self, rate: u32, now: Instant) -> bool {
        if self.last_input.replace(now).is_some_and(|t| now.duration_since(t).as_millis() > 300) {
            self.consumed = self.produced;
            self.delivered = self.produced;
            self.reports = 0;
            self.echoes = 0;
        }
        let rate = u64::from(rate);
        let wire = (self.produced - self.delivered) * 1000 / rate;
        let buffered = (self.produced - self.consumed) * 1000 / rate;
        // Cover observed 400–1000 ms TCP stalls. Release on loss of
        // feedback before the 8-bit 5ms block counter wraps.
        let recent = |t: Option<Instant>| t.is_some_and(|t| now.duration_since(t).as_millis() < 1150);
        let pressured = (self.echoes >= 8 && recent(self.last_echo) && wire >= 100)
            || (self.reports >= 8 && recent(self.last_report) && buffered >= 150);
        if pressured {
            self.pressure_samples += 1;
            if self.pressure_samples % 100 == 1 {
                info!(wire_ms = wire, outstanding_ms = buffered, pressure_samples = self.pressure_samples, "RDPSND delayed feedback");
            }
        }
        pressured
    }
}

// Each block contributes once, even with duplicate confirms. WaveConfirm
// measures consumption or discard plus transport, never speaker playout.
struct BlockClock {
    window: PlaybackWindow,
    sent: [Option<(Instant, u16)>; 256],
    // Keep the first arrival separately. Some clients echo the outgoing
    // stamp immediately, then report a later timestamp for the same block.
    first: [Option<u32>; 256],
    later: std::collections::VecDeque<(Instant, u32)>,
    samples: std::collections::VecDeque<u32>,
    last: Option<Instant>,
    matched: u64,
    repeats: u64,
    reports: u64,
}

impl Default for BlockClock {
    fn default() -> Self {
        Self { window: PlaybackWindow::default(), first: [None; 256], later: Default::default(), sent: [None; 256], samples: Default::default(), last: None, matched: 0, repeats: 0, reports: 0 }
    }
}

impl BlockClock {
    fn built(&mut self, block: u8, stamp: u16, now: Instant) {
        let i = usize::from(block);
        self.sent[i] = Some((now, stamp));
        self.first[i] = None;
    }

    fn confirm(&mut self, block: u8, stamp: u16, now: Instant) {
        let Some((start, built)) = self.sent[usize::from(block)] else { return };
        let elapsed = now.duration_since(start).as_millis();
        if elapsed > 1150 { return; }
        let i = usize::from(block);
        let delta = u32::from(stamp.wrapping_sub(built));
        // A delayed echo for an earlier generation can arrive after
        // the 8-bit block index has wrapped. Do not let it claim a slot.
        if delta > elapsed as u32 + 10 {
            if self.matched < 8 { info!(block, built, stamp, "RDPSND unmatched stamp"); }
            return;
        }
        if let Some(first) = self.first[i] {
            // TCP return latency can change between reports. For credit
            // use a credible elapsed stamp, not an RTT equality test.
            if delta >= 8 && elapsed as u32 >= first + 4 {
                self.window.progress(i, now, true);
            }
            // A duplicate with no credible client-side elapsed time must
            // never be interpreted as playout. Accept one later report.
            if delta >= 8 && delta <= elapsed as u32 + 10 && elapsed as u32 >= first + 6 && first.abs_diff(elapsed as u32 - delta.min(elapsed as u32)) <= 60 {
                self.sent[i] = None;
                if self.later.len() >= 25 { self.later.pop_front(); }
                self.later.push_back((now, first + delta));
                self.reports += 1;
                if self.reports % 300 == 1 {
                    info!(block, delta, first, reports = self.reports, sent_ack = self.matched,
                          "RDPSND client residence sample");
                }
            }
            self.repeats += 1;
            if self.repeats <= 4 || self.repeats % 500 == 0 {
                info!(first, elapsed_ms = elapsed as u32, delta, "RDPSND repeat timing");
            }
            return;
        }
        if delta == 0 { self.window.progress(i, now, false); }
        self.first[i] = Some(elapsed as u32);
        if self.last.is_none_or(|t| now.duration_since(t).as_millis() > 500) {
            self.samples.clear();
            self.later.clear();
        }
        self.last = Some(now);
        if self.samples.len() == 15 { self.samples.pop_front(); }
        self.samples.push_back(elapsed as u32);
        self.matched += 1;
        if self.matched <= 8 || self.matched % 500 == 0 {
            info!(matched = self.matched, block, elapsed_ms = elapsed as u32, median_ms = self.estimate(now),
                  client_delta = stamp.wrapping_sub(built), "RDPSND block feedback");
        }
    }

    // Use only matched, delayed confirmations. A transport echo by itself
    // says nothing about the audio timeline. Reject stale and noisy windows.
    fn sync_estimate(&self, now: Instant) -> u32 {
        let mut v: Vec<_> = self.later.iter().filter(|(t, _)| now.duration_since(*t).as_millis() < 400)
            .map(|(_, ms)| *ms).collect();
        if v.len() < 8 || self.last.is_none_or(|t| now.duration_since(t).as_millis() > 120)
            || self.samples.iter().rev().take(5).filter(|&&ms| ms > 100).count() >= 2 { return 0; }
        v.sort_unstable();
        let mid = v[v.len()/2];
        // Keep stable late reports distinct from missing feedback. The
        // presentation clock decides whether to track or coast.
        if v[3*v.len()/4] - v[v.len()/4] > 50 { return 0; }
        mid
    }

    fn estimate(&self, now: Instant) -> u32 {
        if self.samples.len() < 5 || self.last.is_none_or(|t| now.duration_since(t).as_millis() > 500) {
            return 0;
        }
        let mut values: Vec<_> = self.later.iter()
            .filter(|(t, _)| now.duration_since(*t).as_millis() <= 500)
            .map(|(_, v)| *v).collect();
        if values.len() < 8 {
            values.clear();
            values.extend(self.samples.iter().copied());
        }
        values.sort_unstable();
        values[values.len() / 2]
    }
}

fn pcm(rate: u32, channels: u16) -> AudioFormat {
    let block_align = channels * 2;
    AudioFormat {
        format: WaveFormat::PCM,
        n_channels: channels,
        n_samples_per_sec: rate,
        n_avg_bytes_per_sec: rate * u32::from(block_align),
        n_block_align: block_align,
        bits_per_sample: 16,
        data: None,
    }
}

/// Shared between the sound factory/handler (IronRDP side) and the FFI (host side).
pub struct AudioSession {
    sink: EventSink,
    inner: Mutex<Inner>,
}

struct Inner {
    sender: Option<UnboundedSender<ServerEvent>>,
    /// (sample rate, channels) while the client is accepting audio.
    active: Option<(u32, u16)>,
    started: Instant,
    encoder: Option<crate::ms_adpcm::Encoder>,
    feedback: BlockClock,
    waves: Arc<LiveAudio>,
    video: Option<std::sync::Weak<crate::video::VideoSession>>,
}

impl AudioSession {
    pub fn new(sink: EventSink) -> Self {
        Self {
            sink,
            inner: Mutex::new(Inner {
                sender: None,
                active: None,
                started: Instant::now(),
                encoder: None,
                feedback: BlockClock::default(),
                waves: Arc::default(),
                video: None,
            }),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn bind_video(&self, video: &Arc<crate::video::VideoSession>) {
        self.lock().video = Some(Arc::downgrade(video));
    }

    fn start(&self, rate: u32, channels: u16, compressed: bool) {
        {
            let mut inner = self.lock();
            inner.waves.clear();
            inner.encoder = compressed.then(Default::default);
            inner.active = Some((rate, channels));
            inner.started = Instant::now();
            inner.feedback = BlockClock::default();
        }
        info!(rate, channels, compressed, "Audio negotiated");
        (self.sink)(CoreEvent::AudioStart { rate, channels });
    }

    /// Session ended or the client closed the audio channel.
    pub fn stop(&self) {
        let active = {
            let mut inner = self.lock();
            inner.waves.clear();
            inner.active.take()
        };
        if active.is_some() {
            info!("Audio stopped");
            (self.sink)(CoreEvent::AudioStop);
        }
    }

    /// The negotiated (rate, channels), if audio is on.
    pub fn format(&self) -> Option<(u32, u16)> {
        self.lock().active
    }

    /// Queues interleaved 16-bit little-endian PCM in the negotiated format. Returns false if
    /// audio isn't active (nothing is queued).
    fn submit_timed(&self, pcm: &[u8], pts: Option<u32>) -> bool {
        let mut inner = self.lock();
        let Some((rate, _)) = inner.active else {
            return false;
        };
        let ts = pts.unwrap_or_else(|| inner.started.elapsed().as_millis() as u32);
        let now = Instant::now();
        let pressure = inner.feedback.window.observe(rate, now);
        if let Some(video) = inner.video.as_ref().and_then(std::sync::Weak::upgrade) {
            video.note_audio();
            if pressure && (video.video_behind() || inner.feedback.window.last_echo
                .is_some_and(|t| now.duration_since(t).as_millis() > 100)) {
                video.note_audio_pressure();
            }
        }
        let Inner { sender, waves, encoder, .. } = &mut *inner;
        let Some(sender) = sender.as_ref() else { return false };
        let duration = |frames: usize| std::time::Duration::from_nanos(
            frames as u64 * 1_000_000_000 / u64::from(rate)
        );
        if let Some(enc) = encoder {
            enc.push(pcm, ts, |block, stamp| waves.push(block, stamp, duration(crate::ms_adpcm::FRAMES), sender))
        } else {
            waves.push(pcm, ts, duration(pcm.len() / 4), sender)
        }
    }
}

pub struct SoundFactory {
    hub: Arc<AudioSession>,
}

impl SoundFactory {
    pub fn new(hub: Arc<AudioSession>) -> Self {
        Self { hub }
    }
}

impl ServerEventSender for SoundFactory {
    fn set_sender(&mut self, sender: UnboundedSender<ServerEvent>) {
        self.hub.lock().sender = Some(sender);
    }
}

impl SoundServerFactory for SoundFactory {
    fn build_backend(&self) -> Box<dyn RdpsndServerHandler> {
        Box::new(SoundHandler {
            hub: Arc::clone(&self.hub),
            formats: vec![crate::ms_adpcm::format(), pcm(32_000, 2), pcm(44_100, 2), pcm(48_000, 2)],
        })
    }
}

struct SoundHandler {
    hub: Arc<AudioSession>,
    formats: Vec<AudioFormat>,
}

impl std::fmt::Debug for SoundHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SoundHandler").finish_non_exhaustive()
    }
}

impl RdpsndServerHandler for SoundHandler {
    fn get_formats(&self) -> &[AudioFormat] {
        &self.formats
    }

    fn choose_format<'a>(
        &mut self,
        common: &'a [NegotiatedFormat],
    ) -> Option<&'a NegotiatedFormat> {
        // `common` is in our preference order (one-fragment ADPCM, then stereo PCM).
        common.first()
    }

    fn start(&mut self, format: &NegotiatedFormat) -> Result<(), Box<dyn RdpsndError>> {
        let f = format.format();
        debug!(?f, "Starting audio");
        self.hub.start(f.n_samples_per_sec, f.n_channels, f.format == WaveFormat::ADPCM);
        Ok(())
    }

    fn wave_built(&mut self, block: u8, stamp: u16, bytes: usize) {
        let mut inner = self.hub.lock();
        inner.feedback.built(block, stamp, Instant::now());
        let frames = if inner.encoder.is_some() { crate::ms_adpcm::FRAMES } else { bytes / 4 };
        inner.feedback.window.sent(usize::from(block), frames);
    }

    fn wave_confirmed(&mut self, block: u8, stamp: u16) {
        let mut inner = self.hub.lock();
        let now = Instant::now();
        let count = inner.feedback.matched;
        inner.feedback.confirm(block, stamp, now);
        if inner.feedback.matched != count
            && inner.feedback.sent[usize::from(block)].is_some_and(|(_, built)| built == stamp)
            && inner.feedback.samples.iter().rev().take(5).filter(|&&ms| ms > 120).count() >= 3
        {
            if let Some(video) = inner.video.as_ref().and_then(std::sync::Weak::upgrade) {
                video.note_audio_pressure();
            }
        }
    }

    fn stop(&mut self) {
        self.hub.stop();
    }
}

/// Stable host-facing handle to the *current* audio session.
///
/// Each RDP connection owns an [`AudioSession`]; this handle is switched to it once the
/// connection authenticates, so audio submitted by the host always reaches the live session
/// and never leaks into a pending handshake.
pub struct AudioHub {
    sink: EventSink,
    current: Mutex<Option<Arc<AudioSession>>>,
}

impl AudioHub {
    pub fn new(sink: EventSink) -> Self {
        Self {
            sink,
            current: Mutex::new(None),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Option<Arc<AudioSession>>> {
        self.current.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Audio state for a new connection.
    pub fn session(&self) -> Arc<AudioSession> {
        Arc::new(AudioSession::new(self.sink.clone()))
    }

    pub fn set_current(&self, session: Arc<AudioSession>) {
        *self.lock() = Some(session);
    }

    pub fn clear_if(&self, session: &Arc<AudioSession>) {
        let mut current = self.lock();
        if current.as_ref().is_some_and(|c| Arc::ptr_eq(c, session)) {
            *current = None;
        }
    }

    pub fn submit_pcm(&self, pcm: &[u8]) -> bool {
        let session = self.lock().clone();
        session.is_some_and(|s| s.submit_timed(pcm, None))
    }

    pub(crate) fn timed(&self, pcm: &[u8], pts: u32) -> bool {
        let session = self.lock().clone();
        session.is_some_and(|s| s.submit_timed(pcm, Some(pts)))
    }

    pub(crate) fn feedback_ms(&self) -> u32 {
        let session = self.lock().clone();
        session.map_or(0, |s| {
            let inner = s.lock();
            let ms = inner.feedback.sync_estimate(Instant::now());
            if ms == 0 { 0 } else { ms + inner.waves.wait_ms() }
        })
    }

    /// The negotiated (rate, channels) of the active session, if audio is on.
    pub fn format(&self) -> Option<(u32, u16)> {
        let session = self.lock().clone();
        session.and_then(|s| s.format())
    }

    /// Stops the active session's audio (host-initiated teardown paths).
    pub fn stop(&self) {
        let session = self.lock().clone();
        if let Some(session) = session {
            session.stop();
        }
    }
}

#[test]
fn audio_clock_rejects_duplicates_stalls_and_expires() {
    use std::time::Duration;
    let mut c = BlockClock::default();
    let start = Instant::now();
    for b in [253u8, 254, 255, 0, 1, 2] {
        c.sent[usize::from(b)] = Some((start, 65530));
        c.confirm(b, 14, start + Duration::from_millis(if b == 2 { 400 } else { 20 }));
        c.confirm(b, 14, start + Duration::from_millis(440));
    }
    assert_eq!(c.matched, 6);
    assert_eq!(c.estimate(start + Duration::from_millis(450)), 20);
    assert_eq!(c.estimate(start + Duration::from_secs(1)), 0);
}

#[test]
fn echoed_stamp_and_later_client_report_are_distinct() {
    use std::time::Duration;
    let mut c = BlockClock::default();
    let start = Instant::now();
    for b in 0..15 {
        c.built(b, 65530, start);
        c.confirm(b, 65530, start + Duration::from_millis(7));
        c.confirm(b, 65530, start + Duration::from_millis(25));
        c.confirm(b, 74, start + Duration::from_millis(87));
    }
    assert_eq!(c.estimate(start + Duration::from_millis(100)), 87);
    assert_eq!(c.matched, 15);
    c.built(0, 101, start);
    assert!(c.first[0].is_none());
}

#[test]
fn long_client_buffer_is_visible_without_double_counting_rtt() {
    use std::time::Duration;
    let mut c = BlockClock::default();
    let start = Instant::now();
    for b in 0..110 {
        let now = start + Duration::from_millis(7 * u64::from(b));
        c.built(b, 600, now);
        c.confirm(b, 600, now + Duration::from_millis(7));
        if b >= 90 {
            c.confirm(b - 90, 1230, now + Duration::from_millis(7));
        }
    }
    assert_eq!(c.estimate(start + Duration::from_millis(780)), 637);
}

#[test]
fn delayed_feedback_never_truncates_speech() {
    use std::time::Duration;
    let session = AudioSession::new(Arc::new(|_| {}));
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    session.lock().sender = Some(tx);
    session.start(48_000, 2, false);
    for n in 0..600u32 {
        {
            let mut inner = session.lock();
            let w = &mut inner.feedback.window;
            let i = n as usize % 256;
            w.sent(i, 960);
            w.progress(i, Instant::now(), false);
            if n >= 20 { w.progress((i + 236) % 256, Instant::now(), true); }
        }
        assert!(session.submit_timed(&[42; 3840], Some(n * 20)));
        // Consume the notification with a fresh queue for the next block.
        assert!(matches!(rx.try_recv(), Ok(ServerEvent::LiveAudio(_))));
        session.lock().waves = Arc::default();
    }
    let mut inner = session.lock();
    assert!(inner.feedback.window.pressure_samples > 500);
    assert!(!inner.feedback.window.observe(48_000, Instant::now() + Duration::from_secs(1)));
}

#[test]
fn sync_rejects_first_echo_and_expired_or_unstable_feedback() {
    use std::time::Duration;
    let mut c = BlockClock::default();
    let now = Instant::now();
    for b in 0..18 {
        c.built(b, 65530, now);
        c.confirm(b, 65530, now + Duration::from_millis(8));
    }
    assert_eq!(c.sync_estimate(now + Duration::from_millis(9)), 0);
    for b in 0..10 { c.confirm(b, 84, now + Duration::from_millis(98)); }
    assert_eq!(c.sync_estimate(now + Duration::from_millis(100)), 98);
    assert_eq!(c.sync_estimate(now + Duration::from_secs(1)), 0);
    for b in 10..18 { c.confirm(b, 164, now + Duration::from_millis(178)); }
    c.last = Some(now + Duration::from_millis(178));
    assert_eq!(c.sync_estimate(now + Duration::from_millis(179)), 0);
}

#[test]
fn late_consistent_reports_are_distinct_from_missing_feedback() {
    use std::time::Duration;
    let mut clock = BlockClock::default();
    let t = Instant::now();
    for i in 0..60u8 {
        let now = t + Duration::from_millis(u64::from(i) * 20);
        clock.built(i, 100, now);
        clock.confirm(i, 100, now + Duration::from_millis(4));
        if i >= 40 {
            clock.confirm(i - 40, 897, now + Duration::from_millis(5));
        }
    }
    assert_eq!(clock.sync_estimate(t + Duration::from_millis(1200)), 801);
    assert_eq!(clock.sync_estimate(t + Duration::from_millis(1700)), 0);
}
