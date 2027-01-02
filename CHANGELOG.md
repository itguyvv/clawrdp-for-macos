# Changelog

All notable changes are documented here. Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [1.0.4] — 2027-01-03

### Changed

- Adapt capture, encoding and virtual display refresh to desktop activity and transport pressure. Automatic mode can target up to 60 fps at 4K.
- Pause screen capture when the client suppresses output and request a complete frame when it resumes.
- Pace audio packets and use client feedback to track A/V timing across changes in playback latency.

### Fixed

- Reduce repeated congestion-window cuts during a single loss episode. Allow transient stalls to recover before migrating graphics to TCP.
- Detect a closed replacement graphics channel promptly. Keep bitmap updates active while probing for H.264 and ignore delayed messages from retired channels.
- Preserve the virtual display during bitmap recovery to avoid disrupting the audio source.

### Verification and limits

- A Windows mstsc session at 3840 × 2160 resumed after an extended minimize and later recovered H.264 on TCP after UDP frame acknowledgements stopped. A visible pause is still possible.
- A loopback client verified bitmap delivery followed by a fresh AVC keyframe and acknowledgement in the same connection. Clients rejecting all three retries remain in bitmap mode.
- TCP remains the default. Reliable UDP is opt-in with `CLAWRDP_RDP_UDP=1`. Actual frame rate depends on the client, content and network.

## [1.0.3] — 2026-12-28

### Added

- Opt-in reliable RDP-UDP version 2 for Windows Remote Desktop (mstsc), alongside the existing version 3 transport. Enable it with `CLAWRDP_RDP_UDP=1`.
- EGFX Soft-Sync moves graphics to UDP after tunnel negotiation. If the tunnel drops, ClawRDP reopens the graphics channel on TCP in the same session.

### Fixed

- Send the multitransport offer after licensing and before Demand Active. Match the client's response to the offer during connection setup.
- Preserve retransmission deadlines between socket polls and log UDP handshake, graphics routing, and fallback events.

### Verified

- Windows mstsc on a LAN at 3840 × 2160 using H.264 over reliable UDP v2. A deliberate UDP interruption restored 4K graphics over TCP without reconnecting, and mouse input continued.
- WAN and sustained-use validation is pending. TCP remains the default.

## [1.0.2] — 2026-12-27

### Fixed

- Keep the 4K desktop refreshing after the first few frames. ScreenCaptureKit
  now uses five surfaces for H.264 capture and three for raw capture.
- Honor H.264 on EGFX V10 clients that leave `AVC_DISABLED` clear. Mobile
  clients that set the flag continue to use ClearCodec and RemoteFX Progressive.
- Restore system audio capture using a 2×2, 1 fps ScreenCaptureKit stream that
  discards its video frames on a separate queue. macOS rejects a 0×0 stream.

### Added

- A ClawRDP app icon for Finder and the setup guide, plus a monochrome menu bar
  icon when the server is ready for a connection.
- Session diagnostics report capture, encoding and input activity without logging
  key codes or typed characters.

## [1.0.1] — 2026-12-27

Stability release. Reverts the experimental H.264 forcing and pointer-position echo,
and fixes the causes of freezes, cursor drift and stutter found with real mstsc
sessions. Raw (ClearCodec + RemoteFX Progressive) remains the default path.

### Fixed
- Audio capture no longer starts a second, 2×2 @ 1 fps ScreenCaptureKit video
  capture alongside the real video stream. ScreenCaptureKit produced one frame per
  second for that audio stream with no screen output registered (`stream output NOT
  found. Dropping frame`), competing with the video stream and starving it to 0 fps
  a few seconds into every session with audio. Audio capture is now truly audio-only
  (0×0 output).
- Cumulative EGFX frame acknowledgement: `frameId` acknowledges every frame up to
  and including it ([MS-RDPEGFX] 2.2.4.1), not only that frame. Skipped IDs stayed
  in flight forever and permanently back-pressured the graphics pipeline. The
  in-flight window is now derived from acknowledge latency (3..16 frames) instead
  of starving the pipeline to one frame.
- Raw sessions keep the client's native resolution. The 1920×1080 H.264
  decoder-safety clamp now applies only when the H.264 path is forced
  (`CLAWRDP_FORCE_AVC=1`) or `CLAWRDP_MAX_SESSION_WIDTH` /
  `CLAWRDP_MAX_SESSION_HEIGHT` are set explicitly — clamping a 2560×1600 raw
  session showed a small 1728×1080 desktop centred in the client window.
- Removed the pointer-position echo. RDP clients own the cursor position and need
  only the cursor shape; echoing every mouse move as a PositionPointer PDU fought
  the physical mouse whenever the session was scaled in the client window and
  drifted the cursor to the top-left corner.
- H.264 sessions capture at a constant rate. Switching 30↔60 fps several times a
  second reconfigured the ScreenCaptureKit stream and stalled it at 0 encoded
  frames. `AdaptiveBitrate` now ignores the first two startup samples and tolerates
  a single refused frame instead of reading the cold decoder as congestion.
- Raw path frame-rate throttle: 15 fps after three consecutive seconds with
  acknowledge latency above 120 ms or at least five dropped/skipped frames per
  second, back to 30 fps after five healthy seconds.
- Raw video telemetry now includes the core pipeline state (in-flight frames,
  acknowledge latency and core-side drops) at notice level, so real client sessions
  can be diagnosed afterwards.

### Added
- `scripts/verify-permissions.sh` checks identifier and signing consistency
  (`Info.plist` = `codesign` = designated requirement = `dev.clawrdp.ClawRDP`, and
  the certificate leaf hash against the local `ClawRDP Dev` identity) and then
  verifies Screen Recording and Accessibility against a real probe session. A
  bundle-ID or certificate mismatch is reported before remote access is tested.

## [1.0.0] — 2026-12-27

First tagged release of the ClawRDP fork: a native macOS RDP server with a
hybrid lossless/video codec, adaptive streaming, touch input, an onboarding
wizard and an optional reliable UDP transport.

### Fork note
- This repository (`itguyvv/clawrdp-for-macos`) is a customized fork of
  [HMAKT99/ClawTank](https://github.com/HMAKT99/ClawTank) (Apache-2.0), rebranded as
  **ClawRDP** and hardened for a headless Mac mini: hybrid ClearCodec + RemoteFX
  Progressive raw codec with a FreeRDP-byte-parity RLGR1 encoder, automatic 30–60 fps
  with congestion-safe adaptive bitrate, H.264 caps negotiation fixes, black-surface
  diagnostics, and all the fixes listed below.

### Added
- Optional **reliable UDP transport** ([MS-RDPEMT] over [MS-RDPEUDP2]): bootstrapped
  by a Server Initiate Multitransport Request on the MCS message channel, accepted
  with an RDPUDP2 handshake that validates the client's cookie hash, then TLS inside
  the tunnel and RDPTUNNEL CREATE/RESPONSE framing. EGFX graphics are routed through
  the tunnel when it is ready (falling back to TCP automatically on backlog or
  tunnel loss); client→server DVC data is injected into the DRDYNVC processor.
  Opt-in via `CLAWRDP_RDP_UDP=1`; the session never depends on the tunnel.
- **First-run onboarding wizard**: Screen Recording + Accessibility permission steps
  with live grant polling, password setup and a connection guide.
- `scripts/dev-signing.sh` creates a trusted self-signed code-signing identity so
  permission grants survive rebuilds.
- Brand refresh: ClawRDP identity, bundle ID `dev.clawrdp.ClawRDP`, `clawrdp-*`
  crate/binary names, `CLAWRDP_*` environment variables.

### Fixed
- Multitransport Request PDUs ride the MCS **message channel** per [MS-RDPBCGR]
  2.2.15.1 — I/O-channel delivery is a protocol violation that disconnects mstsc.
- Onboarding: `CGRequestScreenCaptureAccess` alone no longer registers the app in
  the Screen Recording list on macOS 15+; a ScreenCaptureKit content query is used
  so the app actually appears and can be granted.
- The developer signing script now trusts the self-signed certificate; without it
  tccd refuses to anchor permission records and permissions cannot be granted at all.
- Graceful skip of security-flagged slow-path PDUs (multitransport/heartbeat)
  instead of aborting the session.


### Fixed
- One-finger touch swipes now scroll (continuous pixel wheel events, content follows the finger, locked to the swipe's dominant axis) instead of synthesizing a left-button drag, which selected text in desktop apps such as OpenCode. A quick swipe never clicks or drags; a brief rest (~0.25 s) followed by movement still starts a left-button drag for scrollbars, window moves and text selection, and a 0.5 s press-and-hold still opens the context menu.
- Routine connection noise no longer counts toward failed-login lockout. A client's error handling counts only genuine credential rejections (for example a wrong password); TLS resets, protocol mismatches and aborted handshakes are ignored, so a valid password is not locked out by unrelated probes or mobile-client retries.
- Only one RDP session is active at a time: a new connection replaces the current one only after it authenticates successfully. The old session (including one stuck mid-stream) is closed and announced as replaced before the new one is announced as connected. Concurrent handshakes are handled per connection; unauthenticated or failed candidates never disturb the active session.
- Virtual-display sessions had no sound: creating or resizing the virtual display reconfigures the display topology and made ScreenCaptureKit stop the audio-only stream, which was never restarted. Audio capture now starts for the prepared session display, restarts when that display is prepared again, and retries on its own if the stream stops or fails.
- Windows App / Microsoft Remote Desktop on **Android and iOS/iPadOS** disconnected with "protocol error" right after login ([HMAKT99/ClawTank#10](https://github.com/HMAKT99/ClawTank/issues/10)). These clients advertise the graphics pipeline with `AVC_DISABLED` (no H.264 decoder); IronRDP's negotiation dropped the flag, so ClawRDP confirmed AVC and sent H.264. The flag is now kept, and such clients get a lossless raw-frame path instead: BGRA capture, changed 64×64 tiles only, sent as ClearCodec (ADR-025). Desktop clients still get H.264, unchanged.

### Added
- Clients without an H.264 decoder (`AVC_DISABLED`, e.g. Windows App on Android/iOS) now get a **hybrid raw codec** instead of ClearCodec only: 64×64 tiles with text or flat UI stay on lossless ClearCodec, while tiles that remain large after ClearCodec (photos, complex content, motion) are encoded as **RemoteFX Progressive** (MS-RDPRFX) in one merged stream per frame. This follows the same ClearCodec + Progressive split used by FreeRDP and mstsc. It includes a spec-compliant RLGR1 encoder (IronRDP 0.9.0's first-pass encoder had a Golomb-Rice update bug) and four quality tiers (`ultra`/`high`/`medium`/`low`, default `ultra`) driven by per-session acknowledgement latency, backpressure and dropped frames; the tier is exposed as `CtVideoStats.raw_tier`.
- Touch input on tablets: the server implements the MS-RDPEI dynamic virtual channel (`Microsoft::Windows::RDS::Input`, protocol V200) and forwards contacts to the host. One finger taps, swipes to scroll, rests briefly then drags, and opens a context menu on press-and-hold; two fingers scroll continuously, zoom with a pinch, and open a context menu on a two-finger tap.

### Changed
- Adaptive bitrate keeps colour fidelity under congestion: the back-off floor is now a quarter of the target (never below 2.5 Mbit/s) instead of a sixth of the target, because below that the encoder crushes chroma and large grey/white areas visibly drift warm and cold. A single second of high latency no longer triggers a back-off (client decode hiccups look like latency and cutting the bit rate only hurts quality); two consecutive seconds do, gently (×0.85), while lost frames and deep ack queues still back off immediately (×0.7, or ×0.5 when severe).
- H.264 sessions now use an **automatic frame rate**: they capture and encode at 30 fps for office/static content (half the encode work and bitrate) and switch to 60 fps while the screen shows real pixel motion, returning to 30 fps after two quiet seconds or when the link is congested. A lightweight 16-pixel luma-grid detector distinguishes scrolling, dragging and video from a ticking clock or blinking caret. The setting offers Automatic (30–60 fps, default), Always 60 fps and Always 30 fps; raw (`AVC_DISABLED`) sessions stay capped at 30 fps.
- Adaptive bitrate responds faster and more smoothly: ×0.5 on heavy loss or a deep ack queue, ×0.7 otherwise, recovery after 2 healthy seconds (×1.15), latency judged against the session's best, frames refused by the core counted as drops, and the bitrate ceiling follows the frame rate (60 fps default target while boosted, half that at the 30 fps base). The stats overlay shows the live target and the active frame rate while boosted.
- Failed-login lockout now allows 20 failures per IP within 5 minutes (previously 5) before blocking that IP for 5 minutes, leaving room for mistyped passwords and client handshake retries.

### MCP
- The MCP server is packaged as an MCP Bundle (`clawrdp-mcp-<version>-arm64.mcpb`) for one-click install in Claude Desktop, and listed in the MCP Registry as `io.github.HMAKT99/clawrdp` (`server.json`). `make release` builds both.
- OpenClaw skill `clawrdp-mac` on ClawHub (`packaging/openclaw/clawrdp-mac/SKILL.md`): screenshots, input, apps and virtual displays through the Agent API.

### Documentation
- README hero diagram (clients → Mac mini running ClawRDP) in place of the demo-GIF placeholder, and a GitHub social preview image (`docs/media/*.svg` are the sources).
- README: Mac to Mac use (a Mac mini or Mac Studio from a MacBook), a FAQ entry comparing it with macOS Screen Sharing, and a headless-Mac row in the comparison table.
- README screenshots (Settings, connection guide), rendered from the app's views by an opt-in test (`TEST_RUNNER_CLAWRDP_SCREENSHOTS=<dir>`).
- CodeQL scanning for Rust and the workflows; CI actions pinned to commit SHAs.

### Dependencies
- `libz-sys` 1.1.31 for RUSTSEC-2026-0418 (build script leaked environment variables into the build directory).
- `crypto-bigint` 0.7.6 and `ctutils` 0.4.5 for RUSTSEC-2026-0387 and RUSTSEC-2026-0385 (timing side channels in constant-time code).
- `x509-cert` 0.3 (certificate fields are now accessor methods; `TlsIdentity::public_key` updated), `sha2` 0.11.1, `base64` 0.23.
- CI: `actions/checkout` and `actions/upload-artifact` v7.

## [0.9.0] - 2026-10-22

First public beta. ClawRDP is a native RDP server for macOS: connect from Windows App, `mstsc`, FreeRDP or any standard RDP client and get a hardware-accelerated desktop.

**Highlights**
- H.264 (AVC420) over the RDP graphics pipeline: about 60 fps at under 10% CPU on Apple silicon.
- Live resize to the client's window, with Retina virtual displays (great for a headless Mac mini).
- Keyboard and mouse with local cursor shapes, system audio, two-way clipboard (text, rich text, images), and file and folder copy and paste.
- Secure by default: TLS with NLA, LAN-only, lockout after failed logins, and an audit log. Reach it from anywhere with Tailscale, with no port forwarding.
- Agent API and MCP server: let local AI agents see and drive the Mac, with tokens, an audit log and a visible Stop.

**Known limitations in this beta**
- Not notarized yet, so you need the one-time "Open Anyway" step. Apple silicon only.
- One monitor per session (multi-monitor clients get one resizable desktop). No AVC444 (full-colour) mode; Retina sessions give crisp text instead.
- A locked Mac shows only the wallpaper to remote clients until it's unlocked at the Mac (macOS limitation).
- Manual checks against Windows `mstsc`/Windows App, a headless Mac mini and real-world Wi-Fi are still in progress. Please report issues.
- No automatic updates yet: watch GitHub Releases.

**Documentation:** a beta testing guide (docs/beta-testing.md), issue forms for bug reports, beta test reports and feature requests, a rewritten architecture overview, a docs index, SUPPORT.md, an expanded CONTRIBUTING.md and security scope, a PR template and Dependabot configuration.

**Security:** built with tokio 1.54.1, which fixes RUSTSEC-2026-0384 (a race in `tokio::time::Interval`; ClawRDP doesn't use it directly).

### Phase 9 — Agent API and MCP (2026-10-21)
- A local Agent API lets AI agents on the Mac take screenshots, click, type, press shortcuts, read the cursor and frontmost app, open apps, and create or remove virtual displays (docs/agent-api.md, ADR-023).
  - Off by default. Loopback only, with per-agent tokens (only hashes stored).
  - Browser requests are refused, and bad tokens are throttled.
- `clawrdp-mcp`, an MCP server over stdio bundled in the app, so Claude Code and other MCP clients can drive the Mac. Coordinates are in screenshot pixels.
- While an agent acts, a badge with Stop appears on every display, and the menu-bar icon and menu show it. Every agent request is in the connection log. A person using the Mac over RDP always wins: agent input is refused for 3 s after their input.
- Settings → Agents: on/off, port, create and revoke tokens, and the MCP setup command.

### Phase 8 — Secure remote access (2026-10-21)
- Remote access from anywhere via Tailscale, with no port forwarding and nothing exposed publicly (ADR-022). ClawRDP detects Tailscale and shows the MagicDNS name or IP to connect to: "Copy Remote Address" in the menu, a new Settings → Remote Access tab with a guided flow, and a "From anywhere" tab in the connect guide.
- Shows whether "Wake for network access" is on, and how to turn it on. New guide: docs/remote-access.md (Tailscale setup, Wake-on-LAN, why not port-forward).

### Phase 7 — Files and quality (2026-10-21)
- Copy and paste files and folders both ways over the clipboard. Client → Mac lands in ~/Downloads/ClawRDP and is put on the pasteboard for Finder; Mac → client serves Finder copies.
  - Paths are re-sanitized, and free disk space is checked first.
  - Measured live with a 1 GiB folder: 207 MB/s in, 244 MB/s out (loopback), with identical SHA-256.
- IronRDP #2148 patched in the vendored server, so clipboard lock and file timeouts are now driven.
- Adaptive bitrate from EGFX frame acks (send→ack latency, frames in flight, skips). The menu shows rtt and the target rate.
- "Sharp text" preset renamed "High quality": measurement showed bit rate doesn't sharpen text (ADR-021).
- Deferred: multi-monitor (ADR-019) and AVC444 (ADR-021). Both are maintainer decisions backed by the findings above.
- CI: the FreeRDP smoke test now stops the client process itself.

### Phase 6 — Audio and clipboard (2026-10-21)
- System audio goes to the client over RDPSND: 16-bit PCM stereo at 48 or 44.1 kHz, captured with ScreenCaptureKit, excluding ClawRDP's own sound. Silence isn't sent, and there's an optional local mute during sessions.
- Two-way clipboard over CLIPRDR: plain text (UTF-16, CRLF), Rich Text Format, HTML (CF_HTML) and images (PNG and CF_DIB). The client's formats are fetched in full when it copies, then written to the pasteboard together, with no echo loops.
- Settings toggles for audio, local mute and clipboard.
- Tests: Rust end-to-end audio and clipboard in both directions; Swift conversion tests. Live: system audio reaches the client; silence measures 0 kbit/s.

### Phase 5 — Polished app (2026-10-21)
- First-run setup window: what ClawRDP does, Screen Recording and Accessibility (detected live), choosing a password, and how to connect from Windows, Mac, iPad/iPhone and Linux.
- Menu shows the connected client (address, since when, display, live stats) with Disconnect, plus Start/Stop sharing, Settings, Connection Log, Setup Guide and Export Diagnostics.
- Settings:
  - start at login; keep awake while connected (default on)
  - Ctrl↔⌘ swap; stats overlay
  - display mode, max fps and quality preset
  - password change with strength rules
  - LAN-only (with a warning before turning it off), allowlist of IPs/CIDRs, port
- Security:
  - 5 failed logins in 5 minutes lock the IP out for 5 minutes, enforced before TLS
  - refusal reasons are reported
  - the password changes live without a restart
- Connection log (audit) of every attempt, rotated at 1 MB, file mode 0600. Diagnostics export (.zip) never reads secrets.
- Locked-screen detection with a menu notice (ADR-018).

### Phase 4 — Virtual display and headless (2026-10-21)
- Virtual display at the client's exact pixel size (Retina/HiDPI when the client is scaled ≥150% or sends a Retina-sized desktop), via the private `CGVirtualDisplay` behind `VirtualDisplayProvider`, with fallback to the physical display.
- Display setting:
  - Automatic: virtual when headless, physical otherwise.
  - Virtual.
  - Physical.
- Live resize over Display Control. The virtual display is reconfigured in place (recreated for Retina→1x), and capture and encoding restart on a serialized chain. Frames for the old size are refused.
- The virtual display is removed at disconnect and dies with the process, so a crash can't leave one behind.
- Tests:
  - Rust resize end-to-end.
  - DisplayService with a fake provider.
  - Opt-in real virtual-display test.
  - `probe --resize-demo`: 172 ms from resize request to first new-size frame.

### Phase 3 — Input (2026-10-21)
- Keyboard: positional scancode map (so Mac input sources decide the layout), all modifiers, Caps Lock, auto-repeat, F1–F20, navigation and keypad, ISO/JIS keys, media keys, and Unicode events including surrogate pairs. Optional Ctrl↔⌘ swap in the menu.
- Mouse: absolute and relative motion mapped through the same aspect-fit rect used for capture; left, right, middle, back and forward buttons; drags; double and triple clicks; smooth vertical and horizontal pixel scrolling.
- Held keys and buttons are released when a session ends.
- Client-side cursor: the Mac's current cursor shape is sent to the client (≤32 px, only on change) and no longer drawn into the video.
- Accessibility is requested on the first session.
- Vendored `ironrdp-server` 0.13.0 with two IronRDP-master fixes: mouse button/wheel mapping and the pointer AND mask (ADR-017).
- Tests: input and cursor end-to-end in Rust; Swift key map, coordinate mapping, injector and cursor tests; live input test against the app (docs/testing.md).

### Phase 2 — Live video (2026-10-21)
- Main display streamed as H.264 over EGFX AVC420. The pipeline is ScreenCaptureKit (IOSurface NV12) → VideoToolbox (hardware, low-latency rtvc, no B-frames) → Annex-B → IronRDP graphics pipeline. Backpressure is checked before encoding, and any refused frame forces an IDR.
- Only changed frames are captured or encoded. The coded size is 16-aligned, with the region rect cropping to the desktop.
- Menu shows live fps, bitrate and encode time; there's an optional stats overlay drawn into the video.
- Screen Recording permission is requested when the first video session starts. The dev signing identity (`make dev-signing`) keeps grants across rebuilds.
- Tests:
  - EGFX end-to-end in Rust (byte-exact AVC420 delivery, keyframe rule, ResetGraphics, VideoStop).
  - Encoder tests (Annex-B, SPS/PPS on IDR, forced IDR).
  - `make bench`.
  - `probe --egfx` measures the live app.
- Measured: 57–58 fps during motion, 7–8% CPU, first frame in about 0.4–0.6 s (see docs/testing.md).
- ADR-014…016.

### Phase 1 — First connection (2026-10-21)
- RDP server in the app: TLS + NLA (CredSSP/NTLM) on port 3389, LAN-only peer filter, and a static colour-bar test frame sized to the client's desktop.
- TLS identity: self-signed RSA-2048 generated in Rust (rcgen + aws-lc-rs), persisted (see below), and its SHA-256 fingerprint shown in the menu. The NLA password is randomly generated and persisted the same way.
- Menu shows status, address, username, Copy Password, fingerprint, Start/Stop. Core logs go to the unified log (`dev.clawrdp.ClawRDP`, category `core`).
- FFI: `ct_server_start/stop/port`, `ct_generate_tls_identity`, `ct_tls_fingerprint_sha256`, `ct_set_log_callback`, buffer/string free.
- Tests:
  - Rust end-to-end NLA connect with IronRDP's client: verifies the decoded frame, wrong-password refusal, and stop releasing the port.
  - Swift tests for the FFI server lifecycle and the security service.
  - FreeRDP smoke test (`tests/freerdp-smoke.sh`, CI job on Ubuntu).
- Build: `MACOSX_DEPLOYMENT_TARGET=14.0` for cargo (aws-lc C objects were targeting the SDK version); smaller dev debug info; MSRV unchanged (1.88).
- Secrets: Keychain for team-signed builds; owner-only file store for ad-hoc dev builds, so rebuilds don't trigger login-keychain password prompts (ADR-013).
- ADR-009…013; IronRDP research corrected (master vs 0.13.0).

### Phase 0 — Research and foundations (2026-10-21)
- Research: IronRDP server/EGFX/channel maturity (`docs/research/ironrdp.md`) and a CGVirtualDisplay spike (`docs/research/virtual-display.md`).
- ADR-001…008 in `docs/decisions.md`: Rust + Swift, C ABI via cbindgen, app password for NLA, isolated private virtual-display API, macOS 14 minimum, XcodeGen, host-arch builds, audited acceptance of RUSTSEC-2023-0071 (MSRV raised to Rust 1.88 for the `time` fix).
- Scaffold: `clawrdp-core` Rust staticlib (pins `ironrdp-server =0.13.0`), SwiftUI menu-bar app linked to it, Makefile (`build`/`test`/`lint`/`package`), GitHub Actions CI, licenses and community docs.
