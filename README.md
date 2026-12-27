# ClawRDP for macOS

⚡ **Native macOS RDP server** — connect from Windows App, `mstsc`, FreeRDP or any standard
RDP client and get a hardware-accelerated macOS desktop: crisp lossless UI, smooth video,
touch input and system audio.

> ClawRDP is a customized fork of [ClawRDP](https://github.com/HMAKT99/ClawRDP)
> by [HMAKT99](https://github.com/HMAKT99) (Apache-2.0), rebuilt for a Mac mini headless
> setup with the streaming pipeline below.

## Highlights

- **Hybrid video codec** — the same split Microsoft's RDP stack uses:
  - Text, UI chrome and flat art are encoded **losslessly** with ClearCodec
    (MS-RDPEGFX 2.2.4.1): pixel-exact text at near-zero traffic for static screens.
  - Photographic / high-motion tiles are encoded as **RemoteFX Progressive**
    `TILE_SIMPLE` (MS-RDPEGFX 2.2.4.2, 64×64 DWT + RLGR1) with congestion-adaptive
    quality tiers. The RLGR1 entropy coder is **byte-for-byte identical to the FreeRDP
    reference implementation** (enforced by a parity regression test against vectors
    produced by FreeRDP itself).
  - Default quality tier is near-lossless; tiers drop automatically under congestion.
- **Hardware H.264 (AVC420)** for desktop clients that advertise it, with an
  **automatic frame rate**: 30 fps for office/static content, 60 fps while the screen
  moves, plus adaptive bitrate with a chroma-safe floor (≥ 2.5 Mbit/s).
- **Touch input** on tablets/phones via MS-RDPEI: tap, swipe-to-scroll (content follows
  the finger, no accidental text selection), rest-then-drag, press-and-hold right click,
  two-finger scroll, pinch zoom and two-finger tap right click.
- **Optional reliable UDP transport** ([MS-RDPEMT] over [MS-RDPEUDP2]) — moves
  graphics-channel traffic off TCP onto a cookie-authenticated, TLS-protected
  RDPUDP2 tunnel, eliminating TCP head-of-line blocking on lossy paths. Graphics
  fall back to TCP automatically whenever the tunnel is not ready. Opt-in with
  `CLAWRDP_RDP_UDP=1`.
- **First-run onboarding wizard** — Screen Recording + Accessibility permissions
  with live grant detection (ScreenCaptureKit-based registration on modern macOS),
  password setup and connection guide, all in one flow.
- **Graceful degradation everywhere** — protocol deviations never kill the session:
  security-flagged slow-path PDUs are skipped, clients that decode slower get the
  codec mix or frame rate reduced automatically, frames refused by the encoder
  count as drops for adaptive bitrate, and a black-surface detector warns when the
  capture pipeline loses content.
- **Single active session** — a new connection replaces the old one only after it
  authenticates; failed logins lock out by IP (20 failures / 5 min) and connection noise
  never counts toward lockout.
- **Virtual display** matched to the client, system audio streaming (MS-RDPEA), and
  clipboard/file transfer.
- **Agent API + MCP server** so AI agents can screenshot, click, type and manage
  virtual displays.

## Clients

| Client | Video path |
|---|---|
| Windows App / mstsc on Windows | Hardware H.264 (AVC420) + adaptive 30→60 fps + ABR |
| Windows App on Android / iOS, or clients without H.264 | Lossless ClearCodec + RemoteFX Progressive hybrid |
| FreeRDP | Both paths supported |

## Build (no Xcode required)

```bash
./build-app.sh            # → build/app/ClawRDP.app (Rust release + swiftc, arm64)
```

Requirements: macOS with Command Line Tools (Swift 6 compiler + SDK), Rust (any recent
stable). The script assembles and signs the app in one shot.

```bash
cargo test --offline --release -p clawrdp-core   # core test suite
```

## Running

```bash
open build/app/ClawRDP.app
```

Grant **Screen Recording** and **Accessibility** when prompted (first launch), then
connect from any RDP client to port **3389**. A virtual display is created and matched
to the client resolution.

Settings (menu bar): display mode (virtual/physical), frame rate
(Automatic 30–60 / 60 / 30), quality preset, LAN-only, keep-awake, agent API.

### Experimental UDP transport

```bash
launchctl setenv CLAWRDP_RDP_UDP 1     # then restart ClawRDP
```

When enabled, every new session bootstraps an [MS-RDPEMT] reliable tunnel
(RDPUDP2 + TLS on UDP 3389) and routes EGFX graphics through it. Any tunnel
failure silently falls back to TCP — the session never depends on it. Graphics
stay on TCP when the flag is off (default).

## Attribution

Based on [ClawRDP](https://github.com/HMAKT99/ClawRDP) (Apache-2.0) © HMAKT99 and
contributors — see [CHANGELOG.md](CHANGELOG.md) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the full third-party stack
(FreeRDP-derived codec references, IronRDP, and more). The RLGR1 entropy coder in the
raw-video path is verified byte-for-byte against FreeRDP's reference encoder.

## License

Apache License 2.0 — see [LICENSE](LICENSE).
