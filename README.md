<h1 align="center">
  <img src="docs/media/clawrdp.svg" alt="" width="108" height="108"><br>
  ClawRDP for macOS
</h1>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

![ClawRDP product illustration showing a Windows laptop connected to a headless Mac mini](docs/media/hero.jpg)

<p align="center">
  <a href="https://github.com/itguyvv/clawrdp-for-macos/releases/download/v1.0.3/ClawRDP-1.0.3-arm64.zip"><strong>Download for Apple silicon ↓</strong></a>
  &nbsp; · &nbsp; <a href="https://github.com/itguyvv/clawrdp-for-macos/releases/tag/v1.0.3">Release notes</a>
  &nbsp; · &nbsp; <a href="#quick-start">Quick start</a>
  &nbsp; · &nbsp; <a href="docs/README.md">Documentation</a>
</p>

**ClawRDP turns your Mac into an RDP server.** Leave a Mac mini on your desk without a monitor and use its desktop from a Windows laptop, a tablet, another Mac or Linux. ClawRDP runs in the Mac menu bar. Your existing Remote Desktop client connects directly to it over your local network.

**Host** · Apple silicon (M1 or later), macOS 14+ &nbsp; **Release** · 1.0.3 &nbsp; **License** · [Apache 2.0](LICENSE)

## Quick start

1. **Install on the Mac.** [Download the arm64 ZIP](https://github.com/itguyvv/clawrdp-for-macos/releases/download/v1.0.3/ClawRDP-1.0.3-arm64.zip), unzip it and move `ClawRDP.app` to Applications. Open the app while signed in to the Mac.
2. **Grant two permissions.** Screen Recording lets the client see the desktop. Accessibility lets it send clicks and keystrokes. If macOS asks, choose **Quit & Reopen**.
3. **Choose a ClawRDP password.** Keep the generated password or set a dedicated one of at least 12 characters. The setup guide shows your address, username and certificate fingerprint.
4. **Connect from another device** on the same network. Enter the address and username shown on the Mac, then the ClawRDP password. If the client asks about the certificate, compare its fingerprint with the one on the Mac before accepting.

![Connection example mapping the address studio.local to PC name, alex to User name, and the dedicated password to Password](docs/media/connect.svg)

*Example only. Find your own values under ClawRDP → Settings → General → Connect. The default port is TCP 3389.*

| Connecting from | What to do |
| --- | --- |
| Windows | Press **Win + R**, enter `mstsc` and paste the address into **Computer**. Choose **Show Options** to enter the username. |
| macOS | In **Windows App**, choose **+ → Add PC**. Enter the address under **PC name**. For a high-density display, try **Optimize for Retina displays**. |
| iPad, iPhone or Android | In **Windows App**, add a PC using the Mac’s address. Tap the saved PC to connect. |
| Linux | Add an RDP connection in Remmina, or use FreeRDP 3 with the command below. |

```sh
xfreerdp3 /v:studio.local /u:alex /dynamic-resolution /gfx:avc420
```

<details>
<summary>Verify the v1.0.3 download</summary>

Run this in the folder containing the ZIP and compare the result with the [published SHA-256 checksum](https://github.com/itguyvv/clawrdp-for-macos/releases/download/v1.0.3/ClawRDP-1.0.3-arm64.zip.sha256).

```sh
shasum -a 256 ClawRDP-1.0.3-arm64.zip
```

</details>

## Working remotely

**A desktop that fits the client.** In Automatic mode a headless Mac creates a virtual display at the client’s resolution. With a monitor attached, the Mac shares the main display instead. Choose **Settings → Display & Quality** to override this behavior.

**Sound, files and shortcuts.** Play the Mac’s audio on the client, mute the local speakers, or swap Ctrl and Command for familiar shortcuts. Supported clients can copy text, images and files in both directions. Find these controls in **Settings → General**.

**Access away from home.** LAN-only access is on by default. Follow the [Tailscale guide](docs/remote-access.md) to connect over a private network. Keep port 3389 off the public internet.

### Touch controls

<img align="right" src="docs/media/touch.jpg" width="43%" alt="Illustration of a swipe on a tablet displaying the remote Mac desktop">

On clients that send RDP touch events, a quick swipe scrolls the page. Pause briefly before moving your finger to drag a window or select text.

- **Tap** to click.
- **Press and hold** or **tap with two fingers** to right-click.
- **Swipe with one or two fingers** to scroll.
- **Pinch** to zoom.

<br clear="both">

## How streaming works

![Video paths for clients with H.264 and clients using the hybrid tile encoder](docs/media/streaming.svg)

ClawRDP selects a video path based on the capabilities the client reports.

- **Hardware H.264 (AVC420).** H.264 sessions use a fixed capture rate, up to 60 fps, and adapt their bitrate to the connection.
- **Hybrid tiles.** For clients without AVC420, including some mobile clients, ClawRDP sends changed 64 × 64 tiles. ClearCodec preserves text and flat UI tiles losslessly. RemoteFX Progressive adjusts the quality of complex tiles as congestion changes. The [Rust core](core/clawrdp-core) includes an RLGR1 parity test against FreeRDP reference vectors.

<details>
<summary>Experimental UDP transport</summary>

Graphics use TCP by default. To try the reliable RDPUDP2 tunnel, run the following on the Mac, then quit and reopen ClawRDP.

```sh
launchctl setenv CLAWRDP_RDP_UDP 1
```

UDP is opt-in. The built-in Windows Remote Desktop client (mstsc) was verified on a LAN at 4K, including automatic TCP fallback in the same session. WAN and sustained-use validation is pending. To return to the TCP default, run `launchctl unsetenv CLAWRDP_RDP_UDP` and restart the app.

</details>

<details>
<summary>Local automation with MCP and the Agent API</summary>

The optional Agent API is off by default. Enable it in **Settings → Agents** and create a token for a trusted local tool. The bundled `clawrdp-mcp` can capture the screen, send input and manage virtual displays. The on-screen **Stop** button disables agent access. Read the [setup and permissions guide](docs/agent-api.md) before enabling it.

</details>

## Known limitations

- ClawRDP shares the signed-in user’s desktop. A locked Mac may show only the wallpaper. Arrange local access for the first login after a restart.
- One RDP client can control the Mac at a time. A second successful sign-in replaces the current connection.
- Audio, clipboard, file transfer and touch depend on client support and redirection settings.

## Troubleshooting

| Symptom | First check |
| --- | --- |
| Cannot connect | Look for **Ready** in the menu bar. Try the Mac’s LAN IP if its `.local` name does not resolve. Check the port under **Settings → Security**. |
| Sign-in fails | Use the username shown by ClawRDP and its dedicated password. After 20 failed sign-ins in five minutes, wait five minutes before retrying from that IP. |
| Black screen or no input | Unlock the Mac. Check **System Settings → Privacy & Security** for Screen Recording and Accessibility, then reopen ClawRDP. |
| No sound or clipboard | Check **General** on the Mac and redirection in the client. Reconnect after changing either setting. |
| Choppy video | Try **Low bandwidth** under **Display & Quality**. Enable **Show Stats Overlay** in the menu to inspect the session. |

Still stuck? Check **Connection Log** in the menu or [open a bug report](https://github.com/itguyvv/clawrdp-for-macos/issues/new?template=bug_report.yml). Review diagnostics for personal information before sharing.

## Build from source

Use an Apple silicon Mac with macOS 14+, Xcode 16+, XcodeGen and a recent stable Rust toolchain (1.88+). From the repository root, run

```sh
brew install xcodegen
make build
open app/build/Build/Products/Release/ClawRDP.app
```

Run `make test` for the Rust and Swift suites or `make test-core` for Rust only. See [Contributing](CONTRIBUTING.md), [Architecture](docs/architecture.md), [Design decisions](docs/decisions.md) and the [Changelog](CHANGELOG.md).

## Attribution and license

This project is a customized fork of [ClawTank](https://github.com/HMAKT99/ClawTank) by [HMAKT99](https://github.com/HMAKT99) and contributors, adapted for headless Mac mini setups. It builds on [IronRDP](https://github.com/Devolutions/IronRDP) and uses codec reference vectors from [FreeRDP](https://github.com/FreeRDP/FreeRDP).

Released under the [Apache License 2.0](LICENSE). See [Third-party notices](THIRD_PARTY_NOTICES.md).
