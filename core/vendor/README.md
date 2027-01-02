# Vendored crates

| Crate | Upstream | Why | Remove when |
|---|---|---|---|
| `ironrdp-rdpsnd` 0.9.0 | Devolutions/IronRDP | Wave build timestamps and per-block feedback hooks in server.rs | Upstream exposes timing hooks |
| `ironrdp-server` 0.13.0 | [Devolutions/IronRDP](https://github.com/Devolutions/IronRDP) (Apache-2.0 OR MIT) | (1) Mouse PDU mapping in `src/handler.rs`: horizontal wheel, middle button, X1/X2 buttons. (2) AND mask derived from alpha for 32 bpp pointers (`src/encoder/pointer_mask.rs`, copied from master), without which Windows App for macOS ignores our cursor shapes. (3) `ServerEvent::CliprdrDriveTimeouts` (#2148): the clipboard lock/file timeouts are driven by a host timer. All mirror IronRDP master; search for `ClawRDP patch`. | A published `ironrdp-server` release contains the fix (ADR-017) |

Only the lines marked `ClawRDP patch` differ from the crates.io release. `diff -r` against `~/.cargo/registry/src/*/ironrdp-server-0.13.0` to verify.

## ironrdp-acceptor (vendored 0.10.0)

Patched `create_gcc_blocks` to advertise `SOFT_SYNC_TCP_TO_UDP` in the
`multiTransportChannelData` GCC block. Without it, mstsc MUST ignore the
server's Multitransport Request PDU ([MS-RDPBCGR] 5.4.1), so the UDP tunnel
could never be bootstrapped. Remove this vendor when IronRDP exposes the
flag through the acceptor config.

## ironrdp-session (vendored 0.11.0)

Patched `process_message_channel` to tolerate non-auto-detect PDUs. The
message channel also carries multitransport bootstrapping PDUs
([MS-RDPBCGR] 2.2.15); failing the whole session on them is wrong.
