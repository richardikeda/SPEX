# Security Advisory Exceptions

## Protocol Alignment (Normative)

SPEX means **Secure Permissioned Exchange**.
SPEX is a **protocol**, not just an application.
Security comes before convenience.
Core cryptographic invariants are non-negotiable.
All architecture and behavior described in this document must remain aligned with:
**Secure. Permissioned. Explicit.**

## Active Exceptions

| Advisory | Package | Scope | Approval | Expiry |
| --- | --- | --- | --- | --- |
| RUSTSEC-2026-0387 | `crypto-bigint` 0.5.5 | Timing variability in constant-time arithmetic. Reached only through `p256`/`p384` in `mls-rs-crypto-rustcrypto` 0.22.1. The SPEX client creates threads with MLS suite `0x0001` (X25519/Ed25519), which does not execute P-256 or P-384 arithmetic. | Requested with the 2026-12-02 dependency refresh under the maintainer's task approval; merging that pull request is the maintainer's confirmation. | 2027-01-01 |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3 | Incorrect scalar multiplication in the AVX-512 backend. In 4.0.0-4.1.3 that backend is compiled only by a nightly toolchain. SPEX release and CI test builds use stable. Reached only through `ed25519-dalek` 2.2.0 and `x25519-dalek` 2.0.1 in `mls-rs-crypto-rustcrypto` 0.22.1; SPEX's own signatures use patched `curve25519-dalek` 5.1.0. | Requested with the 2026-12-02 dependency refresh under the maintainer's task approval; merging that pull request is the maintainer's confirmation. | 2027-01-01 |
| RUSTSEC-2024-0436 | `paste` 1.0.15 | Unmaintained (no vulnerability reported). Transitive in the Linux `libp2p-tcp` interface-discovery graph through `if-watch` and `netlink-packet-core`. | Carried forward with the 2026-12-02 refresh after the prior approval expired on 2026-09-22; confirmation as above. | 2027-03-02 |
| RUSTSEC-2026-0370 / RUSTSEC-2026-0371 / RUSTSEC-2026-0372 | `zvariant` 5.15.1, `zbus_names` 4.3.5, `zvariant_derive` 5.15.1 | Unmaintained as standalone crates (merged into `zbus` 6; no vulnerability reported). Transitive through `keyring` 4.2.0 on Linux for the Secret Service state-key backend. | Requested with the 2026-12-02 dependency refresh; confirmation as above. | 2027-03-02 |

Only the first two rows suppress a failing gate: their IDs are listed in
`.cargo/audit.toml` and `deny.toml`. The unmaintained rows are warnings in
`cargo audit` and are tracked here so they are re-reviewed on the same cadence.

## Review Evidence — 2026-12-02

- Every exception in the previous table expired on 2026-09-22 and none was
  renewed, so the exceptions were lapsed from 2026-09-23 until this review.
  That interval is recorded here and is not backdated. The four scheduled CI
  runs on `main` inspected for this review (2026-11-09 through 2026-11-30) all
  failed; on 2026-11-30 the failing jobs were the supply-chain gate and the
  docs and quality gate.
- Before this review `cargo audit` reported 42 advisory matches on the root
  lockfile. After it, the root lockfile reports the two vulnerabilities and
  four unmaintained warnings listed above; the fuzz lockfile reports the same
  two vulnerabilities and the `paste` warning.
- `cargo tree --workspace --locked -i crypto-bigint@0.5.5 -e normal` and
  `-i curve25519-dalek@4.1.3 -e normal` show `mls-rs-crypto-rustcrypto` 0.22.1
  as the only consumer of both. 0.22.1 is the newest release.
- RUSTSEC-2026-0620 states that for 4.0.0-4.1.3 the affected backend requires
  compilation with nightly, that x-only multiplication in `x25519-dalek` is
  unaffected, and that the worst case for `ed25519-dalek` is a valid signature
  under an attacker-chosen key being rejected.
- The fuzz smoke job builds with nightly, so the AVX-512 backend can be
  selected there on capable runners. Fuzz binaries are test harnesses and are
  never released.
- `hickory-proto` now resolves 0.26.4, `yamux` resolves only 0.14.1, and
  `tls_codec`, `x509-cert`, and `core2` left both lockfiles.

## Exception Windows

- A vulnerability advisory is excepted for at most 30 days at a time, whatever
  its reachability, so it is re-examined every month.
- An informational notice with no reported vulnerability (unmaintained crate)
  is excepted for at most 90 days at a time.
- The weekly CI run opens a tracking issue when an exception expires within
  14 days, and the release documentation gate fails the day after expiry.

## Controls and Removal Condition

- Exception IDs are declared once for `cargo audit` in `.cargo/audit.toml`
  (used for the root and fuzz lockfiles) and once for `cargo deny` in
  `deny.toml`. Workflows pass no inline `--ignore` flags.
- The release documentation gate rejects any active-exception row whose ISO
  expiry date is earlier than the current UTC date.
- Remove RUSTSEC-2026-0387 and RUSTSEC-2026-0620 as soon as an
  `mls-rs-crypto-rustcrypto` release resolves `crypto-bigint` >= 0.7.6 and
  `curve25519-dalek` >= 5.1.0. Do not force either version into the graph.
- Reassess RUSTSEC-2026-0387 immediately if SPEX creates or accepts threads on
  a P-256 or P-384 MLS suite. `spex-mls` currently accepts any suite the
  crypto provider supports; restricting it to an explicit allowlist is tracked
  in [the 2026-12 dependency maintenance report](dependency-maintenance-report-2026-12.md).
- Reassess RUSTSEC-2026-0620 immediately if any released artifact is built
  with a nightly toolchain.
- `libp2p` is declared with `default-features = false`. The supply-chain gate
  fails if `libp2p-dns` or `libp2p-mdns` appears in the active feature graph.
- The release documentation gate requires the default Yamux constructor and
  rejects the legacy configuration setters.
- Remove the `paste` row when `if-watch`/`netlink-packet-core` no longer
  depends on it, and the `zvariant` rows when `keyring` moves to `zbus` 6.
- `yanked` is `deny` in `deny.toml`; a yanked release fails the gate.

## Resolved Findings in This Review

| Finding | Resolution |
| --- | --- |
| RUSTSEC-2026-0534, RUSTSEC-2026-0536 (`libp2p-gossipsub` 0.49.4, active path) | `libp2p` 0.57 resolves `libp2p-gossipsub` 0.50.1. |
| RUSTSEC-2026-0459 (`libsqlite3-sys` 0.37.0, bundled SQLite, active in the bridge) | `rusqlite` 0.43 resolves `libsqlite3-sys` 0.40.0. |
| RUSTSEC-2026-0620 on SPEX's own signature path | `ed25519-dalek` 3.0 resolves `curve25519-dalek` 5.1.0 for `spex-core`, `spex-bridge`, `spex-client`, and `spex-transport`. |
| RUSTSEC-2026-0118, RUSTSEC-2026-0119 and 13 later `hickory-proto`/`hickory-resolver` 0.25.2 advisories (inactive path) | Lockfiles resolve `hickory-proto` 0.26.4; both exceptions are removed. |
| GHSA-vxx9-2994-q338 (`yamux` 0.12.1) | `libp2p-yamux` 0.48 no longer retains `yamux` 0.12; exception removed. |
| AIKIDO-2026-850672 (`tls_codec` 0.4.2) | `tls_codec` left both lockfiles; exception removed. |
| `quinn-proto` 0.11.16 (7 advisories), `quinn-udp` 0.5.15 | Lockfiles resolve `quinn-proto` 0.11.19 and a patched `quinn-udp`. |
| `rustls` 0.23.42 (4 advisories), `rustls-webpki` 0.103.13, `webpki-roots` 1.0.8 | Lockfiles resolve `rustls` 0.23.46, `rustls-webpki` 0.103.17, `webpki-roots` 1.0.12. |
| `tokio` 1.52.4, `snow` 0.9.6, `url` 2.5.8, `rustix` 1.1.4, `chacha20` 0.10.1, `async-executor` 1.14.0 (one advisory each) | Resolved by the lockfile refresh; none is reported by `cargo audit` afterwards. |
| Yanked `core2` 0.4.0 | Left the graph; `yanked` returned from `warn` to `deny`. |

Earlier resolved findings are recorded in `CHANGELOG.md`.

Secure. Permissioned. Explicit.
