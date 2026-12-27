# WinAuth Development

## Philosophy

WinAuth is built and released **exclusively on GitHub-hosted Windows
runners**. Maintainers do not rely on local builds for releases: every push
and pull request is compiled, linted and tested by GitHub Actions, and
tagged releases are assembled only from CI artifacts. This keeps the shipped
binary reproducible from the public source and avoids “works on my machine”
drift.

## Workspace

| Path | Contents |
| ---- | -------- |
| `app/` | GPUI application binary and build script |
| `crates/winauth-core` | OTP engine, `otpauth://` URIs, migration payloads |
| `crates/winauth-crypto` | Argon2id + XChaCha20-Poly1305, vault/backup formats |
| `crates/winauth-storage` | SQLite (rusqlite bundled) encrypted storage |
| `crates/winauth-qr` | QR image decode/generation |
| `crates/winauth-windows` | DPAPI, Credential Manager, system preferences |
| `assets/icon/winauth.svg` | Master logo (ICO/PNG rendered by `app/build.rs`) |
| `docs/` | Architecture, security, threat model, this guide |

## Toolchain

- Stable Rust (MSRV 1.85; GPUI 0.3 tracks latest stable).
- Windows x64 (`windows-latest` runners) is the only supported target.
- Dependencies are pinned in the workspace `Cargo.toml` files; CI caches the
  Cargo registry between runs.

Relevant versions at v1.0.0: `gpui`/`gpui_platform` 0.3.0, `argon2` 0.6,
`chacha20poly1305` 0.11, `rusqlite` 0.44 (bundled SQLite), `rqrr` 0.11,
`qrcode` 0.15, `rfd` 0.18, `windows-sys` 0.61, `directories` 6.

## CI pipelines

| Workflow | Trigger | What it does |
| -------- | ------- | ------------ |
| `ci.yml` | push/PR | `cargo fmt --check`, Clippy (all targets), release build + artifact upload |
| `test.yml` | push/PR, weekly | `cargo test --workspace` on Windows |
| `security.yml` | push/PR, weekly | cargo-audit, dependency review (PRs), secret-pattern sweep |
| `release.yml` | `v*.*.*` tags | Tests, release build, portable zip + exe + `SHA256SUMS.txt`, installs the generated ICO into the package, publishes a GitHub Release |

All third-party actions are pinned to full commit SHAs; workflow permissions
are least-privilege (`contents: read`, except the release workflow which
needs `contents: write` to publish).

## Working locally (contributors)

CI is the source of truth, but contributors may run the same commands in a
fork/PR context:

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --all-targets
cargo test --workspace
cargo build --release -p winauth
```

The application expects a writable per-user data directory (created on first
run). Never commit `*.db`, `*.winauth-backup`, or any real QR/secret fixture.

## Branding pipeline

`assets/icon/winauth.svg` is the only committed logo. `app/build.rs` renders
it with `usvg`/`resvg` to PNG sizes (16–256), assembles a PNG-compressed
`.ico`, writes a 256 px logo for in-app use, and embeds the icon as a Win32
resource via `embed-resource`. CI release packages therefore always ship an
ICO derived from the current SVG.

## Versioning & releases

1. Bump `version` in the root workspace manifest.
2. Update `CHANGELOG.md`.
3. Tag `vX.Y.Z` and push the tag. The release workflow runs the full test
   suite, builds `winauth.exe`, zips a portable distribution (exe, license,
   README, changelog, SVG/ICO assets), computes SHA-256 checksums and
   publishes the GitHub Release.

## Testing notes

Mandatory coverage lives next to the code (`#[cfg(test)]` modules):

- RFC 4226/6238 vectors for all three hash algorithms; TOTP window edges.
- Base32 RFC 4648 vectors and tolerant decoding (spaces, dashes, case).
- otpauth parsing/generation round-trips and rejection cases.
- Google migration payload decoding hand-built fixtures.
- Vault setup/unlock/wrong-password, password rotation, tamper detection.
- Backup create/decrypt, wrong password, checksum tamper.
- Encrypted storage round-trips, ordering, counters, integrity, settings.
- QR generate→decode round-trips and garbage inputs.
- DPAPI and Credential Manager round-trips (Windows only, CI runners).
