# Contributing to WinAuth

Thank you for considering a contribution. WinAuth is built and released
exclusively through GitHub Actions on Windows runners — pull requests are
built by CI, and releases are only cut from CI artifacts.

## Getting started

1. Fork the repository and create a feature branch.
2. Read `docs/ARCHITECTURE.md` and `docs/DEVELOPMENT.md` for the workspace
   layout (`app/` GPUI shell, `crates/winauth-*` logic libraries).
3. Keep changes focused: UI in `app/src`, cryptography only through the
   audited RustCrypto primitives in `crates/winauth-crypto`, storage in
   `crates/winauth-storage`.

## Ground rules

- **Never log secrets** (OTPs, vault keys, passwords, Base32 secrets). Error
  messages shown to users must not contain secret material.
- **Never commit** vault databases, backups, real QR codes, or keys. The
  `.gitignore` already excludes them; CI additionally scans tracked files.
- New cryptographic wrapping must reuse existing primitives and be covered
  by tests; do not invent algorithms.
- All code must be `cargo fmt`-clean; CI runs formatting checks, Clippy,
  the test suite, dependency auditing and a Windows build. No release is
  cut with failing mandatory tests.
- Add tests next to the behaviour you change (RFC vectors, round-trips,
  negative cases).

## Pull request checklist

- [ ] Tests pass (`cargo test --workspace` in CI).
- [ ] Formatting check passes.
- [ ] No secrets, fixtures with real data, or generated binaries committed.
- [ ] Documentation updated if behaviour or formats changed.
- [ ] `CHANGELOG.md` updated under a new **Unreleased** heading when adding
      user-visible features.

## Reporting bugs

Use the bug report template. For security issues, follow `SECURITY.md`
instead of opening a public issue.
