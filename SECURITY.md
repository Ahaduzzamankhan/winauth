# Security Policy

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report vulnerabilities privately through
[GitHub Private Vulnerability Reporting](https://github.com/Ahaduzzamankhan/winauth/security/advisories/new)
(a security advisory on this repository). If that is unavailable, contact the
repository owner via their GitHub profile.

Please include:

- A description of the issue and its impact.
- Steps to reproduce (a minimal vault/backup/test account suffices — never
  attach real authentication secrets).
- Affected version and Windows build.

We will acknowledge reports within a few days and coordinate a fix and
disclosure timeline with you.

## Supported versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |
| < 1.0.0 | No        |

## Scope notes

- WinAuth is a local, offline-first app. Reports that require an attacker to
  already control the unlocked Windows session are generally out of scope —
  see `docs/THREAT_MODEL.md`.
- Please never include real TOTP secrets, vault files, or backup files in a
  report.
