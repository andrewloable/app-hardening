# Changelog

All notable changes to this skill. Versions follow [Semantic Versioning](https://semver.org/);
the current version is in `VERSION`.

## [1.2.0] — 2026-12-31

**Before you upgrade:** the harness can now exit non-zero on a project that passed with
1.1.0. DSA, deprecated Diffie-Hellman groups, pairing-based cryptography and elliptic curves
below 224 bits (P-192 and older) FAIL under the default crypto profile too. The scan matches
names, so read the file it reports before you act on it.

### Added

- **Dates for the post-quantum migration.** Playbook Appendix B.4 lists NIST's transition
  dates (now, and after 2027, 2028 and 2032) and what they mean for each crypto profile.
- **Priority order for the crypto inventory.** The inventory table in `assess.md` and in the
  report template has a `Priority` column, assigned by the new rule 7 of playbook Appendix
  B.3: mitigate-now algorithms first, then exposed or long-lived uses of curves below 384 bits.
- **Scans for deprecated Diffie-Hellman groups** (IKE groups 1, 2, 5, 22, 23 and 24) **and
  pairing-based cryptography**, in both harnesses and in `assess.md`.
- **Scan for elliptic curves below 224 bits**: P-192, the 160-bit and 163-bit curves, and
  smaller. They FAIL in every profile, because NIST already disallows curves of that size.
- **Scan for secp256k1, P-224, the Brainpool curves and the 233-bit to 283-bit legacy
  curves**, in both harnesses and in `assess.md`: WARN under the default profile, FAIL under cnsa.
- **Automated tests for the PowerShell crypto checks**: `verify/selftest.ps1`. It and
  `verify/selftest.sh` read the same list of algorithm names, `verify/tests/crypto-names.txt`,
  so the two harnesses are held to the same results. `verify/test-setup.sh` now also checks
  that this changelog and `VERSION` agree.

### Changed

- **Post-quantum sources.** Playbook Appendix B now also follows the US government's
  follow-up joint statement of 30 December 2026, which is addressed to the private sector.
- **DSA FAILs in every crypto profile.** It was INFO under the default profile.
- **P-256, X25519 and Ed25519 are a WARN under the default profile.** They were INFO. Each
  use needs a dated plan in the crypto inventory. The platform guides say so under C3.
- **Hybrid key exchange is expected in every profile.** A classical-only endpoint is recorded
  as a finding.

### Fixed

- A hybrid group name such as `SecP256r1MLKEM768` or `X25519MLKEM768` no longer counts as a
  classical-curve hit. Under the cnsa profile it used to FAIL a project that followed the
  playbook.
- The DSA scan now finds `SHA256withDSA` and `ssh-dss`, which it missed.

## [1.1.0] — 2026-12-14

### Added

- **Web hardening.** A new control set, W1–W16, in `references/web.md`. It covers browser
  front ends and SPAs, their HTTP backends, and Electron/WebView shells. For each control it
  gives a threat model, tiers, implementation guidance, a verification matrix and a mapping
  to OWASP ASVS 5.0 chapters.
- **Framework notes** in `references/web-frameworks.md`, covering Angular, React, Next.js,
  Vue/Nuxt, SvelteKit, ASP.NET Core, Blazor, Go, Rust (axum / actix-web), PHP (Laravel /
  Symfony) and Node.js (Express / Fastify / NestJS). For each framework they say where each
  W control lives and which settings switch a built-in protection off.
- **Web mode for the verify harness**, `--platform web` (`-Platform web` in `verify.ps1`).
  It runs source scans, framework scans, build-output checks (`--artifact`) and
  response-header checks (`--headers-file`, `--url`). Fixture tests for it are in
  `verify/tests/run.sh` and `verify/tests/run.ps1`.
- **Post-quantum crypto profiles**, following NSA PP-26-4956 and CNSA 2.0: playbook
  Appendix B, a crypto inventory scan in `assess.md`, `--crypto-profile default|cnsa` in the
  harness, and notes on crypto profiles and key exchange in every platform guide.
- **Web gap scans in `assess.md`**: one grep per W control, plus a scan per framework for
  the settings that switch its protections off.
- **Harness self-tests**: `verify/test-native.sh`, `verify/test-setup.sh` and
  `verify/selftest.sh`.
- **Routing.** The entry files (`SKILL.md`, `AGENTS.md`, `GEMINI.md`, and the Cursor and
  OpenCode rules), the playbook and the README now point web targets to the web guides.
- This changelog and the `VERSION` file. The setup scripts print the version.

### Fixed

- `verify.sh` no longer reports "not found" when a match sits in a large manifest or a
  binary. The cause was `pipefail` combined with `grep -q`.
- Presence checks no longer pass on a commented-out line or on a value that is set only
  for debug builds.
- `setup.sh` and `setup.ps1` now validate `--name`. An unvalidated name could delete the
  whole skills directory, and a custom name broke `--project` installs.
- `verify.ps1` now excludes the skill's own folders on macOS and Linux too. The exclusion
  regex matched only backslashes.
- `verify.ps1` now skips binary files, as `verify.sh` already does with `grep -I`. A
  database or image whose bytes matched a pattern used to give a false WARN or FAIL on
  Windows only.
- Removed the `PTRACE_TRACEME` self-trace from the C9 anti-debug guard in `android.md` and
  `linux.md`.
- Corrected the keyring permission comment in `linux.md`.
- The harness now uses the playbook's meaning of tier 1, with C11 required at T1.
- The README and playbook no longer overstate the first-party-only and all-16-controls
  claims. They now say which controls are guidance only and which need a build-time tool.

## [1.0.0] — 2026-06-20

- Initial release. Native app hardening for Android, iOS, macOS, Windows and Linux:
  controls C1–C16 mapped to OWASP MASVS, a playbook, an assess guide, the `verify.sh` and
  `verify.ps1` harnesses, and installers for Claude Code, Codex, OpenCode, Gemini and
  Cursor.
