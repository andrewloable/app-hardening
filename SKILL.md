---
name: app-hardening
description: Implements layered runtime self-protection (RASP) and app hardening for Android, iOS, macOS, Windows, and Linux apps — obfuscation, hardware-backed keys, encrypted storage, anti-tamper, attestation, root/jailbreak/VM/debugger/hook detection, transport pinning, post-quantum / CNSA 2.0 crypto profiles, config hardening, screen-capture protection, and a central threat-response policy — plus web hardening for browser apps and SPAs, their HTTP backends, and Electron/WebView shells (CSP, security headers, cookies and sessions, CSRF, XSS sinks, CORS, supply chain, secrets), with per-framework notes. Use when the user asks to harden, secure, or add anti-tamper/anti-reversing/RASP protection to an app, protect secrets/keys, add certificate pinning, block screenshots, detect rooted/jailbroken/emulated devices, harden a web app, site or API, or pass a security review (OWASP MASVS-RESILIENCE for mobile, OWASP ASVS for web). Uses only first-party OS/SDK and web-platform primitives and original code.
---

# App Hardening

A platform-native, layered hardening implementation. Build the defense layers from
OS primitives and original code only — no third-party or commercial protection
product is required, named, or assumed.

Web apps (browser front ends and SPAs, their HTTP backends, and Electron/WebView shells)
use a separate control set, **W1–W16**, in [`references/web.md`](references/web.md) — most
of C1–C16 has no browser equivalent.

## How to use this skill

The loop is **assess → build → verify → re-assess** (playbook §0).

1. **Read [`references/playbook.md`](references/playbook.md) first** — the canonical
   control catalog (C1–C16), threat model, sensitivity tiers, threat-response policy,
   verification matrix, the managed-RASP shortcut, and the MASVS v2/MASTG mapping
   (Appendix A), and the crypto profiles + post-quantum rules (Appendix B). Everything routes through it.
2. **Assess** the current posture with [`references/assess.md`](references/assess.md) —
   scan the codebase/artifact, report each control present/partial/missing, baseline
   the gap. **Detect** the target platform(s), framework, build system, and whether a
   backend exists to verify attestation.
3. **Tier** the app (playbook §4) and select the control set. Don't exceed the tier
   the data warrants. Pick the **crypto profile** too (playbook Appendix B.1): default,
   unless the owner says the app needs cnsa.
4. **Open the matching platform guide** and implement each selected control by its
   `Cn` id:
   - Android → [`references/android.md`](references/android.md)
   - iOS → [`references/ios.md`](references/ios.md)
   - macOS → [`references/macos.md`](references/macos.md)
   - Windows → [`references/windows.md`](references/windows.md)
   - Linux → [`references/linux.md`](references/linux.md)
   - Web app, HTTP backend, or Electron/WebView shell →
     [`references/web.md`](references/web.md) (its own ids `W1`–`W16`, tiers and
     verification matrix; a native shell needs its platform guide too), then the section
     for the app's framework in
     [`references/web-frameworks.md`](references/web-frameworks.md)
5. **Wire every guard into one threat event bus** and route all reactions through the
   single threat policy (playbook §3) — never scatter `if` checks or per-guard `exit()`.
6. **Anchor trust server-side**: controls that gate money/data must emit an
   attestation the backend verifies before honoring sensitive requests.
7. **Verify** each layer by running the harness — [`verify/verify.sh`](verify/verify.sh)
   (macOS/Linux) or [`verify/verify.ps1`](verify/verify.ps1) (Windows) — against the
   build; wire it into CI so a regression fails. It implements the §5 matrix.
   Web targets: add `--platform web` (`-Platform web` on Windows) — matrix in web.md.
8. **Red-team loop (optional but recommended):** after building, pair with an offensive
   app-audit agent skill to attack the result and measure what survives, then harden the
   survivors (see [`README.md`](README.md) → Red-team loop). Implement → attack → measure.
9. **Re-assess** (step 2), then **write the report** to `app-hardening-report.md` using
   the template in playbook §7 — actions taken (controls + files), before/after MASVS
   coverage, verification results, residual risk, and rotation/expiry duties (pins, keys).

## Non-negotiable constraints

- **Server-side trust.** Every on-device verdict is bypassable in isolation; the value
  is layering + server-verified hardware attestation. Never gate a sensitive operation
  on a client boolean alone.
- **Use OS primitives; don't hand-roll the hard parts.** Hardware key stores, the
  toolchain shrinker/obfuscator, and platform exploit mitigations — not DIY white-box
  crypto, custom packers, or custom obfuscators.
- **Fail quiet, degrade gracefully.** No "you are rooted" dialogs that teach the bypass.
- **Pins rotate.** Always primary + backup pin + expiry + a remote escape hatch.
- **On the web the browser is untrusted.** No client-side check is a control: enforce
  authentication, authorization and validation on the server, and never imitate pinning
  or root/debugger detection in JavaScript.
- **Hardware before algorithm; keep algorithms replaceable.** Follow the crypto profile
  (playbook Appendix B): never move a long-term key out of the hardware store to get a
  stronger algorithm, never hard-code one algorithm into a stored format, and never
  hand-write post-quantum cryptography.
- **Respect privacy, accessibility, and store policy.** Telemetry must be privacy-safe;
  capture-blocking and device checks must not break accessibility or legitimate QA/VMs.
- **Original code only.** Do not add, reference, or instruct the user to depend on any
  named third-party/commercial protection product or library.

This is defensive hardening for the user's own apps. Confirm the work targets an app the
user owns or is authorized to modify before proceeding.
