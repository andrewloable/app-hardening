# app-hardening

Layered app hardening / Runtime Application Self-Protection (RASP) for
**Android · iOS · macOS · Windows · Linux**, built from first-party OS/SDK primitives
only — no third-party or commercial protection product is required, referenced, or assumed.

**Web apps too.** Browser front ends and SPAs, their HTTP backends, and Electron/WebView
shells get their own control set — **W1–W16** in `references/web.md`, mapped to OWASP ASVS
5.0 — because most native controls have no browser equivalent. `references/web-frameworks.md`
says where each control lives in Angular, React, Next.js, Vue/Nuxt, SvelteKit, ASP.NET Core,
Blazor, Go, Rust, PHP and Node.js.

It's an **AI-agent skill**, not a library you import. You tell your coding agent what to
harden; it runs the loop — **assess → build → verify → report** — against the canonical
playbook in `references/`. One install wires **Claude Code, Codex CLI, Cursor, Gemini CLI,
and OpenCode**.

---

## Quick start (two pastes)

**1 — Install.** Paste to your agent; it clones the repo and wires every tool for you:

> Install the **app-hardening** skill globally. Run:
> `git clone --depth 1 https://github.com/andrewloable/app-hardening.git ~/.claude/skills/app-hardening && ~/.claude/skills/app-hardening/setup.sh`
> (Windows: replace the last command with `pwsh $HOME\.claude\skills\app-hardening\setup.ps1`.)
> Then read `~/.claude/skills/app-hardening/SKILL.md` and tell me how to invoke it.

**2 — Use it.** Paste to your agent:

> Use the **app-hardening** skill. Assess this app's hardening posture, implement the
> missing controls for **tier 2**, wire them into one threat bus + policy, then run
> `verify/` against the build and show me the before/after coverage and the report.

That's the whole loop. The agent reads `references/playbook.md`, works by control id
(C1–C16), and writes `app-hardening-report.md`. Claude Code users can also just type
**`/app-hardening`**.

---

## Talk to your agent — prompts that work

| You want… | Paste this |
|---|---|
| **Gap scan** (no code changes) | "Run app-hardening **assess** on this repo — which of C1–C16 are present / partial / missing? Read-only." |
| **Harden to a tier** | "Harden this app to **tier 2** using app-hardening. Implement only the missing controls." |
| **One specific control** | "Add **C11 TLS pinning** (primary + backup pin + expiry) per the app-hardening guide for my platform." |
| **Verify a build** | "Run `verify/verify.sh --artifact build/app-release.aab` and explain every WARN/FAIL." |
| **Wire into CI** | "Add app-hardening's `verify/` to CI so a hardening regression fails the build." |
| **Harden a web app** | "Harden this web app to **tier 2** using app-hardening's web guide (W1–W16). Implement only the missing controls." |
| **Harden a framework app** | "Harden this Next.js front end and its ASP.NET Core API with app-hardening: web guide plus the framework notes." |
| **Check a live site** | "Run `verify/verify.sh --platform web --project . --url https://staging.example.com` and explain every WARN/FAIL." |
| **Post-quantum / CNSA check** | "Run app-hardening **assess** with the crypto inventory. Which algorithms are not CNSA-approved, and does this app need the **cnsa** crypto profile (playbook Appendix B)?" |

**Pick the smallest tier that fits your data** — every control is code someone maintains at 3am:

| Tier | For | Adds |
|---|---|---|
| **T1** low | content / marketing | C1, C11, C12, C16 |
| **T2** standard | accounts / personal data | T1 + C3, C4, C5, C7, C13, C14, C15 |
| **T3** high | payments / health / identity | T2 + C2, C6, C8, C9, C10, full policy + server attestation |

Web apps use the W set: **T1** = W1, W2, W3, W11, W12 · **T2** adds W4–W10, W13, W14 · **T3**
adds W15 and the strict variants · add W16 whenever the app ships in an Electron/WebView
shell. Details: `references/web.md`.

---

## How the loop works

1. **Assess** (`references/assess.md`) — read-only scan: each control present / partial /
   missing, with grep snippets per platform and a MASVS coverage score. Baseline before, confirm after.
2. **Build** (`references/playbook.md` + the platform guide) — implement missing controls by `Cn` id,
   wired into **one** threat bus + **one** response policy (never scattered `exit()` calls).
3. **Verify** (`verify/`) — run the harness against the build (details below).
4. **Re-assess** — confirm coverage rose.
5. **Report** — every run writes `app-hardening-report.md`: actions taken (controls + files),
   before/after MASVS coverage, verification results, residual risk, and pin/key rotation duties.

> **Golden rule:** client hardening *raises cost and buys time* — it never replaces
> **server-side attestation**. Real trust decisions (auth, payments, entitlement) are verified
> on the backend, never on the client's self-report.

---

## Verify harness

`verify/verify.sh` (macOS/Linux) and `verify/verify.ps1` (Windows) implement the playbook §5
matrix as runnable checks. PASS/WARN/FAIL for static posture, SKIP + how-to for device-bound
checks, and a **non-zero exit on FAIL** so CI catches regressions.

```bash
verify/verify.sh  --project . --artifact build/app-release.aab     # macOS / Linux
pwsh verify/verify.ps1 -Project . -Artifact dist/MyApp.msi          # Windows
```

Artifact types understood:

| Platform | Types |
|---|---|
| Android | `.apk`, `.aab` |
| iOS | `.ipa`, `.app`, `.xcarchive` |
| macOS | `.app`, `.xcarchive`, `.pkg`, `.dmg` |
| Windows | `.exe`, `.dll`, `.msi`, `.msix`, `.appx` |
| Any | `ELF` / `PE` / `Mach-O` (detected by file type) |

Apple bundle/entitlement checks need macOS `codesign`/`pkgutil`/`spctl`; `.aab` manifest flags
need `bundletool` — each **SKIPs with guidance** when the tool is absent, so CI never false-fails.
Local-only app with no network? Add `--tier 1` (`-Tier 1` on Windows) so a missing TLS pin
WARNs instead of FAILing.

The crypto inventory (playbook Appendix B) FAILs in every profile on DSA, deprecated
Diffie-Hellman groups, pairing-based cryptography and curves below 224 bits (P-192 and
older), and WARNs on every other curve it knows by name except P-384 and P-521 (P-256,
Curve25519, secp256k1, P-224, Brainpool, and the 233-bit to 283-bit legacy curves).
Building for a government or defence customer? Add `--crypto-profile cnsa`
(`-CryptoProfile cnsa` on Windows): those curves, except Curve25519, and RSA below
3072 bits then FAIL too.
`verify/selftest.sh` and `verify/selftest.ps1` check that logic against fixtures.

### Web mode

`--platform web` skips the native checks and runs the web set (W1–W16):

```bash
verify/verify.sh --platform web --project .                                     # source scans
verify/verify.sh --platform web --project . --artifact dist                     # + build output
verify/verify.sh --platform web --project . --url https://staging.example.com   # + live response headers
verify/verify.sh --platform web --project . --headers-file headers.txt          # + saved headers
pwsh verify/verify.ps1 -Platform web -Project . -Artifact dist -HeadersFile headers.txt
```

| Input | Checks |
|---|---|
| source tree | raw-HTML / eval sinks (W6), wildcard CORS (W10), lockfile (W11), secrets and client-exposed env vars (W12), tokens in web storage (W13), Electron / WebView flags (W16) |
| source tree, framework escape hatches | TLS certificate verification disabled (W1), CSRF protection switched off (W5), server-template raw HTML (W6), SQL built by string formatting (W7), debug mode (W14) |
| `--artifact <dir>` | source maps and secrets in the bundle (W12), cross-origin scripts without `integrity` (W11), inline event handlers (W2) |
| `--url` / `--headers-file` | HTTP→HTTPS redirect and HSTS (W1), CSP (W2), security headers (W3), cookie flags (W4), CORS (W10) |

It FAILs on: a missing HSTS, CSP or `nosniff` header; a cookie without `Secure`; a
session-like cookie without `HttpOnly`; wildcard CORS with credentials; plain HTTP served
without a redirect; a secret-named variable behind a client-exposed env prefix; an insecure
Electron / WebView flag; TLS certificate verification disabled in code. Everything that
needs a logged-in session (CSRF, authorization, rate limits) prints SKIP with the test to
run by hand. `verify/tests/run.sh` runs the harness's own fixture tests.

---

## Coverage matrix (control × platform)

All 16 controls are covered on every platform; the table shows the primary primitive each uses.
About half of the 80 cells come with a code sample in the platform guide; the rest are written
direction (most of macOS and Linux, and C6 everywhere except iOS). One cell needs a tool the
platform does not ship: Windows C1 for .NET (an IL obfuscator).

| # | Control | Android | iOS | macOS | Windows | Linux |
|---|---|---|---|---|---|---|
| C1 | Obfuscation/shrink | R8 full mode | strip + `-O` whole-module | strip + `-O` | IL obfuscator + strip | `strip` + `-O2`/LTO |
| C2 | Native logic | Rust cdylib (JNI) | Rust staticlib (XCFramework) | Rust staticlib | Rust cdylib (DLL) + P/Invoke | Rust cdylib + priv-helper split |
| C3 | HW-backed keys | Keystore/StrongBox | Secure Enclave | Secure Enclave / Keychain | TPM via CNG | TPM 2.0 / kernel keyring |
| C4 | Encrypted storage | Keystore AES-GCM | Keychain + Data Protection | Keychain + CryptoKit | DPAPI / TPM-wrapped | TPM-wrapped + Secret Service |
| C5 | Self integrity | signing-cert pin | code-sign/bundle check | `SecStaticCode` check | Authenticode + `WinVerifyTrust` | IMA/EVM + self-hash |
| C6 | Attestation | Play Integrity (server) | App Attest (server) | SE key + MDM/device attest | TPM health attest (server) | TPM remote attest (server) |
| C7 | Root/JB detect | native su/prop scan | native JB signal fuse | DYLD/SIP signals | elevation/protection signals | euid/`LD_*`/LSM signals |
| C8 | VM detect | qemu/build props | simulator/env checks | hypervisor/IOReg | CPUID/registry/timing | CPUID/DMI (low weight) |
| C9 | Anti-debug | TracerPid | `proc_pidinfo` TRACED + `PT_DENY_ATTACH` | `proc_pidinfo` TRACED + `PT_DENY_ATTACH` | `IsDebuggerPresent`/PEB/Nt query | `prctl` + TracerPid |
| C10 | Anti-hook | `/proc/self/maps` scan | dyld image scan | hardened runtime + scan | mitigation policy + module scan | `LD_PRELOAD`/maps + RELRO |
| C11 | TLS pinning | network_security_config + SPKI | ATS + SecTrust SPKI | URLSession SPKI | `HttpClientHandler` SPKI | TLS verify-cb SPKI |
| C12 | Config hardening | manifest flags | entitlements/ATS | hardened runtime + notarize | Authenticode + mitigation policy | hardening flags + systemd unit |
| C13 | Capture protection | `FLAG_SECURE` | `isCaptured` + secure field | `window.sharingType=.none` | `SetWindowDisplayAffinity` | Wayland-mediated (limited) |
| C14 | Threat bus + policy | `SharedFlow` | Combine/notification | Combine/notification | event/`IObservable` | in-proc dispatcher |
| C15 | Biometric-gated ops | auth-bound Keystore key | SE key + `LAContext` | SE key + Touch ID | Windows Hello key | PAM/polkit/TPM-PIN |
| C16 | Anti-leak | `FLAG_SECURE` + log scrub | resign-active cover + scrub | resign-active cover + scrub | capture-exclude + log scrub | no-core + `mlock` + scrub |

### Web control set (W1–W16)

Web apps use their own controls (`references/web.md`); the table shows the primary primitive.
Per-framework specifics are in `references/web-frameworks.md`.

| # | Control | Primary primitive |
|---|---|---|
| W1 | Transport security | HTTPS redirect + `Strict-Transport-Security` |
| W2 | Content Security Policy | nonce / hash `script-src` |
| W3 | Security headers | `nosniff`, `Referrer-Policy`, `Permissions-Policy`, `frame-ancestors` |
| W4 | Session cookies | `__Host-` + `Secure; HttpOnly; SameSite`, server-side sessions |
| W5 | CSRF defence | `Sec-Fetch-Site` / `Origin` check + session-bound token |
| W6 | XSS sinks | auto-escaping, `textContent`, no raw-HTML / eval sinks |
| W7 | Input validation | server-side schema validation, parameterized queries |
| W8 | Authentication | scrypt / Argon2id, WebAuthn step-up verified server-side |
| W9 | Authorization | deny by default, per-object server checks |
| W10 | CORS | exact-match origin allow-list |
| W11 | Supply chain | lockfile + audit in CI, `integrity` on cross-origin scripts |
| W12 | Secrets / bundle | no secrets or source maps shipped; non-extractable WebCrypto keys |
| W13 | Storage / caching | no tokens in web storage, `Cache-Control: no-store`, `Clear-Site-Data` |
| W14 | Logging / errors | generic errors, server-side event log, CSP reports |
| W15 | Rate limiting | per-account + per-client throttles, `429` + `Retry-After` |
| W16 | Web shells | Electron / WebView isolation, origin-allow-listed bridge, debugging off |

---

## Install details

The Quick start paste is all most people need. More options:

**Add it to a project for your team** (vendored + committed, active on clone) — paste from the project root:

> Add the **app-hardening** skill to this repository. Clone it if needed
> (`git clone --depth 1 https://github.com/andrewloable/app-hardening.git ~/.claude/skills/app-hardening`),
> then run `~/.claude/skills/app-hardening/setup.sh --project` (Windows: `pwsh …\setup.ps1 -Project`),
> `git add .claude .agents .cursor .opencode AGENTS.md GEMINI.md`, and commit.

<details><summary><b>Run it yourself (manual commands)</b></summary>

```bash
# Global (macOS / Linux)
git clone --depth 1 https://github.com/andrewloable/app-hardening.git ~/.claude/skills/app-hardening
~/.claude/skills/app-hardening/setup.sh

# Per-project (vendored + committed so teammates get it on clone)
cd /path/to/your/project
~/.claude/skills/app-hardening/setup.sh --project
git add .claude .agents .cursor .opencode AGENTS.md GEMINI.md && git commit -m "add app-hardening skill"
```
```powershell
# Global (Windows / PowerShell)
git clone --depth 1 https://github.com/andrewloable/app-hardening.git $HOME\.claude\skills\app-hardening
pwsh $HOME\.claude\skills\app-hardening\setup.ps1
```
</details>

**What `setup` wires, per agent:**

| Agent | Global | Per-project (`--project`) |
|---|---|---|
| **Claude Code** | `~/.claude/skills/app-hardening` (symlink) | `.claude/skills/app-hardening` (vendored copy) |
| **Codex** | `~/.codex/skills/app-hardening` | `.agents/skills/…` + `AGENTS.md` pointer |
| **Gemini** | pointer in `~/.gemini/GEMINI.md` | pointer in `./GEMINI.md` |
| **Cursor** | user rules (paste `agents/cursor/app-hardening.mdc`) | `.cursor/rules/app-hardening.mdc` |
| **OpenCode** | `~/.config/opencode/skill/app-hardening` | `.opencode/agent/app-hardening.md` |

Flags: `--project` · `--copy` (force copies over symlinks; auto on Windows) ·
`--host claude,codex,…` (subset) · `--name NAME` (custom slug) · `--upgrade` (pull + re-wire;
Windows `-Upgrade`). The install slug stays `app-hardening` no matter what you name the repo.

---

## Compliance, red-team, and the rest

- **Compliance.** Every control maps to OWASP **MASVS v2.0** + the **MASTG** test area in
  `references/playbook.md` → Appendix A, so assess scores roll up by MASVS category for an audit.
- **Web compliance.** Web controls (W1–W16) map to OWASP **ASVS 5.0** chapters in
  `references/web.md` → ASVS 5.0 mapping.
- **Post-quantum.** `references/playbook.md` → Appendix B applies NSA advisory PP-26-4956
  (CNSA 2.0), the US follow-up joint statement of 30 December 2026 and NIST's transition
  dates: a **default** crypto profile (hardware-backed keys first), an opt-in **cnsa**
  profile, a crypto inventory in assess, and TLS 1.3 with post-quantum or hybrid key
  exchange, with classical-only endpoints recorded as findings.
- **Red-team loop.** Static verify proves a control *exists*, not that it *holds*. Pair this
  defensive skill with an offensive app-audit agent that attacks the build
  (root/debug/MITM/hook bypass) and measures what survives — on a build **you own or are
  authorized to test** only. Good companions: `dweinstein/mobile-security-skills` (defensive
  MASVS/MASTG audit), `DragonJAR/Android-Pentesting-Skill` (offensive Android auditor).
- **Managed RASP shortcut.** You aren't forced to hand-roll detection (C7–C10). The playbook
  describes, vendor-neutrally, when a maintained RASP/attestation library is the better call —
  while the default stays original code on OS primitives with no named dependency.

## First principles

- **Defense in depth + server-side attestation.** Client checks buy time; the backend is the
  arbiter for anything sensitive.
- **Use the OS, don't reinvent it.** Hardware key stores, toolchain obfuscators, platform
  exploit mitigations — never DIY white-box crypto, packers, or obfuscators.
- **Fail quiet, degrade gracefully, rotate your pins**, and only build the tier the data warrants.

---

## Repo layout

```
app-hardening/
├─ setup.sh / setup.ps1   one-command installer (macOS·Linux / Windows)
├─ SKILL.md               Claude Code skill entry (frontmatter + workflow)
├─ AGENTS.md              Codex CLI + OpenCode entry
├─ GEMINI.md              Gemini CLI entry
├─ agents/                Cursor rule + OpenCode sub-agent definition
├─ references/            canonical knowledge (single source of truth)
│  ├─ playbook.md         controls C1–C16, threat model, tiers, policy, §5 matrix, MASVS (App. A), crypto profiles (App. B)
│  ├─ assess.md           read-only gap scan (present/partial/missing)
│  ├─ android·ios·macos·windows·linux.md   per-control native implementations
│  ├─ web.md              web control set W1–W16 (browser apps, backends, web shells)
│  └─ web-frameworks.md   where each W control lives per framework (SPA + back end)
└─ verify/               runnable harness (verify.sh / verify.ps1) + selftest.sh / selftest.ps1
```

Every agent entry file is thin and routes to `references/` — the implementation knowledge
lives in one place, and the five entries just adapt it to each tool's format. See
`references/playbook.md` for the full rationale, tiers, and verification matrix.
