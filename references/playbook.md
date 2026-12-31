# App Hardening Playbook (canonical, cross-platform)

The single source of truth for this skill. Platform entry guides
(`android.md`, `ios.md`, `macos.md`, `windows.md`, `linux.md`) map every control here to
concrete OS-native code. Agent entry files (`SKILL.md`, `AGENTS.md`,
`GEMINI.md`, the Cursor and OpenCode definitions) all route here.

**Web apps** (browser front ends and SPAs, their HTTP backends, and Electron/WebView
shells) use a separate control set, **W1–W16**, defined in `web.md`: C5–C10 and C13 below
have no browser equivalent, and the main web controls (CSP, CSRF, XSS, CORS, server-side
authorization) have no `Cn`. `web-frameworks.md` says where each `Wn` lives in the common
front-end and back-end frameworks. The workflow (§0), the golden rule and the report (§7)
apply to both.

> **Scope & principle.** This implements a layered Runtime Application
> Self-Protection (RASP) + hardening posture using **only first-party OS/SDK
> primitives and original code**. No third-party or commercial protection
> product is required, named, or assumed. Every technique below is a
> well-established, publicly-documented platform capability.
> Two build-time tools are the exception: Windows C1 for .NET needs an IL obfuscator, which
> the .NET SDK does not ship, and the Android guide builds its Rust library with the community
> `cargo-ndk` helper (an NDK-only alternative is given there).
>
> **Golden rule:** client-side hardening *raises cost and buys time* — it does
> not prevent a determined attacker on a controlled device. Real trust
> decisions (auth, payments, entitlement) must be **verified server-side via
> hardware attestation**, never on the client's self-report.

---

## 0. Workflow an agent follows — assess → build → verify

0. **Assess** the current posture first (`assess.md`): scan the codebase/artifact,
   report which controls C1–C16 are present / partial / missing, and baseline the gap.
1. **Detect** the target: platform(s), language/framework, build system, and
   whether a backend exists that can verify attestation.
   For a web target switch to `web.md` and work by `Wn` id; for a native shell around
   web content use both.
2. **Tier** the app by sensitivity (§4) → pick the control set, and pick the **crypto profile** (Appendix B.1: default or cnsa).
3. **Implement** each *missing/partial* control using the matching platform guide.
   Wire every guard into the one **threat event bus** (§3), not scattered `if` checks.
4. **Centralize response** through the **threat policy** (§3) — one place decides
   monitor / degrade / lock / wipe.
5. **Anchor server-side**: any control that gates money/data emits an attestation
   the backend verifies before honoring sensitive requests.
6. **Verify** every layer — run the harness (`verify/verify.sh` on macOS/Linux,
   `verify/verify.ps1` on Windows) against the build; wire it into CI so a regression
   fails the build. It implements the §5 matrix.
   Web targets: `--platform web` / `-Platform web` (matrix in `web.md`).
7. **Re-assess** (step 0 again) to confirm coverage, then **write the report** to
   `app-hardening-report.md` using the template in §7 — actions taken, before/after
   coverage, verification results, residual risk, and rotation/expiry duties.

**Operating modes.** *Assess* (read-only gap scan, `assess.md`) · *Build* (this
playbook + platform guides) · *Verify* (`verify/` harness). Run all three; the loop is
assess → build → verify → re-assess.

**Red-team loop.** Static verification proves a control *exists*; it doesn't prove it
*holds*. After building, pair with an offensive mobile/app-audit agent skill to attack
the result (root/debug/MITM/hook bypass attempts) and measure what survives — then
harden the survivors. See README → "Red-team loop". Implement → attack → measure.

Stop at the tier the app actually needs (§4). Do not add controls a threat model
doesn't justify — each one is code someone maintains at 3am.

### Shortcut: a managed RASP / attestation library (optional)

Hand-rolling C7–C10 (root/JB, VM, anti-debug, anti-hook) means you own brittle
native checks that break on each OS rev and ship no upstream patches. A **maintained,
self-protection / attestation library** is a legitimate alternative for those four
controls — abstracted here because the choice is yours, not this skill's:

- **When to prefer one:** you lack the capacity to maintain native guards across OS
  updates; you want a vendor's continuously-updated detection corpus and CVE response;
  compliance accepts a named dependency.
- **Selection criteria (vendor-neutral):** covers root/JB + emulator + debugger +
  hooking + integrity + attestation; supports your platforms and UI framework; signs
  threat verdicts so the **server** verifies them; receives frequent updates; license
  fits your distribution; doesn't exfiltrate user data; the vendor states which cryptographic algorithms it uses and its post-quantum plan (Appendix B.3 rule 6).
- **Wire it the same way:** route its callbacks into the one threat bus (§3) and the
  one policy — it replaces the *detection* of C7–C10, not the architecture, and **not**
  the server-side attestation gating, which stays mandatory.
- **Trade-off (state it honestly):** faster + patched upstream, *but* adds a dependency,
  a trust relationship, SDK weight, and a licence. Platform primitives (C3–C6, C11–C16)
  still belong to you regardless. If you adopt a library, you still own integration,
  the policy, and the server verification.

> This skill's default remains original code on OS primitives (no named dependency).
> The shortcut exists so you're not *forced* to hand-roll the detection layer.

---

## 1. Threat model

| Attacker goal | Technique | Controls that stop / slow it |
|---|---|---|
| Read business logic | Static decompile / disassemble | C1 obfuscation, C2 native-code move, C3 no static secrets |
| Extract keys/secrets | Grep strings, dump constants | C3 hardware key store, C4 encrypted storage |
| Modify & repackage | Patch bytecode, re-sign | C5 integrity self-check, C6 attestation |
| Run on rooted/jailbroken/VM | Privilege frameworks, emulators | C7 root/JB detection, C8 VM detection, C6 attestation |
| Live RE / key dump | Debugger, instrumentation, memory dump | C9 anti-debug, C10 anti-hook, integrity-gated secrets |
| Intercept traffic | MITM proxy, rogue CA | C11 transport pinning |
| Decrypt recorded traffic later | Record TLS sessions now, break the key exchange later | C11 post-quantum / hybrid key exchange (Appendix B) |
| Weak app config | Backups, exported components, cleartext | C12 config hardening |
| Shoulder-surf / capture UI | Screenshot, screen record, overlay | C13 capture/overlay protection |
| Steal data at rest | Pull files, OS backup | C4 encrypted storage, C12 backup exclusion |
| Bypass auth | Replay, downgrade | C15 biometric-gated ops, C6 attestation |

---

## 2. Control catalog (platform-agnostic)

Each control: **What · Why · How (generic) · Anti-pattern.** Platform code lives
in the platform guides under the same Cn id.

### C1 — Code shrinking & obfuscation
- **What:** Strip symbols, rename identifiers, remove dead code, obfuscate strings/control-flow.
- **How:** Use the platform's built-in shrinker/optimizer at maximum setting; strip debug symbols from release; obfuscate string constants that hint at logic.
- **Anti-pattern:** Writing your own obfuscator. Use the toolchain's.

### C2 — Move sensitive logic to a compiled/native layer
- **What:** Keep cryptographic, licensing, and integrity logic in compiled native code, not in easily-decompiled managed bytecode.
- **How:** Native module (Rust `cdylib`/`staticlib`) invoked through the platform FFI; keep the managed surface thin.
- **Anti-pattern:** Security-by-obscurity *only*. Native raises cost; it is a layer, not a guarantee.

### C3 — Key protection (hardware-backed, no static keys)
- **What:** Keys never appear as constants; they live in a hardware-isolated, non-exportable key store and are used by handle.
- **How:** Generate keys in the OS hardware key store (secure element / TEE / TPM / Secure Enclave); use auth-binding where supported; attest key provenance to the server. Choose the algorithm by crypto profile (Appendix B.3 rule 4) and store an algorithm identifier with every public key and signature.
- **Anti-pattern:** Hardcoded keys, keys in assets, or hand-rolled white-box crypto. The hardware key store is the answer.

### C4 — Encrypted local storage
- **What:** Sensitive data at rest is encrypted with a hardware-backed key; secrets are not world-readable.
- **How:** OS data-protection APIs + an AEAD with a 256-bit key (AES-256-GCM; ChaCha20-Poly1305 is acceptable in the default profile only) keyed from the hardware store.
- **Anti-pattern:** Plaintext prefs/files; reversible "encoding."

### C5 — Anti-tamper / anti-repackaging (self integrity)
- **What:** App verifies its own code signature / package integrity at runtime; refuses to run if altered or re-signed.
- **How:** Read and compare the running binary's signing identity against a pinned value; verify resource/checksum integrity. Signatures and digests you own (signed manifests, update packages) follow Appendix B.2.
- **Anti-pattern:** Trusting the client check alone — pair with C6.

### C6 — Remote attestation (server-anchored trust)
- **What:** A hardware-backed, server-verifiable statement of device + app integrity.
- **How:** Use the platform attestation service; the **server** validates the signed verdict and only then honors sensitive operations.
- **Anti-pattern:** Verifying attestation on the client, or treating a client boolean as trust.

### C7 — Root / jailbreak detection
- **What:** Detect elevated/altered OS state.
- **How:** Check for privilege-escalation artifacts, ability to escape the sandbox, unexpected writable system paths, telltale management hooks. Treat as **signals**, fused, not a single boolean.
- **Anti-pattern:** One check, hardcoded path list, loud failure that teaches the bypass.

### C8 — Emulator / VM / mock detection
- **What:** Detect virtualized/instrumented environments and faked sensors/location.
- **How:** Inspect hypervisor indicators, device/build artifacts, sensor plausibility, mock-location flags.
- **Anti-pattern:** Blocking all VMs blindly (breaks legitimate enterprise/QA) — score and policy-gate instead.

### C9 — Anti-debugging
- **What:** Detect/deny a debugger attaching to the process.
- **How:** Platform anti-attach calls + checking the OS-reported tracer state + timing checks. Native (C2) so the check itself is harder to patch.
- **Anti-pattern:** A single managed-layer flag an attacker flips in one line.

### C10 — Anti-instrumentation / anti-hooking
- **What:** Detect code-injection / function-hooking / dynamic-instrumentation frameworks.
- **How:** Enumerate loaded modules for unexpected images, verify critical function prologues are unmodified and resolve into expected modules, check for default instrumentation listener ports, detect injected threads.
- **Anti-pattern:** Maintaining a brittle blocklist of tool names — prefer structural checks (is my code what I shipped?).

### C11 — Transport security (pinning)
- **What:** Only the intended server's key chain is trusted; no cleartext.
- **How:** Pin the server's public-key (SPKI) hash; disable cleartext; declare a strict transport policy. **Always ship a backup pin + expiry + a remote-config escape hatch.** Require TLS 1.3 and a post-quantum or hybrid key exchange (Appendix B.3 rule 2: a classical-only endpoint is recorded with a dated plan) — pinning authenticates the server; it does not protect traffic recorded today.
- **Anti-pattern:** Pinning a leaf cert with no backup (self-inflicted outage when it rotates); trusting user-added CAs in release.

### C12 — App configuration hardening
- **What:** Remove the free footguns in the app manifest/metadata.
- **How:** Disable debuggable; disable OS backup of sensitive data (or exclude it); forbid cleartext; mark components non-exported unless required; ship no secrets in metadata; enable platform exploit mitigations (ASLR/DEP/CFG/hardened-runtime).
- **Anti-pattern:** Leaving debug flags, broad exports, or world-readable backups in release.

### C13 — Screen capture / overlay protection
- **What:** Block screenshots/screen-recording of sensitive screens; resist tap-jacking overlays.
- **How:** Per-screen "secure surface" flag that excludes the window from capture; ignore touches when the window is obscured; detect active screen recording and blur.
- **Anti-pattern:** Applying it app-wide (hurts UX/accessibility) — scope to sensitive screens.

### C14 — Runtime self-protection bus + telemetry
- **What:** All guards emit to one event bus; the app reacts coherently; threats are reported.
- **How:** A single observable stream of `ThreatEvent { type, severity, detail }`; UI/session layers subscribe; events are reported to the backend (privacy-respecting).
- **Anti-pattern:** Each guard independently calling `exit()` — uncoordinated, untestable, no telemetry.

### C15 — Biometric-gated sensitive operations
- **What:** High-value operations require a fresh user-presence/biometric, cryptographically bound.
- **How:** A hardware key whose use *requires* successful biometric/credential auth; the operation is only possible after the OS releases the key.
- **Anti-pattern:** A biometric prompt whose boolean result you check in code (bypassable) — bind it to a key instead.

### C16 — Secure logging & anti-leak
- **What:** No secrets/PII in logs, crash reports, clipboards, or screenshots-in-recents.
- **How:** Strip sensitive fields from logs/telemetry in release; obscure the app in the task switcher; clear sensitive clipboards.
- **Anti-pattern:** Logging tokens/PAN/keys "temporarily."

---

## 3. Threat event bus + response policy (implement once)

A single bus and a single policy. Guards never decide on their own.

```
enum Severity { LOW, MEDIUM, HIGH, CRITICAL }
type ThreatEvent { type, severity, detail, timestampFromCaller }

interface ThreatPolicy:
  onThreat(e):
    report(e)                                  // always: privacy-safe telemetry → backend
    switch e.severity:
      LOW      -> MONITOR                       // record only
      MEDIUM   -> DEGRADE                       // disable risky features, raise friction
      HIGH     -> LOCK                          // force re-auth / re-attestation
      CRITICAL -> WIPE_AND_EXIT                 // clear session + sensitive cache, terminate
```

- The **backend** receives reports and is the final arbiter for sensitive
  operations (it can refuse even if the client looks clean).
- Responses are **silent** to the attacker (no "you are rooted" dialog).
- Policy is configurable per build tier; CRITICAL wipe must never lose
  *unsynced user data* — only secrets/session.

---

## 4. Sensitivity tiers (pick the control set)

| Tier | Example | Minimum controls |
|---|---|---|
| **T1 — low** | Content/marketing | C1, C11, C12, C16 |
| **T2 — standard** | Accounts, personal data | T1 + C3, C4, C5, C7, C13, C14, C15 |
| **T3 — high** | Payments, health, identity | T2 + C2, C6, C8, C9, C10, full §3 policy, server attestation gating |

**C11 at T1.** C11 is in the T1 set because a content or marketing app still calls a server.
A T1 app that makes no network calls at all has nothing to pin. That is the only case the
harness flag `--tier 1` (`-Tier 1` in PowerShell) is for: with it a missing pin is reported
as WARN instead of FAIL. For a T1 app that does call a server, treat that WARN as a failure.

Do not exceed the tier the data warrants. Add C2/native and C9/C10 only at T3 or
when a real threat model calls for it.

Web control sets per tier (W1–W16) are in `web.md` → Sensitivity tiers.

The **crypto profile** (Appendix B.1) is a separate choice from the tier: a T1 app sold
into a government system may need the cnsa profile, and a T3 consumer payments app
normally stays on the default profile. Record both in the report (§7).

---

## 5. Verification matrix (wire into CI)

Web targets: the W1–W16 matrix is in `web.md` → Verification matrix. Native controls:

| Control | Test that must pass |
|---|---|
| C1 | Decompile/disassemble release → identifiers obfuscated, no plaintext logic strings |
| C3 | `strings`/static scan → no key material; key is non-exportable (attestation present) |
| C4 | Inspect on-device storage → ciphertext only; OS backup yields no secrets |
| C5 | Re-sign with a different identity → app refuses to run |
| C6 | Forge/replay an attestation token → **server** rejects |
| C7/C8 | Run on rooted/jailbroken/emulated device → correct ThreatEvent emitted |
| C9 | Attach a debugger → compromised verdict |
| C10 | Inject a hooking framework / unexpected module → detected |
| C11 | MITM with a device-trusted rogue CA → connection fails; legit traffic works |
| C11 (key exchange) | Handshake with the production endpoint → TLS 1.3 and a post-quantum or RFC 10024 hybrid group is negotiated; a classical-only result is recorded in the crypto inventory |
| C12 | Manifest/metadata audit → debug off, backups excluded, no broad exports, mitigations on |
| C13 | Screenshot/record a protected screen → blank/blocked |
| C15 | Invoke gated op without biometric → key unusable, op blocked |
| C16 | Scan logs/crash dumps/recents → no secrets/PII |
| Appendix B | Crypto inventory filled in (`assess.md`); the harness reports no FAIL in its crypto inventory and every WARN there has an inventory row with a dated plan; under the cnsa profile run it with `--crypto-profile cnsa` (`-CryptoProfile cnsa` on Windows) |

---

## 6. Limitations & anti-patterns (read before shipping)

- **Trust the server, not the client.** Every on-device verdict is bypassable in
  isolation; value is the *layering* plus *server-side attestation gating*.
- **Don't hand-roll the hard crypto.** Hardware key stores exist so you never hold
  a raw long-term key. No DIY white-box crypto, no custom packers, no custom
  obfuscators — use the toolchain and the OS.
- **Fail quiet, degrade gracefully, decide server-side.** Loud client failures
  are free tutorials for attackers.
- **Pins rotate.** Always primary + backup pin + expiry + remote escape hatch, or
  you will brick your own users on cert rotation.
- **Keep it maintainable.** Prefer a few high-value OS-native controls you
  understand over a pile of brittle bespoke hacks that break on the next OS rev.
- **Respect privacy & store policy.** Telemetry must be privacy-safe; detection
  must not exfiltrate user data; capture-blocking and device checks must not
  break accessibility or legitimate enterprise/QA environments.
- **Post-quantum is a migration, not a switch.** Hardware key stores and vendor trust
  chains move on the vendor's schedule. Keep the hardware key, keep the algorithm
  replaceable, and record what you could not change (Appendix B).

---

## 7. Report (write to `app-hardening-report.md`)

Close every run by writing this file to the project root. It's the record of what the
skill did and what the owner still owes — fill every section; write `—` where N/A.

```markdown
# App Hardening Report — <app name>

- Date: <YYYY-MM-DD>   Platform(s): <…>   Framework/build: <…>   Tier: <1–3, §4>
- Backend verifies attestation: <yes/no>   Verify harness: <pass/warn/fail counts>
- Crypto profile: <default/cnsa> — decided by: <who>, reason: <why (Appendix B.1)>

## Coverage (before → after)
| Cn | Control | Before | After | MASVS |
|----|---------|--------|-------|-------|
| C3 | HW-backed keys | missing | present | CRYPTO-2 |
| …  | …       | …      | …     | …     |
MASVS score before → after: <e.g. RESILIENCE 0.4 → 0.9, STORAGE 0.5 → 1.0>

## Actions taken
- <Cn>: <what was implemented> — files: <path:line, …>
- Threat bus + policy wired: <where>   Server-side attestation gating: <where / N/A>

## Verification
- Harness: <PASS/WARN/FAIL/SKIP per control; paste exit status>
- Red-team pass (if run): <what was attacked, what survived>

## Residual risk
- <controls deferred, why; on-device verdicts still bypassable in isolation; etc.>

## Crypto inventory (Appendix B)
| Priority | Use | Algorithm | Where (file:line) | Controlled by | CNSA status | Plan |
|----------|-----|-----------|-------------------|---------------|-------------|------|
| 2 | C3 signing key | ECDSA P-256 (hardware) | <path:line> | app | not approved | <e.g. ML-DSA key by YYYY-MM-DD, once the minimum OS allows> |
| 2 | C6 attestation chain | <vendor's algorithm> | — | vendor | vendor-owned | <vendor asked on YYYY-MM-DD> |
| …  | …   | …         | …                 | …             | …           | …    |

## Rotation & expiry duties (owner action)
- TLS pins: <primary/backup, expiry date, escape-hatch location>
- Keys / attestation roots: <what rotates, when>
- Post-quantum migration: <in priority order (Appendix B.3 rule 7): which keys, pins and signatures move, to what, by which date, and the trigger (OS version, server support)>
```

Keep it factual — no security theater. "Present" claims must cite file:line (same bar as
`assess.md`). If a control was skipped because the tier didn't warrant it, say so here.

**Web runs:** use `Wn` ids in the Coverage table and head its last column `ASVS` (the
ASVS 5.0 chapter from `web.md`); report the score per ASVS chapter; and under "Rotation
& expiry duties" list the HSTS max-age / preload status, the owner of the CSP report
endpoint, and the rotation of session and CSRF secrets in place of TLS pins.

---

## Appendix A — MASVS v2 / MASTG mapping (compliance traceability)

Each control maps to OWASP **MASVS v2.0** verification controls and the **MASTG**
(Mobile Application Security Testing Guide) area that tests it. Use this to slot the
skill into a MASVS audit and to map `assess.md` findings to a standards score. (MASVS
is mobile-defined; on desktop/Linux the same control intent applies — treat the IDs as
the nearest standard reference.)

| Cn  | Control | MASVS v2.0 control(s) | MASTG test area |
|-----|---------|-----------------------|-----------------|
| C1  | Obfuscation / shrink | MASVS-RESILIENCE-2 | Anti-static-analysis / obfuscation |
| C2  | Native logic move | MASVS-RESILIENCE-2, RESILIENCE-3 | Impede comprehension / integrity |
| C3  | Hardware-backed keys | MASVS-CRYPTO-1, CRYPTO-2, STORAGE-1 | Key management / secure storage |
| C4  | Encrypted storage | MASVS-STORAGE-1 | Local data storage |
| C5  | Self integrity / anti-tamper | MASVS-RESILIENCE-3 | Integrity / device binding |
| C6  | Attestation (server-verified) | MASVS-RESILIENCE-3, RESILIENCE-4 | Integrity verification / attestation |
| C7  | Root / jailbreak detection | MASVS-RESILIENCE-4 | Reverse-eng / compromised-env detection |
| C8  | Emulator / VM detection | MASVS-RESILIENCE-4 | Emulator detection |
| C9  | Anti-debugging | MASVS-RESILIENCE-1 | Anti-dynamic-analysis / debugger |
| C10 | Anti-instrumentation / anti-hook | MASVS-RESILIENCE-1, RESILIENCE-4 | Hooking / instrumentation detection |
| C11 | Transport pinning | MASVS-NETWORK-1, NETWORK-2 | TLS / endpoint identity (pinning) |
| C12 | Config & build hardening | MASVS-CODE-3, PLATFORM-1, STORAGE-2 | Binary protections / exported surface |
| C13 | Screen-capture / overlay | MASVS-PLATFORM-3 | Sensitive data in UI / overlays |
| C14 | Threat bus + response policy | MASVS-RESILIENCE-1 | Respond to dynamic analysis/tampering |
| C15 | Biometric-gated operations | MASVS-AUTH-2 | Local authentication |
| C16 | Anti-leak (logs/clipboard/recents) | MASVS-STORAGE-2, PLATFORM-3 | Data leakage / backgrounding |

**Scoring tie-in:** in `assess.md`, sum present(1.0)/partial(0.5)/missing(0) per MASVS
category for a MASVS-RESILIENCE / -STORAGE / -CRYPTO / -NETWORK / -AUTH / -PLATFORM
coverage score. MASTG test IDs are referenced by area (not pinned numbers) because the
MASTG test catalogue is periodically renumbered — confirm current IDs at mas.owasp.org.

Web controls (W1–W16) map to OWASP **ASVS 5.0** chapters instead — see `web.md` → ASVS 5.0
mapping.

---

## Appendix B — Cryptographic profiles & post-quantum readiness

**Sources.** (1) NSA Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push Toward
Post-Quantum* (December 2026, v1.0), and the CNSA 2.0 / CNSA 1.0 tables from CNSS Policy 15
in its appendix. (2) The *USG Follow-Up Joint Statement on Post-Quantum Cryptography* of
30 December 2026 (ODNI, ONCD, NSA, CISA, NIST), which names the algorithms to move first.
(3) NIST's *Cryptographic Algorithm Transitions* page
(`csrc.nist.gov/projects/crypto-transitions`), which sets the dates in B.4.

The advisory binds owners, operators and vendors of **National Security Systems (NSS)**.
The joint statement is addressed to the private sector: it asks industry to move to NIST's
post-quantum standards and, as an interim step, to algorithms that NIST still approves. Two
reasons apply to every app: encrypted traffic recorded today can be decrypted once the
capability exists, and hardware roots of trust are hard or impossible to change after they
ship.

### B.1 Pick a profile (and record it in the report, §7)

| Profile | Use when | Rule |
|---|---|---|
| **default** | Every app, unless the next row applies | Hardware-backed keys first (C3), even where the hardware only offers P-256. Curves below 384 bits (P-256, X25519, Ed25519, secp256k1) are deprecated (B.4): still allowed from 224 bits up, but every use needs an inventory row with a dated plan, and the harness WARNs on it. Apply B.3. |
| **cnsa** | The app is, or is sold into, an NSS, defence or government system; a contract or policy cites CNSA 2.0; or the owner states the data needs long-term protection | Use the CNSA 2.0 column of B.2. Where a platform cannot do that, use the CNSA 1.0 column and record the gap as residual risk. Apply B.3. |

Do not choose the cnsa profile silently and do not skip it silently: ask the owner, then
write the answer and the reason in the report.

### B.2 Algorithms per profile

| Function | default profile | cnsa profile — target (CNSA 2.0) | cnsa profile — interim (CNSA 1.0), only where the target is unavailable |
|---|---|---|---|
| Symmetric encryption | AES-256-GCM (ChaCha20-Poly1305 acceptable) | AES-256 | AES-256 |
| Key establishment | An RFC 10024 hybrid group (expected). ECDH P-256 or X25519 alone only where the stack or the server cannot do hybrid yet: deprecated, dated plan | ML-KEM-1024 (FIPS 203) | ECDH P-384; DH or RSA of at least 3072 bits |
| Digital signatures | A post-quantum key in hardware where the OS offers one (B.3 rule 4); otherwise ECDSA P-256 in hardware: deprecated, dated plan | ML-DSA-87 (FIPS 204) | ECDSA P-384; RSA of at least 3072 bits |
| Hash | SHA-256 or stronger | SHA-384 or SHA-512 | SHA-384 |
| Software / firmware signing you control | platform signing | ML-DSA-87, or LMS / XMSS (NIST SP 800-208; LMS SHA-256/192 recommended) | ECDSA P-384; RSA of at least 3072 bits |
| TLS | TLS 1.3 (TLS 1.2 is the floor) | TLS 1.3 with ML-KEM-1024 key establishment | TLS 1.3 with an RFC 10024 hybrid group or ECDH P-384; TLS 1.2 with CNSA 1.0 algorithms only where TLS 1.3 is impossible |

Hybrid TLS key agreement follows IETF RFC 10024, which defines `X25519MLKEM768`,
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. Under the cnsa profile prefer
`SecP384r1MLKEM1024`: both halves are CNSA-sized.

**Not approved in CNSA 2.0 or CNSA 1.0** (the advisory's inventory list): DSA; elliptic
curves other than P-384 or P-521 for ECDH or ECDSA, which rules out **P-256**,
**X25519**, **P-224**, **secp256k1** and the **Brainpool** curves; EdDSA, which rules out
**Ed25519**; deprecated Diffie-Hellman groups; pairing-based cryptography; RSA or DH below
3072 bits.

**Mitigate now, in every profile.** The joint statement of 30 December 2026 calls three of
these "the most vulnerable": **DSA**; **deprecated Diffie-Hellman groups** — IKE groups 22,
23 and 24 (RFC 5114) and the MODP groups below 2048 bits (IKE groups 1, 2 and 5); and
**pairing-based cryptography** (for example the BN254 and BLS12-381 curves, Groth16
proofs, KZG commitments). Replace them with an approved algorithm now. Where that cannot
be done at once, take the use off every path an attacker can reach, or wrap it in a layer
that uses approved cryptography, and record it as residual risk with a date.

**Elliptic curves below 224 bits** (P-192, the 160-bit and 163-bit curves, and smaller) are on
the same list for a different reason: NIST already disallows P-192, K-163 and B-163 for new
signatures and key establishment, because they give less than 112 bits of security. The
harness FAILs on everything on this list in both profiles.

### B.3 Rules for every profile

1. **Inventory first.** List every use of public-key cryptography (key establishment,
   signatures, certificates and pins, code signing, attestation) with its algorithm and
   whether the app or a vendor controls it. Use `assess.md` → "Crypto inventory".
2. **TLS 1.3 with post-quantum or hybrid key exchange** (C11), in every profile. This is
   the one item that protects data being recorded today; pinning does not. Turn it on at
   every server the owner controls. Where the client stack or a third-party server cannot
   do it yet, record that endpoint in the inventory as classical-only, with a dated plan.
3. **Crypto agility.** Never hard-code one algorithm into a stored or transmitted format.
   Carry an algorithm identifier with every public key, signature, wrapped key and
   ciphertext. The server accepts more than one algorithm, so clients migrate without a
   flag day. Key rotation is a routine, tested path.
4. **Hardware before algorithm.** Order of preference for a long-term private key (C3,
   C15): (a) a post-quantum key in the hardware key store; (b) the strongest classical key
   the hardware offers (P-384 where supported); (c) the hardware's P-256 key, recorded as
   residual risk with a dated plan in every profile. Do **not** move a long-term private key into
   software to get a stronger algorithm unless the owner decides so in writing.
5. **Platform or vetted implementations only.** Post-quantum algorithms come from the OS
   cryptography API or the TLS stack. Never hand-write ML-KEM, ML-DSA, LMS or XMSS (§6).
6. **Vendor-owned trust anchors are residual risk.** Store code signing, platform
   attestation chains (C5, C6) and hardware roots of trust use the vendor's algorithms.
   List each one in the report with its current algorithm and ask the vendor for its
   post-quantum plan.
7. **Order the work.** Give every inventory row a priority and work in that order.
   **1:** an algorithm on the mitigate-now list (B.2), whatever it protects.
   **2:** a curve below 384 bits (B.4) in a use where at least one of these holds: it
   establishes keys for data that must stay confidential for years; it is a long-lived
   trust anchor or authentication key (code signing, a pinned key, an attestation or root
   key); it faces the internet; or replacing it takes a hardware change or an app-store
   release cycle. **3:** every other row that is not approved. Within one priority the
   higher tier (§4) goes first. A vendor-owned row takes the priority its algorithm would
   get, or 2 while the vendor has not named the algorithm.

### B.4 Dates (NIST, as published on 30 December 2026)

| When | What changes |
|---|---|
| Now | Elliptic curves below 384 bits (P-224, P-256, Ed25519, K-233, B-233, K-283, B-283) are **deprecated**: NIST recommends migrating off them now. P-192, K-163 and B-163 are already **disallowed**, except to verify or recompute for already-protected data. Finite-field Diffie-Hellman with FIPS 186-type parameters is **disallowed**. |
| After 31 December 2027 | Those curves are **disallowed** for new signatures and new key establishment. Verifying signatures and recomputing keys for information that is already protected stays allowed ("legacy use"). |
| After 31 December 2028 | RSA, finite-field Diffie-Hellman with safe-prime groups, and curves of 384 bits or more (P-384, P-521) become **deprecated**. |
| After 31 December 2032 | Quantum-vulnerable public-key algorithms are planned to be **disallowed** in general. |

NIST revises that page as research moves: read it again before you quote a date in a report.
What the dates mean for this appendix:

- **The cnsa interim column of B.2 has an end date.** P-384 and RSA of 3072 bits or more
  are deprecated after 31 December 2028. They are a stop on the way to CNSA 2.0, not a target.
- **Interim for the default profile** means an algorithm NIST still lists as acceptable, not
  CNSA 1.0.
- **Hybrids stay usable.** After a curve is disallowed, NIST still allows it as one input
  to a hybrid key establishment (for example with ML-KEM), or as one part of a dual
  signature, as long as the other part is approved.
- **X25519, secp256k1 and the Brainpool curves are not in NIST's tables.** Treat them, at
  every size, like the curves below 384 bits: the joint statement covers every prime-field
  curve other than P-384 and P-521.

Platform guides give, under C3 and C11, what each OS offers today. Out of scope for this
skill: running certificate authorities, network isolation, and live traffic detection
(advisory actions 3 and 6) — those belong to the server and network owners.
