# App Hardening Playbook (canonical, cross-platform)

The single source of truth for this skill. Platform entry guides
(`android.md`, `ios.md`, `macos.md`, `windows.md`, `linux.md`) map every control here to
concrete OS-native code. Agent entry files (`SKILL.md`, `AGENTS.md`,
`GEMINI.md`, the Cursor and OpenCode definitions) all route here.

> **Scope & principle.** This implements a layered Runtime Application
> Self-Protection (RASP) + hardening posture using **only first-party OS/SDK
> primitives and original code**. No third-party or commercial protection
> product is required, named, or assumed. Every technique below is a
> well-established, publicly-documented platform capability.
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
2. **Tier** the app by sensitivity (§4) → pick the control set.
3. **Implement** each *missing/partial* control using the matching platform guide.
   Wire every guard into the one **threat event bus** (§3), not scattered `if` checks.
4. **Centralize response** through the **threat policy** (§3) — one place decides
   monitor / degrade / lock / wipe.
5. **Anchor server-side**: any control that gates money/data emits an attestation
   the backend verifies before honoring sensitive requests.
6. **Verify** every layer — run the harness (`verify/verify.sh` on macOS/Linux,
   `verify/verify.ps1` on Windows) against the build; wire it into CI so a regression
   fails the build. It implements the §5 matrix.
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
  fits your distribution; doesn't exfiltrate user data.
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
- **How:** Generate keys in the OS hardware key store (secure element / TEE / TPM / Secure Enclave); use auth-binding where supported; attest key provenance to the server.
- **Anti-pattern:** Hardcoded keys, keys in assets, or hand-rolled white-box crypto. The hardware key store is the answer.

### C4 — Encrypted local storage
- **What:** Sensitive data at rest is encrypted with a hardware-backed key; secrets are not world-readable.
- **How:** OS data-protection APIs + an AEAD (AES-GCM/ChaCha20-Poly1305) keyed from the hardware store.
- **Anti-pattern:** Plaintext prefs/files; reversible "encoding."

### C5 — Anti-tamper / anti-repackaging (self integrity)
- **What:** App verifies its own code signature / package integrity at runtime; refuses to run if altered or re-signed.
- **How:** Read and compare the running binary's signing identity against a pinned value; verify resource/checksum integrity.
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
- **How:** Pin the server's public-key (SPKI) hash; disable cleartext; declare a strict transport policy. **Always ship a backup pin + expiry + a remote-config escape hatch.**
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

Do not exceed the tier the data warrants. Add C2/native and C9/C10 only at T3 or
when a real threat model calls for it.

---

## 5. Verification matrix (wire into CI)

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
| C12 | Manifest/metadata audit → debug off, backups excluded, no broad exports, mitigations on |
| C13 | Screenshot/record a protected screen → blank/blocked |
| C15 | Invoke gated op without biometric → key unusable, op blocked |
| C16 | Scan logs/crash dumps/recents → no secrets/PII |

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

---

## 7. Report (write to `app-hardening-report.md`)

Close every run by writing this file to the project root. It's the record of what the
skill did and what the owner still owes — fill every section; write `—` where N/A.

```markdown
# App Hardening Report — <app name>

- Date: <YYYY-MM-DD>   Platform(s): <…>   Framework/build: <…>   Tier: <1–3, §4>
- Backend verifies attestation: <yes/no>   Verify harness: <pass/warn/fail counts>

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

## Rotation & expiry duties (owner action)
- TLS pins: <primary/backup, expiry date, escape-hatch location>
- Keys / attestation roots: <what rotates, when>
```

Keep it factual — no security theater. "Present" claims must cite file:line (same bar as
`assess.md`). If a control was skipped because the tier didn't warrant it, say so here.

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
