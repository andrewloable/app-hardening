# macOS implementation guide

Maps each playbook control (Cn) to OS-native code. Swift/AppKit + a small Rust static-lib
layer (the `libc` crate is a thin OS binding, not a protection product).
Uses only the macOS SDK and first-party services. macOS adds distribution-time
controls (code signing, notarization, hardened runtime) that do a lot of the work.

---

## C1 — Symbol stripping & obfuscation
- Same Xcode release settings as iOS: strip all symbols, whole-module `-O`, keep
  dSYM out of the shipped bundle. Obfuscate sensitive string constants at runtime.

## C2 — Native logic
- Crypto/integrity/anti-debug in a compiled Rust `staticlib` linked into the app
  (build for `aarch64-apple-darwin` + `x86_64-apple-darwin`, lipo into a universal lib;
  export `#[no_mangle] extern "C"`, header via `cbindgen`).
- For OS/kernel constants the guards need (e.g. `PROC_FLAG_TRACED`), generate them from
  the SDK headers with `bindgen` in `build.rs` instead of hand-typing magic numbers — a
  wrong literal silently disables the check (it compiles and runs, just never fires).

## C3 — Hardware-backed keys (Secure Enclave on Apple Silicon / T2)
- Identical Secure Enclave API to iOS (`kSecAttrTokenIDSecureEnclave`, ECC P-256).
- Crypto profile (playbook Appendix B): as iOS C3. Default profile keeps the P-256 Secure
  Enclave key and records it in the crypto inventory with a dated plan (P-256 is
  deprecated, Appendix B.4). Under the cnsa profile use CryptoKit's `SecureEnclave.MLDSA87` /
  `SecureEnclave.MLKEM1024` key types where the CryptoKit reference lists them for your
  macOS deployment target; otherwise keep P-256 and record it as residual risk.
- On Intel Macs without a T2, fall back to a Keychain key with
  `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and document the weaker guarantee.

## C4 — Encrypted storage
- Keychain (this-device-only accessibility) + AES-GCM (256-bit key) via CryptoKit keyed from the
  Secure Enclave key. Rely on FileVault for full-disk, but never *only* on it.
- App Sandbox container for data isolation.

## C5 — Self code-signature verification (anti-tamper)
```swift
import Security
func selfSignatureValid(expectedTeamID: String) -> Bool {
    var codeRef: SecCode?
    guard SecCodeCopySelf([], &codeRef) == errSecSuccess, let code = codeRef
    else { return false }
    var staticRef: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &staticRef) == errSecSuccess,
          let stat = staticRef else { return false }
    // Require a valid signature AND your Team ID (rejects re-signed copies)
    let req = "anchor apple generic and certificate leaf[subject.OU] = \"\(expectedTeamID)\""
    var reqRef: SecRequirement?
    guard SecRequirementCreateWithString(req as CFString, [], &reqRef) == errSecSuccess
    else { return false }
    return SecStaticCodeCheckValidity(stat, [.enforceRevocationChecks], reqRef) == errSecSuccess
}
```

## C6 — Attestation
- macOS lacks App Attest. For server-anchored trust, use a Secure-Enclave key whose
  public key + a signed challenge prove key possession; have the **server** bind the
  identity (combined with your code-signature/Team-ID check). On managed fleets, use
  device attestation from your MDM/identity provider rather than a client boolean.

## C7 — "Root"/privilege & environment integrity
- Detect unexpected `DYLD_INSERT_LIBRARIES` / `DYLD_*` env vars (injection vector).
- Verify SIP is enabled (`csr_get_active_config` indicators) and treat disabled SIP
  as elevated risk — as a *signal*, since power users disable it legitimately.

## C8 — VM detection
- Inspect hypervisor indicators (IORegistry model strings, CPUID hypervisor bit,
  implausible hardware). Policy-gate; many users run legitimate VMs/QA.

## C9 — Anti-debugging
```rust
#[no_mangle]
pub extern "C" fn being_debugged() -> i32 {
    // sys/proc_info.h: PROC_FLAG_TRACED = 2 (verified vs SDK header; 4 is PROC_FLAG_INEXIT —
    // the easy mix-up). The libc crate does NOT export this, so don't hand-type it in prod:
    // generate it from the SDK header with bindgen (see C2) so the value can never drift.
    const PROC_FLAG_TRACED: u32 = 2;
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let sz = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    let n = unsafe {
        libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDTBSDINFO, 0,
                           &mut info as *mut _ as *mut libc::c_void, sz)
    };
    (n == sz && info.pbi_flags & PROC_FLAG_TRACED != 0) as i32
}
// PT_DENY_ATTACH via dlsym, as on iOS, to refuse debugger attach in release.
```

## C10 — Anti-instrumentation / anti-hooking
- Enumerate loaded dyld images; flag any outside the app bundle and `/System/`.
- The **hardened runtime + Library Validation entitlement** already blocks loading
  third-party unsigned/differently-signed dylibs into your process — the primary
  defense. Add a runtime image scan as defense-in-depth.

## C11 — Transport pinning
- Same `URLSession` SPKI-pinning delegate as iOS (primary + backup pin + expiry).
- Key exchange (playbook Appendix B): on macOS 26 and later `URLSession` and Network
  framework negotiate quantum-secure (hybrid) TLS by default when the server supports it.
  Confirm with the handshake test in playbook §5; under the cnsa profile hash the SPKI
  with SHA-384.

## C12 — Distribution & runtime hardening (the macOS multiplier)
- **Code sign** with a Developer ID and **notarize** the app.
- Developer ID signing and notarization use Apple's algorithms: a vendor-owned trust
  anchor to list in the report (playbook Appendix B.3 rule 6).
- Enable the **Hardened Runtime**; do **not** grant `com.apple.security.get-task-allow`,
  `disable-library-validation`, or `disable-executable-page-protection` in release.
- Enable **Library Validation** (on by default with hardened runtime) → blocks dylib
  injection. Enable **App Sandbox** with the minimum entitlements.
- Result: Gatekeeper + notarization + library validation block the most common
  tamper/injection paths before your runtime checks even run.

## C13 — Screen capture exclusion
```swift
// Exclude a sensitive window from screenshots and screen recording
window.sharingType = .none
// Optionally observe NSWindow/ScreenCaptureKit to blur when capture is active.
```

## C14 — Threat event bus + policy
- Same Combine `PassthroughSubject<ThreatEvent>` pattern as iOS. Run all guards
  (C5–C10) in `applicationDidFinishLaunching` before showing sensitive windows;
  bind ONE policy (playbook §3). One bus, one policy — no per-guard `exit()`.

## C15 — Biometric-gated operations (Touch ID)
- Secure-Enclave key with `.biometryCurrentSet` (as iOS C3); evaluate with
  `LAContext` policy `.deviceOwnerAuthenticationWithBiometrics`. Bind the op to the
  key, not to the boolean result.

## C16 — Anti-leak
- Blank/secure sensitive windows on `applicationDidResignActive`.
- Strip secrets/PII from `os_log` in release; clear sensitive `NSPasteboard` items.
