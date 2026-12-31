# iOS implementation guide

Maps each playbook control (Cn) to OS-native code. Swift + a small Rust static-lib layer
for the process-level checks (the `libc` crate is a thin OS binding, not a protection
product). Uses only the iOS SDK and first-party services. (Mach-O is
inherently harder to decompile than managed bytecode, so iOS leans on integrity +
attestation more than obfuscation.)

---

## C1 — Symbol stripping & obfuscation
- Release build: `Strip Linked Product = Yes`, `Strip Style = All Symbols`,
  `Deployment Postprocessing = Yes`, `SWIFT_OPTIMIZATION_LEVEL = -O`,
  `SWIFT_COMPILATION_MODE = wholemodule`, `DEBUG_INFORMATION_FORMAT = dwarf-with-dsym`
  (keep dSYM out of the shipped app).
- Obfuscate sensitive string literals (compute at runtime from bytes rather than
  embedding plaintext). Don't ship method names that narrate logic.

## C2 — Native logic
- Put crypto/integrity/anti-debug in a Rust `staticlib` — build per-arch
  (`aarch64-apple-ios`, `aarch64-apple-ios-sim`, `x86_64-apple-ios`), bundle the slices
  into an **XCFramework** (`xcodebuild -create-xcframework`), and link it into the app.
- Export `#[no_mangle] extern "C"` fns; generate the bridging header with `cbindgen`
  (or use `swift-bridge`). Keep the Swift surface thin.
- For OS/kernel constants the guards need (e.g. `PROC_FLAG_TRACED`), generate them from
  the SDK headers with `bindgen` in `build.rs` instead of hand-typing magic numbers — a
  wrong literal silently disables the check (it compiles and runs, just never fires).

## C3 — Hardware-backed keys (Secure Enclave)
```swift
func secureEnclaveKey(tag: String, biometricGated: Bool) throws -> SecKey {
    var err: Unmanaged<CFError>?
    let flags: SecAccessControlCreateFlags = biometricGated
        ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage]
    guard let ac = SecAccessControlCreateWithFlags(nil,
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &err)
    else { throw err!.takeRetainedValue() }   // don't force-unwrap a Security API result
    let attrs: [String: Any] = [
        kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
        kSecAttrKeySizeInBits as String: 256,
        kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,   // hardware-isolated
        kSecPrivateKeyAttrs as String: [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag.data(using: .utf8)!,
            kSecAttrAccessControl as String: ac ]]
    guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err)
    else { throw err!.takeRetainedValue() }
    return key                                  // private key never leaves the SE
}
```

**Crypto profile (playbook Appendix B).** The key above is P-256 — the only elliptic
curve the classic Secure Enclave key type offers.
- *default profile:* keep it, and record it in the crypto inventory with a dated plan:
  P-256 is deprecated (Appendix B.4). On iOS 26 and later the post-quantum Secure Enclave
  key types below are the better choice in this profile too (Appendix B.3 rule 4).
- *cnsa profile:* on iOS 26 and later create the key with CryptoKit's Secure Enclave
  post-quantum types instead: `SecureEnclave.MLDSA87.PrivateKey` for signatures and
  `SecureEnclave.MLKEM1024.PrivateKey` for key establishment. Confirm the initializer and
  its access-control parameter in the CryptoKit reference, and keep the same biometric
  gating. Below iOS 26 there is no CNSA-approved hardware key: keep the P-256 Secure
  Enclave key and record it as residual risk (Appendix B.3 rule 4).
- Send the algorithm name with every public key and signature so the server can accept
  more than one (Appendix B.3 rule 3).

## C4 — Encrypted storage
- Keychain with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or
  `...AfterFirstUnlockThisDeviceOnly`); never `kSecAttrAccessibleAlways`.
- Files: `FileProtectionType.complete`. For bulk data, AES-GCM via CryptoKit with a
  256-bit key (`SymmetricKey(size: .bits256)`) wrapped by the Secure Enclave key (C3).

## C5 — Integrity / anti-tamper
- Verify the embedded provisioning profile / code-signing state matches a release
  build; detect a missing/again-signed binary.
- Check that the main bundle wasn't modified (compare a signed manifest of resource
  hashes you ship). Pair with C6.

## C6 — Attestation (App Attest, server-verified)
```swift
import DeviceCheck
// 1. server issues a one-time challenge
let service = DCAppAttestService.shared
guard service.isSupported else { /* fall back to policy */ return }
let keyId = try await service.generateKey()
let attestation = try await service.attestKey(keyId, clientDataHash: sha256(challenge))
// send (keyId, attestation) to the server; the SERVER verifies with Apple's root,
// then validates per-request assertions. No verdict logic on device.
```

The App Attest key and Apple's attestation chain use Apple's algorithms, and
`clientDataHash` is SHA-256 by the API's contract: a vendor-owned trust anchor to list in
the report (playbook Appendix B.3 rule 6).

## C7 — Jailbreak detection (fused signals, native)
```rust
#[no_mangle]
pub extern "C" fn jb_signals() -> i32 {
    let mut s = 0;
    // Structural categories over a brittle brand path-list:
    // an alternate package manager / shell present outside the sandbox image.
    for p in ["/var/lib/", "/usr/sbin/sshd", "/bin/sh", "/usr/bin/ssh"] {
        if std::path::Path::new(p).exists() { s |= 1; }
    }
    if std::path::Path::new("/private/probe_outside.txt").exists() { s |= 1; }  // artifact outside sandbox
    if std::fs::write("/private/test_sandbox.txt", b"").is_ok() {               // can we escape the sandbox?
        let _ = std::fs::remove_file("/private/test_sandbox.txt");
        s |= 2;
    }
    // fork() should fail inside the App Store sandbox. Guard the child: if the fork
    // unexpectedly succeeds we must _exit the child immediately (never let it run app
    // code) and reap it in the parent — a bare `fork() >= 0` runs the whole detector
    // in a stray child and leaks it.
    let pid = unsafe { libc::fork() };
    if pid == 0 { unsafe { libc::_exit(0) }; }                                  // child: bail before anything runs
    if pid > 0 { s |= 4; unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0); } }  // forked → not sandboxed; reap
    s
}
```
Also check, in Swift, for suspicious URL-scheme handlers and unexpected dynamic
libraries (C10). Fuse — no single check is authoritative.

## C8 — Simulator / VM detection
```swift
#if targetEnvironment(simulator)
    threat(.emulator, .high)
#endif
// plus: ProcessInfo environment SIMULATOR_* keys, implausible sensor/hardware values
```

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

#[no_mangle]
pub extern "C" fn deny_attach() {                 // PT_DENY_ATTACH via dlsym (no direct ptrace import)
    type PtraceFn = unsafe extern "C" fn(i32, i32, i32, i32) -> i32;
    unsafe {
        let h = libc::dlopen(std::ptr::null(), libc::RTLD_GLOBAL | libc::RTLD_NOW);
        let sym = libc::dlsym(h, c"ptrace".as_ptr());
        if !sym.is_null() {
            let pt: PtraceFn = std::mem::transmute(sym);
            pt(libc::PT_DENY_ATTACH, 0, 0, 0);
        }
    }
}
```

## C10 — Anti-instrumentation / anti-hooking
- Enumerate loaded images (`_dyld_image_count` / `_dyld_get_image_name`) and flag
  modules outside the app bundle and system framework paths.
- Verify critical function implementations resolve into the expected image (detect
  symbol re-binding / inline hooks by checking the prologue / address range).
- Check for default instrumentation listener ports and injected threads.

## C11 — Transport pinning (ATS + SPKI pin)
`Info.plist`: keep App Transport Security strict (no `NSAllowsArbitraryLoads`).
```swift
func urlSession(_ s: URLSession, didReceive ch: URLAuthenticationChallenge,
    completionHandler done: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
    guard let trust = ch.protectionSpace.serverTrust,
          SecTrustEvaluateWithError(trust, nil),
          let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
          let leaf = chain.first else { return done(.cancelAuthenticationChallenge, nil) }
    // SPKI pin = SHA-256 of the DER SubjectPublicKeyInfo, NOT the SecKey handle:
    // export the key bytes, prepend the ASN.1 SPKI header for its type, then hash.
    guard let pubKey = SecCertificateCopyKey(leaf),
          let keyDER = SecKeyCopyExternalRepresentation(pubKey, nil) as Data?
    else { return done(.cancelAuthenticationChallenge, nil) }
    let spki = sha256(asn1SPKIHeader(for: pubKey) + keyDER)   // pin the SPKI, not the leaf cert
    let pins: Set<Data> = [primaryPin, backupPin]            // primary + backup
    done(pins.contains(spki) ? .useCredential : .cancelAuthenticationChallenge,
         pins.contains(spki) ? URLCredential(trust: trust) : nil)
}
```

**Key exchange (playbook Appendix B).** Pinning authenticates the server; it does not
protect traffic that is being recorded today. On iOS 26 and later `URLSession` and
Network framework negotiate quantum-secure (hybrid) TLS by default when the server
supports it — keep using them and do not embed another TLS stack. Confirm the negotiated
group with the handshake test in playbook §5. `asn1SPKIHeader(for:)` must cover every key
type the server may present: when the server certificate moves to a new algorithm, its
SPKI and therefore its pin change, so ship the new pin as the backup pin first. Under the
cnsa profile hash the SPKI with SHA-384.

## C12 — App config / entitlement hardening
- No `get-task-allow` in release entitlements (blocks debugger attach from the OS).
- Minimal URL schemes / exported activities; no secrets in `Info.plist`.
- Strict ATS; disable unneeded background modes.

## C13 — Screen capture protection
```swift
// Detect active recording/mirroring
NotificationCenter.default.addObserver(forName: UIScreen.capturedDidChangeNotification,
    object: nil, queue: .main) { _ in
    if UIScreen.main.isCaptured { blurSensitiveUI() }       // C13
}
// Screenshot-proof a sensitive view: host it inside a UITextField with
// isSecureTextEntry = true (its layer is excluded from screenshots/recording).
```

## C14 — Threat event bus + policy
```swift
import Combine
enum Severity { case low, medium, high, critical }
struct ThreatEvent { let type: String; let severity: Severity; let detail: String }
enum SecurityBus { static let events = PassthroughSubject<ThreatEvent, Never>() }
// In @main / AppDelegate didFinishLaunching: run all guards (C5–C10), emit to the
// bus, and bind ONE policy (playbook §3) that reports + monitor/degrade/lock/wipe.
```
Run guards at launch, before presenting sensitive UI. One bus, one policy — no
per-guard `exit()`.

## C15 — Biometric-gated operations
- Use the Secure Enclave key created with `.biometryCurrentSet` (C3). The key is
  only usable after `LAContext` evaluates successfully — bind the operation to the
  key, don't branch on a biometric boolean. The key's algorithm follows the crypto profile (C3, playbook Appendix B).

## C16 — Anti-leak
- Cover the window on `applicationWillResignActive` (blank the app-switcher snapshot).
- Strip secrets/PII from `os_log` in release; disable verbose logging.
- Clear sensitive `UIPasteboard` items; use `expirationDate` for any copy.
