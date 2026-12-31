# Linux implementation guide

Maps each playbook control (Cn) to OS-native primitives. Examples in Rust over POSIX
(the `libc` crate is a thin syscall binding), with systemd unit hardening for
deployment. Uses only the Linux kernel, libc,
and standard platform facilities (TPM 2.0, kernel keyring, seccomp, namespaces,
mandatory-access-control LSM, IMA/EVM, PAM) — no third-party security product.

> **Honest platform notes (read first).**
> - **Desktop screen-capture (C13) is largely unenforceable** on Linux — be realistic.
> - **VM detection (C8) is often counter-productive** — servers and containers *are*
>   virtualized. Treat it as a low-weight signal, not a block.
> - Linux has **no universal OS code-signing/Gatekeeper**; integrity comes from
>   package signatures + IMA/EVM + a self-check + TPM attestation, layered.
> - Linux's real strength is **sandboxing**: seccomp, namespaces, capabilities,
>   LSM, and systemd unit confinement. Lean on it.

---

## C1 — Stripping & obfuscation
- Rust release profile: `opt-level = 3`, `lto = true`, `codegen-units = 1`,
  `strip = "symbols"`, `panic = "abort"`; keep debug info in a separate split file you
  don't ship (`split-debuginfo = "packed"`). Obfuscate sensitive string constants at runtime.
- Interpreted (Python/Node/etc.): move the sensitive parts into the Rust `cdylib`;
  don't ship plaintext business logic where a native layer will do (C2).

## C2 — Native / privileged-helper split
- Keep crypto/integrity/secret logic in a compiled Rust binary / `cdylib`.
- Split privilege: a small, audited helper holds the capability/secret; the main
  process talks to it over a socket and runs unprivileged.

## C3 — Hardware-backed keys (TPM 2.0 / kernel keyring / PKCS#11)
- **TPM 2.0**: generate a non-exportable key sealed to the TPM (optionally bound to
  PCR state / a PIN); use it by handle via the TPM software stack or a PKCS#11
  bridge. The private key never leaves the TPM.
- **Crypto profile (playbook Appendix B):** TPM key algorithms depend on the chip, so
  probe them (`tpm2_getcap ecc-curves`, `tpm2_getcap algorithms`) instead of assuming.
  Default profile: ECC P-256, recorded in the crypto inventory with a dated plan (P-256 is
  deprecated, Appendix B.4). cnsa profile: ECC P-384 where the chip lists it; treat a
  post-quantum TPM key as unavailable unless the probe shows one; otherwise keep the
  TPM's P-256 key and record it as residual risk (Appendix B.3 rule 4). Send the
  algorithm name with every public key and signature (Appendix B.3 rule 3).
- **Kernel keyring** for process/session secrets that must not hit userspace disk:
```rust
use std::ffi::CString;
const KEY_SPEC_PROCESS_KEYRING: i32 = -2;
const KEYCTL_SETPERM: i32 = 5;
let (typ, desc) = (CString::new("user").unwrap(), CString::new("app:dek").unwrap());
let k = unsafe {
    libc::syscall(libc::SYS_add_key, typ.as_ptr(), desc.as_ptr(),
                  secret.as_ptr(), secret.len(), KEY_SPEC_PROCESS_KEYRING)
} as i32;
// tight perms: POS_VIEW|POS_SEARCH|USR_VIEW — the possessor can find and read it; no write/setattr
unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_SETPERM, k, 0x0901_0000); }
// retrieve later via SYS_keyctl/KEYCTL_READ; revoke on logout/wipe.
```
- Hardware tokens (FIDO2 / smartcards) via PKCS#11 where present.

## C4 — Encrypted storage
- Wrap a per-record AES-256-GCM data key with the TPM key (C3); store wrapped key +
  ciphertext. Never store plaintext secrets in dotfiles/config.
- For desktop user secrets, use the **Secret Service API** (the freedesktop
  D-Bus standard) so secrets sit in the session-encrypted store, not your files.
- Rely on LUKS/dm-crypt for full-disk, but never *only* on it.

## C5 — Self integrity / anti-tamper
```rust
// Hash the running binary and verify against a signed manifest you ship:
// std::fs::read("/proc/self/exe") → SHA-256 → check the signature with an
// embedded public key (reject on mismatch).
```
- The manifest signature is the one signature on Linux you fully control, so it is the
  first to migrate (playbook Appendix B.2). Default profile: SHA-256 with your existing
  key. cnsa profile: SHA-384 with ML-DSA-87 or LMS, taken from a vetted cryptography
  library — never hand-written. Embed an algorithm identifier and room for two public
  keys so the key can rotate (Appendix B.3 rule 3).
- Prefer **IMA/EVM** (kernel Integrity Measurement Architecture): the kernel
  appraises file signatures and refuses to exec tampered binaries — OS-enforced.
- Verify your package's distro signature (the package manager's signed metadata).
- Always pair with C6.

## C6 — Attestation (TPM remote attestation, server-verified)
- Use **TPM 2.0 remote attestation**: the client produces a signed *quote* over the
  PCRs (measured boot + IMA log); the **server** verifies the quote against the
  TPM's endorsement key and an expected-PCR policy before honoring sensitive calls.
- No verdict logic on the client.
- The quote is signed by the TPM's attestation key and chains to the TPM maker's
  endorsement certificate: a vendor-owned trust anchor to list in the report (playbook
  Appendix B.3 rule 6).

## C7 — Privilege / environment integrity
```rust
#[no_mangle]
pub extern "C" fn env_integrity() -> i32 {
    let mut s = 0;
    if unsafe { libc::geteuid() } == 0 { s |= 1; }                       // unexpectedly root
    if std::env::var_os("LD_PRELOAD").is_some()
        || std::env::var_os("LD_AUDIT").is_some() { s |= 2; }            // injection vectors
    if std::env::var_os("LD_LIBRARY_PATH").is_some() { s |= 2; }
    // also: confirm the MAC LSM (SELinux/AppArmor) is enforcing, expected caps only
    s
}
```
Treat these as fused signals reported to the server, not a single boolean.

## C8 — VM / container detection (low weight — see platform note)
- Hypervisor: CPUID hypervisor bit; DMI/SMBIOS strings in `/sys/class/dmi/id/`;
  the OS virtualization-detection helper. Container: cgroup/namespace artifacts.
- **Policy-gate, don't block** — legitimate deployments are virtualized.

## C9 — Anti-debugging
```rust
#[no_mangle]
pub extern "C" fn anti_debug() -> i32 {
    unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0); }            // block ptrace-attach + core dumps
    // TracerPid is non-zero while a tracer is attached. Do not "probe" with
    // ptrace(PTRACE_TRACEME): it makes our parent the tracer, and a traced process stops at
    // every signal until its tracer resumes it — a shell or service manager never does.
    std::fs::read_to_string("/proc/self/status").ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("TracerPid:"))
            .and_then(|l| l.split_whitespace().nth(1)?.parse::<i32>().ok()))
        .map_or(0, |pid| (pid != 0) as i32)
}
```

## C10 — Anti-instrumentation / anti-injection
- Detect `LD_PRELOAD`/`LD_AUDIT` (env + scan `/proc/self/maps` for unexpected
  shared objects and for writable+executable (`rwxp`) regions).
- Verify loaded libraries are the expected, signed ones; check GOT/PLT integrity.
- Harden against hooking at build time via `RUSTFLAGS`: **Full RELRO**
  `-C link-arg=-Wl,-z,relro,-z,now` (read-only GOT) and `-C link-arg=-Wl,-z,noexecstack`.
  Add a **seccomp-bpf** filter to shrink the syscall surface.

## C11 — Transport pinning
- In your TLS library's certificate-verification callback, compute the server
  leaf's **SPKI** SHA-256 and compare against pinned values (primary + backup +
  expiry + remote escape hatch). Disable plaintext fallbacks.
- **Key exchange (playbook Appendix B):** pinning authenticates the server; it does not
  protect traffic that is being recorded today. Set the minimum protocol to TLS 1.3 and
  enable a post-quantum or IETF RFC 10024 hybrid group (`X25519MLKEM768`; under the cnsa
  profile `SecP384r1MLKEM1024` or ML-KEM-1024) in a TLS library that implements it —
  confirm the group names in that library's documentation. Under the cnsa profile hash
  the SPKI with SHA-384. Confirm the negotiated group with the handshake test in
  playbook §5.

## C12 — Build & deployment hardening (the Linux multiplier)
Safe Rust subsumes the C stack/FORTIFY mitigations; keep PIE (default), RELRO/now, and a
non-exec stack at link time via `RUSTFLAGS`:
```
-C relocation-model=pic
-C link-arg=-Wl,-z,relro,-z,now -C link-arg=-Wl,-z,noexecstack
```
systemd unit confinement (deployment):
```ini
[Service]
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
MemoryDenyWriteExecute=yes
RestrictNamespaces=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallFilter=@system-service
CapabilityBoundingSet=                # drop all unless one is truly needed
```
Plus: run unprivileged, minimal Linux capabilities, MAC LSM profile (SELinux/AppArmor)
in enforcing mode, namespace/seccomp sandbox.

## C13 — Screen capture (honest limitation)
- **X11:** any client can read any window — you cannot reliably prevent capture.
- **Wayland:** capture is mediated by the compositor and `xdg-desktop-portal`
  (the user must consent); prefer Wayland for sensitive UIs.
- Practical mitigation: don't keep secrets rendered persistently; blank sensitive
  views on focus loss; clipboard hygiene (C16). Don't promise screenshot-proofing
  you can't deliver on desktop Linux.

## C14 — Threat event bus + policy
- One in-process event dispatcher (a callback list / channel / signal, per your
  language) carrying `ThreatEvent { type, severity, detail }`. Run all guards
  (C5–C10) at startup **before** any privileged action; subscribe ONE policy
  (playbook §3) that reports + monitor/degrade/lock/wipe. No per-guard `exit()`.

## C15 — User-presence / re-auth gating
- Bind sensitive operations to a fresh **PAM** re-authentication, or a **polkit**
  authorization action, or a TPM-sealed key that requires a PIN / FIDO2 token.
- Gate on the cryptographic result (key release / PAM success), not a UI boolean.

## C16 — Anti-leak
```rust
let z = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
unsafe {
    libc::setrlimit(libc::RLIMIT_CORE, &z);                              // no core dumps of secrets
    // PR_SET_DUMPABLE=0 (C9) also prevents memory readout via /proc.
    libc::mlock(secret.as_ptr() as *const libc::c_void, secret.len());   // keep secret out of swap
    libc::madvise(secret.as_ptr() as *mut libc::c_void, secret.len(), libc::MADV_DONTDUMP);
}
// scrub on free: volatile-zero the buffer (the `zeroize` pattern).
```
- Redact secrets/PII from `journald`/syslog and crash reports; clear sensitive
  clipboard selections.
