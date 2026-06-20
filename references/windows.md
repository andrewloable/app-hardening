# Windows implementation guide

Maps each playbook control (Cn) to OS-native code. Examples in C# (.NET) with Win32 via
P/Invoke; native logic lives in a Rust `cdylib`. Uses only the Windows SDK and first-party
services (CNG, DPAPI, TPM, Windows Hello, Authenticode, process-mitigation policies).

---

## C1 — Obfuscation & shrinking
- **.NET:** ship Release, trimmed/AOT where possible; run an IL obfuscator
  (rename + control-flow + string encryption) as a post-build step. Embed no
  plaintext secret strings.
- **Native (Rust `cdylib`):** `[profile.release]` `opt-level = 3`, `lto = true`,
  `panic = "abort"`, `strip = "symbols"`; don't ship the PDB.

## C2 — Native logic
- Put crypto/integrity/anti-debug in a Rust `cdylib` (`crate-type = ["cdylib"]` →
  `guard.dll`, exporting `#[no_mangle] extern "C"` fns), P/Invoked from managed code.
  Managed IL is trivially decompiled — keep secrets out of it.

## C3 — Hardware-backed keys (TPM via CNG / Platform Crypto Provider)
```csharp
using System.Security.Cryptography;
// Key is created in the TPM and is non-exportable
var cngParams = new CngKeyCreationParameters {
    Provider = new CngProvider("Microsoft Platform Crypto Provider"), // TPM-backed
    KeyCreationOptions = CngKeyCreationOptions.None,
    ExportPolicy = CngExportPolicies.None
};
cngParams.Parameters.Add(new CngProperty("Length",
    BitConverter.GetBytes(256), CngPropertyOptions.None));
using var key = CngKey.Create(CngAlgorithm.ECDsaP256, "app_signing_key", cngParams);
```
Use the key by handle; it never leaves the TPM. Attest provenance to the server
where the platform supports TPM key attestation.

## C4 — Encrypted storage (DPAPI / TPM-wrapped)
```csharp
// DPAPI: tied to the user/machine, no key handling by you
byte[] sealed_ = ProtectedData.Protect(plaintext, optionalEntropy,
                                       DataProtectionScope.CurrentUser);
byte[] opened  = ProtectedData.Unprotect(sealed_, optionalEntropy,
                                         DataProtectionScope.CurrentUser);
```
For higher assurance, wrap an AES-GCM data key with the TPM key (C3) and store the
wrapped key + ciphertext. Never store plaintext secrets in files/registry/config.

## C5 — Self signature verification (Authenticode, anti-tamper)
```csharp
using System.Security.Cryptography.X509Certificates;
bool SelfSignatureValid(string expectedThumbprint) {
    var path = Environment.ProcessPath!;
    // 1) chain/trust check via WinVerifyTrust (P/Invoke) — omitted for brevity
    // 2) identity pin: the embedded Authenticode cert must match
    var cert = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
    return cert.Thumbprint!.Equals(expectedThumbprint, StringComparison.OrdinalIgnoreCase);
}
```
Call `WinVerifyTrust` (WinTrust.dll) for the full signature/chain validity, then pin
the signer thumbprint to reject re-signed copies. Pair with C6.

## C6 — Attestation
- Use **TPM-based device health attestation** (Windows attestation flow / your MDM
  or identity provider): the **server** validates the signed health statement before
  honoring sensitive operations. No client-side verdict branching.

## C7 — Privilege / environment integrity
- Detect that the process isn't unexpectedly elevated or running under an
  altered integrity level; verify expected OS protections are on (Secure Boot,
  HVCI/memory integrity, SmartScreen) as **signals** reported to the server.

## C8 — VM / sandbox detection
```csharp
// CPUID hypervisor-present bit, VM-specific registry/driver artifacts, MAC OUI,
// implausible core/RAM, timing skew. Score; don't hard-block (CI/QA run in VMs).
bool LikelyVirtual() {
    if (HypervisorBit()) return true;   // CPUID.1:ECX[31] hypervisor bit (native helper)
    // using: dispose the registry key handle instead of leaking it on every call
    using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(@"HARDWARE\ACPI\DSDT\VBOX__");
    return k != null;
}
```

## C9 — Anti-debugging
```csharp
using System.Runtime.InteropServices;
[DllImport("kernel32")] static extern bool IsDebuggerPresent();
[DllImport("kernel32")] static extern bool CheckRemoteDebuggerPresent(IntPtr h, ref bool b);
bool DebuggerAttached() {
    if (IsDebuggerPresent()) return true;
    bool remote = false;
    CheckRemoteDebuggerPresent(Process.GetCurrentProcess().Handle, ref remote);
    return remote;
}
// Native layer: also check PEB.BeingDebugged, NtGlobalFlag, and
// NtQueryInformationProcess(ProcessDebugPort/DebugFlags) for stronger coverage.
```

## C10 — Anti-instrumentation / injected modules
- Enumerate loaded modules (`Process.Modules` / `EnumProcessModules`); flag
  unsigned modules or modules outside expected paths.
- **Block injection up front** with process-mitigation policy (C12): only allow
  Microsoft/Store-signed (or your-signed) images to load.
- Verify hot-patch-prone API prologues are unmodified (detect inline hooks).

## C11 — Transport pinning
```csharp
var handler = new HttpClientHandler {
    ServerCertificateCustomValidationCallback = (req, cert, chain, errors) => {
        // Pin IN ADDITION to normal validation, never instead of it: bailing on
        // errors != None keeps expiry / revocation / hostname / trusted-root checks.
        // Returning true on SPKI match alone would accept a pinned-but-invalid cert.
        if (cert is null || errors != System.Net.Security.SslPolicyErrors.None) return false;
        var spki = SHA256.HashData(cert.PublicKey.ExportSubjectPublicKeyInfo());
        return PinnedSpki.Contains(Convert.ToBase64String(spki)); // primary + backup
    }
};
```
Primary + backup SPKI pin + expiry + remote escape hatch, same discipline as mobile.

## C12 — Process & build hardening (the Windows multiplier)
- **Authenticode-sign** all binaries; ship via a trusted channel (SmartScreen reputation).
- Compiler/linker mitigations: `/GS`, `/guard:cf` (Control Flow Guard),
  `/DYNAMICBASE` (ASLR), `/HIGHENTROPYVA`, `/NXCOMPAT` (DEP), `/CETCOMPAT`.
- At startup, tighten via `SetProcessMitigationPolicy` (P/Invoke; the policy struct's
  first DWORD is the flags bitfield, so a `ref uint` marshals equivalently):
```csharp
[DllImport("kernel32")] static extern bool SetProcessMitigationPolicy(
    int policy, ref uint p, int size);
// CAUTION: MicrosoftSignedOnly blocks EVERY non-Microsoft DLL — including your own
// Authenticode-signed guard.dll (C2). Enabling it in a process that loads your native
// DLLs will fail those loads. Use it only for pure-managed processes; otherwise prefer
// StoreSignedOnly/MitigationOptIn or a fleet WDAC policy that allow-lists your signer,
// and test that guard.dll still loads.
uint sig = 1;                                  // MicrosoftSignedOnly → block non-MS-signed DLLs
SetProcessMitigationPolicy(8 /*ProcessSignaturePolicy*/, ref sig, sizeof(uint));
// Also: ProcessDynamicCodePolicy (no dynamic code), ProcessASLRPolicy, ProcessDEPPolicy.
```
- For managed apps, consider **WDAC / code-integrity policy** at the fleet level.

## C13 — Screen capture exclusion
```csharp
[DllImport("user32")] static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint a);
const uint WDA_EXCLUDEFROMCAPTURE = 0x11;   // window omitted from screenshots/recording
SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE);
```

## C14 — Threat event bus + policy
```csharp
public enum Severity { Low, Medium, High, Critical }
public record ThreatEvent(string Type, Severity Severity, string Detail);
public static class SecurityBus {
    public static event Action<ThreatEvent>? OnThreat;
    public static void Emit(ThreatEvent e) => OnThreat?.Invoke(e);
}
// At startup (before sensitive UI): run all guards (C5–C10), emit to the bus, and
// subscribe ONE policy (playbook §3) that reports + monitor/degrade/lock/wipe.
```
One bus, one policy — no per-guard `Environment.Exit()`.

## C15 — Biometric / user-presence gating (Windows Hello)
```csharp
using Windows.Security.Credentials;
var result = await KeyCredentialManager.RequestCreateAsync(
    "app_user_key", KeyCredentialCreationOption.ReplaceExisting);
// The credential is bound to Windows Hello; signing requires user presence.
// Bind the sensitive operation to a signature from this key, not to a boolean.
```

## C16 — Anti-leak
- Strip secrets/PII from logs and crash dumps (`WerRegisterExcludedMemoryBlock` for
  sensitive regions; scrub before `ETW`/structured logs).
- Clear sensitive clipboard data; exclude sensitive windows from capture (C13).
