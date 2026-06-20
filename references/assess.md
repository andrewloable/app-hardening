# Assess mode — gap scan (read-only)

The **assess** half of the loop: scan an existing codebase/artifact, report which
controls (C1–C16) are **present / partial / missing**, map findings to MASVS v2, and
point at the platform guide to fill each gap. Read-only — changes nothing.

> Use this *before* building (to baseline) and *after* (to confirm coverage).
> Pair with the runnable harness `verify/verify.sh` to prove the present controls
> actually hold, and with an offensive audit skill (see README → Red-team loop) to
> prove they can't be trivially bypassed.

## Output format

Produce one table; cite the file/line evidence for each "present".

```
| Cn  | Control              | Status   | Evidence (file:line) | MASVS        | Fix |
|-----|----------------------|----------|----------------------|--------------|-----|
| C3  | HW-backed keys       | present  | KeyStore.kt:14       | CRYPTO-2     | —   |
| C5  | Self integrity       | missing  | —                    | RESILIENCE-3 | android.md C5 |
...
```
`partial` = control exists but weak (e.g., pinning with no backup pin, root check that's a single boolean, FLAG_SECURE on some screens only).

## Detection snippets (grep the project / inspect the artifact)

Run from the project root. Absence of a hit ≠ proof of absence (logic may be obfuscated
or native) — flag as *missing* but verify by reading. Many runtime controls live in the
compiled/native layer; confirm with `verify/verify.sh` against the built artifact.

### Cross-cutting (any platform)
```bash
# C3/C4 — hardware keystore + encrypted storage in use?
grep -rEni 'AndroidKeyStore|SecAccessControl|kSecAttrTokenIDSecureEnclave|Platform Crypto Provider|ProtectedData|TPM|keyctl|add_key' .
# C11 — TLS pinning present? (and does it have a BACKUP pin → else 'partial')
grep -rEni 'pin-set|CertificatePinner|SecCertificateCopyKey|ServerCertificateCustomValidation|SPKI|SubjectPublicKeyInfo' .
# C16 — secrets in logs? (anti-pattern hits = 'partial/missing')
grep -rEni 'log.*(token|password|secret|pan|cvv|apikey)|print.*(token|secret)' .
# Hardcoded secrets / endpoints (should be NONE in source)
grep -rEni '(api[_-]?key|secret|bearer)[\"'\'' ]*[:=][\"'\'' ]*[A-Za-z0-9_\-]{16,}|https?://[a-z0-9.-]+\.[a-z]{2,}/' .
```

### Android
```bash
# C12 — manifest hardening flags (each missing/true-where-should-be-false = gap)
grep -nE 'android:(debuggable|allowBackup|usesCleartextTraffic|extractNativeLibs)=' app/src/main/AndroidManifest.xml
# C1 — R8 enabled?
grep -rnE 'isMinifyEnabled\s*=\s*true|minifyEnabled true|enableR8.fullMode=true' . 
# C11 — network security config wired + has backup pin?
grep -rnE 'networkSecurityConfig|<pin ' app/src/main/
# C13 — FLAG_SECURE on sensitive screens?
grep -rnE 'FLAG_SECURE|setRecentsScreenshotEnabled' app/src/main/
# C7/C9/C10 — native guard present? (else runtime detection likely missing)
grep -rnE 'PTRACE_TRACEME|TracerPid|/proc/self/maps|System.loadLibrary' app/src/main/
# C6 — attestation client call (verify SERVER-side separately)
grep -rniE 'IntegrityManager|PlayIntegrity|attest' .
# C15 — biometric bound to a key (not just a boolean)
grep -rnE 'setUserAuthenticationRequired\(true\)|CryptoObject' .
```

### iOS / macOS
```bash
# C3/C15 — Secure Enclave + biometric-gated key
grep -rnE 'kSecAttrTokenIDSecureEnclave|biometryCurrentSet|LAContext' .
# C9 — anti-debug (proc_pidinfo/PROC_FLAG_TRACED is the primary check; P_TRACED/sysctl are alt impls)
grep -rnE 'proc_pidinfo|PROC_FLAG_TRACED|PT_DENY_ATTACH|P_TRACED|sysctl' .
# C11 — SecTrust SPKI pin (+ backup?)
grep -rnE 'SecTrustEvaluate|SecCertificateCopyKey|serverTrust' .
# C13 — capture protection
grep -rnE 'isCaptured|capturedDidChange|isSecureTextEntry|sharingType' .
# C5 (macOS) — self code-sign check
grep -rnE 'SecStaticCodeCheckValidity|SecCodeCopySelf' .
# C12 (macOS) — hardened runtime / library validation in build settings & entitlements
grep -rnE 'get-task-allow|disable-library-validation|com.apple.security.cs' .
# C6 — App Attest
grep -rnE 'DCAppAttestService|DeviceCheck' .
```

### Windows
```bash
# C9 — anti-debug
grep -rnE 'IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|BeingDebugged' .
# C3/C4 — TPM/CNG + DPAPI
grep -rnE 'Microsoft Platform Crypto Provider|CngKey|ProtectedData|ExportPolicies.None' .
# C5 — Authenticode self-check
grep -rnE 'WinVerifyTrust|CreateFromSignedFile|Thumbprint' .
# C11 — SPKI pin
grep -rnE 'ServerCertificateCustomValidationCallback|ExportSubjectPublicKeyInfo' .
# C12 — process mitigations + CFG/ASLR/DEP linker flags
grep -rnE 'SetProcessMitigationPolicy|guard:cf|DYNAMICBASE|NXCOMPAT|HIGHENTROPYVA' .
# C13 — capture exclusion
grep -rnE 'SetWindowDisplayAffinity|WDA_EXCLUDEFROMCAPTURE' .
# C15 — Windows Hello
grep -rnE 'KeyCredentialManager' .
```

### Linux
```bash
# C9 — anti-debug
grep -rnE 'PR_SET_DUMPABLE|PTRACE_TRACEME|TracerPid' .
# C3 — TPM / kernel keyring
grep -rnE 'keyctl|add_key|tpm2|PKCS11' .
# C5/C6 — IMA/EVM, TPM attestation
grep -rnE 'ima|evm|PCR|tpm2_quote' .
# C12 — hardening flags + systemd unit confinement
grep -rnE '_FORTIFY_SOURCE|stack-protector|relro|NoNewPrivileges|MemoryDenyWriteExecute|SystemCallFilter' .
# C16 — no-core + mlock
grep -rnE 'RLIMIT_CORE|mlock|MADV_DONTDUMP|explicit_bzero' .
```

## Scoring

Per control: `present` = 1.0, `partial` = 0.5, `missing` = 0. Report coverage by
MASVS category and by sensitivity tier (playbook §4). A T3 (payments/identity) app
with any `missing` in C5/C6/C7/C9/C10/C11 is **not** at tier — list those first.
