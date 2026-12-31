# Assess mode — gap scan (read-only)

The **assess** half of the loop: scan an existing codebase/artifact, report which
controls (C1–C16) are **present / partial / missing**, map findings to MASVS v2, and
point at the platform guide to fill each gap. Read-only — changes nothing.

Web targets use the control set W1–W16 from `web.md` and map to ASVS 5.0 chapters — same
table, same statuses, `Wn` ids (snippets under **Web** below).

> Use this *before* building (to baseline) and *after* (to confirm coverage).
> Pair with the runnable harness `verify/verify.sh` to prove the present controls
> actually hold, and with an offensive audit skill (see README → Red-team loop) to
> prove they can't be trivially bypassed.
> Every assess also fills in the **Crypto inventory** below (playbook Appendix B).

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

### Web (browser app, HTTP backend, embedded web shell)

Controls are W1–W16 from `web.md`. Header and cookie controls (W1–W4, W10) are often set at
the edge (CDN, load balancer, web server) and not in the repo — a missing grep hit there
means "check the deployed response" (`verify/verify.sh --platform web --url <URL>`), not
"missing".
```bash
# Helper: recursive ERE grep that skips dependency and build folders (works in bash and zsh).
g(){ grep -rE --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=build --exclude-dir=out --exclude-dir=.next "$@" .; }
# W1 — HSTS / HTTPS redirect configured?
g -ni 'Strict-Transport-Security|UseHsts|hsts'
# W2 — CSP present? any unsafe-inline / unsafe-eval → 'partial'
g -ni 'Content-Security-Policy|unsafe-inline|unsafe-eval'
# W3 — security headers set in one place?
g -ni 'X-Content-Type-Options|Referrer-Policy|Permissions-Policy|frame-ancestors|X-Frame-Options|Cross-Origin-Opener-Policy'
# W4 — session cookie flags (missing HttpOnly / Secure / SameSite = 'partial')
g -ni 'Set-Cookie|HttpOnly|SameSite|__Host-'
# W5 — CSRF protection on state-changing routes
g -ni 'csrf|xsrf|Sec-Fetch-Site|antiforgery'
# W6 — raw-HTML / eval sinks (every hit must be justified or removed)
g -n 'innerHTML|outerHTML|insertAdjacentHTML|document\.write|dangerouslySetInnerHTML|v-html|\{@html|bypassSecurityTrust|MarkupString|[^A-Za-z0-9_.]eval\(|new Function\('
# W7 — string-built SQL or shell calls (read each hit: is request data concatenated in?)
g -ni '(select|insert|update|delete) [^;]*(\$\{|" *\+|\+ *")'
g -n 'child_process|execSync\(|os\.system\(|shell=True|Runtime\.getRuntime\(\)\.exec|Process\.Start\('
# W8 — password hashing primitive (a fast hash used for passwords = 'missing'); passkey step-up
g -ni 'argon2|scrypt|bcrypt|pbkdf2|md5|sha1'
g -n 'navigator\.credentials|PublicKeyCredential|webauthn'
# W9 — authorization layer (read it: is every route covered, and checked per object?)
g -ni 'authorize|permission|policy|isAdmin|hasRole'
# W10 — CORS (wildcard or reflected origin = 'partial'; with credentials = 'missing')
g -ni 'Access-Control-Allow-(Origin|Credentials)|AllowAnyOrigin|cors\('
# W11 — lockfile committed? cross-origin scripts without integrity?
git ls-files | grep -E '(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|go\.sum|Cargo\.lock|packages\.lock\.json|poetry\.lock|Gemfile\.lock|composer\.lock)$'
g -n '<script[^>]+src=["'\'']?(https?:)?//' | grep -v 'integrity='
# W12 — secret-named variable behind a client-exposed env prefix; source maps in production
g -n '(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(SECRET|PASSWORD|PRIVATE_KEY)'
g -ni 'sourcemap|devtool'
# W13 — credentials in web storage; no-store / Clear-Site-Data present?
g -ni '(localStorage|sessionStorage)\.setItem\([^)]*(token|jwt|secret|password|session)'
g -ni 'no-store|Clear-Site-Data'
# W14 — error detail leaking to clients; CSP reporting
g -ni 'err(or)?\.stack|stackTrace|UseDeveloperExceptionPage|DEBUG *= *True|report-to|report-uri'
# W15 — rate limiting on authentication endpoints
g -ni 'rate.?limit|throttle|Retry-After|TooManyRequests'
# W16 — embedded web shell flags (an insecure value = 'missing')
g -n 'nodeIntegration|contextIsolation|webSecurity|setWebContentsDebuggingEnabled|addJavascriptInterface|allowUniversalAccessFromFileURLs|allowFileAccess|limitsNavigationsToAppBoundDomains|isInspectable|setWindowOpenHandler'
```

**Web frameworks.** `web-frameworks.md` lists, per framework, the escape hatches that switch a
built-in protection off. Every hit below is one of them: justify it in the report or remove
it. Lines for a stack the project does not use print nothing.
```bash
g(){ grep -rE --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=build --exclude-dir=out --exclude-dir=.next --exclude-dir=vendor --exclude-dir=target --exclude-dir=obj "$@" .; }
# Which stack? (decides which sections of web-frameworks.md to read)
find . -maxdepth 3 \( -name angular.json -o -name 'next.config.*' -o -name 'nuxt.config.*' -o -name svelte.config.js -o -name '*.csproj' -o -name go.mod -o -name Cargo.toml -o -name composer.json \) -not -path '*/node_modules/*' -not -path '*/vendor/*'
# Angular — sanitizer bypass, direct DOM writes (W6)
g -n 'bypassSecurityTrust|nativeElement\.innerHTML|\[innerHTML\]'
# React / Next.js — raw HTML (W6); secret behind the public prefix (W12); server entry points to review (W7, W9)
g -n 'dangerouslySetInnerHTML'
g -n 'NEXT_PUBLIC_[A-Z0-9_]*(SECRET|PASSWORD|PRIVATE_KEY|TOKEN)'
g -l '^.use server.;?$'
# Vue / Nuxt — raw HTML (W6); what sits under runtimeConfig.public? (W12)
g -n 'v-html'
g -n -A6 --include='nuxt.config.*' 'runtimeConfig'
# Svelte / SvelteKit — raw HTML (W6); origin check switched off (W5)
g -n '\{@html |checkOrigin'
# ASP.NET Core / Blazor — raw HTML (W6), raw SQL (W7), anti-forgery off (W5), open CORS (W10), TLS validation off (W1), developer error page (W14)
g -n 'Html\.Raw\(|MarkupString|FromSqlRaw|ExecuteSqlRaw|IgnoreAntiforgeryToken|DisableAntiforgery|AllowAnyOrigin|SetIsOriginAllowed|DangerousAcceptAnyServerCertificateValidator|ServerCertificateCustomValidationCallback|UseDeveloperExceptionPage'
# ASP.NET Core — deny by default? expect a fallback policy; review every AllowAnonymous (W9)
g -n 'FallbackPolicy|AllowAnonymous'
# Go — unescaped templates (W6), formatted SQL (W7), TLS verification off (W1), no server timeouts (W15), shell (W7)
g -n --include='*.go' '"text/template"|template\.(HTML|JS|URL)\(|Sprintf\(.*(SELECT|INSERT INTO|UPDATE|DELETE FROM) |InsecureSkipVerify|http\.ListenAndServe\(|exec\.Command\("(sh|bash)"'
# Rust — TLS verification off (W1), formatted SQL (W7), open CORS (W10); panics on request data (W14: count per file)
g -n --include='*.rs' 'danger_accept_invalid|format!\(.*(SELECT|INSERT INTO|UPDATE|DELETE FROM) |CorsLayer::permissive|allow_origin\(Any\)'
g -c --include='*.rs' '\.unwrap\(\)|\.expect\(' | grep -v ':0$'
# PHP / Laravel / Symfony — raw output (W6), raw SQL and mass assignment (W7), dangerous functions (W7), CSRF off (W5), debug (W14), TLS off (W1), weak password hash (W8)
g -n '\{!!.*!!\}|\|raw|DB::raw|whereRaw|selectRaw|guarded *= *\[\]|unserialize\(|shell_exec\(|passthru\(|extract\(\$_|csrf_protection: *false|APP_DEBUG *= *true|display_errors|CURLOPT_SSL_VERIFYPEER'
g -n --include='*.php' '(md5|sha1)\(.*pass'
# Node.js (Express / Fastify / NestJS) — TLS off (W1), open CORS (W10), shell (W7), proxy trust (W15)
g -n 'rejectUnauthorized: *false|NODE_TLS_REJECT_UNAUTHORIZED|cors\(\)|origin: *true|child_process|trust proxy'
```

## Crypto inventory (playbook Appendix B)

Run this in every assess, whatever the tier. It answers the first action of NSA advisory
PP-26-4956: which public-key algorithms does the app use, and who controls each one?
Under every profile, fix or isolate a row marked "mitigate now" first, and give every row
that uses a curve below 384 bits (P-256, X25519, Ed25519, secp256k1) a plan with a date (playbook
Appendix B.2 and B.4). Under the **cnsa** profile every row marked "not approved" needs a
plan.

```bash
# Public-key algorithms NOT approved in CNSA 2.0 or CNSA 1.0
grep -rEniI 'secp256r1|prime256v1|(^|[^A-Za-z0-9])(ECDsa|ECDH_?|nist)?P-?256([^A-Za-z0-9]|$)' .   # P-256
grep -rEniI 'secp224[rk]1|secp256k1|k256::|brainpoolP?(224|256|320|384|512)|sect(233|239|283)[rk]1|prime239v[123]|nist[- ]?[kb]-?(233|283)|(^|[^A-Za-z0-9])(ECDsa|ECDH_?|nist)?P-?224([^A-Za-z0-9]|$)' .   # secp256k1, P-224, Brainpool, binary curves
grep -rEniI 'Ed25519|X25519|Curve25519' .                                       # Curve25519 family
grep -rEniI 'RSA.{0,12}(1024|2048)|(1024|2048).{0,12}RSA' .                     # RSA below 3072 bits
grep -rEniI '(^|[^A-Za-z0-9-])DSA([^A-Za-z0-9]|$)|withDSA|ssh-dss' .            # DSA (not ML-DSA / ECDSA)
# Mitigate now in every profile (playbook Appendix B.2): DSA above, and these three
grep -rEniI 'secp(112|128|160|192)[rk][12]|prime192v[123]|sect(113|131|163|193)[rk][12]|nist[- ]?[kb]-?163|brainpoolP?(160|192)|(ECDsa|ECDH_?|nist)P-?192([^A-Za-z0-9]|$)|(^|[^A-Za-z0-9])P-192([^A-Za-z0-9]|$)' .   # curves below 224 bits
grep -rEniI 'modp(768|1024|1536)|modp2048s(224|256)|DH_GROUP_(768|1024|1536)_BIT_MODP|DH_get_(1024_160|2048_224|2048_256)|diffie-hellman-group1-sha1|dh[-_ ]?group[-_ :=]{0,3}(1|2|5|22|23|24)([^0-9]|$)|DiffieHellmanGroup[^A-Za-z0-9]{0,4}group(1|2|5)([^0-9]|$)' .   # deprecated DH groups
grep -rEniI 'BN254|alt_?bn128|(^|[^A-Za-z0-9])bn256([^A-Za-z0-9]|$)|BLS12[-_]?(377|381)|Groth16|(^|[^A-Za-z0-9])KZG([^A-Za-z0-9]|$)|bilinear[-_ ]pairing|pairing[-_ ]friendly' .   # pairing-based cryptography
# Elliptic-curve keys whose curve is set by a number, not a name: open each hit and read the size
grep -rEniI 'kSecAttrKeyTypeECSECPrimeRandom|KEY_ALGORITHM_EC|ECGenParameterSpec|CngAlgorithm\.ECD' .
# Hashes below SHA-384
grep -rEniI 'SHA-?256|SHA-?1([^0-9]|$)|MD5' .
# Post-quantum already in use?
grep -rEniI 'ML-?KEM|ML-?DSA|XMSS|(^|[^A-Za-z0-9])LMS([^A-Za-z0-9]|$)' .
# TLS floor and key-exchange configuration
grep -rEniI 'TLSv1|Tls1[0-3]|minimumTLSVersion|tls_protocol_version|SslProtocols|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024' .
```

These are name-based: a hit is a lead, not a verdict. Open the file and confirm what the
algorithm is used for. Also list the things grep cannot see — they are **vendor-owned**:
the store's code-signing algorithm (C5), the platform attestation chain (C6), and the
hardware root of trust behind the key store (C3).

Report one row per use:

```
| Priority | Use                  | Algorithm            | Where (file:line) | Controlled by | CNSA status   | Plan |
|----------|----------------------|----------------------|-------------------|---------------|---------------|------|
| 2        | C3 signing key       | ECDSA P-256 (hardware) | Keys.swift:39   | app           | not approved  | ML-DSA key by 2027-12-31, once min OS allows |
| 2        | C6 attestation chain | vendor's             | —                 | vendor        | vendor-owned  | ask vendor; follow up by 2027-06-30 |
| 3        | C11 pin digest       | SHA-256              | net_config.xml:9  | platform-fixed | not approved | record as residual risk |
| —        | C11 TLS key exchange | X25519MLKEM768       | handshake test    | app + server  | hybrid (RFC 10024) | — |
```

`CNSA status` is one of: `CNSA 2.0`, `CNSA 1.0 (interim)`, `hybrid (RFC 10024)`,
`not approved`, `mitigate now` (DSA, a deprecated Diffie-Hellman group, pairing-based
cryptography, a curve below 224 bits — playbook Appendix B.2), `vendor-owned`. The same table goes into the
report (playbook §7).

Give every row a `Priority` by playbook Appendix B.3 rule 7 — `1` mitigate now, `2` a curve
below 384 bits in a long-lived, exposed or slow-to-change use, `3` any other row that is
not approved, `—` a row that needs no change — and sort the table by it.

## Scoring

Per control: `present` = 1.0, `partial` = 0.5, `missing` = 0. Report coverage by
MASVS category and by sensitivity tier (playbook §4). A T3 (payments/identity) app
with any `missing` in C5/C6/C7/C9/C10/C11 is **not** at tier — list those first.

Web: score W1–W16 the same way and report coverage by ASVS 5.0 chapter (`web.md` → ASVS 5.0
mapping) and by web tier (`web.md` → Sensitivity tiers). A T2+ web app with any `missing` in
W4/W5/W6/W7/W9 is **not** at tier — list those first.

The crypto inventory is not scored into MASVS coverage. Directly after the tier gaps, list
every `mitigate now` row and every row on a curve below 384 bits that has no dated plan.
Under the **cnsa** profile, also list every `not approved` row that has no plan.
