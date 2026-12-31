# Android implementation guide

Maps each playbook control (Cn) to OS-native code. Kotlin + Rust native guards (JNI) + Android Gradle.
All code is original and uses only the Android SDK + NDK linker and first-party services
(the Rust `libc`/`jni` crates are thin OS/FFI bindings, not a protection product).
Applies to native Android and to cross-platform UIs (host the guards natively and
bridge results to the UI layer).

---

## C1 — Shrinking & obfuscation (R8)

`gradle.properties`:
```
android.enableR8.fullMode=true
```
`app/build.gradle.kts`:
```kotlin
buildTypes { release {
    isMinifyEnabled = true
    isShrinkResources = true
    proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
    ndk { debugSymbolLevel = "NONE" }   // strip native symbols from release
}}
```
The keep-rules file (the AGP-standard `proguard-rules.pro` name) should keep only
reflection/JNI/serialization entry points; let R8 rename/strip everything else.
Don't keep whole packages "to be safe."

> Note: `R8` is the Android Gradle Plugin's built-in code shrinker/optimizer/obfuscator.
> The `proguardFiles` / `proguard-*` identifiers are AGP's legacy names for R8's
> keep-rules **format and config files** — first-party Android SDK toolchain, not a
> third-party product or dependency.

## C2 — Native logic (Rust over JNI)

Put crypto/integrity/anti-debug in a Rust `cdylib` and call via JNI. `Cargo.toml`:
```toml
[lib]
crate-type = ["cdylib"]
[dependencies]
jni = "0.21"        # thin JNI bindings
libc = "0.2"        # thin libc bindings (system properties)
[profile.release]
opt-level = "z"
lto = true
panic = "abort"
strip = "symbols"
```
Build per-ABI straight into `jniLibs/` with `cargo-ndk` (uses the NDK linker; no C toolchain).
`cargo-ndk` is a community cargo subcommand — the one build helper in this guide that is not
part of the Android SDK/NDK or the Rust toolchain. To do without it, set `linker` under each
`[target.<triple>]` in `.cargo/config.toml` to the NDK clang wrapper for that ABI and API level
(in the NDK's `toolchains/llvm/prebuilt/<host>/bin/`), run `cargo build --release --target
<triple>`, and copy each `libguard.so` into `jniLibs/<abi>/`. With `cargo-ndk`:
```
cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o app/src/main/jniLibs build --release
```
Gradle packages `libguard.so` automatically; load it with `System.loadLibrary("guard")`.

## C3 — Hardware-backed keys (Keystore / StrongBox)

```kotlin
fun getOrCreateKey(alias: String): SecretKey {
    val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    (ks.getKey(alias, null) as? SecretKey)?.let { return it }
    val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
    fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .setKeySize(256)
        // StrongBox is a dedicated secure element: API 28+ AND device-dependent.
        .apply { if (strongBox) setIsStrongBoxBacked(true) }
        .build()
    // Prefer StrongBox; fall back to a TEE-backed AndroidKeyStore key when the device
    // lacks it (StrongBoxUnavailableException) — both keep the key non-exportable.
    val wantSb = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
    return try {
        kg.init(spec(wantSb)); kg.generateKey()
    } catch (e: android.security.keystore.StrongBoxUnavailableException) {
        kg.init(spec(false)); kg.generateKey()
    }
}
```
For provenance, generate an attestation challenge from the server and use key
attestation (`setAttestationChallenge`) so the server can verify the key lives in
TEE/StrongBox. Keys are non-exportable — you use them by handle, never read them.

**Crypto profile (playbook Appendix B).** The AES-256 key above meets both profiles.
For asymmetric keys (signing, C15):
- *default profile:* EC P-256, StrongBox-backed where the device has it. P-256 is
  deprecated (Appendix B.4): record the key in the crypto inventory with a dated plan.
- *cnsa profile:* on Android 17 and later, generate an ML-DSA-87 key in Android Keystore
  through the standard `KeyPairGenerator` API. Confirm the algorithm name in the Android 17
  `KeyProperties` reference before use; the key is TEE-backed, so treat StrongBox as
  unavailable for it unless the device proves otherwise. Below Android 17 use EC P-384
  (`ECGenParameterSpec("secp384r1")`), which is TEE-backed: StrongBox offers P-256 only.
  Record whichever fallback you take as residual risk (Appendix B.3 rule 4).
- Send the algorithm name with every public key and signature so the server can accept
  more than one (Appendix B.3 rule 3).

## C4 — Encrypted storage

AES-GCM keyed from the Keystore key above:
```kotlin
fun seal(alias: String, plain: ByteArray): ByteArray {
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.ENCRYPT_MODE, getOrCreateKey(alias))
    return c.iv + c.doFinal(plain)               // prepend 12-byte IV
}
fun open(alias: String, blob: ByteArray): ByteArray {
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.DECRYPT_MODE, getOrCreateKey(alias),
           GCMParameterSpec(128, blob, 0, 12))
    return c.doFinal(blob, 12, blob.size - 12)
}
```
Ship bundled config encrypted; decrypt at first run. No plaintext secrets in assets.

## C5 — Self signature / integrity check

```kotlin
fun signatureMatches(ctx: Context, expectedSha256: String): Boolean {
    val info = ctx.packageManager.getPackageInfo(
        ctx.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
    val signers = info.signingInfo?.apkContentsSigners ?: return false   // signingInfo is null below API 28
    return signers.any {
        MessageDigest.getInstance("SHA-256").digest(it.toByteArray())
            .joinToString("") { b -> "%02x".format(b) } == expectedSha256
    }
}
```
Pin the *release* cert digest. Pair with C6 — never trust this alone. Under the cnsa
crypto profile compare a `SHA-384` digest instead (`MessageDigest.getInstance("SHA-384")`).
APK signing itself uses the algorithm of your signing key and the store's — a vendor-owned
trust anchor to list in the report (playbook Appendix B.3 rule 6).

## C6 — Attestation (server-verified)

Client requests an integrity token with a server nonce; the **server** validates
the signed verdict (device + app recognition) before honoring sensitive calls.
Use the Play Integrity API on the client to fetch the token; **all verdict
evaluation happens server-side**. Never branch on integrity on the client.

## C7 / C8 / C9 / C10 — Native guard (`guard.rs`)

```rust
use jni::JNIEnv;
use jni::objects::JClass;
use jni::sys::jint;
use std::ffi::CString;
use std::fs;

fn get_prop(name: &str) -> Option<String> {
    let cname = CString::new(name).ok()?;
    let mut buf = [0u8; 92];                                  // PROP_VALUE_MAX
    let n = unsafe {
        libc::__system_property_get(cname.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char)
    };
    if n <= 0 { return None; }
    Some(String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

// C9: debugger attached?
fn debugger_present() -> bool {
    // TracerPid in /proc/self/status is non-zero while a tracer is attached. Do not "probe"
    // with ptrace(PTRACE_TRACEME): it makes the parent (zygote) our tracer, and a traced process
    // stops at every signal until its tracer resumes it — zygote never does.
    fs::read_to_string("/proc/self/status").ok()
        .and_then(|s| s.lines().find(|l| l.starts_with("TracerPid:"))
            .and_then(|l| l.split_whitespace().nth(1)?.parse::<i32>().ok()))
        .map_or(false, |pid| pid != 0)
}
// C7: root artifacts (categories, fused with other signals)
fn root_artifacts() -> bool {
    const PATHS: &[&str] = &["/system/bin/su", "/system/xbin/su", "/sbin/su",
        "/system/app/Superuser.apk", "/system/bin/.ext/.su", "/system/usr/we-need-root/"];
    if PATHS.iter().any(|p| std::path::Path::new(p).exists()) { return true; }
    get_prop("ro.debuggable").as_deref() == Some("1")
        || get_prop("ro.secure").as_deref() == Some("0")
}
// C8: emulator indicators
fn emulator() -> bool {
    get_prop("ro.kernel.qemu").as_deref() == Some("1")
        || get_prop("ro.hardware").map_or(false, |v| v.contains("goldfish") || v.contains("ranchu"))
}
// C10: unexpected injected modules / instrumentation (code mapped from tmp regions)
fn instrumentation() -> bool {
    fs::read_to_string("/proc/self/maps").map_or(false, |m|
        m.lines().any(|l| l.contains("/data/local/tmp/") && l.contains("r-xp")))
}

#[no_mangle]
pub extern "system" fn Java_com_yourorg_security_NativeGuard_scan(
    _env: JNIEnv, _class: JClass) -> jint {
    let mut s = 0;
    if debugger_present()  { s |= 1; }   // C9
    if root_artifacts()    { s |= 2; }   // C7
    if emulator()          { s |= 4; }   // C8
    if instrumentation()   { s |= 8; }   // C10
    s                                    // bitmask → map to ThreatEvents in Kotlin
}
```
Kotlin side fuses the bitmask into `ThreatEvent`s and emits to the bus. Fuse with
the Java-layer root signals (writable system mounts, test-keys build tags,
suspicious package presence) — multiple weak signals, scored, beat one boolean.

## C11 — Transport pinning

`res/xml/network_security_config.xml`:
```xml
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors><certificates src="system"/></trust-anchors>
  </base-config>
  <domain-config>
    <domain includeSubdomains="true">api.example.com</domain>
    <pin-set expiration="2027-01-01">
      <pin digest="SHA-256">PRIMARY_SPKI_PIN_BASE64</pin>
      <pin digest="SHA-256">BACKUP_SPKI_PIN_BASE64</pin>
    </pin-set>
  </domain-config>
</network-security-config>
```
Reference: `<application android:networkSecurityConfig="@xml/network_security_config">`.
Add a programmatic SPKI pin in your HTTP client too. Primary + backup + expiry, always.

**Key exchange (playbook Appendix B).** Pinning authenticates the server; it does not
protect traffic that is being recorded today. Require TLS 1.3 and let the platform TLS
stack negotiate a post-quantum hybrid group (IETF RFC 10024, for example
`X25519MLKEM768`) when the device and the server both offer it — do not bundle your own
TLS stack to get it. Confirm the negotiated group with the handshake test in playbook §5.
`<pin digest>` accepts only `SHA-256`; under the cnsa profile record that as a
platform-fixed digest in the report.

## C12 — Manifest & build hardening

```xml
<application
    android:debuggable="false"
    android:allowBackup="false"
    android:usesCleartextTraffic="false"
    android:extractNativeLibs="false"
    android:dataExtractionRules="@xml/data_extraction_rules">
```
Every component explicit `android:exported`; no secrets in `<meta-data>`; exclude
sensitive files in `data_extraction_rules.xml`.

## C13 — Screen capture

```kotlin
// on sensitive Activities, before setContentView
window.setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE)
```
Set `android:filterTouchesWhenObscured="true"` on sensitive inputs (tap-jacking).

## C14 — Event bus

```kotlin
object SecurityBus {
    private val _events = MutableSharedFlow<ThreatEvent>(extraBufferCapacity = 32)
    val events = _events.asSharedFlow()
    fun emit(e: ThreatEvent) { _events.tryEmit(e) }
}
```
Run all guards from a custom `Application.onCreate()` (the single chokepoint),
load `guard`, scan, emit, and bind the policy (see playbook §3).

## C15 — Biometric-gated key

```kotlin
KeyGenParameterSpec.Builder("payment_key", PURPOSE_SIGN)
    .setUserAuthenticationRequired(true)
    .setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG)
    .build()
// Use the key inside a BiometricPrompt CryptoObject — unusable without fresh auth.
```
`payment_key` follows the same crypto-profile rule as C3 (playbook Appendix B.3 rule 4).

## C16 — Anti-leak

`FLAG_SECURE` also blanks the recents thumbnail. Strip sensitive fields from logs
in release (R8 can remove a logging facade). Clear sensitive clipboards on background.
