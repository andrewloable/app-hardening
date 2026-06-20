<#
.SYNOPSIS
  verify.ps1 — app-hardening verification harness (playbook §5, controls C1–C16) for Windows.
  PowerShell-native equivalent of verify.sh (which covers macOS + Linux).

.DESCRIPTION
  Proves the STATIC posture of a build/artifact; device-bound checks print SKIP + how to run them.
  Exits non-zero if any check FAILs — wire it into CI.

.EXAMPLE
  pwsh verify/verify.ps1 -Project . -Artifact app-release.apk
  powershell -File verify\verify.ps1 -Project . -Artifact MyApp.exe
  pwsh verify/verify.ps1 -Project . -Artifact MyApp.ipa   # iOS (read-only; entitlements need macOS codesign)
  # Artifacts: APK | AAB (bundletool) | EXE/DLL/MSI/MSIX/APPX (Authenticode) | IPA (read-only).
  # Apple .app/.xcarchive/.pkg/.dmg need macOS codesign — use verify/verify.sh there.
  # -Tier 1 treats missing TLS pinning (C11) as WARN not FAIL (local-only app, no network).
#>
param(
  [string]$Project = ".",
  [string]$Artifact = "",
  [string]$Tier = ""
)
$ErrorActionPreference = "SilentlyContinue"
$script:pass=0; $script:warn=0; $script:fail=0; $script:skip=0
function P($m){ Write-Host "  [PASS] $m"; $script:pass++ }
function W($m){ Write-Host "  [WARN] $m"; $script:warn++ }
function F($m){ Write-Host "  [FAIL] $m"; $script:fail++ }
function S($m){ Write-Host "  [SKIP] $m"; $script:skip++ }
function Have($c){ [bool](Get-Command $c -ErrorAction SilentlyContinue) }
# Skip the harness + this skill's own files so a vendored skill copy doesn't self-certify
# the project via the probe strings in references/ and the other verify script.
$script:SkillExcl = '\\(\.git|\.claude|\.opencode|\.cursor|\.agents|verify|references|agents)\\|\\(AGENTS|GEMINI|SKILL|README)\.md$'
# grep the project tree; returns first "file:line" match or $null
function PGrep($pattern){
  $h = Get-ChildItem -Path $Project -Recurse -File -ErrorAction SilentlyContinue |
       Where-Object { $_.FullName -notmatch $script:SkillExcl } |
       Select-String -Pattern $pattern -List -ErrorAction SilentlyContinue | Select-Object -First 1
  if($h){ return "$($h.Path):$($h.LineNumber)" } else { return $null }
}

Write-Host "== app-hardening verify (Windows) =="
Write-Host "project:  $Project"
Write-Host ("artifact: " + $(if($Artifact){$Artifact}else{"<none>"}))
Write-Host ""

# ---- Source-level presence checks ---------------------------------------------
Write-Host "C1  Obfuscation / shrink"
$h=PGrep 'enableR8.fullMode=true|isMinifyEnabled\s*=\s*true|ConfuserEx|Obfuscar|IL obfusc|<Optimize>true'
if($h){P "shrink/obfuscation configured ($h)"}else{W "no obfuscation/shrink config found — windows.md C1"}

Write-Host "C3  Hardware-backed keys (TPM/CNG)"
$h=PGrep 'Platform Crypto Provider|CngKey|CngProvider|AndroidKeyStore|kSecAttrTokenIDSecureEnclave'
if($h){P "hardware key store referenced ($h)"}else{W "no TPM/CNG key usage found — C3"}

Write-Host "C4  Encrypted storage (DPAPI/TPM-wrapped)"
$h=PGrep 'ProtectedData|DataProtectionScope|AesGcm|PasswordVault'
if($h){P "encrypted-storage primitive referenced ($h)"}else{W "no encrypted-storage primitive found — C4"}

Write-Host "C5  Self integrity (Authenticode)"
$h=PGrep 'WinVerifyTrust|CreateFromSignedFile|Get-AuthenticodeSignature|Thumbprint'
if($h){P "self-integrity check referenced ($h)"}else{W "no runtime self-integrity check found — C5"}

Write-Host "C6  Attestation (client; SERVER verifies)"
$h=PGrep 'attestation|TpmAttest|DeviceHealthAttestation'
if($h){P "attestation referenced ($h)"}else{W "no attestation call found — C6"}

Write-Host "C9  Anti-debug"
$h=PGrep 'IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|BeingDebugged'
if($h){P "anti-debug primitive referenced ($h)"}else{W "no anti-debug primitive found — C9"}

Write-Host "C10 Anti-instrumentation / injection"
$h=PGrep 'SetProcessMitigationPolicy|MicrosoftSignedOnly|EnumProcessModules|ProcessDynamicCodePolicy'
if($h){P "anti-injection primitive referenced ($h)"}else{W "no anti-injection primitive found — C10"}

Write-Host "C11 TLS pinning"
$h=PGrep 'ServerCertificateCustomValidationCallback|ExportSubjectPublicKeyInfo|CertificatePinner|pin-set'
if($h){
  P "pinning referenced ($h)"
  # Backup pin = 2+ raw <pin> elements OR a named backup/secondary pin.
  $pins = (Get-ChildItem -Path $Project -Recurse -File -ErrorAction SilentlyContinue |
           Where-Object { $_.FullName -notmatch $script:SkillExcl } |
           Select-String -Pattern '<pin[ />]' -AllMatches -ErrorAction SilentlyContinue |
           ForEach-Object { $_.Matches.Count } | Measure-Object -Sum).Sum
  if(-not (($pins -ge 2) -or (PGrep 'backup[ _-]?pin|secondary[ _-]?pin'))){ W "C11 partial: confirm a BACKUP pin + expiry exist (single pin = outage risk)" }
}elseif($Tier -eq "1"){ W "no TLS pinning — C11 (acceptable at T1: local-only, no network)" }
else{ F "no TLS pinning found — C11 (required at T2+; pass -Tier 1 if this app needs no network)" }

Write-Host "C13 Screen-capture protection"
$h=PGrep 'SetWindowDisplayAffinity|WDA_EXCLUDEFROMCAPTURE|FLAG_SECURE|isCaptured'
if($h){P "capture protection referenced ($h)"}else{W "no capture protection found — C13"}

Write-Host "C14 Threat bus + policy"
$h=PGrep 'ThreatEvent|SecurityBus|OnThreat'
if($h){P "central threat bus/policy referenced ($h)"}else{W "no central threat bus found — guards may be scattered — C14"}

Write-Host "C15 Biometric-gated ops (Windows Hello)"
$h=PGrep 'KeyCredentialManager|RequestCreateAsync|setUserAuthenticationRequired'
if($h){P "user-presence-bound key referenced ($h)"}else{W "no Windows Hello key found — C15"}

# ---- Anti-pattern scan ---------------------------------------------------------
Write-Host "Secrets / endpoints in source (should be NONE)"
$sec = Get-ChildItem -Path $Project -Recurse -File -ErrorAction SilentlyContinue |
       Where-Object { $_.FullName -notmatch $script:SkillExcl } |
       Select-String -Pattern '(api[_-]?key|client[_-]?secret|bearer)["'' ]{0,3}[:=]["'' ]{0,3}[A-Za-z0-9_\-]{16,}' -List |
       Where-Object { $_.Path -notmatch '\\(test|example|sample)\\' } | Select-Object -First 1
if($sec){ F "hardcoded secret-like literal found ($($sec.Path):$($sec.LineNumber)) — C3/C16" } else { P "no hardcoded secret-like literals in source" }

# ---- Artifact checks -----------------------------------------------------------
if($Artifact -and (Test-Path $Artifact)){
  Write-Host ""
  Write-Host "Artifact analysis ($Artifact)"
  if($Artifact -match '\.apk$'){
    Write-Host "C12 Android manifest hardening"
    $aapt = if(Have aapt2){"aapt2"}elseif(Have aapt){"aapt"}else{$null}
    if($aapt){
      $dump = & $aapt dump xmltree $Artifact --file AndroidManifest.xml 2>$null   # aapt2 syntax
      if(-not $dump){ $dump = & $aapt dump xmltree $Artifact AndroidManifest.xml 2>$null }  # aapt v1 positional
      if(-not $dump){ $dump = & $aapt dump badging $Artifact 2>$null }
      if($dump -match 'debuggable.*=.*(\(0x1\)|0xffffffff|true)|application-debuggable'){ F "debuggable=true in release" } else { P "debuggable not enabled" }
      if($dump -match 'allowBackup.*\(0x0\)|allowBackup.*false'){ P "allowBackup=false" } else { W "allowBackup not false — C12" }
      if($dump -match 'usesCleartextTraffic.*\(0x0\)|cleartext.*false'){ P "cleartextTraffic disabled" } else { W "cleartextTraffic not disabled — C12" }
      if($dump -match 'extractNativeLibs.*\(0x0\)|extractNativeLibs.*false'){ P "extractNativeLibs=false" } else { W "extractNativeLibs not false — C12" }
    } else { S "install Android SDK build-tools (aapt/aapt2) to check manifest flags (C12)" }
    # Secrets/endpoints in the packaged APK (parity with verify.sh)
    if(Have strings){
      if(strings $Artifact 2>$null | Select-String -Quiet -Pattern 'https?://[a-z0-9.-]+/(v[0-9]|api)'){ W "API endpoint strings present in APK — confirm they're not secrets (C16)" } else { P "no obvious API-secret strings in APK" }
    } else { S "install 'strings' (Git for Windows usr\bin) to scan the APK for endpoint/secret literals (C16)" }
  }
  elseif($Artifact -match '\.(exe|dll|msi|msix|appx)$'){
    Write-Host "C5/C12 Authenticode signature"
    $sig = Get-AuthenticodeSignature $Artifact
    if($sig.Status -eq 'Valid'){ P "Authenticode signature valid (signer: $($sig.SignerCertificate.Subject))" }
    else { F "binary not validly signed (status: $($sig.Status)) — C5/C12" }
    # PE exploit-mitigation flags only apply to native exe/dll, not installer/package wrappers.
    if($Artifact -match '\.(exe|dll)$'){
      if(Have dumpbin){
        $hdr = & dumpbin /headers /loadconfig $Artifact 2>$null
        if($hdr -match "Dynamic base"){ P "ASLR (/DYNAMICBASE)" } else { W "no ASLR — link /DYNAMICBASE (C12)" }
        if($hdr -match "NX compatible"){ P "DEP (/NXCOMPAT)" } else { W "no DEP — link /NXCOMPAT (C12)" }
        if($hdr -match "Control Flow Guard"){ P "CFG (/guard:cf)" } else { W "no Control Flow Guard — compile /guard:cf (C12)" }
      } else { S "install Visual Studio build tools (dumpbin) to check PE mitigations (CFG/ASLR/DEP)" }
    }
  }
  elseif($Artifact -match '\.ipa$'){
    Write-Host "C12 iOS app hardening (.ipa)"
    try {
      Add-Type -AssemblyName System.IO.Compression.FileSystem
      $zip = [System.IO.Compression.ZipFile]::OpenRead((Resolve-Path $Artifact).Path)
      try {
        $info = $zip.Entries | Where-Object { $_.FullName -match '^Payload/[^/]+\.app/Info\.plist$' } | Select-Object -First 1
        if($info){
          $sr = New-Object System.IO.StreamReader($info.Open()); $txt = $sr.ReadToEnd(); $sr.Close()
          if($txt -match 'NSAllowsArbitraryLoads'){ W "ATS: NSAllowsArbitraryLoads present in Info.plist — confirm it's scoped, not global (C11/C12)" }
          else { P "no global NSAllowsArbitraryLoads in Info.plist (ATS on)" }
        } else { S "Info.plist not found under Payload/*.app — non-standard IPA layout" }
        if($zip.Entries | Where-Object { $_.FullName -match '^Payload/[^/]+\.app/embedded\.mobileprovision$' }){ W "embedded.mobileprovision present — dev/ad-hoc build, not a store build (expected pre-release)" }
      } finally { $zip.Dispose() }
    } catch { S "could not read IPA archive ($($_.Exception.Message)) — C12" }
    S "get-task-allow / hardened-runtime entitlements need macOS codesign — run verify/verify.sh on a Mac for full iOS C12 checks"
  }
  elseif($Artifact -match '\.aab$'){
    Write-Host "C12 Android App Bundle (.aab)"
    if(Have bundletool){
      $man = & bundletool dump manifest --bundle="$Artifact" 2>$null
      if($man -match 'debuggable.*=.*(\(0x1\)|0xffffffff|true)|application-debuggable'){ F "debuggable=true in release — C12" } else { P "debuggable not enabled" }
      if($man -match 'allowBackup.*(\(0x0\)|false)'){ P "allowBackup=false" } else { W "allowBackup not false — C12" }
      if($man -match 'usesCleartextTraffic.*(\(0x0\)|false)|cleartext.*false'){ P "cleartextTraffic disabled" } else { W "cleartextTraffic not disabled — C12" }
      if($man -match 'extractNativeLibs.*(\(0x0\)|false)'){ P "extractNativeLibs=false" } else { W "extractNativeLibs not false — C12" }
    } else { S "install bundletool to read AAB manifest flags — the AAB manifest is protobuf, aapt2 can't dump it (C12)" }
    if(Have strings){
      if(strings $Artifact 2>$null | Select-String -Quiet -Pattern 'https?://[a-z0-9.-]+/(v[0-9]|api)'){ W "API endpoint strings present in AAB — confirm they're not secrets (C16)" } else { P "no obvious API-secret strings in AAB" }
    } else { S "install 'strings' (Git for Windows usr\bin) to scan the AAB for endpoint/secret literals (C16)" }
  }
} elseif($Artifact) {
  Write-Host ""
  W "-Artifact '$Artifact' specified but not found — skipping artifact checks"
} else {
  Write-Host ""
  S "no -Artifact given: artifact checks (C12 flags, signature, secrets-in-binary) not run"
}

# ---- Device-bound checks -------------------------------------------------------
Write-Host ""
Write-Host "Device-bound checks (run on a controlled test machine):"
S "C6  forge/replay an attestation token → SERVER must reject"
S "C7/C8 run under altered privilege / a VM → correct ThreatEvent must fire"
S "C9  attach a debugger → compromised verdict"
S "C10 inject an unsigned DLL → blocked by mitigation policy / detected (README → Red-team loop)"
S "C11 MITM with a machine-trusted rogue CA → connection must fail"
S "C13 screenshot/record a protected window → blank/blocked"
S "C15 invoke a gated op without Windows Hello → key unusable"

# ---- Summary -------------------------------------------------------------------
Write-Host ""
Write-Host "== summary: $pass pass / $warn warn / $fail fail / $skip skip =="
if($script:fail -gt 0){ exit 1 } else { exit 0 }
