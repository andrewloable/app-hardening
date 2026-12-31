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
  # Crypto inventory (playbook Appendix B), every profile: DSA, deprecated DH groups, pairings and curves below 224 bits FAIL; other curves than P-384/P-521 WARN. -CryptoProfile cnsa also FAILs those (not Curve25519) and RSA below 3072 bits.
  # Web apps (control set W1–W16, references/web.md) — native checks are skipped:
  #   pwsh verify/verify.ps1 -Platform web -Project <DIR> [-Artifact <BUILD_DIR>] [-HeadersFile <FILE> | -Url <URL>]
#>
param(
  [string]$Project = ".",
  [string]$Artifact = "",
  [string]$Tier = "",
  [ValidateSet("default","cnsa")][string]$CryptoProfile = "default",
  [string]$Platform = "native",
  [string]$HeadersFile = "",
  [string]$Url = ""
)
if($Platform -notin @("native","web")){ Write-Host "unknown platform: $Platform (use native or web)"; exit 2 }
if($HeadersFile -and $Url){ Write-Host "use either -HeadersFile or -Url, not both"; exit 2 }
$ErrorActionPreference = "SilentlyContinue"
$script:pass=0; $script:warn=0; $script:fail=0; $script:skip=0
function P($m){ Write-Host "  [PASS] $m"; $script:pass++ }
function W($m){ Write-Host "  [WARN] $m"; $script:warn++ }
function F($m){ Write-Host "  [FAIL] $m"; $script:fail++ }
function S($m){ Write-Host "  [SKIP] $m"; $script:skip++ }
function I($m){ Write-Host "  [INFO] $m" }   # informational: never counted, never fails the run
function Have($c){ [bool](Get-Command $c -ErrorAction SilentlyContinue) }
# Skip the harness + this skill's own files so a vendored skill copy doesn't self-certify
# the project via the probe strings in references/ and the other verify script.
$script:SkillExcl = '[\\/](\.git|\.claude|\.opencode|\.cursor|\.agents|verify|references|agents)[\\/]|[\\/](AGENTS|GEMINI|SKILL|README|CHANGELOG)\.md$'
# grep -I equivalent: a NUL byte in the first 8000 bytes means binary, which verify.sh skips.
function IsText($f){
  try { $fs = [IO.File]::OpenRead($f.FullName); $b = New-Object byte[] 8000; $n = $fs.Read($b, 0, 8000); $fs.Close() } catch { return $false }
  return [Array]::IndexOf($b, [byte]0, 0, $n) -lt 0
}
# grep the project tree; returns the first "file:line" match that is not a comment-only line, or $null
function PGrep($pattern){
  $h = Get-ChildItem -Path $Project -Recurse -File -ErrorAction SilentlyContinue |
       Where-Object { $_.FullName -notmatch $script:SkillExcl -and (IsText $_) } |
       Select-String -Pattern $pattern -ErrorAction SilentlyContinue | Where-Object { $_.Line -notmatch '^\s*(//|#(\s|$)|/?\*|<!--)' } | Select-Object -First 1
  if($h){ return "$($h.Path):$($h.LineNumber)" } else { return $null }
}

function Finish(){
  Write-Host ""
  Write-Host "== summary: $($script:pass) pass / $($script:warn) warn / $($script:fail) fail / $($script:skip) skip =="
  if($script:fail -gt 0){ exit 1 } else { exit 0 }
}

# ---- Web mode (control set W1–W16, references/web.md) --------------------------
# Port of verify.sh web mode: same check titles, same messages (flag names in PowerShell form),
# same regexes with [[:space:]] written as \s. Select-String is case-insensitive by default,
# so every pattern that verify.sh greps without -i passes -CaseSensitive here.
# ponytail: skips dirs named test/tests/fixtures/examples and dependency/build dirs — may
# under-scan an app that ships code from them; a noisy gate nobody runs is the worse failure.
$script:WebExcl = '[\\/](\.git|\.claude|\.opencode|\.cursor|\.agents|verify|references|agents|node_modules|dist|build|out|\.next|\.nuxt|\.svelte-kit|coverage|vendor|target|obj|test|tests|__tests__|fixtures|examples)[\\/]|[\\/](AGENTS|GEMINI|SKILL|README|CHANGELOG)\.md$|[\\/]\.env\.(example|sample)$'
$script:SecretRe = '(api[_-]?key|client[_-]?secret|bearer)[^A-Za-z0-9]{0,3}[:=][^A-Za-z0-9]{0,3}[A-Za-z0-9_\-]{16,}'
# WGrep <regex> [-IgnoreCase] — first "file:line" hit in project source, or $null.
# -Force includes dotfiles (.env), which grep -r scans too.
function WGrep($pattern, [switch]$IgnoreCase){
  $h = Get-ChildItem -Path $Project -Recurse -File -Force -ErrorAction SilentlyContinue |
       Where-Object { $_.FullName -notmatch $script:WebExcl -and (IsText $_) } |
       Select-String -Pattern $pattern -CaseSensitive:(-not $IgnoreCase) -List -ErrorAction SilentlyContinue | Select-Object -First 1
  if($h){ return "$($h.Path):$($h.LineNumber)" } else { return $null }
}

function WebSourceChecks(){
  Write-Host "W6  Raw-HTML and eval-class sinks"
  $h = WGrep '\.(inner|outer)HTML\s*=|insertAdjacentHTML\s*\(|document\.write(ln)?\s*\(|dangerouslySetInnerHTML|v-html=|\{@html |bypassSecurityTrust|(^|[^A-Za-z0-9_.])eval\s*\(|new Function\s*\('
  if($h){ W "raw-HTML/eval sink at $h — confirm the value is trusted or sanitized (web.md W6)" } else { P "no raw-HTML/eval sinks in source" }

  Write-Host "W10 CORS policy"
  $h = WGrep 'Access-Control-Allow-Origin[^A-Za-z]{1,6}\*|AllowAnyOrigin\s*\(|origin:\s*(true|["'']\*["''])' -IgnoreCase
  if($h){ W "wildcard/any-origin CORS at $h — never combine with credentials; use an allow-list (web.md W10)" } else { P "no wildcard CORS in source" }

  Write-Host "W11 Dependency lockfile"
  if(Test-Path -LiteralPath (Join-Path $Project 'package.json') -PathType Leaf){
    $lock = ""
    foreach($f in 'package-lock.json','npm-shrinkwrap.json','pnpm-lock.yaml','yarn.lock','bun.lock','bun.lockb'){ if(Test-Path -LiteralPath (Join-Path $Project $f) -PathType Leaf){ $lock = $f } }
    if($lock){ P "lockfile present ($lock)" } else { W "package.json without a lockfile — commit one and install from it in CI (web.md W11)" }
  } else { S "no package.json at the project root — check your ecosystem's lockfile by hand (web.md W11)" }

  Write-Host "W12 Secrets in source and client-exposed env vars"
  $h = WGrep '(^|[^A-Za-z0-9_])(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(SECRET|PASSWORD|PRIVATE_KEY)'
  if($h){ F "secret-named variable behind a client-exposed prefix at $h — it is inlined into the bundle (web.md W12)" } else { P "no secret-named client-exposed env vars" }
  $h = WGrep $script:SecretRe -IgnoreCase
  if($h){ W "secret-like literal at $h — confirm it is a publishable key, not a secret (web.md W12)" } else { P "no secret-like literals in source" }

  Write-Host "W13 Tokens in web storage"
  $h = WGrep '(localStorage|sessionStorage)\.setItem\s*\([^)]*(token|jwt|secret|password|session)' -IgnoreCase
  if($h){ W "credential-like value written to web storage at $h — readable by any script on the origin (web.md W13)" } else { P "no credential-like values written to web storage" }

  Write-Host "W16 Embedded web shell flags"
  $h = WGrep 'nodeIntegration:\s*true|contextIsolation:\s*false|webSecurity:\s*false|allowRunningInsecureContent:\s*true|[aA]llowUniversalAccessFromFileURLs\s*(\(|=)\s*true'
  if($h){ F "insecure Electron/WebView setting at $h (web.md W16)" } else { P "no insecure Electron/WebView settings in source" }
  $h = WGrep 'setWebContentsDebuggingEnabled\s*\(\s*true'
  if($h){ W "WebView debugging enabled at $h — confirm it is debug-build only (web.md W16)" }
}

# WebFrameworkChecks — server-side and framework escape hatches (references/web-frameworks.md)
# ponytail: one regex per line of source — a call split across lines, lower-case SQL keywords
# and query-builder misuse are not seen. A PASS here is a prompt to review, not proof.
function WebFrameworkChecks(){
  Write-Host "W1  TLS certificate verification disabled in code"
  $h = WGrep 'InsecureSkipVerify:\s*true|danger_accept_invalid_(certs|hostnames)\s*\(\s*true|DangerousAcceptAnyServerCertificateValidator|rejectUnauthorized:\s*false|NODE_TLS_REJECT_UNAUTHORIZED[^A-Za-z0-9]{1,6}0|CURLOPT_SSL_VERIFY(PEER|HOST)[^A-Za-z0-9]{1,6}(false|0)|["''`]verify["''`]\s*=>\s*false|verify\s*=\s*False'
  if($h){ F "TLS certificate verification disabled at $h — a network attacker can read and change that traffic (web.md W1)" } else { P "no disabled TLS certificate verification in source" }

  Write-Host "W5  CSRF protection switched off"
  $h = WGrep 'IgnoreAntiforgeryToken|DisableAntiforgery\s*\(|csrf_protection:\s*false|csrf_exempt|csrf\(\)\.disable|checkOrigin:\s*false'
  if($h){ W "CSRF protection switched off at $h — confirm the endpoint is not cookie-authenticated (web.md W5)" } else { P "no switched-off CSRF protection in source" }

  Write-Host "W6  Server-template raw-HTML escape hatches"
  $h = WGrep 'Html\.Raw\s*\(|\(MarkupString\)|new MarkupString\s*\(|template\.(HTML|HTMLAttr|JS|CSS|URL)\s*\(|\{!![^}]*!!\}|\|\s*(raw|safe)\s*(\}\}|%\}|\|)|autoescape\s+false|PreEscaped\s*\('
  if($h){ W "raw-HTML escape hatch at $h — confirm the value is trusted or sanitized (web.md W6)" } else { P "no server-template raw-HTML escape hatches in source" }

  Write-Host "W7  SQL built by string formatting"
  # Not flagged on purpose: tagged templates (sql`...`), positional placeholders ($1, ?) and
  # FromSql / FromSqlInterpolated, which all bind their values as parameters.
  $h = WGrep '(FromSqlRaw|ExecuteSqlRaw(Async)?)\s*\(\s*[$]@?"|(Sprintf|format!)\s*\(\s*["''`][^"''`]*(SELECT\s[^"`]*\sFROM|INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_.]+\s+SET|DELETE\s+FROM)\s|(^|[^A-Za-z0-9_$.])`[^`]*(SELECT\s[^"`]*\sFROM|INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_.]+\s+SET|DELETE\s+FROM)\s[^`]*[$]\{|"[^"]*(SELECT\s[^"`]*\sFROM|INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_.]+\s+SET|DELETE\s+FROM)\s[^"]*[$][A-Za-z_{]|(^|[^A-Za-z0-9_])[fF]"[^"]*(SELECT\s[^"`]*\sFROM|INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_.]+\s+SET|DELETE\s+FROM)\s[^"]*\{|(SELECT\s[^"`]*\sFROM|INSERT\s+INTO|UPDATE\s+[A-Za-z0-9_.]+\s+SET|DELETE\s+FROM)\s.*["''`]\s*[+.%]\s*[A-Za-z_$(]'
  if($h){ W "SQL built by string formatting at $h — bind the values as query parameters (web.md W7)" } else { P "no SQL built by string formatting in source" }

  Write-Host "W14 Debug mode and developer error pages"
  $h = WGrep 'APP_DEBUG\s*=\s*(true|1)|(^|[^A-Za-z0-9_])(DEBUG|debug)\s*=\s*True|display_errors[^A-Za-z0-9]{1,6}([Oo]n|1)|UseDeveloperExceptionPage\s*\(|DetailedErrors\s*=\s*true'
  if($h){ W "debug mode or developer error page at $h — confirm it cannot be on in production (web.md W14)" } else { P "no debug-mode switches in source" }
}

# WebArtifactChecks — in web mode -Artifact is the built static output directory
function WebArtifactChecks(){
  Write-Host ""
  if(-not $Artifact){ S "no -Artifact given: build-output checks (source maps, SRI, secrets in bundle) not run"; return }
  if(-not (Test-Path -LiteralPath $Artifact -PathType Container)){ W "-Artifact '$Artifact' is not a directory — in web mode pass the built output folder (dist/, build/, out/)"; return }
  Write-Host "Build output analysis ($Artifact)"
  $files = @(Get-ChildItem -Path $Artifact -Recurse -File -Force -ErrorAction SilentlyContinue)
  $html = @($files | Where-Object { $_.Name -like '*.html' })
  Write-Host "W12 Source maps in build output"
  $hit = Get-ChildItem -Path $Artifact -Recurse -File -Force -Filter *.map -ErrorAction SilentlyContinue | Select-Object -First 1
  if($hit){ W "source map shipped ($($hit.FullName)) — keep .map files off the public origin (web.md W12)" } else { P "no source maps in build output" }
  Write-Host "W12 Secrets in build output"
  $hit = $files | Where-Object { IsText $_ } | Select-String -Pattern $script:SecretRe -List -ErrorAction SilentlyContinue | Select-Object -First 1
  if($hit){ W "secret-like literal in $($hit.Path) — confirm it is a publishable key, not a secret (web.md W12)" } else { P "no secret-like literals in build output" }
  Write-Host "W11 Subresource integrity on cross-origin scripts"
  # ponytail: line-based — a <script> tag whose attributes span several lines is not seen.
  $hit = $html | Select-String -Pattern '<script[^>]*\ssrc=["'']?(https?:)?//[^>]*>' -AllMatches -ErrorAction SilentlyContinue |
         ForEach-Object { $_.Matches } | ForEach-Object { $_.Value } | Where-Object { $_ -cnotmatch 'integrity=' } | Select-Object -First 1
  if($hit){ W "cross-origin script without integrity: $hit (web.md W11)" } else { P "no cross-origin <script> without integrity in the HTML" }
  Write-Host "W2  Inline event handlers in HTML"
  $hit = $html | Select-String -Pattern '<[^>]+\son(click|load|error|submit|change|input|mouseover|focus|blur|key(up|down|press))\s*=' -List -ErrorAction SilentlyContinue | Select-Object -First 1
  if($hit){ W "inline event handler in $($hit.Path) — a strict CSP blocks these; move them to script files (web.md W2)" } else { P "no inline event handlers in HTML" }
}

# HdrVal <header-name> — value of the first such header in $script:WH (empty if absent)
function HdrVal($name){
  foreach($l in ($script:WH -split "`n")){ if($l -match ('^' + [regex]::Escape($name) + ':')){ return $l.Substring($l.IndexOf(':') + 1) } }
  return ""
}

# WebHeaderChecks <file> — <file> holds raw HTTP response headers (curl -sSI, or curl -D).
# When redirects were followed there are several header blocks; only the LAST is checked.
function WebHeaderChecks($file){
  $text = (Get-Content -LiteralPath $file -Raw) -replace "`r", ""
  $script:WH = @($text -split "\n\s*\n" | Where-Object { $_.Trim() }) | Select-Object -Last 1
  if(-not $script:WH){ $script:WH = "" }

  Write-Host "W1  HSTS"
  $v = HdrVal 'strict-transport-security'
  if(-not $v){ F "no Strict-Transport-Security header (web.md W1)" }
  else {
    $n = if($v -match 'max-age=(\d+)'){ $Matches[1] } else { "" }
    if($n -and ([decimal]$n -ge 31536000)){ P "HSTS max-age=$n" } else { W "HSTS max-age=$(if($n){$n}else{'0'}) is below one year (31536000) — raise it once HTTPS is stable (web.md W1)" }
  }

  Write-Host "W2  Content-Security-Policy"
  $csp = HdrVal 'content-security-policy'
  if(-not $csp){
    if(HdrVal 'content-security-policy-report-only'){ W "CSP is report-only — not enforced yet (web.md W2)" } else { F "no Content-Security-Policy header (web.md W2)" }
  } else {
    P "CSP header present"
    $ss = if($csp -match '(^|;)\s*script-src\s[^;]*'){ $Matches[0] } elseif($csp -match '(^|;)\s*default-src\s[^;]*'){ $Matches[0] } else { "" }
    if(-not $ss){ W "CSP has neither script-src nor default-src — scripts are unrestricted (web.md W2)" }
    else {
      if(($ss -match "'unsafe-inline'") -and ($ss -notmatch "'(nonce|sha(256|384|512))-")){ W "CSP allows 'unsafe-inline' scripts with no nonce/hash (web.md W2)" }
      if($ss -match "'unsafe-eval'"){ W "CSP allows 'unsafe-eval' (web.md W2)" }
    }
  }

  Write-Host "W3  Security headers"
  if($script:WH -match '(?m)^x-content-type-options:\s*nosniff'){ P "X-Content-Type-Options: nosniff" } else { F "missing X-Content-Type-Options: nosniff (web.md W3)" }
  if(HdrVal 'referrer-policy'){ P "Referrer-Policy set" } else { W "no Referrer-Policy (web.md W3)" }
  if(HdrVal 'permissions-policy'){ P "Permissions-Policy set" } else { W "no Permissions-Policy (web.md W3)" }
  if(($csp -match 'frame-ancestors') -or ($script:WH -match '(?m)^x-frame-options:\s*(deny|sameorigin)')){ P "framing restricted (frame-ancestors / X-Frame-Options)" } else { W "no frame-ancestors or X-Frame-Options — the page can be framed (web.md W3)" }
  if(HdrVal 'cross-origin-opener-policy'){ P "Cross-Origin-Opener-Policy set" } else { W "no Cross-Origin-Opener-Policy (web.md W3)" }
  if(HdrVal 'x-powered-by'){ W "X-Powered-By discloses the stack — remove it (web.md W3)" }

  Write-Host "W4  Cookie flags"
  $cookies = @($script:WH -split "`n" | Where-Object { $_ -match '^set-cookie:' })
  if($cookies.Count -eq 0){ S "no Set-Cookie on this response — save the headers of the login response to check cookie flags (web.md W4)" }
  else {
    foreach($line in $cookies){
      $name = ($line.Substring($line.IndexOf(':') + 1).TrimStart() -replace '=.*$', '')
      if($line -notmatch ';\s*secure\s*(;|$)'){ F "cookie '$name' lacks Secure (web.md W4)" }
      elseif(($name -match 'sess|sid|auth|token|jwt') -and ($name -notmatch 'csrf|xsrf') -and ($line -notmatch ';\s*httponly')){ F "session-like cookie '$name' lacks HttpOnly (web.md W4)" }
      elseif($line -notmatch ';\s*samesite='){ W "cookie '$name' has no SameSite attribute (web.md W4)" }
      else { P "cookie '$name' flags ok" }
    }
  }

  Write-Host "W10 CORS headers"
  if(($script:WH -match '(?m)^access-control-allow-origin:\s*\*') -and ($script:WH -match '(?m)^access-control-allow-credentials:\s*true')){ F "Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true (web.md W10)" } else { P "no wildcard-with-credentials CORS on this response" }
}

# WebUrlChecks — live checks for -Url; leaves the fetched headers in $script:WTMP ($null on failure)
function WebUrlChecks(){
  $script:WTMP = $null
  $curl = if(Have 'curl.exe'){ 'curl.exe' } elseif(Have 'curl'){ 'curl' } else { $null }
  if(-not $curl){ S "curl not found — save the headers yourself and pass -HeadersFile"; return }
  $nul = if($env:OS -eq 'Windows_NT'){ 'NUL' } else { '/dev/null' }
  if($Url -like 'https://*'){
    Write-Host "W1  HTTP to HTTPS redirect"
    $out = & $curl -sS --max-time 20 -o $nul -w '%{http_code} %{redirect_url}' ('http://' + $Url.Substring(8)) 2>$null
    if($LASTEXITCODE -ne 0){ $out = "" }
    $out = "$out"
    $code = ($out -split ' ', 2)[0]; $loc = if($out.Contains(' ')){ ($out -split ' ', 2)[1] } else { $out }
    if((-not $out) -or ($code -eq '000')){ P "plain HTTP is not served (connection failed)" }
    elseif(($code -match '^30[12378]$') -and ($loc -like 'https://*')){ P "plain HTTP redirects to HTTPS ($code)" }
    else { F "plain HTTP answered $code without redirecting to HTTPS (web.md W1)" }
  } else { W "-Url is not https — HSTS and cookie results below are not meaningful; test the deployed https origin" }
  $script:WTMP = [System.IO.Path]::GetTempFileName()
  & $curl -sS -L --max-redirs 5 --max-time 20 -o $nul -D $script:WTMP $Url 2>$null | Out-Null
  if($LASTEXITCODE -ne 0){ W "could not fetch $Url — header checks not run"; Remove-Item -LiteralPath $script:WTMP -Force; $script:WTMP = $null }
}

function WebManualChecks(){
  Write-Host ""
  Write-Host "Runtime checks (run against a deployed test environment):"
  S "W4  session id changes at login; the old id is rejected after logout"
  S "W5  cross-site POST without the anti-CSRF token → server responds 403"
  S "W6  submit <img src=x onerror=alert(1)> to every reflected/stored field → rendered as text"
  S "W7  injection strings / out-of-range values → 4xx from server-side validation"
  S "W8  step-up operation without a valid WebAuthn assertion → rejected by the server"
  S "W9  user A requests user B's object id → 403/404"
  S "W13 authenticated responses carry Cache-Control: no-store"
  S "W15 repeated failed logins → 429 / lockout"
}

function WebChecks(){
  Write-Host "platform: web (control set W1–W16 — references/web.md)"
  Write-Host ""
  WebSourceChecks
  WebFrameworkChecks
  WebArtifactChecks
  Write-Host ""
  if($Url){
    try {
      WebUrlChecks
      if($script:WTMP){ Write-Host "Response header analysis ($Url)"; WebHeaderChecks $script:WTMP }
    } finally { if($script:WTMP){ Remove-Item -LiteralPath $script:WTMP -Force -ErrorAction SilentlyContinue } }
  }
  elseif($HeadersFile -and (Test-Path -LiteralPath $HeadersFile -PathType Leaf)){ Write-Host "Response header analysis ($HeadersFile)"; WebHeaderChecks $HeadersFile }
  elseif($HeadersFile){ W "-HeadersFile '$HeadersFile' not found — header checks not run" }
  else { S "no -HeadersFile or -Url given: response-header checks (W1 W2 W3 W4 W10) not run" }
  WebManualChecks
}

Write-Host "== app-hardening verify (Windows) =="
Write-Host "project:  $Project"
Write-Host ("artifact: " + $(if($Artifact){$Artifact}else{"<none>"}))
Write-Host "crypto:   $CryptoProfile"
Write-Host ""
if($Platform -eq "web"){ WebChecks; Finish }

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
$h=PGrep 'TpmAttest|DeviceHealthAttestation|IntegrityManager|PlayIntegrity|DCAppAttestService|tpm2_quote|attestKey|setAttestationChallenge'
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
           Where-Object { $_.FullName -notmatch $script:SkillExcl -and (IsText $_) } |
           Select-String -Pattern '<pin[ />]' -AllMatches -ErrorAction SilentlyContinue |
           ForEach-Object { $_.Matches.Count } | Measure-Object -Sum).Sum
  if(-not (($pins -ge 2) -or (PGrep 'backup[ _-]?pin|secondary[ _-]?pin'))){ W "C11 partial: confirm a BACKUP pin + expiry exist (single pin = outage risk)" }
}elseif($Tier -eq "1"){ W "no TLS pinning — C11 (acceptable only if this T1 app makes no network calls; an app that calls a server needs C11 at every tier)" }
else{ F "no TLS pinning found — C11 (required for any app that calls a server; pass -Tier 1 only for a T1 app that makes no network calls)" }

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
       Where-Object { $_.FullName -notmatch $script:SkillExcl -and (IsText $_) } |
       Select-String -Pattern '(api[_-]?key|client[_-]?secret|bearer)["'' ]{0,3}[:=]["'' ]{0,3}[A-Za-z0-9_\-]{16,}' -List |
       Where-Object { $_.Path -notmatch '[\\/](test|example|sample)[\\/]' } | Select-Object -First 1
if($sec){ F "hardcoded secret-like literal found ($($sec.Path):$($sec.LineNumber)) — C3/C16" } else { P "no hardcoded secret-like literals in source" }

# ---- Crypto inventory (playbook Appendix B) ------------------------------------
# NSA advisory PP-26-4956 step 1. default profile: the mitigate-now list FAILs, deprecated
# curves WARN, the rest is INFO (not counted). cnsa profile: every finding WARNs or FAILs.
# Name-based scan: read the file it names before acting.
Write-Host "Crypto inventory (playbook Appendix B, profile: $CryptoProfile)"
function Inv($sev, $label, $pattern){
  $h = PGrep $pattern
  if(-not $h){ return }
  if($CryptoProfile -ne "cnsa"){ I "$label in use ($h) — allowed in the default profile, not CNSA-approved" }
  elseif($sev -eq "F"){ F "$label in use ($h) — not CNSA-approved (Appendix B)" }
  else{ W "$label in use ($h) — not CNSA-approved (Appendix B)" }
}
# Curves below 384 bits (NIST: deprecated since 2026-12-30, no new signatures or key
# establishment after 2027-12-31). default profile: WARN. cnsa profile: as Inv.
function InvDep($sev, $label, $pattern){
  $h = PGrep $pattern
  if(-not $h){ return }
  if($CryptoProfile -ne "cnsa"){ W "$label in use ($h) — deprecated curve, no new use after 2027-12-31: record a dated plan (Appendix B)" }
  elseif($sev -eq "F"){ F "$label in use ($h) — not CNSA-approved (Appendix B)" }
  else{ W "$label in use ($h) — not CNSA-approved (Appendix B)" }
}
$NB = '(^|[^A-Za-z0-9])'; $NE = '([^A-Za-z0-9]|$)'
# ([^M]|$): an RFC 10024 hybrid group name (SecP256r1MLKEM768, X25519MLKEM768) is not a hit.
InvDep "F" "P-256 curve" ('secp256r1([^M]|$)|prime256v1|' + $NB + '(ECDsa|ECDH_?|nist)?P-?256' + $NE)
InvDep "F" "other curve outside P-384/P-521 (secp256k1, P-224, Brainpool, binary curves)" ('secp224[rk]1|secp256k1|k256::|brainpoolP?(224|256|320|384|512)|sect(233|239|283)[rk]1|prime239v[123]|nist[- ]?[kb]-?(233|283)|' + $NB + '(ECDsa|ECDH_?|nist)?P-?224' + $NE)
Inv "F" "RSA below 3072 bits" 'RSA.{0,12}(1024|2048)|(1024|2048).{0,12}RSA'
# Mitigate-now list (USG joint statement, 2026-12-30): FAIL in every profile.
function InvNow($label, $pattern){ $h = PGrep $pattern; if($h){ F "$label in use ($h) — mitigate now in every profile (Appendix B.2)" } }
InvNow "DSA" ('(^|[^A-Za-z0-9-])DSA' + $NE + '|withDSA|ssh-dss')
InvNow "deprecated Diffie-Hellman group" 'modp(768|1024|1536)|modp2048s(224|256)|DH_GROUP_(768|1024|1536)_BIT_MODP|DH_get_(1024_160|2048_224|2048_256)|diffie-hellman-group1-sha1|dh[-_ ]?group[-_ :=]{0,3}(1|2|5|22|23|24)([^0-9]|$)|DiffieHellmanGroup[^A-Za-z0-9]{0,4}group(1|2|5)([^0-9]|$)'
InvNow "elliptic curve below 224 bits (P-192 and older)" ('secp(112|128|160|192)[rk][12]|prime192v[123]|sect(113|131|163|193)[rk][12]|nist[- ]?[kb]-?163|brainpoolP?(160|192)|(ECDsa|ECDH_?|nist)P-?192' + $NE + '|' + $NB + 'P-192' + $NE)
InvNow "pairing-based cryptography" ('BN254|alt_?bn128|' + $NB + 'bn256' + $NE + '|BLS12[-_]?(377|381)|Groth16|' + $NB + 'KZG' + $NE + '|bilinear[-_ ]pairing|pairing[-_ ]friendly')
InvDep "W" "Curve25519 family (Ed25519/X25519 outside an RFC 10024 hybrid)" 'Ed25519|Curve25519|X25519([^M]|$)'
Inv "W" "SHA-256 (CNSA wants SHA-384/512; record platform-fixed digests as residual risk)" 'SHA-?256'
$h = PGrep ('ML-?KEM|ML-?DSA|XMSS|' + $NB + 'LMS' + $NE)
if($h){ if($CryptoProfile -eq "cnsa"){ P "post-quantum algorithm referenced ($h)" } else { I "post-quantum algorithm referenced ($h)" } }
elseif($CryptoProfile -eq "cnsa"){ W "no post-quantum algorithm referenced — CNSA 2.0 target not met; record the CNSA 1.0 interim as residual risk" }
else{ I "no post-quantum algorithm referenced" }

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
S "C11 handshake with the production endpoint → TLS 1.3 and a PQ or RFC 10024 hybrid group; classical-only is a finding to record"
S "C13 screenshot/record a protected window → blank/blocked"
S "C15 invoke a gated op without Windows Hello → key unusable"

# ---- Summary -------------------------------------------------------------------
Finish
