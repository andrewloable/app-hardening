#!/usr/bin/env pwsh
# run.ps1 — fixture tests for verify.ps1 (port of run.sh).   Usage: pwsh verify/tests/run.ps1   (exit 1 on any failure)
# Same cases as run.sh minus help-lists-web; expected strings use the PowerShell flag names
# (-Artifact, -HeadersFile, -Url) exactly as verify.ps1 prints them.
$verify = Join-Path $PSScriptRoot '..' 'verify.ps1'
# Run from a temp copy: the harness skips directories named verify/ and fixtures/.
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("app-hardening-tests-" + [System.IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $work | Out-Null
$script:ok = 0; $script:bad = 0; $script:OUT = ""; $script:RC = 0
function Run { $script:OUT = (& pwsh -NoProfile -File $verify @args 2>&1 | Out-String); $script:RC = $LASTEXITCODE }
function T($name, $good){
  if($good){ $script:ok++; Write-Output "ok - $name" }
  else { $script:bad++; Write-Output "not ok - $name"; $script:OUT -split "`n" | ForEach-Object { Write-Output "    | $_" } }
}
function Has($s){ $script:OUT.Contains($s) }                       # fixed substring, no regex
function Expect($name, $s){ T $name (Has $s) }
function Refute($name, $s){ T $name (-not (Has $s)) }
function ExpectRc($name, $code){ T $name ($script:RC -eq $code) }

try {
Copy-Item -Path (Join-Path $PSScriptRoot 'fixtures' '*') -Destination $work -Recurse
# ---- web mode: source scans ----------------------------------------------------
Run -Platform 'web' -Project "$work/web-clean"
ExpectRc 'web-clean-exit-0' 0
Expect 'web-clean-banner' 'platform: web'
Refute 'web-clean-no-native-checks' 'C11 TLS pinning'
Expect 'web-clean-w6-pass' '[PASS] no raw-HTML/eval sinks in source'
Expect 'web-clean-w11-lockfile-pass' '[PASS] lockfile present (package-lock.json)'
Expect 'web-clean-w16-pass' '[PASS] no insecure Electron/WebView settings in source'
Expect 'web-clean-manual-list' '[SKIP] W9  user A requests user B''s object id'

Run -Platform 'web' -Project "$work/web-bad"
ExpectRc 'web-bad-exit-1' 1
Expect 'web-bad-w6-warn' '[WARN] raw-HTML/eval sink at'
Expect 'web-bad-w10-warn' '[WARN] wildcard/any-origin CORS at'
Expect 'web-bad-w11-lockfile-warn' '[WARN] package.json without a lockfile'
Expect 'web-bad-w12-env-fail' '[FAIL] secret-named variable behind a client-exposed prefix'
Expect 'web-bad-w12-literal-warn' '[WARN] secret-like literal at'
Expect 'web-bad-w13-warn' '[WARN] credential-like value written to web storage'
Expect 'web-bad-w16-fail' '[FAIL] insecure Electron/WebView setting at'

# ---- argument handling + native mode untouched ---------------------------------
Run -Platform 'ios' -Project "$work/web-clean"
ExpectRc 'bad-platform-exit-2' 2
Run -Project "$work/web-clean" -Tier '1'
Expect 'native-default-runs-c-checks' 'C11 TLS pinning'
Refute 'native-default-no-web-banner' 'platform: web'

# ---- web mode: build output (-Artifact <dir>) ---------------------------------
Run -Platform 'web' -Project "$work/web-clean" -Artifact "$work/dist-clean"
ExpectRc 'dist-clean-exit-0' 0
Expect 'dist-clean-no-maps' '[PASS] no source maps in build output'
Expect 'dist-clean-no-secrets' '[PASS] no secret-like literals in build output'
Expect 'dist-clean-sri-pass' '[PASS] no cross-origin <script> without integrity in the HTML'
Expect 'dist-clean-no-inline-handlers' '[PASS] no inline event handlers in HTML'
Run -Platform 'web' -Project "$work/web-clean" -Artifact "$work/dist-bad"
ExpectRc 'dist-bad-exit-0-warn-only' 0
Expect 'dist-bad-map-warn' '[WARN] source map shipped'
Expect 'dist-bad-secret-warn' '[WARN] secret-like literal in'
Expect 'dist-bad-sri-warn' '[WARN] cross-origin script without integrity'
Expect 'dist-bad-inline-handler-warn' '[WARN] inline event handler in'
Run -Platform 'web' -Project "$work/web-clean" -Artifact "$work/dist-clean/index.html"
Expect 'artifact-not-a-dir-warn' 'is not a directory'
Run -Platform 'web' -Project "$work/web-clean"
Expect 'no-artifact-skip' '[SKIP] no -Artifact given: build-output checks'

# ---- web mode: response headers (-HeadersFile) -------------------------------
Run -Platform 'web' -Project "$work/web-clean" -HeadersFile "$work/headers-good.txt"
ExpectRc 'headers-good-exit-0' 0
Expect 'headers-good-hsts' '[PASS] HSTS max-age=63072000'
Expect 'headers-good-csp' '[PASS] CSP header present'
Expect 'headers-good-nosniff' '[PASS] X-Content-Type-Options: nosniff'
Expect 'headers-good-framing' '[PASS] framing restricted'
Expect 'headers-good-cookie' '[PASS] cookie ''__Host-session'' flags ok'
Refute 'headers-good-no-warn' '[WARN]'
Run -Platform 'web' -Project "$work/web-clean" -HeadersFile "$work/headers-bad.txt"
ExpectRc 'headers-bad-exit-1' 1
Expect 'headers-bad-hsts-short' '[WARN] HSTS max-age=300 is below one year'
Expect 'headers-bad-no-csp' '[FAIL] no Content-Security-Policy header'
Expect 'headers-bad-no-nosniff' '[FAIL] missing X-Content-Type-Options: nosniff'
Expect 'headers-bad-framing' '[WARN] no frame-ancestors or X-Frame-Options'
Expect 'headers-bad-powered-by' '[WARN] X-Powered-By discloses the stack'
Expect 'headers-bad-cookie-secure' '[FAIL] cookie ''sessionid'' lacks Secure'
Expect 'headers-bad-cookie-samesite' '[WARN] cookie ''theme'' has no SameSite attribute'
Expect 'headers-bad-cookie-httponly' '[FAIL] session-like cookie ''auth_token'' lacks HttpOnly'
Refute 'headers-bad-csrf-cookie-not-flagged' 'cookie ''XSRF-TOKEN'' lacks'
Expect 'headers-bad-cors' '[FAIL] Access-Control-Allow-Origin: * together with'
Run -Platform 'web' -Project "$work/web-clean" -HeadersFile "$work/headers-redirect.txt"
ExpectRc 'headers-redirect-last-block-only-exit-0' 0
Expect 'headers-redirect-hsts' '[PASS] HSTS max-age=63072000'
Refute 'headers-redirect-ignores-first-block' 'X-Powered-By'
Run -Platform 'web' -Project "$work/web-clean" -HeadersFile "$work/headers-reportonly.txt"
Expect 'headers-reportonly-warn' '[WARN] CSP is report-only'
Run -Platform 'web' -Project "$work/web-clean" -HeadersFile "$work/headers-weakcsp.txt"
Expect 'headers-weakcsp-inline' '[WARN] CSP allows ''unsafe-inline'' scripts with no nonce/hash'
Expect 'headers-weakcsp-eval' '[WARN] CSP allows ''unsafe-eval'''
Run -Platform 'web' -Project "$work/web-clean" -HeadersFile "$work/nope.txt"
Expect 'headers-file-missing-warn' 'header checks not run'
Run -Platform 'web' -Project "$work/web-clean" -HeadersFile "$work/headers-good.txt" -Url 'https://example.com'
ExpectRc 'headers-and-url-exit-2' 2
Run -Platform 'web' -Project "$work/web-clean"
Expect 'no-headers-skip' '[SKIP] no -HeadersFile or -Url given'

# ---- web mode: framework and server-side escape hatches -------------------------
Run -Platform 'web' -Project "$work/fw-clean"
ExpectRc 'fw-clean-exit-0' 0
Expect 'fw-clean-w1-pass' '[PASS] no disabled TLS certificate verification in source'
Expect 'fw-clean-w5-pass' '[PASS] no switched-off CSRF protection in source'
Expect 'fw-clean-w6-jsx-double-negation-pass' '[PASS] no server-template raw-HTML escape hatches in source'
Expect 'fw-clean-w7-bound-parameters-pass' '[PASS] no SQL built by string formatting in source'
Expect 'fw-clean-w14-pass' '[PASS] no debug-mode switches in source'
Run -Platform 'web' -Project "$work/fw-dotnet"
ExpectRc 'fw-dotnet-exit-1' 1
Expect 'fw-dotnet-w1-fail' '[FAIL] TLS certificate verification disabled at'
Expect 'fw-dotnet-w5-warn' '[WARN] CSRF protection switched off at'
Expect 'fw-dotnet-w6-warn' '[WARN] raw-HTML escape hatch at'
Expect 'fw-dotnet-w7-warn' '[WARN] SQL built by string formatting at'
Expect 'fw-dotnet-w14-warn' '[WARN] debug mode or developer error page at'
Run -Platform 'web' -Project "$work/fw-go"
ExpectRc 'fw-go-exit-1' 1
Expect 'fw-go-w1-fail' '[FAIL] TLS certificate verification disabled at'
Expect 'fw-go-w6-warn' '[WARN] raw-HTML escape hatch at'
Expect 'fw-go-w7-warn' '[WARN] SQL built by string formatting at'
Run -Platform 'web' -Project "$work/fw-rust"
ExpectRc 'fw-rust-exit-1' 1
Expect 'fw-rust-w1-fail' '[FAIL] TLS certificate verification disabled at'
Expect 'fw-rust-w7-warn' '[WARN] SQL built by string formatting at'
Run -Platform 'web' -Project "$work/fw-php"
ExpectRc 'fw-php-exit-1' 1
Expect 'fw-php-w1-fail' '[FAIL] TLS certificate verification disabled at'
Expect 'fw-php-w5-warn' '[WARN] CSRF protection switched off at'
Expect 'fw-php-w6-warn' '[WARN] raw-HTML escape hatch at'
Expect 'fw-php-w7-warn' '[WARN] SQL built by string formatting at'
Expect 'fw-php-w14-warn' '[WARN] debug mode or developer error page at'
Run -Platform 'web' -Project "$work/fw-node"
ExpectRc 'fw-node-exit-1' 1
Expect 'fw-node-w1-fail' '[FAIL] TLS certificate verification disabled at'
Expect 'fw-node-w7-warn' '[WARN] SQL built by string formatting at'
Run -Platform 'web' -Project "$work/web-clean"
Expect 'web-clean-framework-checks-pass' '[PASS] no SQL built by string formatting in source'
# A binary file (NUL byte) is skipped, like grep -I: its bytes may match but it is not source.
Copy-Item -Path "$work/web-clean" -Destination "$work/bin-proj" -Recurse
$line = (Get-Content "$work/fw-node/server.js")[1]
[IO.File]::WriteAllBytes("$work/bin-proj/data.bin", [byte[]](@(0, 10) + [Text.Encoding]::UTF8.GetBytes("$line`n")))
Run -Platform 'web' -Project "$work/bin-proj"
ExpectRc 'web-binary-file-skipped' 0
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }

Write-Output ""
Write-Output "$($script:ok) passed, $($script:bad) failed"
if($script:bad -gt 0){ exit 1 } else { exit 0 }
