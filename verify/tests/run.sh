#!/usr/bin/env bash
# run.sh — fixture tests for verify.sh.   Usage: verify/tests/run.sh   (exit 1 on any failure)
# Each case runs the harness against a fixture and matches fixed substrings of its output.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
VERIFY="$HERE/../verify.sh"
# Run from a temp copy: the harness skips directories named verify/ and fixtures/.
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
cp -R "$HERE/fixtures/." "$WORK/"
ok=0; bad=0; OUT=""; RC=0
run(){ OUT="$(bash "$VERIFY" "$@" 2>&1)"; RC=$?; }
t(){ if [ "$2" = 0 ]; then ok=$((ok+1)); printf 'ok - %s\n' "$1"; else bad=$((bad+1)); printf 'not ok - %s\n' "$1"; printf '%s\n' "$OUT" | sed 's/^/    | /'; fi; }
has(){ case "$OUT" in *"$1"*) return 0;; *) return 1;; esac; }   # fixed substring, no regex
expect(){ has "$2"; t "$1" $?; }
refute(){ if has "$2"; then t "$1" 1; else t "$1" 0; fi; }
expect_rc(){ if [ "$RC" = "$2" ]; then t "$1" 0; else t "$1" 1; fi; }

# ---- web mode: source scans ----------------------------------------------------
run --platform web --project "$WORK/web-clean"
expect_rc "web-clean-exit-0" 0
expect    "web-clean-banner" "platform: web"
refute    "web-clean-no-native-checks" "C11 TLS pinning"
expect    "web-clean-w6-pass" "[PASS] no raw-HTML/eval sinks in source"
expect    "web-clean-w11-lockfile-pass" "[PASS] lockfile present (package-lock.json)"
expect    "web-clean-w16-pass" "[PASS] no insecure Electron/WebView settings in source"
expect    "web-clean-manual-list" "[SKIP] W9  user A requests user B's object id"

run --platform web --project "$WORK/web-bad"
expect_rc "web-bad-exit-1" 1
expect    "web-bad-w6-warn" "[WARN] raw-HTML/eval sink at"
expect    "web-bad-w10-warn" "[WARN] wildcard/any-origin CORS at"
expect    "web-bad-w11-lockfile-warn" "[WARN] package.json without a lockfile"
expect    "web-bad-w12-env-fail" "[FAIL] secret-named variable behind a client-exposed prefix"
expect    "web-bad-w12-literal-warn" "[WARN] secret-like literal at"
expect    "web-bad-w13-warn" "[WARN] credential-like value written to web storage"
expect    "web-bad-w16-fail" "[FAIL] insecure Electron/WebView setting at"

# ---- argument handling + native mode untouched ---------------------------------
run --platform ios --project "$WORK/web-clean"
expect_rc "bad-platform-exit-2" 2
run --help
expect    "help-lists-web" "--platform web"
run --project "$WORK/web-clean" --tier 1
expect    "native-default-runs-c-checks" "C11 TLS pinning"
refute    "native-default-no-web-banner" "platform: web"

# ---- web mode: build output (--artifact <dir>) ---------------------------------
run --platform web --project "$WORK/web-clean" --artifact "$WORK/dist-clean"
expect_rc "dist-clean-exit-0" 0
expect    "dist-clean-no-maps" "[PASS] no source maps in build output"
expect    "dist-clean-no-secrets" "[PASS] no secret-like literals in build output"
expect    "dist-clean-sri-pass" "[PASS] no cross-origin <script> without integrity in the HTML"
expect    "dist-clean-no-inline-handlers" "[PASS] no inline event handlers in HTML"
run --platform web --project "$WORK/web-clean" --artifact "$WORK/dist-bad"
expect_rc "dist-bad-exit-0-warn-only" 0
expect    "dist-bad-map-warn" "[WARN] source map shipped"
expect    "dist-bad-secret-warn" "[WARN] secret-like literal in"
expect    "dist-bad-sri-warn" "[WARN] cross-origin script without integrity"
expect    "dist-bad-inline-handler-warn" "[WARN] inline event handler in"
run --platform web --project "$WORK/web-clean" --artifact "$WORK/dist-clean/index.html"
expect    "artifact-not-a-dir-warn" "is not a directory"
run --platform web --project "$WORK/web-clean"
expect    "no-artifact-skip" "[SKIP] no --artifact given: build-output checks"

# ---- web mode: response headers (--headers-file) -------------------------------
run --platform web --project "$WORK/web-clean" --headers-file "$WORK/headers-good.txt"
expect_rc "headers-good-exit-0" 0
expect    "headers-good-hsts" "[PASS] HSTS max-age=63072000"
expect    "headers-good-csp" "[PASS] CSP header present"
expect    "headers-good-nosniff" "[PASS] X-Content-Type-Options: nosniff"
expect    "headers-good-framing" "[PASS] framing restricted"
expect    "headers-good-cookie" "[PASS] cookie '__Host-session' flags ok"
refute    "headers-good-no-warn" "[WARN]"
run --platform web --project "$WORK/web-clean" --headers-file "$WORK/headers-bad.txt"
expect_rc "headers-bad-exit-1" 1
expect    "headers-bad-hsts-short" "[WARN] HSTS max-age=300 is below one year"
expect    "headers-bad-no-csp" "[FAIL] no Content-Security-Policy header"
expect    "headers-bad-no-nosniff" "[FAIL] missing X-Content-Type-Options: nosniff"
expect    "headers-bad-framing" "[WARN] no frame-ancestors or X-Frame-Options"
expect    "headers-bad-powered-by" "[WARN] X-Powered-By discloses the stack"
expect    "headers-bad-cookie-secure" "[FAIL] cookie 'sessionid' lacks Secure"
expect    "headers-bad-cookie-samesite" "[WARN] cookie 'theme' has no SameSite attribute"
expect    "headers-bad-cookie-httponly" "[FAIL] session-like cookie 'auth_token' lacks HttpOnly"
refute    "headers-bad-csrf-cookie-not-flagged" "cookie 'XSRF-TOKEN' lacks"
expect    "headers-bad-cors" "[FAIL] Access-Control-Allow-Origin: * together with"
run --platform web --project "$WORK/web-clean" --headers-file "$WORK/headers-redirect.txt"
expect_rc "headers-redirect-last-block-only-exit-0" 0
expect    "headers-redirect-hsts" "[PASS] HSTS max-age=63072000"
refute    "headers-redirect-ignores-first-block" "X-Powered-By"
run --platform web --project "$WORK/web-clean" --headers-file "$WORK/headers-reportonly.txt"
expect    "headers-reportonly-warn" "[WARN] CSP is report-only"
run --platform web --project "$WORK/web-clean" --headers-file "$WORK/headers-weakcsp.txt"
expect    "headers-weakcsp-inline" "[WARN] CSP allows 'unsafe-inline' scripts with no nonce/hash"
expect    "headers-weakcsp-eval" "[WARN] CSP allows 'unsafe-eval'"
run --platform web --project "$WORK/web-clean" --headers-file "$WORK/nope.txt"
expect    "headers-file-missing-warn" "not found — header checks not run"
run --platform web --project "$WORK/web-clean" --headers-file "$WORK/headers-good.txt" --url https://example.com
expect_rc "headers-and-url-exit-2" 2
run --platform web --project "$WORK/web-clean"
expect    "no-headers-skip" "[SKIP] no --headers-file or --url given"

# ---- web mode: framework and server-side escape hatches -------------------------
run --platform web --project "$WORK/fw-clean"
expect_rc "fw-clean-exit-0" 0
expect    "fw-clean-w1-pass" "[PASS] no disabled TLS certificate verification in source"
expect    "fw-clean-w5-pass" "[PASS] no switched-off CSRF protection in source"
expect    "fw-clean-w6-jsx-double-negation-pass" "[PASS] no server-template raw-HTML escape hatches in source"
expect    "fw-clean-w7-bound-parameters-pass" "[PASS] no SQL built by string formatting in source"
expect    "fw-clean-w14-pass" "[PASS] no debug-mode switches in source"
run --platform web --project "$WORK/fw-dotnet"
expect_rc "fw-dotnet-exit-1" 1
expect    "fw-dotnet-w1-fail" "[FAIL] TLS certificate verification disabled at"
expect    "fw-dotnet-w5-warn" "[WARN] CSRF protection switched off at"
expect    "fw-dotnet-w6-warn" "[WARN] raw-HTML escape hatch at"
expect    "fw-dotnet-w7-warn" "[WARN] SQL built by string formatting at"
expect    "fw-dotnet-w14-warn" "[WARN] debug mode or developer error page at"
run --platform web --project "$WORK/fw-go"
expect_rc "fw-go-exit-1" 1
expect    "fw-go-w1-fail" "[FAIL] TLS certificate verification disabled at"
expect    "fw-go-w6-warn" "[WARN] raw-HTML escape hatch at"
expect    "fw-go-w7-warn" "[WARN] SQL built by string formatting at"
run --platform web --project "$WORK/fw-rust"
expect_rc "fw-rust-exit-1" 1
expect    "fw-rust-w1-fail" "[FAIL] TLS certificate verification disabled at"
expect    "fw-rust-w7-warn" "[WARN] SQL built by string formatting at"
run --platform web --project "$WORK/fw-php"
expect_rc "fw-php-exit-1" 1
expect    "fw-php-w1-fail" "[FAIL] TLS certificate verification disabled at"
expect    "fw-php-w5-warn" "[WARN] CSRF protection switched off at"
expect    "fw-php-w6-warn" "[WARN] raw-HTML escape hatch at"
expect    "fw-php-w7-warn" "[WARN] SQL built by string formatting at"
expect    "fw-php-w14-warn" "[WARN] debug mode or developer error page at"
run --platform web --project "$WORK/fw-node"
expect_rc "fw-node-exit-1" 1
expect    "fw-node-w1-fail" "[FAIL] TLS certificate verification disabled at"
expect    "fw-node-w7-warn" "[WARN] SQL built by string formatting at"
run --platform web --project "$WORK/web-clean"
expect    "web-clean-framework-checks-pass" "[PASS] no SQL built by string formatting in source"
# A binary file (NUL byte) is skipped, like grep -I: its bytes may match but it is not source.
cp -R "$WORK/web-clean" "$WORK/bin-proj"; { printf '\0\n'; sed -n 2p "$WORK/fw-node/server.js"; } > "$WORK/bin-proj/data.bin"
run --platform web --project "$WORK/bin-proj"
expect_rc "web-binary-file-skipped" 0

echo
echo "$ok passed, $bad failed"
[ "$bad" -eq 0 ]
