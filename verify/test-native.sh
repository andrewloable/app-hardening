#!/usr/bin/env bash
# test-native.sh — regression tests for verify.sh's native (C1–C16) checks.
# Usage: verify/test-native.sh        Exit 0 = every case passed.
# Builds its fixtures in a temp dir and removes them; needs bash, awk, grep, strings, file.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
V="$HERE/verify.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
ok=0; bad=0

# Stub Android tools: each prints the file named by $DUMP_FILE, like a manifest dump would.
mkdir -p "$T/bin" "$T/empty"
printf '#!/bin/sh\ncat "$DUMP_FILE"\n' > "$T/bin/aapt2"
cp "$T/bin/aapt2" "$T/bin/aapt"; cp "$T/bin/aapt2" "$T/bin/bundletool"
chmod +x "$T/bin/aapt2" "$T/bin/aapt" "$T/bin/bundletool"

# ~2 MB of filler: far larger than a pipe buffer, so a reader that stops early breaks the writer.
filler(){ awk 'BEGIN{for(i=0;i<40000;i++) print "filler line " i " ......................................"}'; }
{ echo 'A: android:debuggable(0x0101000f)=true'; echo 'A: android:allowBackup(0x01010280)=false'; filler; } > "$T/big-debuggable.txt"
{ echo 'A: android:debuggable(0x0101000f)=true'; echo 'A: android:allowBackup(0x01010280)=false'; } > "$T/small-debuggable.txt"
echo 'A: android:allowBackup(0x01010280)=false' > "$T/clean-manifest.txt"
{ echo 'https://api.example.com/v1/users'; filler; } > "$T/endpoint.apk"
cp "$T/endpoint.apk" "$T/endpoint.aab"; cp "$T/endpoint.apk" "$T/endpoint.ipa"
echo 'nothing to see here' > "$T/plain.apk"; cp "$T/plain.apk" "$T/plain.aab"
mkdir -p "$T/secrets/src" "$T/onesecret/src"
awk 'BEGIN{for(i=0;i<6000;i++) print "api_key = \"FAKEFAKEFAKEFAKE" i "\""}' > "$T/secrets/src/config.txt"
echo 'api_key = "FAKEFAKEFAKEFAKE0"' > "$T/onesecret/src/config.txt"

# run <dump-file> <verify.sh args...>: sets $OUT and $RC. --tier 1 keeps the unrelated
# "no TLS pinning" check a WARN, so the exit code reflects only the case under test.
run(){ local dump="$1"; shift; OUT="$(DUMP_FILE="$dump" PATH="$T/bin:$PATH" bash "$V" --tier 1 "$@" 2>&1)"; RC=$?; }
# check <name> <expected-exit> <text that must appear> [<text that must NOT appear>]
check(){
  local name="$1" rc="$2" yes="$3" no="${4:-}" good=1
  [ "$RC" = "$rc" ] || good=0
  case "$OUT" in *"$yes"*) ;; *) good=0;; esac
  if [ -n "$no" ]; then case "$OUT" in *"$no"*) good=0;; esac; fi
  if [ "$good" = 1 ]; then echo "ok   $name"; ok=$((ok+1)); else echo "not ok $name (exit $RC)"; bad=$((bad+1)); fi
}

# ---- large inputs: a match near the start of a big stream must still count ----
run "$T/big-debuggable.txt" --project "$T/empty" --artifact "$T/plain.apk"
check apk-large-manifest-debuggable-fails 1 '[FAIL] debuggable=true in release' '[PASS] debuggable not enabled'
check apk-large-manifest-allowbackup-passes 1 '[PASS] allowBackup=false' '[WARN] allowBackup not false'
run "$T/big-debuggable.txt" --project "$T/empty" --artifact "$T/plain.aab"
check aab-large-manifest-debuggable-fails 1 '[FAIL] debuggable=true in release' '[PASS] debuggable not enabled'
run "$T/clean-manifest.txt" --project "$T/empty" --artifact "$T/endpoint.apk"
check apk-large-endpoint-strings-warn 0 '[WARN] API endpoint strings present in APK' 'no obvious API-secret strings in APK'
run "$T/clean-manifest.txt" --project "$T/empty" --artifact "$T/endpoint.aab"
check aab-large-endpoint-strings-warn 0 '[WARN] API endpoint strings present in AAB' 'no obvious API-secret strings in AAB'
run "$T/clean-manifest.txt" --project "$T/empty" --artifact "$T/endpoint.ipa"
check ipa-large-endpoint-strings-warn 0 '[WARN] API endpoint strings present in IPA' 'no obvious API-secret strings in IPA'
run "$T/clean-manifest.txt" --project "$T/secrets"
check source-many-secret-literals-fail 1 '[FAIL] hardcoded secret-like literal found in source' 'no hardcoded secret-like literals'

# ---- small inputs: same answers as before the fix ----
run "$T/small-debuggable.txt" --project "$T/empty" --artifact "$T/plain.apk"
check apk-small-manifest-debuggable-fails 1 '[FAIL] debuggable=true in release'
run "$T/clean-manifest.txt" --project "$T/empty" --artifact "$T/plain.apk"
check apk-clean-manifest-passes 0 '[PASS] debuggable not enabled' '[FAIL]'
check apk-no-endpoint-strings-pass 0 '[PASS] no obvious API-secret strings in APK'
run "$T/clean-manifest.txt" --project "$T/onesecret"
check source-one-secret-literal-fails 1 '[FAIL] hardcoded secret-like literal found in source'
run "$T/clean-manifest.txt" --project "$T/empty"
check source-no-secret-literals-pass 0 '[PASS] no hardcoded secret-like literals in source' '[FAIL]'

# ---- presence checks: a comment or a debug-only value is not a control ----
# proj <name> <file> <one line of content>: a project holding exactly that one file
proj(){ mkdir -p "$T/$1"; printf '%s\n' "$3" > "$T/$1/$2"; }
proj p-todo App.swift '// TODO: add DCAppAttestService someday'
proj p-prose notes.txt 'we should add attestation someday'
proj p-attest App.swift 'let blob = try await DCAppAttestService.shared.attestKey(keyId, clientDataHash: hash)'
proj p-onone project.pbxproj '				SWIFT_OPTIMIZATION_LEVEL = "-Onone";'
proj p-opt project.pbxproj '				SWIFT_OPTIMIZATION_LEVEL = "-O";'
proj p-xcconfig Release.xcconfig 'SWIFT_OPTIMIZATION_LEVEL = -O'
proj p-pin-off Net.kt '    // .certificatePinner(CertificatePinner.Builder().add(host, pin).build())'
proj p-pin-on Net.kt '    .certificatePinner(CertificatePinner.Builder().add(host, pin).build())'
proj p-define guard.c '#define DENY PT_DENY_ATTACH'
mkdir -p "$T/p-mixed"; printf '%s\n' '// uses PT_DENY_ATTACH below' 'ptrace(PT_DENY_ATTACH, 0, 0, 0);' > "$T/p-mixed/guard.c"

run "$T/clean-manifest.txt" --project "$T/p-todo"
check presence-comment-only-attestation-warns 0 '[WARN] no attestation call found' 'attestation client call referenced'
run "$T/clean-manifest.txt" --project "$T/p-prose"
check presence-prose-attestation-warns 0 '[WARN] no attestation call found' 'attestation client call referenced'
run "$T/clean-manifest.txt" --project "$T/p-attest"
check presence-attest-call-passes 0 '[PASS] attestation client call referenced'
run "$T/clean-manifest.txt" --project "$T/p-onone"
check presence-debug-opt-level-warns 0 '[WARN] no obfuscation/shrink config found' 'shrink/obfuscation configured'
run "$T/clean-manifest.txt" --project "$T/p-opt"
check presence-release-opt-level-passes 0 '[PASS] shrink/obfuscation configured'
run "$T/clean-manifest.txt" --project "$T/p-xcconfig"
check presence-xcconfig-opt-level-passes 0 '[PASS] shrink/obfuscation configured'
run "$T/clean-manifest.txt" --project "$T/p-pin-off"
check presence-commented-out-pinning-does-not-pass 0 '[WARN] no TLS pinning' 'pinning referenced'
run "$T/clean-manifest.txt" --project "$T/p-pin-on"
check presence-live-pinning-passes 0 '[PASS] pinning referenced'
run "$T/clean-manifest.txt" --project "$T/p-define"
check presence-preprocessor-line-still-counts 0 '[PASS] anti-debug primitive referenced'
run "$T/clean-manifest.txt" --project "$T/p-mixed"
check presence-code-below-a-comment-passes 0 '[PASS] anti-debug primitive referenced'

echo
echo "$ok passed, $bad failed"
[ "$bad" -eq 0 ]
