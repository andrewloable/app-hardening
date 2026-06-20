#!/usr/bin/env bash
# verify.sh — app-hardening verification harness (playbook §5, controls C1–C16)
#
# Proves the STATIC posture of a build/artifact and flags what only a device can test.
# Offline checks run and PASS/WARN/FAIL; device-bound checks print SKIP + how to run them.
# Exit code is non-zero if any check FAILs — wire it into CI.
#
# Usage:
#   verify/verify.sh --project <DIR> [--artifact <ART>] [--tier 1|2|3]
#   <ART>: Android APK|AAB · Apple IPA|.app|.xcarchive|.pkg|.dmg · ELF|EXE|PE (by file type)
#   verify/verify.sh --artifact app-release.apk --project .
#   verify/verify.sh --artifact MyApp.ipa --project .   # iOS  (entitlements need macOS codesign)
#
# --tier 1 treats missing TLS pinning (C11) as WARN not FAIL (T1 = local-only, no network).
# Needs (degrades gracefully if absent): grep, file, strings, unzip, readelf, aapt2/bundletool;
# codesign/pkgutil/spctl are macOS built-ins (Apple-artifact checks SKIP without them).
set -uo pipefail

PROJECT="."; ARTIFACT=""; TIER=""
while [ $# -gt 0 ]; do case "$1" in
  --project) PROJECT="$2"; shift 2;;
  --artifact) ARTIFACT="$2"; shift 2;;
  --tier) TIER="$2"; shift 2;;
  -h|--help) sed -n '2,16p' "$0"; exit 0;;
  *) echo "unknown arg: $1"; exit 2;;
esac; done

pass=0; warn=0; fail=0; skip=0
P(){ printf '  [PASS] %s\n' "$1"; pass=$((pass+1)); }
W(){ printf '  [WARN] %s\n' "$1"; warn=$((warn+1)); }
F(){ printf '  [FAIL] %s\n' "$1"; fail=$((fail+1)); }
S(){ printf '  [SKIP] %s\n' "$1"; skip=$((skip+1)); }
have(){ command -v "$1" >/dev/null 2>&1; }
# app_bundle_checks <path-to-.app> — signature + entitlement posture for an Apple .app
# (iOS or macOS). Hardened Runtime is macOS-only; on an iOS .app it WARNs (harmless).
app_bundle_checks(){
  local app="$1" ent
  if have codesign; then
    codesign --verify --deep --strict "$app" 2>/dev/null && P "code signature valid (--verify --deep --strict)" || F "code signature invalid or unsigned — C5/C12"
    codesign -dv --verbose=4 "$app" 2>&1 | grep -qiE 'flags=.*runtime' && P "Hardened Runtime enabled" || W "Hardened Runtime not detected (macOS-only) — enable it in release (C12)"
    ent="$(codesign -d --entitlements :- "$app" 2>/dev/null | tr '\n' ' ')"
    printf '%s' "$ent" | grep -qiE 'get-task-allow</key>[[:space:]]*<true' && F "get-task-allow=true — OS debugger can attach (C12)" || P "no get-task-allow=true entitlement"
    printf '%s' "$ent" | grep -qiE 'disable-library-validation</key>[[:space:]]*<true' && W "disable-library-validation=true — weakens dylib-injection defense (C10/C12)" || P "library validation not disabled"
  else S "codesign not found (run on macOS) to check signature / hardened runtime / entitlements (C12)"; fi
}
# Skip the harness + this skill's own files so a project that vendored the skill isn't
# self-certified by the probe strings living in references/ and the other verify script.
# ponytail: also drops dirs literally named verify/references/agents — may under-scan an
# app that uses those names, but a false PASS on a security gate is the worse failure.
EXCL="--exclude-dir=.git --exclude-dir=.claude --exclude-dir=.opencode --exclude-dir=.cursor --exclude-dir=.agents --exclude-dir=verify --exclude-dir=references --exclude-dir=agents --exclude=AGENTS.md --exclude=GEMINI.md --exclude=SKILL.md --exclude=README.md"
# grep the project tree for a pattern; sets $HIT to the first matching file (path) or empty
pgrep_(){ HIT="$(grep -rEiIl $EXCL "$1" "$PROJECT" 2>/dev/null | head -1)"; [ -n "$HIT" ]; }

echo "== app-hardening verify =="
echo "project:  $PROJECT"
echo "artifact: ${ARTIFACT:-<none>}"
echo

# ---- Source-level presence checks (any platform) -------------------------------
echo "C1  Obfuscation / shrink"
if pgrep_ 'isMinifyEnabled[[:space:]]*=[[:space:]]*true|minifyEnabled true|enableR8.fullMode=true|SWIFT_OPTIMIZATION_LEVEL|strip -s|-fvisibility=hidden|ConfuserEx|IL obfusc'; then P "shrink/obfuscation configured ($HIT)"; else W "no obfuscation/shrink config found — see <platform>.md C1"; fi

echo "C3  Hardware-backed keys"
if pgrep_ 'AndroidKeyStore|kSecAttrTokenIDSecureEnclave|Platform Crypto Provider|CngKey|keyctl|add_key|tpm2'; then P "hardware key store referenced ($HIT)"; else W "no hardware key store usage found — C3"; fi

echo "C4  Encrypted storage"
if pgrep_ 'AES/GCM|GCMParameterSpec|kSecAttrAccessibleWhenUnlocked|ProtectedData|EncryptedFile|FileProtectionType.complete|MADV_DONTDUMP'; then P "encrypted-storage primitive referenced ($HIT)"; else W "no encrypted-storage primitive found — C4"; fi

echo "C5  Self integrity / anti-tamper"
if pgrep_ 'GET_SIGNING_CERTIFICATES|SecStaticCodeCheckValidity|WinVerifyTrust|CreateFromSignedFile|/proc/self/exe|ima_appraise'; then P "self-integrity check referenced ($HIT)"; else W "no runtime self-integrity check found — C5 (+ pair with C6 attestation)"; fi

echo "C6  Attestation (client call; SERVER verification is separate)"
if pgrep_ 'IntegrityManager|PlayIntegrity|DCAppAttestService|DeviceCheck|tpm2_quote|attestation'; then P "attestation client call referenced ($HIT)"; else W "no attestation call found — C6"; fi

echo "C9  Anti-debug"
if pgrep_ 'PTRACE_TRACEME|TracerPid|PR_SET_DUMPABLE|P_TRACED|PT_DENY_ATTACH|IsDebuggerPresent|CheckRemoteDebuggerPresent'; then P "anti-debug primitive referenced ($HIT)"; else W "no anti-debug primitive found — C9"; fi

echo "C10 Anti-instrumentation / anti-hook"
if pgrep_ '/proc/self/maps|_dyld_image_count|EnumProcessModules|LD_PRELOAD|relro,-z,now|SetProcessMitigationPolicy'; then P "anti-hook/injection primitive referenced ($HIT)"; else W "no anti-hook/injection primitive found — C10"; fi

echo "C11 TLS pinning"
if pgrep_ 'pin-set|CertificatePinner|SecCertificateCopyKey|ServerCertificateCustomValidation|ExportSubjectPublicKeyInfo'; then
  P "pinning referenced ($HIT)"
  # Backup pin present if there are 2+ raw <pin> elements (count is line-based, so it
  # works on BSD + GNU grep across multi-line XML) OR a named backup/secondary pin.
  PINS=$(grep -rEiIoh $EXCL '<pin[ />]' "$PROJECT" 2>/dev/null | wc -l | tr -d ' ')
  if [ "${PINS:-0}" -ge 2 ] || pgrep_ 'backup[ _-]?pin|secondary[ _-]?pin'; then :; else W "C11 partial: confirm a BACKUP pin + expiry exist (single pin = outage risk)"; fi
elif [ "$TIER" = "1" ]; then W "no TLS pinning — C11 (acceptable at T1: local-only, no network)"
else F "no TLS pinning found — C11 (required at T2+; pass --tier 1 if this app needs no network)"; fi

echo "C13 Screen-capture protection"
if pgrep_ 'FLAG_SECURE|isCaptured|isSecureTextEntry|sharingType|SetWindowDisplayAffinity|WDA_EXCLUDEFROMCAPTURE'; then P "capture protection referenced ($HIT)"; else W "no capture protection found — C13"; fi

echo "C14 Threat bus + policy"
if pgrep_ 'ThreatEvent|SecurityBus|SecurityEventBus|onThreat'; then P "central threat bus/policy referenced ($HIT)"; else W "no central threat bus found — guards may be scattered — C14"; fi

echo "C15 Biometric-gated ops"
if pgrep_ 'setUserAuthenticationRequired\(true\)|CryptoObject|biometryCurrentSet|KeyCredentialManager|deviceOwnerAuthenticationWithBiometrics'; then P "biometric-bound key referenced ($HIT)"; else W "no biometric-bound key found — C15"; fi

# ---- Anti-pattern scans --------------------------------------------------------
echo "Secrets / endpoints in source (should be NONE)"
if grep -rEniI $EXCL '(api[_-]?key|client[_-]?secret|bearer)[^A-Za-z0-9]{0,3}[:=][^A-Za-z0-9]{0,3}[A-Za-z0-9_\-]{16,}' "$PROJECT" 2>/dev/null | grep -vE '/(test|example|sample)/' | head -1 >/dev/null; then F "hardcoded secret-like literal found in source — C3/C16"; else P "no hardcoded secret-like literals in source"; fi

# ---- Artifact checks -----------------------------------------------------------
if [ -n "$ARTIFACT" ] && [ -e "$ARTIFACT" ]; then
  kind="$(file -b "$ARTIFACT" 2>/dev/null || echo unknown)"
  echo
  echo "Artifact analysis ($kind)"

  case "$ARTIFACT" in
    *.apk)
      echo "C12 Android manifest hardening"
      AAPT=""; have aapt2 && AAPT=aapt2; have aapt && AAPT=aapt
      if [ -n "$AAPT" ]; then
        DUMP="$($AAPT dump xmltree "$ARTIFACT" --file AndroidManifest.xml 2>/dev/null || $AAPT dump xmltree "$ARTIFACT" AndroidManifest.xml 2>/dev/null || $AAPT dump badging "$ARTIFACT" 2>/dev/null)"
        echo "$DUMP" | grep -qiE 'debuggable.*=.*(\(0x1\)|0xffffffff|true)|application-debuggable' && F "debuggable=true in release" || P "debuggable not enabled"
        echo "$DUMP" | grep -qiE 'allowBackup.*\(0x0\)|allowBackup.*false' && P "allowBackup=false" || W "allowBackup not false — C12"
        echo "$DUMP" | grep -qiE 'usesCleartextTraffic.*\(0x0\)|cleartext.*false' && P "cleartextTraffic disabled" || W "cleartextTraffic not disabled — C12"
        echo "$DUMP" | grep -qiE 'extractNativeLibs.*\(0x0\)|extractNativeLibs.*false' && P "extractNativeLibs=false" || W "extractNativeLibs not false — C12"
      else S "install Android SDK build-tools (aapt/aapt2) to check manifest flags"; fi
      echo "Secrets in packaged artifact"
      if have strings && strings "$ARTIFACT" 2>/dev/null | grep -EqiI 'https?://[a-z0-9.-]+/(v[0-9]|api)'; then W "API endpoint strings present in APK — confirm they're not secrets (C16)"; else P "no obvious API-secret strings in APK"; fi
      ;;
    *.ipa)
      echo "C12 iOS app hardening (.ipa)"
      if have unzip; then
        LIST="$(unzip -Z1 "$ARTIFACT" 2>/dev/null)"
        PL="$(printf '%s\n' "$LIST" | grep -m1 -E '^Payload/[^/]+\.app/Info\.plist$')"
        if [ -n "$PL" ]; then
          if unzip -p "$ARTIFACT" "$PL" 2>/dev/null | strings 2>/dev/null | grep -qi 'NSAllowsArbitraryLoads'; then
            W "ATS: NSAllowsArbitraryLoads present in Info.plist — confirm it's scoped, not global (C11/C12)"
          else P "no global NSAllowsArbitraryLoads in Info.plist (ATS on)"; fi
        else S "Info.plist not found under Payload/*.app — non-standard IPA layout"; fi
        printf '%s\n' "$LIST" | grep -qE '^Payload/[^/]+\.app/embedded\.mobileprovision$' && W "embedded.mobileprovision present — dev/ad-hoc build, not a store build (expected pre-release)"
        APPDIR="$(printf '%s\n' "$LIST" | grep -m1 -oE '^Payload/[^/]+\.app/')"
        BIN="${APPDIR}$(basename "${APPDIR%/}" .app 2>/dev/null)"
        if have codesign && [ -n "$APPDIR" ] && printf '%s\n' "$LIST" | grep -qxF "$BIN"; then
          TMPD="$(mktemp -d)"; unzip -qo "$ARTIFACT" "$BIN" -d "$TMPD" 2>/dev/null
          ENT="$(codesign -d --entitlements :- "$TMPD/$BIN" 2>/dev/null | tr '\n' ' ')"
          if printf '%s' "$ENT" | grep -qiE 'get-task-allow</key>[[:space:]]*<true'; then F "get-task-allow=true in entitlements (debuggable release) — C12"; else P "no get-task-allow=true entitlement"; fi
          rm -rf "$TMPD"
        else S "install codesign (macOS) to check get-task-allow / hardened-runtime entitlements (C12)"; fi
      else S "install unzip to inspect the IPA (C12)"; fi
      if have strings && strings "$ARTIFACT" 2>/dev/null | grep -EqiI 'https?://[a-z0-9.-]+/(v[0-9]|api)'; then W "API endpoint strings present in IPA — confirm they're not secrets (C16)"; else P "no obvious API-secret strings in IPA"; fi
      ;;
    *.app|*.app/)
      echo "C5/C12 Apple app bundle (.app)"
      app_bundle_checks "$ARTIFACT"
      ;;
    *.xcarchive|*.xcarchive/)
      echo "C5/C12 Xcode archive (.xcarchive)"
      INNER="$(ls -d "$ARTIFACT"/Products/Applications/*.app 2>/dev/null | head -1)"
      if [ -n "$INNER" ]; then echo "  app: $INNER"; app_bundle_checks "$INNER"
      else S ".app not found under $ARTIFACT/Products/Applications — non-standard archive layout"; fi
      ;;
    *.pkg)
      echo "C5/C12 macOS installer package (.pkg)"
      if have pkgutil; then
        pkgutil --check-signature "$ARTIFACT" 2>/dev/null | grep -qiE 'Status:.*signed' && P "package signed (pkgutil --check-signature)" || F "package not signed — sign + notarize for distribution (C5/C12)"
      else S "pkgutil not found (run on macOS) to check package signature (C12)"; fi
      have spctl && { spctl -a -vvv -t install "$ARTIFACT" 2>&1 | grep -qiE 'accepted|notarized' && P "Gatekeeper/notarization accepted (spctl)" || W "spctl did not accept — confirm notarization (C12)"; }
      ;;
    *.dmg)
      echo "C5/C12 macOS disk image (.dmg)"
      have codesign && { codesign --verify --strict "$ARTIFACT" 2>/dev/null && P "disk image signed (codesign --verify)" || W "disk image not signed — sign + notarize the .dmg (C12)"; }
      if have spctl; then
        spctl -a -vvv -t open --context context:primary-signature "$ARTIFACT" 2>&1 | grep -qiE 'accepted|notarized' && P "Gatekeeper/notarization accepted (spctl)" || W "spctl did not accept the .dmg — confirm notarization (C12)"
      else S "spctl not found (run on macOS) to check .dmg notarization (C12)"; fi
      ;;
    *.aab)
      echo "C12 Android App Bundle (.aab)"
      if have bundletool; then MAN="$(bundletool dump manifest --bundle="$ARTIFACT" 2>/dev/null)"
      elif have aapt2; then MAN="$(aapt2 dump xmltree "$ARTIFACT" --file base/manifest/AndroidManifest.xml 2>/dev/null)"
      else MAN=""; fi
      if [ -n "$MAN" ]; then
        echo "$MAN" | grep -qiE 'debuggable.*=.*(\(0x1\)|0xffffffff|true)|application-debuggable' && F "debuggable=true in release — C12" || P "debuggable not enabled"
        echo "$MAN" | grep -qiE 'allowBackup.*(\(0x0\)|false)' && P "allowBackup=false" || W "allowBackup not false — C12"
        echo "$MAN" | grep -qiE 'usesCleartextTraffic.*(\(0x0\)|false)|cleartext.*false' && P "cleartextTraffic disabled" || W "cleartextTraffic not disabled — C12"
        echo "$MAN" | grep -qiE 'extractNativeLibs.*(\(0x0\)|false)' && P "extractNativeLibs=false" || W "extractNativeLibs not false — C12"
      else S "install bundletool (preferred) or aapt2 to read AAB manifest flags (C12)"; fi
      if have strings && strings "$ARTIFACT" 2>/dev/null | grep -EqiI 'https?://[a-z0-9.-]+/(v[0-9]|api)'; then W "API endpoint strings present in AAB — confirm they're not secrets (C16)"; else P "no obvious API-secret strings in AAB"; fi
      ;;
    *)
      if echo "$kind" | grep -qi 'ELF'; then
        echo "C12 ELF exploit-mitigation hardening"
        if have readelf; then
          readelf -d "$ARTIFACT" 2>/dev/null | grep -q 'BIND_NOW' && P "Full RELRO (BIND_NOW)" || W "no Full RELRO — add -Wl,-z,relro,-z,now (C12)"
          readelf -lW "$ARTIFACT" 2>/dev/null | grep -q 'GNU_STACK.*RWE' && F "executable stack — add -Wl,-z,noexecstack" || P "non-exec stack (NX)"
          readelf -hW "$ARTIFACT" 2>/dev/null | grep -q 'DYN (' && P "PIE / ASLR-capable" || W "not PIE — build with -fPIE -pie (C12)"
          readelf -sW "$ARTIFACT" 2>/dev/null | grep -q '__stack_chk_fail' && P "stack canary present" || W "no stack canary — add -fstack-protector-strong (C12)"
        else S "install binutils (readelf) to check ELF hardening flags"; fi
      elif echo "$kind" | grep -qi 'PE32\|MS Windows'; then
        S "C12 PE mitigations: check with a PE hardening inspector (CFG/ASLR/DEP/CET) — not available here"
      elif echo "$kind" | grep -qi 'Mach-O'; then
        S "C12 Mach-O: verify hardened runtime + no get-task-allow with: codesign -d --entitlements - <app>"
      fi
      ;;
  esac
elif [ -n "$ARTIFACT" ]; then
  echo
  W "--artifact '$ARTIFACT' specified but not found — skipping artifact checks"
else
  echo
  S "no --artifact given: artifact checks (C12 flags, secrets-in-binary) not run"
fi

# ---- Device-bound checks (cannot run offline) ----------------------------------
echo
echo "Device-bound checks (run on a controlled test device):"
S "C6  forge/replay an attestation token → SERVER must reject"
S "C7/C8 run on rooted/jailbroken/emulated device → correct ThreatEvent must fire"
S "C9  attach a debugger → compromised verdict"
S "C10 inject a hooking/instrumentation framework → detected (see README → Red-team loop)"
S "C11 MITM with a device-trusted rogue CA → connection must fail"
S "C13 screenshot/record a protected screen → blank/blocked"
S "C15 invoke a gated op without biometric → key unusable"

# ---- Summary -------------------------------------------------------------------
echo
echo "== summary: $pass pass / $warn warn / $fail fail / $skip skip =="
[ "$fail" -gt 0 ] && exit 1 || exit 0
