#!/usr/bin/env bash
# verify.sh — app-hardening verification harness (playbook §5, controls C1–C16)
#
# Proves the STATIC posture of a build/artifact and flags what only a device can test.
# Offline checks run and PASS/WARN/FAIL; device-bound checks print SKIP + how to run them.
# Exit code is non-zero if any check FAILs — wire it into CI.
#
# Usage:
#   verify/verify.sh --project <DIR> [--artifact <ART>] [--tier 1|2|3] [--crypto-profile default|cnsa]
#   <ART>: Android APK|AAB · Apple IPA|.app|.xcarchive|.pkg|.dmg · ELF|EXE|PE (by file type)
#   verify/verify.sh --artifact app-release.apk --project .
#   verify/verify.sh --artifact MyApp.ipa --project .   # iOS  (entitlements need macOS codesign)
#
# --tier 1 treats missing TLS pinning (C11) as WARN not FAIL (only for a T1 app that makes no network calls).
# Crypto inventory (playbook Appendix B), every profile: DSA, deprecated DH groups, pairings and
# curves below 224 bits FAIL; other curves than P-384/P-521 WARN. cnsa also FAILs those (not Curve25519) and RSA below 3072 bits.
# Needs (degrades gracefully if absent): grep, file, strings, unzip, readelf, aapt2/bundletool;
# codesign/pkgutil/spctl are macOS built-ins (Apple-artifact checks SKIP without them).
set -uo pipefail

PROJECT="."; ARTIFACT=""; TIER=""; CRYPTO_PROFILE="default"
PLATFORM="native"; HEADERS_FILE=""; URL=""
# Web usage is printed from here, ahead of the header comment that --help prints by a fixed
# line range, so that range stays valid whatever else is added to the header.
WEB_USAGE='# Web apps (control set W1–W16, references/web.md) — native checks are skipped:
#   verify/verify.sh --platform web --project <DIR> [--artifact <BUILD_DIR>]
#                    [--headers-file <FILE> | --url <URL>]
#   <BUILD_DIR>: built static output (dist/, build/, out/).
#   <FILE>: saved response headers, e.g.  curl -sSI https://example.com > headers.txt'
case " $* " in *" -h "*|*" --help "*) printf '%s\n#\n' "$WEB_USAGE";; esac
while [ $# -gt 0 ]; do case "$1" in
  --project) PROJECT="$2"; shift 2;;
  --artifact) ARTIFACT="$2"; shift 2;;
  --platform) PLATFORM="$2"; shift 2;;
  --headers-file) HEADERS_FILE="$2"; shift 2;;
  --url) URL="$2"; shift 2;;
  --tier) TIER="$2"; shift 2;;
  --crypto-profile) CRYPTO_PROFILE="$2"; shift 2;;
  -h|--help) sed -n '2,18p' "$0"; exit 0;;
  *) echo "unknown arg: $1"; exit 2;;
esac; done
case "$PLATFORM" in native|web) ;; *) echo "unknown platform: $PLATFORM (use native or web)"; exit 2;; esac
if [ -n "$HEADERS_FILE" ] && [ -n "$URL" ]; then echo "use either --headers-file or --url, not both"; exit 2; fi
case "$CRYPTO_PROFILE" in default|cnsa) ;; *) echo "unknown crypto profile: $CRYPTO_PROFILE (use default or cnsa)"; exit 2;; esac

pass=0; warn=0; fail=0; skip=0
P(){ printf '  [PASS] %s\n' "$1"; pass=$((pass+1)); }
W(){ printf '  [WARN] %s\n' "$1"; warn=$((warn+1)); }
F(){ printf '  [FAIL] %s\n' "$1"; fail=$((fail+1)); }
S(){ printf '  [SKIP] %s\n' "$1"; skip=$((skip+1)); }
I(){ printf '  [INFO] %s\n' "$1"; }   # informational: never counted, never fails the run
have(){ command -v "$1" >/dev/null 2>&1; }
# any <grep-args>: true if stdin has a matching line. It reads ALL of stdin on purpose.
# Never pipe into `grep -q` in this script: grep -q exits at the first match, the writer is
# then killed by SIGPIPE, and `set -o pipefail` reports that as "no match" — a wrong PASS
# on a large manifest or binary.
any(){ local n; n="$(grep -c "$@" 2>/dev/null)"; [ "${n:-0}" -gt 0 ]; }
# app_bundle_checks <path-to-.app> — signature + entitlement posture for an Apple .app
# (iOS or macOS). Hardened Runtime is macOS-only; on an iOS .app it WARNs (harmless).
app_bundle_checks(){
  local app="$1" ent
  if have codesign; then
    codesign --verify --deep --strict "$app" 2>/dev/null && P "code signature valid (--verify --deep --strict)" || F "code signature invalid or unsigned — C5/C12"
    codesign -dv --verbose=4 "$app" 2>&1 | any -iE 'flags=.*runtime' && P "Hardened Runtime enabled" || W "Hardened Runtime not detected (macOS-only) — enable it in release (C12)"
    ent="$(codesign -d --entitlements :- "$app" 2>/dev/null | tr '\n' ' ')"
    printf '%s' "$ent" | any -iE 'get-task-allow</key>[[:space:]]*<true' && F "get-task-allow=true — OS debugger can attach (C12)" || P "no get-task-allow=true entitlement"
    printf '%s' "$ent" | any -iE 'disable-library-validation</key>[[:space:]]*<true' && W "disable-library-validation=true — weakens dylib-injection defense (C10/C12)" || P "library validation not disabled"
  else S "codesign not found (run on macOS) to check signature / hardened runtime / entitlements (C12)"; fi
}
# Skip the harness + this skill's own files so a project that vendored the skill isn't
# self-certified by the probe strings living in references/ and the other verify script.
# ponytail: also drops dirs literally named verify/references/agents — may under-scan an
# app that uses those names, but a false PASS on a security gate is the worse failure.
EXCL="--exclude-dir=.git --exclude-dir=.claude --exclude-dir=.opencode --exclude-dir=.cursor --exclude-dir=.agents --exclude-dir=verify --exclude-dir=references --exclude-dir=agents --exclude=AGENTS.md --exclude=GEMINI.md --exclude=SKILL.md --exclude=README.md --exclude=CHANGELOG.md"
# A line that is only a comment is not a hit: commented-out code or a TODO note is not a
# control. ponytail: start-of-line markers only (// # /* * <!--); a trailing comment or the
# inside of a multi-line block still counts — parse per language if that ever bites.
CMT='^[^:]*:[0-9]+:[[:space:]]*(//|#([[:space:]]|$)|/?\*|<!--)'
# grep the project tree for a pattern; sets $HIT to the first matching file (path) or empty
pgrep_(){ HIT="$(grep -rEiIn $EXCL "$1" "$PROJECT" 2>/dev/null | grep -vE "$CMT" | head -1 | cut -d: -f1)"; [ -n "$HIT" ]; }

finish(){ echo; echo "== summary: $pass pass / $warn warn / $fail fail / $skip skip =="; [ "$fail" -gt 0 ] && exit 1 || exit 0; }

# ---- Web mode (control set W1–W16, references/web.md) --------------------------
# Never pipe into `grep -q` in this section: under `set -o pipefail` a grep that exits on
# its first match kills the writer with SIGPIPE and the pipeline reads as "no match".
# Use wgrep, a here-string (<<<), or a command substitution tested with [ -n ... ].
# ponytail: skips dirs named test/tests/fixtures/examples and dependency/build dirs — may
# under-scan an app that ships code from them; a noisy gate nobody runs is the worse failure.
WEXCL="$EXCL --exclude-dir=node_modules --exclude-dir=dist --exclude-dir=build --exclude-dir=out --exclude-dir=.next --exclude-dir=.nuxt --exclude-dir=.svelte-kit --exclude-dir=coverage --exclude-dir=vendor --exclude-dir=target --exclude-dir=obj --exclude-dir=test --exclude-dir=tests --exclude-dir=__tests__ --exclude-dir=fixtures --exclude-dir=examples --exclude=.env.example --exclude=.env.sample"
SECRET_RE='(api[_-]?key|client[_-]?secret|bearer)[^A-Za-z0-9]{0,3}[:=][^A-Za-z0-9]{0,3}[A-Za-z0-9_\-]{16,}'
# wgrep <ERE> [extra grep flags] — sets $HIT to the first "file:line" hit in project source
wgrep(){ local pat="$1"; shift; HIT="$(grep -rEnI $WEXCL "$@" -e "$pat" "$PROJECT" 2>/dev/null | head -1 | cut -d: -f1,2)"; [ -n "$HIT" ]; }

web_source_checks(){
  echo "W6  Raw-HTML and eval-class sinks"
  if wgrep '\.(inner|outer)HTML[[:space:]]*=|insertAdjacentHTML[[:space:]]*\(|document\.write(ln)?[[:space:]]*\(|dangerouslySetInnerHTML|v-html=|\{@html |bypassSecurityTrust|(^|[^A-Za-z0-9_.])eval[[:space:]]*\(|new Function[[:space:]]*\('; then W "raw-HTML/eval sink at $HIT — confirm the value is trusted or sanitized (web.md W6)"; else P "no raw-HTML/eval sinks in source"; fi

  echo "W10 CORS policy"
  if wgrep 'Access-Control-Allow-Origin[^A-Za-z]{1,6}\*|AllowAnyOrigin[[:space:]]*\(|origin:[[:space:]]*(true|["'"'"']\*["'"'"'])' -i; then W "wildcard/any-origin CORS at $HIT — never combine with credentials; use an allow-list (web.md W10)"; else P "no wildcard CORS in source"; fi

  echo "W11 Dependency lockfile"
  if [ -f "$PROJECT/package.json" ]; then
    local lock="" f
    for f in package-lock.json npm-shrinkwrap.json pnpm-lock.yaml yarn.lock bun.lock bun.lockb; do [ -f "$PROJECT/$f" ] && lock="$f"; done
    if [ -n "$lock" ]; then P "lockfile present ($lock)"; else W "package.json without a lockfile — commit one and install from it in CI (web.md W11)"; fi
  else S "no package.json at the project root — check your ecosystem's lockfile by hand (web.md W11)"; fi

  echo "W12 Secrets in source and client-exposed env vars"
  if wgrep '(^|[^A-Za-z0-9_])(NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]*(SECRET|PASSWORD|PRIVATE_KEY)'; then F "secret-named variable behind a client-exposed prefix at $HIT — it is inlined into the bundle (web.md W12)"; else P "no secret-named client-exposed env vars"; fi
  if wgrep "$SECRET_RE" -i; then W "secret-like literal at $HIT — confirm it is a publishable key, not a secret (web.md W12)"; else P "no secret-like literals in source"; fi

  echo "W13 Tokens in web storage"
  if wgrep '(localStorage|sessionStorage)\.setItem[[:space:]]*\([^)]*(token|jwt|secret|password|session)' -i; then W "credential-like value written to web storage at $HIT — readable by any script on the origin (web.md W13)"; else P "no credential-like values written to web storage"; fi

  echo "W16 Embedded web shell flags"
  if wgrep 'nodeIntegration:[[:space:]]*true|contextIsolation:[[:space:]]*false|webSecurity:[[:space:]]*false|allowRunningInsecureContent:[[:space:]]*true|[aA]llowUniversalAccessFromFileURLs[[:space:]]*(\(|=)[[:space:]]*true'; then F "insecure Electron/WebView setting at $HIT (web.md W16)"; else P "no insecure Electron/WebView settings in source"; fi
  if wgrep 'setWebContentsDebuggingEnabled[[:space:]]*\([[:space:]]*true'; then W "WebView debugging enabled at $HIT — confirm it is debug-build only (web.md W16)"; fi
}

# web_framework_checks — server-side and framework escape hatches (references/web-frameworks.md)
# ponytail: one regex per line of source — a call split across lines, lower-case SQL keywords
# and query-builder misuse are not seen. A PASS here is a prompt to review, not proof.
web_framework_checks(){
  local q="[\"'\`]" sql
  sql="(SELECT[[:space:]][^\"\`]*[[:space:]]FROM|INSERT[[:space:]]+INTO|UPDATE[[:space:]]+[A-Za-z0-9_.]+[[:space:]]+SET|DELETE[[:space:]]+FROM)[[:space:]]"

  echo "W1  TLS certificate verification disabled in code"
  if wgrep "InsecureSkipVerify:[[:space:]]*true|danger_accept_invalid_(certs|hostnames)[[:space:]]*\([[:space:]]*true|DangerousAcceptAnyServerCertificateValidator|rejectUnauthorized:[[:space:]]*false|NODE_TLS_REJECT_UNAUTHORIZED[^A-Za-z0-9]{1,6}0|CURLOPT_SSL_VERIFY(PEER|HOST)[^A-Za-z0-9]{1,6}(false|0)|${q}verify${q}[[:space:]]*=>[[:space:]]*false|verify[[:space:]]*=[[:space:]]*False"; then F "TLS certificate verification disabled at $HIT — a network attacker can read and change that traffic (web.md W1)"; else P "no disabled TLS certificate verification in source"; fi

  echo "W5  CSRF protection switched off"
  if wgrep 'IgnoreAntiforgeryToken|DisableAntiforgery[[:space:]]*\(|csrf_protection:[[:space:]]*false|csrf_exempt|csrf\(\)\.disable|checkOrigin:[[:space:]]*false'; then W "CSRF protection switched off at $HIT — confirm the endpoint is not cookie-authenticated (web.md W5)"; else P "no switched-off CSRF protection in source"; fi

  echo "W6  Server-template raw-HTML escape hatches"
  if wgrep 'Html\.Raw[[:space:]]*\(|\(MarkupString\)|new MarkupString[[:space:]]*\(|template\.(HTML|HTMLAttr|JS|CSS|URL)[[:space:]]*\(|\{!![^}]*!!\}|\|[[:space:]]*(raw|safe)[[:space:]]*(\}\}|%\}|\|)|autoescape[[:space:]]+false|PreEscaped[[:space:]]*\('; then W "raw-HTML escape hatch at $HIT — confirm the value is trusted or sanitized (web.md W6)"; else P "no server-template raw-HTML escape hatches in source"; fi

  echo "W7  SQL built by string formatting"
  # Not flagged on purpose: tagged templates (sql\`...\`), positional placeholders ($1, ?) and
  # FromSql / FromSqlInterpolated, which all bind their values as parameters.
  if wgrep "(FromSqlRaw|ExecuteSqlRaw(Async)?)[[:space:]]*\([[:space:]]*[\$]@?\"|(Sprintf|format!)[[:space:]]*\([[:space:]]*${q}[^\"'\`]*${sql}|(^|[^A-Za-z0-9_\$.])\`[^\`]*${sql}[^\`]*[\$]\{|\"[^\"]*${sql}[^\"]*[\$][A-Za-z_{]|(^|[^A-Za-z0-9_])[fF]\"[^\"]*${sql}[^\"]*\{|${sql}.*${q}[[:space:]]*[+.%][[:space:]]*[A-Za-z_\$(]"; then W "SQL built by string formatting at $HIT — bind the values as query parameters (web.md W7)"; else P "no SQL built by string formatting in source"; fi

  echo "W14 Debug mode and developer error pages"
  if wgrep 'APP_DEBUG[[:space:]]*=[[:space:]]*(true|1)|(^|[^A-Za-z0-9_])(DEBUG|debug)[[:space:]]*=[[:space:]]*True|display_errors[^A-Za-z0-9]{1,6}([Oo]n|1)|UseDeveloperExceptionPage[[:space:]]*\(|DetailedErrors[[:space:]]*=[[:space:]]*true'; then W "debug mode or developer error page at $HIT — confirm it cannot be on in production (web.md W14)"; else P "no debug-mode switches in source"; fi
}

# web_artifact_checks — in web mode $ARTIFACT is the built static output directory
web_artifact_checks(){
  local hit
  echo
  if [ -z "$ARTIFACT" ]; then S "no --artifact given: build-output checks (source maps, SRI, secrets in bundle) not run"; return; fi
  if [ ! -d "$ARTIFACT" ]; then W "--artifact '$ARTIFACT' is not a directory — in web mode pass the built output folder (dist/, build/, out/)"; return; fi
  echo "Build output analysis ($ARTIFACT)"
  echo "W12 Source maps in build output"
  hit="$(find "$ARTIFACT" -type f -name '*.map' 2>/dev/null | head -1)"
  if [ -n "$hit" ]; then W "source map shipped ($hit) — keep .map files off the public origin (web.md W12)"; else P "no source maps in build output"; fi
  echo "W12 Secrets in build output"
  hit="$(grep -rEilI -e "$SECRET_RE" "$ARTIFACT" 2>/dev/null | head -1)"
  if [ -n "$hit" ]; then W "secret-like literal in $hit — confirm it is a publishable key, not a secret (web.md W12)"; else P "no secret-like literals in build output"; fi
  echo "W11 Subresource integrity on cross-origin scripts"
  # ponytail: line-based — a <script> tag whose attributes span several lines is not seen.
  hit="$(grep -rEioh --include='*.html' -e '<script[^>]*[[:space:]]src=["'"'"']?(https?:)?//[^>]*>' "$ARTIFACT" 2>/dev/null | grep -v 'integrity=' | head -1)"
  if [ -n "$hit" ]; then W "cross-origin script without integrity: $hit (web.md W11)"; else P "no cross-origin <script> without integrity in the HTML"; fi
  echo "W2  Inline event handlers in HTML"
  hit="$(grep -rEil --include='*.html' -e '<[^>]+[[:space:]]on(click|load|error|submit|change|input|mouseover|focus|blur|key(up|down|press))[[:space:]]*=' "$ARTIFACT" 2>/dev/null | head -1)"
  if [ -n "$hit" ]; then W "inline event handler in $hit — a strict CSP blocks these; move them to script files (web.md W2)"; else P "no inline event handlers in HTML"; fi
}

# hdr_val <lowercase-header-name> — value of the first such header in $WH (empty if absent)
hdr_val(){ grep -iE "^$1:" <<<"$WH" | head -1 | cut -d: -f2-; }

# web_header_checks <file> — <file> holds raw HTTP response headers (curl -sSI, or curl -D).
# When redirects were followed there are several header blocks; only the LAST is checked.
web_header_checks(){
  local v n csp ss cookies line name
  WH="$(tr -d '\r' < "$1" | awk 'BEGIN{RS=""} {last=$0} END{print last}')"

  echo "W1  HSTS"
  v="$(hdr_val strict-transport-security)"
  if [ -z "$v" ]; then F "no Strict-Transport-Security header (web.md W1)"
  else
    n="$(grep -oiE 'max-age=[0-9]+' <<<"$v" | head -1 | cut -d= -f2)"
    if [ "${n:-0}" -ge 31536000 ]; then P "HSTS max-age=$n"; else W "HSTS max-age=${n:-0} is below one year (31536000) — raise it once HTTPS is stable (web.md W1)"; fi
  fi

  echo "W2  Content-Security-Policy"
  csp="$(hdr_val content-security-policy)"
  if [ -z "$csp" ]; then
    if [ -n "$(hdr_val content-security-policy-report-only)" ]; then W "CSP is report-only — not enforced yet (web.md W2)"; else F "no Content-Security-Policy header (web.md W2)"; fi
  else
    P "CSP header present"
    ss="$(grep -oiE '(^|;)[[:space:]]*script-src[[:space:]][^;]*' <<<"$csp" | head -1)"
    [ -z "$ss" ] && ss="$(grep -oiE '(^|;)[[:space:]]*default-src[[:space:]][^;]*' <<<"$csp" | head -1)"
    if [ -z "$ss" ]; then W "CSP has neither script-src nor default-src — scripts are unrestricted (web.md W2)"
    else
      if grep -qi "'unsafe-inline'" <<<"$ss" && ! grep -qiE "'(nonce|sha(256|384|512))-" <<<"$ss"; then W "CSP allows 'unsafe-inline' scripts with no nonce/hash (web.md W2)"; fi
      if grep -qi "'unsafe-eval'" <<<"$ss"; then W "CSP allows 'unsafe-eval' (web.md W2)"; fi
    fi
  fi

  echo "W3  Security headers"
  if grep -qiE '^x-content-type-options:[[:space:]]*nosniff' <<<"$WH"; then P "X-Content-Type-Options: nosniff"; else F "missing X-Content-Type-Options: nosniff (web.md W3)"; fi
  if [ -n "$(hdr_val referrer-policy)" ]; then P "Referrer-Policy set"; else W "no Referrer-Policy (web.md W3)"; fi
  if [ -n "$(hdr_val permissions-policy)" ]; then P "Permissions-Policy set"; else W "no Permissions-Policy (web.md W3)"; fi
  if grep -qi 'frame-ancestors' <<<"$csp" || grep -qiE '^x-frame-options:[[:space:]]*(deny|sameorigin)' <<<"$WH"; then P "framing restricted (frame-ancestors / X-Frame-Options)"; else W "no frame-ancestors or X-Frame-Options — the page can be framed (web.md W3)"; fi
  if [ -n "$(hdr_val cross-origin-opener-policy)" ]; then P "Cross-Origin-Opener-Policy set"; else W "no Cross-Origin-Opener-Policy (web.md W3)"; fi
  if [ -n "$(hdr_val x-powered-by)" ]; then W "X-Powered-By discloses the stack — remove it (web.md W3)"; fi

  echo "W4  Cookie flags"
  cookies="$(grep -iE '^set-cookie:' <<<"$WH")"
  if [ -z "$cookies" ]; then S "no Set-Cookie on this response — save the headers of the login response to check cookie flags (web.md W4)"
  else
    while IFS= read -r line; do
      name="$(cut -d: -f2- <<<"$line" | sed -e 's/^[[:space:]]*//' -e 's/=.*//')"
      if ! grep -qiE ';[[:space:]]*secure[[:space:]]*(;|$)' <<<"$line"; then F "cookie '$name' lacks Secure (web.md W4)"
      elif grep -qiE 'sess|sid|auth|token|jwt' <<<"$name" && ! grep -qiE 'csrf|xsrf' <<<"$name" && ! grep -qiE ';[[:space:]]*httponly' <<<"$line"; then F "session-like cookie '$name' lacks HttpOnly (web.md W4)"
      elif ! grep -qiE ';[[:space:]]*samesite=' <<<"$line"; then W "cookie '$name' has no SameSite attribute (web.md W4)"
      else P "cookie '$name' flags ok"; fi
    done <<<"$cookies"
  fi

  echo "W10 CORS headers"
  if grep -qiE '^access-control-allow-origin:[[:space:]]*\*' <<<"$WH" && grep -qiE '^access-control-allow-credentials:[[:space:]]*true' <<<"$WH"; then F "Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: true (web.md W10)"; else P "no wildcard-with-credentials CORS on this response"; fi
}

# web_url_checks — live checks for $URL; leaves the fetched headers in $WTMP (empty on failure)
web_url_checks(){
  local out code loc
  WTMP=""
  if ! have curl; then S "curl not found — save the headers yourself and pass --headers-file"; return; fi
  case "$URL" in
    https://*)
      echo "W1  HTTP to HTTPS redirect"
      out="$(curl -sS --max-time 20 -o /dev/null -w '%{http_code} %{redirect_url}' "http://${URL#https://}" 2>/dev/null)" || out=""
      code="${out%% *}"; loc="${out#* }"
      if [ -z "$out" ] || [ "$code" = "000" ]; then P "plain HTTP is not served (connection failed)"
      else
        case "$code:$loc" in
          30[12378]:https://*) P "plain HTTP redirects to HTTPS ($code)";;
          *) F "plain HTTP answered $code without redirecting to HTTPS (web.md W1)";;
        esac
      fi ;;
    *) W "--url is not https — HSTS and cookie results below are not meaningful; test the deployed https origin";;
  esac
  WTMP="$(mktemp)"
  if ! curl -sS -L --max-redirs 5 --max-time 20 -o /dev/null -D "$WTMP" "$URL" 2>/dev/null; then W "could not fetch $URL — header checks not run"; rm -f "$WTMP"; WTMP=""; fi
}

web_manual_checks(){
  echo
  echo "Runtime checks (run against a deployed test environment):"
  S "W4  session id changes at login; the old id is rejected after logout"
  S "W5  cross-site POST without the anti-CSRF token → server responds 403"
  S "W6  submit <img src=x onerror=alert(1)> to every reflected/stored field → rendered as text"
  S "W7  injection strings / out-of-range values → 4xx from server-side validation"
  S "W8  step-up operation without a valid WebAuthn assertion → rejected by the server"
  S "W9  user A requests user B's object id → 403/404"
  S "W13 authenticated responses carry Cache-Control: no-store"
  S "W15 repeated failed logins → 429 / lockout"
}

web_checks(){
  echo "platform: web (control set W1–W16 — references/web.md)"
  echo
  web_source_checks
  web_framework_checks
  web_artifact_checks
  echo
  WTMP=""
  if [ -n "$URL" ]; then
    web_url_checks
    if [ -n "$WTMP" ]; then echo "Response header analysis ($URL)"; web_header_checks "$WTMP"; rm -f "$WTMP"; fi
  elif [ -n "$HEADERS_FILE" ] && [ -f "$HEADERS_FILE" ]; then echo "Response header analysis ($HEADERS_FILE)"; web_header_checks "$HEADERS_FILE"
  elif [ -n "$HEADERS_FILE" ]; then W "--headers-file '$HEADERS_FILE' not found — header checks not run"
  else S "no --headers-file or --url given: response-header checks (W1 W2 W3 W4 W10) not run"; fi
  web_manual_checks
}

echo "== app-hardening verify =="
echo "project:  $PROJECT"
echo "artifact: ${ARTIFACT:-<none>}"
echo "crypto:   $CRYPTO_PROFILE"
echo

if [ "$PLATFORM" = "web" ]; then web_checks; finish; fi

# ---- Source-level presence checks (any platform) -------------------------------
echo "C1  Obfuscation / shrink"
if pgrep_ 'isMinifyEnabled[[:space:]]*=[[:space:]]*true|minifyEnabled true|enableR8.fullMode=true|SWIFT_OPTIMIZATION_LEVEL[[:space:]]*=[[:space:]]*"?-O(size)?("|;|[[:space:]]|$)|strip -s|-fvisibility=hidden|ConfuserEx|IL obfusc'; then P "shrink/obfuscation configured ($HIT)"; else W "no obfuscation/shrink config found — see <platform>.md C1"; fi

echo "C3  Hardware-backed keys"
if pgrep_ 'AndroidKeyStore|kSecAttrTokenIDSecureEnclave|Platform Crypto Provider|CngKey|keyctl|add_key|tpm2'; then P "hardware key store referenced ($HIT)"; else W "no hardware key store usage found — C3"; fi

echo "C4  Encrypted storage"
if pgrep_ 'AES/GCM|GCMParameterSpec|kSecAttrAccessibleWhenUnlocked|ProtectedData|EncryptedFile|FileProtectionType.complete|MADV_DONTDUMP'; then P "encrypted-storage primitive referenced ($HIT)"; else W "no encrypted-storage primitive found — C4"; fi

echo "C5  Self integrity / anti-tamper"
if pgrep_ 'GET_SIGNING_CERTIFICATES|SecStaticCodeCheckValidity|WinVerifyTrust|CreateFromSignedFile|/proc/self/exe|ima_appraise'; then P "self-integrity check referenced ($HIT)"; else W "no runtime self-integrity check found — C5 (+ pair with C6 attestation)"; fi

echo "C6  Attestation (client call; SERVER verification is separate)"
if pgrep_ 'IntegrityManager|PlayIntegrity|DCAppAttestService|DeviceCheck|tpm2_quote|attestKey|setAttestationChallenge|DeviceHealthAttestation|TpmAttest'; then P "attestation client call referenced ($HIT)"; else W "no attestation call found — C6"; fi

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
elif [ "$TIER" = "1" ]; then W "no TLS pinning — C11 (acceptable only if this T1 app makes no network calls; an app that calls a server needs C11 at every tier)"
else F "no TLS pinning found — C11 (required for any app that calls a server; pass --tier 1 only for a T1 app that makes no network calls)"; fi

echo "C13 Screen-capture protection"
if pgrep_ 'FLAG_SECURE|isCaptured|isSecureTextEntry|sharingType|SetWindowDisplayAffinity|WDA_EXCLUDEFROMCAPTURE'; then P "capture protection referenced ($HIT)"; else W "no capture protection found — C13"; fi

echo "C14 Threat bus + policy"
if pgrep_ 'ThreatEvent|SecurityBus|SecurityEventBus|onThreat'; then P "central threat bus/policy referenced ($HIT)"; else W "no central threat bus found — guards may be scattered — C14"; fi

echo "C15 Biometric-gated ops"
if pgrep_ 'setUserAuthenticationRequired\(true\)|CryptoObject|biometryCurrentSet|KeyCredentialManager|deviceOwnerAuthenticationWithBiometrics'; then P "biometric-bound key referenced ($HIT)"; else W "no biometric-bound key found — C15"; fi

# ---- Anti-pattern scans --------------------------------------------------------
echo "Secrets / endpoints in source (should be NONE)"
if [ -n "$(grep -rEniI $EXCL '(api[_-]?key|client[_-]?secret|bearer)[^A-Za-z0-9]{0,3}[:=][^A-Za-z0-9]{0,3}[A-Za-z0-9_\-]{16,}' "$PROJECT" 2>/dev/null | grep -vE '/(test|example|sample)/' | head -1)" ]; then F "hardcoded secret-like literal found in source — C3/C16"; else P "no hardcoded secret-like literals in source"; fi

# ---- Crypto inventory (playbook Appendix B) ------------------------------------
# NSA advisory PP-26-4956 step 1: know which public-key algorithms the app uses.
# default profile: the mitigate-now list FAILs, deprecated curves WARN, the rest is INFO
# (not counted). cnsa profile: every finding WARNs or FAILs.
# ponytail: name-based grep. It misses a curve chosen only by a number (for example
# kSecAttrKeySizeInBits 256) and can hit an unrelated identifier, so read the file it
# names before acting. Upgrade path: parse the built artifact's certificates and keys.
echo "Crypto inventory (playbook Appendix B, profile: $CRYPTO_PROFILE)"
# inv <F|W: severity under cnsa> <label> <regex>
inv(){
  pgrep_ "$3" || return 0
  if [ "$CRYPTO_PROFILE" != "cnsa" ]; then I "$2 in use ($HIT) — allowed in the default profile, not CNSA-approved"
  elif [ "$1" = F ]; then F "$2 in use ($HIT) — not CNSA-approved (Appendix B)"
  else W "$2 in use ($HIT) — not CNSA-approved (Appendix B)"; fi
}
# Curves below 384 bits (NIST: deprecated since 2026-12-30, no new signatures or key
# establishment after 2027-12-31). default profile: WARN. cnsa profile: as inv.
# inv_dep <F|W: severity under cnsa> <label> <regex>
inv_dep(){
  pgrep_ "$3" || return 0
  if [ "$CRYPTO_PROFILE" != "cnsa" ]; then W "$2 in use ($HIT) — deprecated curve, no new use after 2027-12-31: record a dated plan (Appendix B)"
  elif [ "$1" = F ]; then F "$2 in use ($HIT) — not CNSA-approved (Appendix B)"
  else W "$2 in use ($HIT) — not CNSA-approved (Appendix B)"; fi
}
NB='(^|[^A-Za-z0-9])'; NE='([^A-Za-z0-9]|$)'
# ([^M]|$): an RFC 10024 hybrid group name (SecP256r1MLKEM768, X25519MLKEM768) is not a hit.
inv_dep F "P-256 curve" "secp256r1([^M]|$)|prime256v1|${NB}(ECDsa|ECDH_?|nist)?P-?256${NE}"
inv_dep F "other curve outside P-384/P-521 (secp256k1, P-224, Brainpool, binary curves)" "secp224[rk]1|secp256k1|k256::|brainpoolP?(224|256|320|384|512)|sect(233|239|283)[rk]1|prime239v[123]|nist[- ]?[kb]-?(233|283)|${NB}(ECDsa|ECDH_?|nist)?P-?224${NE}"
inv F "RSA below 3072 bits" "RSA.{0,12}(1024|2048)|(1024|2048).{0,12}RSA"
# Mitigate-now list (USG joint statement, 2026-12-30): FAIL in every profile.
# inv_now <label> <regex>
inv_now(){ pgrep_ "$2" && F "$1 in use ($HIT) — mitigate now in every profile (Appendix B.2)"; return 0; }
inv_now "DSA" "(^|[^A-Za-z0-9-])DSA${NE}|withDSA|ssh-dss"
inv_now "deprecated Diffie-Hellman group" "modp(768|1024|1536)|modp2048s(224|256)|DH_GROUP_(768|1024|1536)_BIT_MODP|DH_get_(1024_160|2048_224|2048_256)|diffie-hellman-group1-sha1|dh[-_ ]?group[-_ :=]{0,3}(1|2|5|22|23|24)([^0-9]|$)|DiffieHellmanGroup[^A-Za-z0-9]{0,4}group(1|2|5)([^0-9]|$)"
inv_now "elliptic curve below 224 bits (P-192 and older)" "secp(112|128|160|192)[rk][12]|prime192v[123]|sect(113|131|163|193)[rk][12]|nist[- ]?[kb]-?163|brainpoolP?(160|192)|(ECDsa|ECDH_?|nist)P-?192${NE}|${NB}P-192${NE}"
inv_now "pairing-based cryptography" "BN254|alt_?bn128|${NB}bn256${NE}|BLS12[-_]?(377|381)|Groth16|${NB}KZG${NE}|bilinear[-_ ]pairing|pairing[-_ ]friendly"
inv_dep W "Curve25519 family (Ed25519/X25519 outside an RFC 10024 hybrid)" "Ed25519|Curve25519|X25519([^M]|$)"
inv W "SHA-256 (CNSA wants SHA-384/512; record platform-fixed digests as residual risk)" "SHA-?256"
if pgrep_ "ML-?KEM|ML-?DSA|XMSS|${NB}LMS${NE}"; then
  if [ "$CRYPTO_PROFILE" = "cnsa" ]; then P "post-quantum algorithm referenced ($HIT)"; else I "post-quantum algorithm referenced ($HIT)"; fi
elif [ "$CRYPTO_PROFILE" = "cnsa" ]; then W "no post-quantum algorithm referenced — CNSA 2.0 target not met; record the CNSA 1.0 interim as residual risk"
else I "no post-quantum algorithm referenced"; fi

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
        echo "$DUMP" | any -iE 'debuggable.*=.*(\(0x1\)|0xffffffff|true)|application-debuggable' && F "debuggable=true in release" || P "debuggable not enabled"
        echo "$DUMP" | any -iE 'allowBackup.*\(0x0\)|allowBackup.*false' && P "allowBackup=false" || W "allowBackup not false — C12"
        echo "$DUMP" | any -iE 'usesCleartextTraffic.*\(0x0\)|cleartext.*false' && P "cleartextTraffic disabled" || W "cleartextTraffic not disabled — C12"
        echo "$DUMP" | any -iE 'extractNativeLibs.*\(0x0\)|extractNativeLibs.*false' && P "extractNativeLibs=false" || W "extractNativeLibs not false — C12"
      else S "install Android SDK build-tools (aapt/aapt2) to check manifest flags"; fi
      echo "Secrets in packaged artifact"
      if have strings && strings "$ARTIFACT" 2>/dev/null | any -EiI 'https?://[a-z0-9.-]+/(v[0-9]|api)'; then W "API endpoint strings present in APK — confirm they're not secrets (C16)"; else P "no obvious API-secret strings in APK"; fi
      ;;
    *.ipa)
      echo "C12 iOS app hardening (.ipa)"
      if have unzip; then
        LIST="$(unzip -Z1 "$ARTIFACT" 2>/dev/null)"
        PL="$(printf '%s\n' "$LIST" | grep -m1 -E '^Payload/[^/]+\.app/Info\.plist$')"
        if [ -n "$PL" ]; then
          if unzip -p "$ARTIFACT" "$PL" 2>/dev/null | strings 2>/dev/null | any -i 'NSAllowsArbitraryLoads'; then
            W "ATS: NSAllowsArbitraryLoads present in Info.plist — confirm it's scoped, not global (C11/C12)"
          else P "no global NSAllowsArbitraryLoads in Info.plist (ATS on)"; fi
        else S "Info.plist not found under Payload/*.app — non-standard IPA layout"; fi
        printf '%s\n' "$LIST" | any -E '^Payload/[^/]+\.app/embedded\.mobileprovision$' && W "embedded.mobileprovision present — dev/ad-hoc build, not a store build (expected pre-release)"
        APPDIR="$(printf '%s\n' "$LIST" | grep -m1 -oE '^Payload/[^/]+\.app/')"
        BIN="${APPDIR}$(basename "${APPDIR%/}" .app 2>/dev/null)"
        if have codesign && [ -n "$APPDIR" ] && printf '%s\n' "$LIST" | any -xF "$BIN"; then
          TMPD="$(mktemp -d)"; unzip -qo "$ARTIFACT" "$BIN" -d "$TMPD" 2>/dev/null
          ENT="$(codesign -d --entitlements :- "$TMPD/$BIN" 2>/dev/null | tr '\n' ' ')"
          if printf '%s' "$ENT" | any -iE 'get-task-allow</key>[[:space:]]*<true'; then F "get-task-allow=true in entitlements (debuggable release) — C12"; else P "no get-task-allow=true entitlement"; fi
          rm -rf "$TMPD"
        else S "install codesign (macOS) to check get-task-allow / hardened-runtime entitlements (C12)"; fi
      else S "install unzip to inspect the IPA (C12)"; fi
      if have strings && strings "$ARTIFACT" 2>/dev/null | any -EiI 'https?://[a-z0-9.-]+/(v[0-9]|api)'; then W "API endpoint strings present in IPA — confirm they're not secrets (C16)"; else P "no obvious API-secret strings in IPA"; fi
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
        pkgutil --check-signature "$ARTIFACT" 2>/dev/null | any -iE 'Status:.*signed' && P "package signed (pkgutil --check-signature)" || F "package not signed — sign + notarize for distribution (C5/C12)"
      else S "pkgutil not found (run on macOS) to check package signature (C12)"; fi
      have spctl && { spctl -a -vvv -t install "$ARTIFACT" 2>&1 | any -iE 'accepted|notarized' && P "Gatekeeper/notarization accepted (spctl)" || W "spctl did not accept — confirm notarization (C12)"; }
      ;;
    *.dmg)
      echo "C5/C12 macOS disk image (.dmg)"
      have codesign && { codesign --verify --strict "$ARTIFACT" 2>/dev/null && P "disk image signed (codesign --verify)" || W "disk image not signed — sign + notarize the .dmg (C12)"; }
      if have spctl; then
        spctl -a -vvv -t open --context context:primary-signature "$ARTIFACT" 2>&1 | any -iE 'accepted|notarized' && P "Gatekeeper/notarization accepted (spctl)" || W "spctl did not accept the .dmg — confirm notarization (C12)"
      else S "spctl not found (run on macOS) to check .dmg notarization (C12)"; fi
      ;;
    *.aab)
      echo "C12 Android App Bundle (.aab)"
      if have bundletool; then MAN="$(bundletool dump manifest --bundle="$ARTIFACT" 2>/dev/null)"
      elif have aapt2; then MAN="$(aapt2 dump xmltree "$ARTIFACT" --file base/manifest/AndroidManifest.xml 2>/dev/null)"
      else MAN=""; fi
      if [ -n "$MAN" ]; then
        echo "$MAN" | any -iE 'debuggable.*=.*(\(0x1\)|0xffffffff|true)|application-debuggable' && F "debuggable=true in release — C12" || P "debuggable not enabled"
        echo "$MAN" | any -iE 'allowBackup.*(\(0x0\)|false)' && P "allowBackup=false" || W "allowBackup not false — C12"
        echo "$MAN" | any -iE 'usesCleartextTraffic.*(\(0x0\)|false)|cleartext.*false' && P "cleartextTraffic disabled" || W "cleartextTraffic not disabled — C12"
        echo "$MAN" | any -iE 'extractNativeLibs.*(\(0x0\)|false)' && P "extractNativeLibs=false" || W "extractNativeLibs not false — C12"
      else S "install bundletool (preferred) or aapt2 to read AAB manifest flags (C12)"; fi
      if have strings && strings "$ARTIFACT" 2>/dev/null | any -EiI 'https?://[a-z0-9.-]+/(v[0-9]|api)'; then W "API endpoint strings present in AAB — confirm they're not secrets (C16)"; else P "no obvious API-secret strings in AAB"; fi
      ;;
    *)
      if echo "$kind" | any -i 'ELF'; then
        echo "C12 ELF exploit-mitigation hardening"
        if have readelf; then
          readelf -d "$ARTIFACT" 2>/dev/null | any 'BIND_NOW' && P "Full RELRO (BIND_NOW)" || W "no Full RELRO — add -Wl,-z,relro,-z,now (C12)"
          readelf -lW "$ARTIFACT" 2>/dev/null | any 'GNU_STACK.*RWE' && F "executable stack — add -Wl,-z,noexecstack" || P "non-exec stack (NX)"
          readelf -hW "$ARTIFACT" 2>/dev/null | any 'DYN (' && P "PIE / ASLR-capable" || W "not PIE — build with -fPIE -pie (C12)"
          readelf -sW "$ARTIFACT" 2>/dev/null | any '__stack_chk_fail' && P "stack canary present" || W "no stack canary — add -fstack-protector-strong (C12)"
        else S "install binutils (readelf) to check ELF hardening flags"; fi
      elif echo "$kind" | any -i 'PE32\|MS Windows'; then
        S "C12 PE mitigations: check with a PE hardening inspector (CFG/ASLR/DEP/CET) — not available here"
      elif echo "$kind" | any -i 'Mach-O'; then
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
S "C11 handshake with the production endpoint → TLS 1.3 and a PQ or RFC 10024 hybrid group; classical-only is a finding to record (OpenSSL 3.5+: openssl s_client -connect HOST:443 -tls1_3 -groups X25519MLKEM768)"
S "C13 screenshot/record a protected screen → blank/blocked"
S "C15 invoke a gated op without biometric → key unusable"

# ---- Summary -------------------------------------------------------------------
finish
