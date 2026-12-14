#!/usr/bin/env bash
# selftest.sh — checks verify.sh's crypto inventory (playbook Appendix B) against tiny
# fixtures. Usage: verify/selftest.sh   Exit 0 = every assertion holds.
set -uo pipefail
V="$(cd "$(dirname "$0")" && pwd)/verify.sh"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
bad=0
mkdir -p "$T/p256" "$T/pq" "$T/noise"
echo 'using var key = CngKey.Create(CngAlgorithm.ECDsaP256, "k", p);' > "$T/p256/Keys.cs"
echo 'let key = try SecureEnclave.MLDSA87.PrivateKey()'               > "$T/pq/Keys.swift"
printf '%s\n' 'let tag = "ap2567x"' '// signatures use ML-DSA-87' 'let n = 4096 // RSA' > "$T/noise/Noise.swift"
# check <name> <want-exit> <must-match|-> <must-not-match|-> <verify args...>
check(){
  local name="$1" want="$2" yes="$3" no="$4"; shift 4
  local out rc; out="$(bash "$V" "$@" 2>&1)"; rc=$?
  local ok=1
  [ "$rc" = "$want" ] || ok=0
  if [ "$yes" != "-" ] && ! printf '%s' "$out" | grep -qF -- "$yes"; then ok=0; fi
  if [ "$no"  != "-" ] &&   printf '%s' "$out" | grep -qF -- "$no";  then ok=0; fi
  if [ "$ok" = 1 ]; then echo "ok   $name"; else echo "FAIL $name (exit $rc, want $want)"; bad=1; fi
}
check default_p256_is_info      0 '[INFO] P-256 curve in use' '[FAIL]' --project "$T/p256" --tier 1
check cnsa_p256_fails           1 '[FAIL] P-256 curve in use' -        --project "$T/p256" --tier 1 --crypto-profile cnsa
check cnsa_pq_passes            0 '[PASS] post-quantum algorithm referenced' '[FAIL]' --project "$T/pq" --tier 1 --crypto-profile cnsa
check cnsa_noise_has_no_fail    0 - '[FAIL]'                             --project "$T/noise" --tier 1 --crypto-profile cnsa
check cnsa_no_pq_warns          1 '[WARN] no post-quantum algorithm referenced' - --project "$T/p256" --tier 1 --crypto-profile cnsa
check unknown_profile_exits_2   2 'unknown crypto profile' -             --project "$T/p256" --crypto-profile nope
exit "$bad"
