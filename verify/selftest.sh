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
check default_p256_warns        0 '[WARN] P-256 curve in use' '[FAIL]' --project "$T/p256" --tier 1
check cnsa_p256_fails           1 '[FAIL] P-256 curve in use' -        --project "$T/p256" --tier 1 --crypto-profile cnsa
check cnsa_pq_passes            0 '[PASS] post-quantum algorithm referenced' '[FAIL]' --project "$T/pq" --tier 1 --crypto-profile cnsa
check cnsa_noise_has_no_fail    0 - '[FAIL]'                             --project "$T/noise" --tier 1 --crypto-profile cnsa
check cnsa_no_pq_warns          1 '[WARN] no post-quantum algorithm referenced' - --project "$T/p256" --tier 1 --crypto-profile cnsa
check unknown_profile_exits_2   2 'unknown crypto profile' -             --project "$T/p256" --crypto-profile nope
# ---- mitigate-now list: FAIL in every profile -----------------------------------
mkdir -p "$T/dsa" "$T/dh" "$T/dhios" "$T/pairing" "$T/noise2"
echo 'Signature s = Signature.getInstance("SHA256withDSA");'    > "$T/dsa/Sign.java"
echo 'ike=aes256-sha256-modp1024s160!'                           > "$T/dh/ipsec.conf"
echo 'p.ikeSecurityAssociationParameters.diffieHellmanGroup = .group2' > "$T/dhios/Vpn.swift"
echo 'import "golang.org/x/crypto/bn256"'                        > "$T/pairing/verify.go"
printf '%s\n' 'bluetooth.updatePairing(state) // update pairing state' 'let dhGroup = 14' \
  'ike=aes256-sha256-modp2048' 'Signature.getInstance("SHA384withECDSA")' 'p.diffieHellmanGroup = .group14' \
  'pairing-based onboarding' > "$T/noise2/Noise.swift"
check now_dsa_fails_in_default      1 '[FAIL] DSA in use' -                              --project "$T/dsa" --tier 1
check now_dh_group_fails_in_default 1 '[FAIL] deprecated Diffie-Hellman group in use' - --project "$T/dh" --tier 1
check now_dh_ios_fails_in_default   1 '[FAIL] deprecated Diffie-Hellman group in use' - --project "$T/dhios" --tier 1
check now_pairing_fails_in_default  1 '[FAIL] pairing-based cryptography in use' -      --project "$T/pairing" --tier 1
check now_dsa_fails_in_cnsa         1 '[FAIL] DSA in use' -                              --project "$T/dsa" --tier 1 --crypto-profile cnsa
check now_noise_has_no_fail         0 - '[FAIL]'                                          --project "$T/noise2" --tier 1
# ---- deprecated curves: WARN under default; a hybrid group name alone is not a hit ----
mkdir -p "$T/x25519" "$T/hybrid" "$T/rsa"
echo 'let key = Curve25519.KeyAgreement.PrivateKey()'                    > "$T/x25519/Kex.swift"
printf '%s\n' 'groups = ["X25519MLKEM768", "SecP256r1MLKEM768"]' 'curves = x25519mlkem768' > "$T/hybrid/tls.conf"
echo 'KeyPairGenerator.getInstance("RSA").initialize(2048); // RSA 2048' > "$T/rsa/Keys.java"
check default_p256_is_not_info         0 - '[INFO] P-256 curve in use'            --project "$T/p256" --tier 1
check default_curve25519_warns         0 '[WARN] Curve25519 family' '[FAIL]'      --project "$T/x25519" --tier 1
check default_hybrid_no_p256_hit       0 '[INFO] post-quantum algorithm referenced' 'P-256 curve in use' --project "$T/hybrid" --tier 1
check default_hybrid_no_curve25519_hit 0 - 'Curve25519 family'                    --project "$T/hybrid" --tier 1
check cnsa_hybrid_has_no_fail          0 '[PASS] post-quantum algorithm referenced' '[FAIL]' --project "$T/hybrid" --tier 1 --crypto-profile cnsa
check default_rsa2048_stays_info       0 '[INFO] RSA below 3072 bits in use' '[FAIL]' --project "$T/rsa" --tier 1
check cnsa_curve25519_still_warns      0 '[WARN] Curve25519 family' '[FAIL]'      --project "$T/x25519" --tier 1 --crypto-profile cnsa
mkdir -p "$T/k1"; echo 'curve = secp256k1' > "$T/k1/conf.txt"
check cnsa_secp256k1_fails             1 '[FAIL] other curve outside P-384/P-521' - --project "$T/k1" --tier 1 --crypto-profile cnsa
# ---- every spelling in tests/crypto-names.txt, one project each -------------------
label(){ case "$1" in
  dsa) echo '[FAIL] DSA in use';; dh) echo '[FAIL] deprecated Diffie-Hellman group in use';;
  pairing) echo '[FAIL] pairing-based cryptography in use';;
  p256) echo '[WARN] P-256 curve in use';; c25519) echo '[WARN] Curve25519 family';;
  tiny) echo '[FAIL] elliptic curve below 224 bits';;
  curve) echo '[WARN] other curve outside P-384/P-521';;
esac; }
n=0
while IFS="$(printf '\t')" read -r want line; do
  case "$want" in ''|'#'*) continue;; esac
  n=$((n+1)); mkdir -p "$T/n$n"; printf '%s\n' "$line" > "$T/n$n/src.txt"
  case "$want" in
    dsa|dh|pairing|tiny) check "name $want: $line" 1 "$(label "$want")" 'deprecated curve' --project "$T/n$n" --tier 1;;
    p256|c25519|curve) check "name $want: $line" 0 "$(label "$want")" '[FAIL]' --project "$T/n$n" --tier 1;;
    clean) check "name clean (no FAIL): $line" 0 - '[FAIL]' --project "$T/n$n" --tier 1
           check "name clean (no curve WARN): $line" 0 - 'deprecated curve' --project "$T/n$n" --tier 1;;
    *) echo "FAIL unknown want '$want' in crypto-names.txt"; bad=1;;
  esac
done < "$(dirname "$V")/tests/crypto-names.txt"
[ "$n" -gt 0 ] || { echo "FAIL crypto-names.txt has no cases"; bad=1; }
exit "$bad"
