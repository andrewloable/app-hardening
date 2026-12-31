#!/usr/bin/env pwsh
# selftest.ps1 — checks verify.ps1's crypto inventory (playbook Appendix B); port of selftest.sh.
# Usage: pwsh verify/selftest.ps1   Exit 0 = every assertion holds.
$verify = Join-Path $PSScriptRoot 'verify.ps1'
$work = Join-Path ([IO.Path]::GetTempPath()) ("app-hardening-selftest-" + [IO.Path]::GetRandomFileName())
New-Item -ItemType Directory -Path $work | Out-Null
$script:bad = 0
# Proj <name> <lines>: a project folder holding exactly that one file; returns its path
function Proj($name, [string[]]$lines){
  $d = Join-Path $work $name; New-Item -ItemType Directory -Path $d -Force | Out-Null
  [IO.File]::WriteAllLines((Join-Path $d 'src.txt'), $lines); return $d
}
# Check <name> <want-exit> <must-match|''> <must-not-match[]> <project> [profile]
# Runs verify.ps1 in this process (6>&1 captures Write-Host): one shell start, not one per case.
function Check($name, $want, $yes, [string[]]$no, $project, $profileName = 'default'){
  $global:LASTEXITCODE = -1
  $out = (& $verify -Project $project -Tier 1 -CryptoProfile $profileName 6>&1 | Out-String); $rc = $LASTEXITCODE
  $good = ($rc -eq $want) -and (-not $yes -or $out.Contains($yes))
  foreach($n in $no){ if($n -and $out.Contains($n)){ $good = $false } }
  if($good){ Write-Output "ok   $name" } else { Write-Output "FAIL $name (exit $rc, want $want)"; $script:bad = 1 }
}
$label = @{
  dsa = '[FAIL] DSA in use'; dh = '[FAIL] deprecated Diffie-Hellman group in use'
  pairing = '[FAIL] pairing-based cryptography in use'
  p256 = '[WARN] P-256 curve in use'; c25519 = '[WARN] Curve25519 family'
  tiny = '[FAIL] elliptic curve below 224 bits'
  curve = '[WARN] other curve outside P-384/P-521'
}
try {
$p256   = Proj 'p256'   'using var key = CngKey.Create(CngAlgorithm.ECDsaP256, "k", p);'
$pq     = Proj 'pq'     'let key = try SecureEnclave.MLDSA87.PrivateKey()'
$noise  = Proj 'noise'  @('let tag = "ap2567x"', '// signatures use ML-DSA-87', 'let n = 4096 // RSA')
$dsa    = Proj 'dsa'    'Signature s = Signature.getInstance("SHA256withDSA");'
$x25519 = Proj 'x25519' 'let key = Curve25519.KeyAgreement.PrivateKey()'
$hybrid = Proj 'hybrid' @('groups = ["X25519MLKEM768", "SecP256r1MLKEM768"]', 'curves = x25519mlkem768')
$rsa    = Proj 'rsa'    'KeyPairGenerator.getInstance("RSA").initialize(2048); // RSA 2048'

Check 'default_p256_warns'          0 '[WARN] P-256 curve in use' @('[FAIL]', '[INFO] P-256 curve in use') $p256
Check 'cnsa_p256_fails'             1 '[FAIL] P-256 curve in use' '' $p256 'cnsa'
Check 'cnsa_pq_passes'              0 '[PASS] post-quantum algorithm referenced' '[FAIL]' $pq 'cnsa'
Check 'cnsa_noise_has_no_fail'      0 '' '[FAIL]' $noise 'cnsa'
Check 'cnsa_no_pq_warns'            1 '[WARN] no post-quantum algorithm referenced' '' $p256 'cnsa'
Check 'now_dsa_fails_in_cnsa'       1 '[FAIL] DSA in use' '' $dsa 'cnsa'
Check 'default_hybrid_no_curve_hit' 0 '[INFO] post-quantum algorithm referenced' @('P-256 curve in use', 'Curve25519 family') $hybrid
Check 'cnsa_hybrid_has_no_fail'     0 '[PASS] post-quantum algorithm referenced' '[FAIL]' $hybrid 'cnsa'
Check 'default_rsa2048_stays_info'  0 '[INFO] RSA below 3072 bits in use' '[FAIL]' $rsa
Check 'cnsa_rsa2048_fails'          1 '[FAIL] RSA below 3072 bits in use' '' $rsa 'cnsa'
Check 'cnsa_curve25519_still_warns' 0 '[WARN] Curve25519 family' '[FAIL]' $x25519 'cnsa'
Check 'cnsa_secp256k1_fails'        1 '[FAIL] other curve outside P-384/P-521' '' (Proj 'k1' 'curve = secp256k1') 'cnsa'
# ValidateSet refuses an unknown profile before the script body runs.
$refused = $false; try { & $verify -Project $p256 -CryptoProfile 'nope' 6>&1 | Out-Null } catch { $refused = $true }
if($refused){ Write-Output 'ok   unknown_profile_is_refused' } else { Write-Output 'FAIL unknown_profile_is_refused'; $script:bad = 1 }

# ---- every spelling in tests/crypto-names.txt, one project each -------------------
$i = 0
foreach($row in [IO.File]::ReadAllLines((Join-Path (Join-Path $PSScriptRoot 'tests') 'crypto-names.txt'))){
  if(-not $row -or $row.StartsWith('#')){ continue }
  $want, $line = $row -split "`t", 2
  $i++; $d = Proj "n$i" $line
  switch($want){
    { $_ -in 'dsa','dh','pairing','tiny' } { Check "name ${want}: $line" 1 $label[$want] 'deprecated curve' $d; break }
    { $_ -in 'p256','c25519','curve' } { Check "name ${want}: $line" 0 $label[$want] '[FAIL]' $d; break }
    'clean'                         { Check "name clean: $line" 0 '' ([string[]]$label.Values) $d; break }
    default                         { Write-Output "FAIL unknown want '$want' in crypto-names.txt"; $script:bad = 1 }
  }
}
if($i -eq 0){ Write-Output 'FAIL crypto-names.txt has no cases'; $script:bad = 1 }
} finally { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
exit $script:bad
