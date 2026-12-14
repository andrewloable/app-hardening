<#
.SYNOPSIS
  setup.ps1 — install the app-hardening skill for every AI agent (Windows).
  Mirrors setup.sh; uses copies (Windows symlinks need elevation/Developer Mode).

.EXAMPLE
  # Global (all your projects):
  pwsh $HOME\.claude\skills\app-hardening\setup.ps1
  # Per-project (vendored into the current repo for teammates):
  cd C:\your\project ; pwsh $HOME\.claude\skills\app-hardening\setup.ps1 -Project
#>
param(
  [switch]$Project,
  [switch]$Upgrade,
  [ValidatePattern('^[A-Za-z0-9_-][A-Za-z0-9._-]*$')][string]$Name = "app-hardening",
  [string]$Host_ = "claude,codex,gemini,cursor,opencode"
)
$ErrorActionPreference = "Stop"
$REPO = Split-Path -Parent $MyInvocation.MyCommand.Path
if($Upgrade){ Write-Host "upgrading: git -C $REPO pull --ff-only"; git -C $REPO pull --ff-only; Write-Host "" }
$hosts = $Host_.Split(",") | ForEach-Object { $_.Trim() }
function Has($h){ $hosts -contains $h }
function Place($src,$dest){
  # Same-path guard: on a global install $dest IS $src (the cloned skill dir) — deleting
  # it would wipe the source mid-install. Mirror the bash installer's guard.
  $s = (Resolve-Path $src -ErrorAction SilentlyContinue).Path
  $d = if(Test-Path $dest){ (Resolve-Path $dest -ErrorAction SilentlyContinue).Path } else { $null }
  if($s -and $d -and ($s -eq $d)){ Write-Host "    (already in place)"; return }
  if(Test-Path $dest){ Remove-Item -Recurse -Force $dest }
  New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dest) | Out-Null
  Copy-Item -Recurse -Force $src $dest; Remove-Item -Recurse -Force "$dest\.git" -ErrorAction SilentlyContinue }
function Include($file,$line){ New-Item -ItemType File -Force -Path $file -ErrorAction SilentlyContinue | Out-Null
  if(-not (Select-String -Path $file -SimpleMatch $line -Quiet)){ Add-Content $file "`n$line" } }

Write-Host ("app-hardening setup — scope: " + $(if($Project){"project"}else{"global"}) + " — slug: $Name")
$ver = if(Test-Path "$REPO\VERSION"){ (Get-Content -Raw "$REPO\VERSION").Trim() } else { "unknown" }
Write-Host "skill source: $REPO (version $ver)`n"

if(-not $Project){
  if(Has "claude"){   Place $REPO "$HOME\.claude\skills\$Name";            Write-Host "  claude   -> ~\.claude\skills\$Name" }
  if(Has "codex"){    Place $REPO "$HOME\.codex\skills\$Name";             Write-Host "  codex    -> ~\.codex\skills\$Name" }
  if(Has "opencode"){ Place $REPO "$HOME\.config\opencode\skill\$Name";    Write-Host "  opencode -> ~\.config\opencode\skill\$Name" }
  if(Has "gemini"){   Include "$HOME\.gemini\GEMINI.md" "@$HOME\.claude\skills\$Name\GEMINI.md  # app-hardening skill"; Write-Host "  gemini   -> pointer added to ~\.gemini\GEMINI.md" }
  if(Has "cursor"){   Write-Host "  cursor   -> global rules are settings-based; run with -Project per repo, or paste agents\cursor\app-hardening.mdc into Cursor Settings -> Rules" }
} else {
  $canon = ".claude\skills\$Name"
  Place $REPO $canon; Write-Host "  vendored -> $canon  (commit this)"
  $ref = "../../.claude/skills/$Name/references"
  if(Has "claude"){   Write-Host "  claude   -> $canon (auto-discovered)" }
  if(Has "codex"){    Place $canon ".agents\skills\$Name"; Include "AGENTS.md" "See ./$canon/AGENTS.md for the app-hardening skill."; Write-Host "  codex    -> .agents\skills\$Name + AGENTS.md pointer" }
  if(Has "opencode"){ New-Item -ItemType Directory -Force .opencode\agent | Out-Null
                      (Get-Content "$REPO\agents\opencode\app-hardening.md") -replace '`references/', "``$ref/" | Set-Content ".opencode\agent\$Name.md"; Write-Host "  opencode -> .opencode\agent\$Name.md" }
  if(Has "cursor"){   New-Item -ItemType Directory -Force .cursor\rules | Out-Null
                      (Get-Content "$REPO\agents\cursor\app-hardening.mdc") -replace '\.\./\.\./references', $ref | Set-Content ".cursor\rules\$Name.mdc"; Write-Host "  cursor   -> .cursor\rules\$Name.mdc" }
  if(Has "gemini"){   Include "GEMINI.md" "@$canon/GEMINI.md  # app-hardening skill"; Write-Host "  gemini   -> GEMINI.md pointer" }
  Write-Host "`n  next: git add .claude .agents .cursor .opencode AGENTS.md GEMINI.md ; git commit -m 'add app-hardening skill'"
}
Write-Host "`ndone. start with: read $Name/references/playbook.md -> assess -> build -> verify (verify\verify.ps1)."
