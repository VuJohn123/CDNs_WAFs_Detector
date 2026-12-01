<#
============================================================
Create-Releases.ps1

Walks every commit in this repo's git history (oldest -> newest) and,
for each one, creates a GitHub Release tagged with the extension's
version at that commit -- with the Chrome and Firefox folders zipped
up as release assets, exactly like the zips you've been getting from
Claude all session (excludes .git, .gitignore, Commit.cmd, worker/,
.wrangler/, and any stray backup zips -- those aren't meant to be
inside the shipped extension package).

Safe to re-run: skips any commit whose version tag already has a
release on GitHub, so running this again after new commits only
creates releases for the NEW ones.

REQUIRES: GitHub CLI ("gh"). If you don't have it, see the direct MSI
download at https://github.com/cli/cli/releases/latest
Then once, in this folder:
  gh auth login

RUN FROM: D:\DevTools\Extension\CDNs_WAFs_Detector
  powershell -ExecutionPolicy Bypass -File Create-Releases.ps1
(or just double-click Create-Releases.cmd, the wrapper for this file)
============================================================
#>

$ErrorActionPreference = 'Stop'
$chromeFolder  = 'Chrome_CDNs_WAFs_Detector'
$firefoxFolder = 'FireFox_CDNs_WAFs_Detector'

# ── git/gh call wrapper ────────────────────────────────────
# Windows PowerShell 5.1 (the default on Windows 10) treats ANY stderr
# output from a native command as a terminating error when
# $ErrorActionPreference = 'Stop' is set -- and git routinely writes
# perfectly normal status/progress lines to stderr (e.g. "Preparing
# worktree..."), not just actual errors. This wrapper runs a native
# command with error-as-exception behavior turned off just for that one
# call, checks the real exit code instead, then restores 'Stop'.
function Invoke-Native {
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [Parameter(ValueFromRemainingArguments)][string[]]$ArgumentList
    )
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $output = & $FilePath @ArgumentList 2>&1
    $ErrorActionPreference = $prev
    return [PSCustomObject]@{
        Output   = $output
        ExitCode = $LASTEXITCODE
    }
}

# ── Sanity checks ──────────────────────────────────────────
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    Write-Host "GitHub CLI ('gh') not found." -ForegroundColor Red
    Write-Host "Download: https://github.com/cli/cli/releases/latest" -ForegroundColor Yellow
    Write-Host "Then run 'gh auth login' once, and re-run this script." -ForegroundColor Yellow
    exit 1
}
$authCheck = Invoke-Native gh auth status
if ($authCheck.ExitCode -ne 0) {
    Write-Host "Not logged in to GitHub CLI. Run this once:" -ForegroundColor Red
    Write-Host "  gh auth login" -ForegroundColor Yellow
    exit 1
}
if (-not (Test-Path '.git')) {
    Write-Host "This doesn't look like the repo root (no .git here). cd into it first." -ForegroundColor Red
    exit 1
}

# ── Figure out owner/repo from the git remote ─────────────
$remoteResult = Invoke-Native git remote get-url origin
$remoteUrl = ($remoteResult.Output | Select-Object -First 1)
if ($remoteUrl -notmatch 'github\.com[:/](?<owner>[^/]+)/(?<repo>[^/.]+)') {
    Write-Host "Couldn't parse an owner/repo out of the 'origin' remote: $remoteUrl" -ForegroundColor Red
    exit 1
}
$ownerRepo = "$($Matches.owner)/$($Matches.repo)"
Write-Host "Target repo: $ownerRepo`n"

# ── Existing release tags, so re-runs are idempotent ──────
$existingTags = @()
try {
    $listResult = Invoke-Native gh release list --repo $ownerRepo --limit 200 --json tagName
    if ($listResult.ExitCode -eq 0) {
        $existingTags = ($listResult.Output | Out-String | ConvertFrom-Json).tagName
    }
} catch { $existingTags = @() }

# ── Walk every commit, oldest first ───────────────────────
$logResult = Invoke-Native git log --reverse --format=%H
$commits = $logResult.Output | Where-Object { $_ -match '^[0-9a-f]{7,40}$' }
Write-Host "Found $($commits.Count) commit(s) in history.`n"

$tmpRoot = Join-Path $env:TEMP "cdnwaf-release-build"
if (Test-Path $tmpRoot) { Remove-Item $tmpRoot -Recurse -Force }
New-Item -ItemType Directory -Path $tmpRoot | Out-Null

$created = 0
$skipped = 0

foreach ($commitHash in $commits) {
    $short = $commitHash.Substring(0,7)

    # Use a throwaway worktree per commit so the user's actual working
    # directory / current checkout is never touched by this process.
    $worktreePath = Join-Path $tmpRoot $short
    $addResult = Invoke-Native git worktree add --detach $worktreePath $commitHash
    if ($addResult.ExitCode -ne 0) {
        Write-Host "[$short] Couldn't create worktree, skipping. Details:" -ForegroundColor Red
        $addResult.Output | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
        continue
    }

    $manifestPath = Join-Path $worktreePath "$chromeFolder\manifest.json"
    if (-not (Test-Path $manifestPath)) {
        # This commit predates the combined-repo layout, or doesn't have
        # a Chrome build at this point in history -- nothing to release.
        Invoke-Native git worktree remove $worktreePath --force | Out-Null
        continue
    }

    $version = $null
    try {
        $version = (Get-Content $manifestPath -Raw | ConvertFrom-Json).version
    } catch {
        Invoke-Native git worktree remove $worktreePath --force | Out-Null
        continue
    }
    if (-not $version) {
        Invoke-Native git worktree remove $worktreePath --force | Out-Null
        continue
    }

    $tag = "v$version"

    if ($existingTags -contains $tag) {
        Write-Host "[$short] $tag -- already released, skipping." -ForegroundColor DarkGray
        $skipped++
        Invoke-Native git worktree remove $worktreePath --force | Out-Null
        continue
    }

    Write-Host "[$short] $tag -- building release assets..." -ForegroundColor Cyan

    # ── Clean-zip each folder (same exclusions as the zips you've been
    #    getting from Claude: no .git, no dev scripts, no worker backend
    #    source, no stray backup archives -- just what a person would
    #    actually load unpacked into their browser).
    $excludeNames = @('.git', '.gitignore', 'Commit.cmd', 'worker', '.wrangler', 'L.zip')
    $assetPaths = @()

    foreach ($pair in @(
        @{ Folder = $chromeFolder;  Label = 'chrome'  },
        @{ Folder = $firefoxFolder; Label = 'firefox' }
    )) {
        $srcFolder = Join-Path $worktreePath $pair.Folder
        if (-not (Test-Path $srcFolder)) { continue }

        $stageFolder = Join-Path $tmpRoot "stage-$($pair.Label)-$short"
        if (Test-Path $stageFolder) { Remove-Item $stageFolder -Recurse -Force }
        Copy-Item $srcFolder $stageFolder -Recurse

        foreach ($name in $excludeNames) {
            $target = Join-Path $stageFolder $name
            if (Test-Path $target) { Remove-Item $target -Recurse -Force }
        }

        $zipPath = Join-Path $tmpRoot "cdnwaf-detector-$($pair.Label)-$tag.zip"
        if (Test-Path $zipPath) { Remove-Item $zipPath -Force }
        Compress-Archive -Path (Join-Path $stageFolder '*') -DestinationPath $zipPath -CompressionLevel Optimal
        $assetPaths += $zipPath

        Remove-Item $stageFolder -Recurse -Force
    }

    if ($assetPaths.Count -eq 0) {
        Write-Host "  No buildable folders found for this commit -- skipping." -ForegroundColor DarkYellow
        Invoke-Native git worktree remove $worktreePath --force | Out-Null
        continue
    }

    # ── Create the release ────────────────────────────────
    $dateResult  = Invoke-Native git log -1 --format=%cd --date=short $commitHash
    $commitDate  = ($dateResult.Output | Select-Object -First 1)
    $notes = "Auto-generated from commit $short ($commitDate). See CHANGELOG.md in the repo for details."

    $releaseArgs = @($tag) + $assetPaths + @('--repo', $ownerRepo, '--title', $tag, '--notes', $notes, '--target', $commitHash)
    $releaseResult = Invoke-Native gh release create @releaseArgs

    if ($releaseResult.ExitCode -eq 0) {
        Write-Host "  Released $tag." -ForegroundColor Green
        $created++
    } else {
        Write-Host "  FAILED to create release for $tag. Details:" -ForegroundColor Red
        $releaseResult.Output | ForEach-Object { Write-Host "    $_" -ForegroundColor DarkGray }
    }

    foreach ($p in $assetPaths) { Remove-Item $p -Force -ErrorAction SilentlyContinue }
    Invoke-Native git worktree remove $worktreePath --force | Out-Null
}

Invoke-Native git worktree prune | Out-Null
Remove-Item $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "`nDone. $created release(s) created, $skipped already existed." -ForegroundColor Cyan