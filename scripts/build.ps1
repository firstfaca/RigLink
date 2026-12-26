param(
    [string]$Version = "v0.3.3",
    [string]$Repo = "firstfaca/RigLink",
    [switch]$SkipTests,
    [switch]$SkipInstaller,
    [switch]$RequireInstaller
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $cleanVer = $Version.Trim().TrimStart("v", "V")
    if (-not $cleanVer) { $cleanVer = "0.1.0" }
    $tag = "v$cleanVer"

    $commit = "dev"
    try {
        $gitOut = git rev-parse --short HEAD 2>$null
        if ($LASTEXITCODE -eq 0 -and $gitOut) {
            $commit = $gitOut.Trim()
        }
    } catch {}
    $buildDate = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")

    Write-Host "[1/5] Running go vet..." -ForegroundColor Cyan
    go vet ./...
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    if (-not $SkipTests) {
        Write-Host "[2/5] Running go test -count=1 ./..." -ForegroundColor Cyan
        go test -count=1 ./...
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    }

    $distDir = Join-Path $repoRoot "dist"
    New-Item -ItemType Directory -Force -Path $distDir | Out-Null

    $ldBase = "-s -w -X riglink/internal/version.Version=$tag -X riglink/internal/version.Commit=$commit -X riglink/internal/version.BuildDate=$buildDate -X riglink/internal/version.Repo=$Repo"

    $portableName = "RigLink-$cleanVer-portable.exe"
    $portablePath = Join-Path $distDir $portableName

    Write-Host "[3/5] Building dist/$portableName ($tag, $commit)..." -ForegroundColor Cyan
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    $env:CGO_ENABLED = "0"
    go build -trimpath -ldflags="$ldBase -H=windowsgui" -o $portablePath .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Write-Host "[3/5] Building dist/riglink-coord-windows-amd64.exe & dist/riglink-coord-linux-amd64..." -ForegroundColor Cyan
    go build -trimpath -ldflags="$ldBase" -o (Join-Path $distDir "riglink-coord-windows-amd64.exe") ./coord
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    $env:GOOS = "linux"
    go build -trimpath -ldflags="$ldBase" -o (Join-Path $distDir "riglink-coord-linux-amd64") ./coord
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue

    # Step 4: Optional / CI Inno Setup Windows Installer (RigLink-<ver>-setup.exe)
    $setupName = "RigLink-$cleanVer-setup.exe"
    $setupPath = Join-Path $distDir $setupName
    if (Test-Path $setupPath) { Remove-Item $setupPath -Force }

    if (-not $SkipInstaller) {
        $iscc = $null
        $cmdIscc = Get-Command iscc.exe -ErrorAction SilentlyContinue
        if ($cmdIscc) {
            $iscc = $cmdIscc.Source
        } else {
            foreach ($cand in @(
                "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
                "C:\Program Files\Inno Setup 6\ISCC.exe"
            )) {
                if (Test-Path $cand) { $iscc = $cand; break }
            }
        }

        if ($iscc) {
            Write-Host "[4/5] Building Windows Installer dist/$setupName via Inno Setup..." -ForegroundColor Cyan
            $issFile = Join-Path $repoRoot "packaging\windows\riglink.iss"
            & $iscc "/DAppVersion=$cleanVer" "/DPortableExe=$portablePath" "/DOutputDir=$distDir" $issFile
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        } elseif ($RequireInstaller) {
            throw "Inno Setup (ISCC.exe) is required to build $setupName but was not found."
        } else {
            Write-Host "[4/5] Inno Setup (ISCC.exe) not installed locally; skipping $setupName (built automatically in GitHub Actions)." -ForegroundColor Yellow
        }
    }

    Write-Host "[5/5] Generating dist/SHA256SUMS.txt & dist/release-manifest.json..." -ForegroundColor Cyan
    $artifactNames = @($portableName, "riglink-coord-windows-amd64.exe", "riglink-coord-linux-amd64")
    if (Test-Path $setupPath) {
        $artifactNames = @($setupName) + $artifactNames
    }

    $sums = @()
    $hashes = @{}
    foreach ($name in ($artifactNames | Sort-Object)) {
        $fp = Join-Path $distDir $name
        if (Test-Path $fp) {
            $h = (Get-FileHash -Path $fp -Algorithm SHA256).Hash.ToLowerInvariant()
            $hashes[$name] = $h
            $sums += "$h  $name"
        }
    }
    Set-Content -Path (Join-Path $distDir "SHA256SUMS.txt") -Value $sums -Encoding ASCII

    $portableInfo = Get-Item $portablePath
    $manifest = [ordered]@{
        version     = $cleanVer
        tag         = $tag
        publishedAt = $buildDate
        notesUrl    = "https://github.com/$Repo/releases/tag/$tag"
        portable    = [ordered]@{
            fileName  = $portableInfo.Name
            sha256    = $hashes[$portableInfo.Name]
            sizeBytes = [int64]$portableInfo.Length
            url       = "https://github.com/$Repo/releases/download/$tag/$($portableInfo.Name)"
        }
    }
    if (Test-Path $setupPath) {
        $setupInfo = Get-Item $setupPath
        $manifest["installer"] = [ordered]@{
            fileName  = $setupInfo.Name
            sha256    = $hashes[$setupInfo.Name]
            sizeBytes = [int64]$setupInfo.Length
            url       = "https://github.com/$Repo/releases/download/$tag/$($setupInfo.Name)"
        }
    }
    $manifestJson = $manifest | ConvertTo-Json -Depth 4
    [System.IO.File]::WriteAllText((Join-Path $distDir "release-manifest.json"), $manifestJson, (New-Object System.Text.UTF8Encoding($false)))

    Write-Host "`nBuild succeeded! Artifacts in $distDir :" -ForegroundColor Green
    Get-ChildItem $distDir | Format-Table Name, Length -AutoSize
} finally {
    Pop-Location
}
