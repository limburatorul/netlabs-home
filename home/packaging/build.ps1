<#
    Builds Net Labs Home for Linux on this Windows PC: self-contained, single-file, for x64 and arm64 (Raspberry Pi),
    each as a tarball in home\dist: netlabs-home-<version>-linux-<x64|arm64>.tar.gz. package.sh, run on each family's
    Linux, turns a tarball into its .deb, .rpm or Arch package; the Dockerfile copies the same builds into the image.
    The version is <Version> in home\NetLabsHome.csproj alone.

      powershell -File home\packaging\build.ps1
#>
$ErrorActionPreference = 'Stop'
$home_ = Split-Path $PSScriptRoot -Parent
# Signs with the studio's certificate; a checkout without the tools folder beside it builds unsigned.
$sign = "$(Split-Path (Split-Path $home_))\tools\sign.ps1"; if (Test-Path $sign) { . $sign } else { $innoSign = @(); function Set-Signature { } }
$project = "$home_\NetLabsHome.csproj"
$version = ([xml](Get-Content $project)).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
if (-not $version) { throw "No <Version> in $project" }
$dist = "$home_\dist"
New-Item -ItemType Directory -Force $dist | Out-Null

foreach ($arch in 'x64', 'arm64') {
    $out = "$dist\linux-" + $(if ($arch -eq 'x64') { 'amd64' } else { 'arm64' })   # Docker's names, for the Dockerfile
    if (Test-Path $out) { Remove-Item $out -Recurse -Force }
    # Not stripped and not trimmed: the single-file bundle must stay whole, and ASP.NET isn't trim-safe throughout.
    dotnet publish $project -c Release -r "linux-$arch" --self-contained true -o $out -p:PublishSingleFile=true -p:DebugType=none --nologo -v quiet
    if ($LASTEXITCODE -ne 0) { throw "publish failed (linux-$arch)" }
    Copy-Item "$PSScriptRoot\netlabs-home.service" $out
    $tar = "$dist\netlabs-home-$version-linux-$arch.tar.gz"
    if (Test-Path $tar) { Remove-Item $tar }
    & "$env:SystemRoot\System32\tar.exe" -czf $tar -C $out .   # Windows' own tar: another one on PATH may read G: as a host
    if ($LASTEXITCODE -ne 0) { throw "tar failed (linux-$arch)" }
    "{0}  {1:N1} MB" -f $tar, ((Get-Item $tar).Length / 1MB)
}

# musl (Alpine), for HomeDroid's module on Android phones: the server alone, netlabs-home-<version>-linux-musl-<arch>.tar.gz
foreach ($arch in 'x64', 'arm64') {
    $out = "$dist\linux-musl-$arch"
    if (Test-Path $out) { Remove-Item $out -Recurse -Force }
    dotnet publish $project -c Release -r "linux-musl-$arch" --self-contained true -o $out -p:PublishSingleFile=true -p:DebugType=none --nologo -v quiet
    if ($LASTEXITCODE -ne 0) { throw "publish failed (linux-musl-$arch)" }
    $tar = "$dist\netlabs-home-$version-linux-musl-$arch.tar.gz"
    if (Test-Path $tar) { Remove-Item $tar }
    & "$env:SystemRoot\System32\tar.exe" -czf $tar -C $out .
    if ($LASTEXITCODE -ne 0) { throw "tar failed (linux-musl-$arch)" }
    "{0}  {1:N1} MB" -f $tar, ((Get-Item $tar).Length / 1MB)
}

# macOS, Intel and Apple silicon: the server, and the launchd job install.sh puts in place
foreach ($arch in 'x64', 'arm64') {
    $out = "$dist\osx-$arch"
    if (Test-Path $out) { Remove-Item $out -Recurse -Force }
    dotnet publish $project -c Release -r "osx-$arch" --self-contained true -o $out -p:PublishSingleFile=true -p:DebugType=none --nologo -v quiet
    if ($LASTEXITCODE -ne 0) { throw "publish failed (osx-$arch)" }
    Copy-Item "$PSScriptRoot\macos\*" $out
    $tar = "$dist\netlabs-home-$version-macos-$arch.tar.gz"
    if (Test-Path $tar) { Remove-Item $tar }
    & "$env:SystemRoot\System32\tar.exe" -czf $tar -C $out .
    if ($LASTEXITCODE -ne 0) { throw "tar failed (osx-$arch)" }
    "{0}  {1:N1} MB" -f $tar, ((Get-Item $tar).Length / 1MB)
}

# Windows: the server in an Inno Setup installer that runs it at every start of Windows
$out = "$dist\win-x64"
if (Test-Path $out) { Remove-Item $out -Recurse -Force }
dotnet publish $project -c Release -r win-x64 --self-contained true -o $out -p:PublishSingleFile=true -p:DebugType=none --nologo -v quiet
if ($LASTEXITCODE -ne 0) { throw 'publish failed (win-x64)' }
$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe", "$env:ProgramFiles\Inno Setup 6\ISCC.exe") |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'ISCC.exe not found - install Inno Setup 6' }
Set-Signature "$out\*NetLabs*"
& $iscc /Q @innoSign "/DAppVersion=$version" "/DPublishDir=$out" "/DOutputDir=$dist" "$PSScriptRoot\windows\NetLabsHome.iss"
if ($LASTEXITCODE -ne 0) { throw 'Inno Setup failed' }
$setup = "$dist\netlabs-home-$version-windows-x64-setup.exe"
"{0}  {1:N1} MB" -f $setup, ((Get-Item $setup).Length / 1MB)
