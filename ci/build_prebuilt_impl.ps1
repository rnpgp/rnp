# ci/build_prebuilt_impl.ps1
#
# Windows MSVC static prebuilt bundle implementation. Run by
# ci/build_prebuilt.ps1 inside the Visual Studio developer shell of the
# requested target architecture; it is not meant to be called directly.
#
# Uses vcpkg manifest mode with the baseline pinned in
# ci/prebuilt-versions.env (VCPKG_COMMIT) to install a static dependency
# stack (bzip2, zlib, getopt, dirent, botan or openssl), builds librnp as a
# static library against it and stages everything into a release-ready
# tarball with the same layout as the Linux/macOS builds produced by
# build_prebuilt.sh.
#
# Notes:
#   * The vcpkg triplets are x64-windows-static and arm64-windows-static:
#     every dependency is compiled with the static MSVC runtime (/MT for
#     Release, /MTd for Debug). librnp is built with the matching
#     CMAKE_MSVC_RUNTIME_LIBRARY so the archives link without an LNK2038
#     runtime-library mismatch.
#   * The botan port in vcpkg enables a different module set than the
#     ci/botan3-pqc-modules file used by build_prebuilt.sh. rnp's CMake
#     feature detection should fail loudly if any required module is
#     missing; bump VCPKG_COMMIT or override the botan feature flags in
#     vcpkg if so.
#   * The OpenSSL bundle requires OpenSSL 3.5 or newer (PQC); the script
#     fails when vcpkg resolves an older version.
#
# Output (in -OutputRoot):
#   rnp-<version>-<target>-<backend>[-debug].tar.gz
#   rnp-<version>-<target>-<backend>[-debug].sha256
#   rnp-<version>-<target>-<backend>[-debug].tar.gz.asc      (classical
#   rnp-<version>-<target>-<backend>[-debug].tar.gz.pq.asc   signatures, see lib/sign.ps1)
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][ValidateSet('amd64','arm64')][string]$Arch,
    [Parameter(Mandatory=$true)][ValidateSet('botan','openssl')][string]$Backend,
    [Parameter(Mandatory=$true)][string]$Version,
    [ValidateSet('Release','Debug')][string]$Configuration='Release',
    [Parameter(Mandatory=$true)][string]$WorkDir,
    [Parameter(Mandatory=$true)][string]$OutputRoot
)
$ErrorActionPreference='Stop'
$ScriptDir=Split-Path -Parent $MyInvocation.MyCommand.Path
$RnpSrc=(Resolve-Path (Join-Path $ScriptDir '..')).Path
$Target=if ($Arch -eq 'amd64') {'x86_64-pc-windows-msvc'} else {'aarch64-pc-windows-msvc'}
$Triplet=if ($Arch -eq 'amd64') {'x64-windows-static'} else {'arm64-windows-static'}
$Debug=($Configuration -eq 'Debug')
$WorkDir=[IO.Path]::GetFullPath($WorkDir)
$ArtifactDir=[IO.Path]::GetFullPath($OutputRoot)
New-Item -ItemType Directory -Force -Path $WorkDir,$ArtifactDir | Out-Null
$Prefix=Join-Path $WorkDir 'prefix'
if (Test-Path $Prefix) {Remove-Item -Recurse -Force $Prefix}
New-Item -ItemType Directory -Force -Path $Prefix | Out-Null

function Get-PinnedValue([string]$Name) {
    $file=Join-Path $ScriptDir 'prebuilt-versions.env'
    if (!(Test-Path $file)) {return $null}
    foreach ($line in (Get-Content $file)) {
        if ($line -match "^\s*$Name=(.*)$") {return $Matches[1].Trim().Trim("'").Trim('"')}
    }
    return $null
}

$VcpkgDir=$null
foreach ($candidate in @($env:VCPKG_ROOT,'C:\vcpkg')) {
    if ($candidate -and (Test-Path (Join-Path $candidate '.git'))) {$VcpkgDir=$candidate; break}
}
if (!$VcpkgDir) {
    $VcpkgDir=Join-Path (Split-Path -Parent $RnpSrc) 'vcpkg'
    if (!(Test-Path (Join-Path $VcpkgDir '.git'))) {
        if (Test-Path $VcpkgDir) {throw "Existing non-Git vcpkg directory: $VcpkgDir"}
        Write-Host "=== Cloning vcpkg into $VcpkgDir ==="
        & git clone https://github.com/microsoft/vcpkg.git $VcpkgDir
        if ($LASTEXITCODE -ne 0) {throw 'vcpkg clone failed'}
    }
}
$VcpkgDir=[IO.Path]::GetFullPath($VcpkgDir)
$VcpkgCommit=Get-PinnedValue 'VCPKG_COMMIT'
$CheckoutChanged=$false
if ($VcpkgCommit) {
    $current=(& git -C $VcpkgDir rev-parse HEAD 2>$null | Select-Object -First 1)
    if ($current -ne $VcpkgCommit) {
        Write-Host "=== vcpkg: checking out pinned commit $VcpkgCommit ==="
        & git -C $VcpkgDir fetch --depth 1 origin $VcpkgCommit 2>$null
        if ($LASTEXITCODE -eq 0) {
            & git -C $VcpkgDir -c advice.detachedHead=false checkout --detach $VcpkgCommit 2>$null
        }
        if ($LASTEXITCODE -ne 0) {
            Write-Warning "Could not check out vcpkg ${VcpkgCommit}; using the checkout as-is"
        } else {$CheckoutChanged=$true}
    }
}
$VcpkgCurrent=(& git -C $VcpkgDir rev-parse HEAD 2>$null | Select-Object -First 1)
if ($VcpkgCurrent -notmatch '^[0-9a-fA-F]{40}$') {throw 'Cannot read the vcpkg commit'}
$vcpkgExe=Join-Path $VcpkgDir 'vcpkg.exe'
if ($CheckoutChanged -or !(Test-Path $vcpkgExe)) {
    $bootstrap=Join-Path $VcpkgDir 'bootstrap-vcpkg.bat'
    if (!(Test-Path $bootstrap)) {throw "Missing $bootstrap"}
    & $bootstrap
    if ($LASTEXITCODE -ne 0 -or !(Test-Path $vcpkgExe)) {throw 'vcpkg bootstrap failed'}
}

$Packages=@('bzip2','zlib','getopt','dirent')
if ($Backend -eq 'botan') {$Packages+='botan'} else {$Packages+='openssl'}
$VcpkgWorkDir=Join-Path $WorkDir 'vcpkg-work'
New-Item -ItemType Directory -Force -Path $VcpkgWorkDir | Out-Null
$ManifestObject=[ordered]@{name='rnp-prebuilt-dependencies';'version-string'='1.0.0';'builtin-baseline'=$VcpkgCurrent;dependencies=$Packages}
$Utf8NoBom=New-Object System.Text.UTF8Encoding($false)
[IO.File]::WriteAllText((Join-Path $VcpkgWorkDir 'vcpkg.json'),($ManifestObject | ConvertTo-Json -Depth 5),$Utf8NoBom)
$VcpkgInstalledRoot=Join-Path $VcpkgWorkDir 'vcpkg_installed'
Push-Location $VcpkgWorkDir
try {
    Write-Host "=== vcpkg manifest install ($Triplet): $Packages ==="
    & $vcpkgExe install --triplet $Triplet
    if ($LASTEXITCODE -ne 0) {throw 'vcpkg manifest install failed'}
} finally {Pop-Location}
$VcpkgInstall=Join-Path $VcpkgInstalledRoot $Triplet
if (!(Test-Path $VcpkgInstall)) {throw "Missing $VcpkgInstall"}
Write-Host "=== staging vcpkg install into $Prefix ==="
Copy-Item -Recurse -Force (Join-Path $VcpkgInstall 'include') $Prefix
$SelectedLib=if ($Debug) {Join-Path $VcpkgInstall 'debug\lib'} else {Join-Path $VcpkgInstall 'lib'}
if (!(Test-Path $SelectedLib)) {throw "Missing $Configuration dependency libraries: $SelectedLib"}
Copy-Item -Recurse -Force $SelectedLib (Join-Path $Prefix 'lib')
$ShareDir=Join-Path $VcpkgInstall 'share'
if (Test-Path $ShareDir) {Copy-Item -Recurse -Force $ShareDir $Prefix}

$BackendEnvFile=Join-Path $ScriptDir "backends\$Backend.env"
$BackendCmakeFlags=@()
if (Test-Path $BackendEnvFile) {
    foreach ($line in (Get-Content $BackendEnvFile)) {
        if ($line -match '^\s*BACKEND_CMAKE_FLAGS=(.*)$') {
            $raw=$Matches[1].Trim().Trim("'").Trim('"')
            if ($raw) {$BackendCmakeFlags=@($raw -split '\s+')}
        }
    }
}

$vcpkgVersions=@{}
$StatusPath=Join-Path $VcpkgInstalledRoot 'vcpkg\status'
if (Test-Path $StatusPath) {
    $records=(Get-Content -Raw $StatusPath) -split '(?:\r?\n){2,}'
    foreach ($record in $records) {
        $pkg=[regex]::Match($record,'(?m)^Package:\s*(\S+)')
        $ver=[regex]::Match($record,'(?m)^Version:\s*(\S+)')
        # Do NOT use $arch here: PowerShell names are case-insensitive and
        # $Arch is a validated script parameter (amd64/arm64).
        $archRecord=[regex]::Match($record,'(?m)^Architecture:\s*(\S+)')
        if ($pkg.Success -and $ver.Success -and $archRecord.Success -and $archRecord.Groups[1].Value -eq $Triplet) {
            $vcpkgVersions[$pkg.Groups[1].Value]=$ver.Groups[1].Value
        }
    }
}
if ($Backend -eq 'openssl') {
    $osslVerStr=$vcpkgVersions['openssl']
    if (!$osslVerStr) {throw 'vcpkg did not report an installed OpenSSL version'}
    if ($osslVerStr -match '^(\d+\.\d+\.\d+)') {
        if ([version]$Matches[1] -lt [version]'3.5.0') {throw "vcpkg OpenSSL $osslVerStr is older than 3.5.0; PQC prebuilt requires OpenSSL 3.5+"}
    }
}

$RnpBuild=Join-Path $WorkDir 'rnp-build'
if (Test-Path $RnpBuild) {Remove-Item -Recurse -Force $RnpBuild}
New-Item -ItemType Directory -Force -Path $RnpBuild | Out-Null
Push-Location $RnpBuild
try {
    Write-Host 'Using CMake generator: Ninja'
    $Runtime=if ($Debug) {'MultiThreadedDebug'} else {'MultiThreaded'}
    $cmakeArgs=@('-G','Ninja',"-DCMAKE_INSTALL_PREFIX=$Prefix","-DCMAKE_BUILD_TYPE=$Configuration",'-DBUILD_SHARED_LIBS=OFF','-DENABLE_SOPV=OFF','-DBUILD_TESTING=OFF',"-DCRYPTO_BACKEND=$Backend","-DCMAKE_PREFIX_PATH=$Prefix","-DCMAKE_TOOLCHAIN_FILE=$VcpkgDir\scripts\buildsystems\vcpkg.cmake","-DVCPKG_TARGET_TRIPLET=$Triplet","-DVCPKG_INSTALLED_DIR=$VcpkgInstalledRoot",'-DVCPKG_MANIFEST_MODE=OFF',"-DCMAKE_MSVC_RUNTIME_LIBRARY=$Runtime")
    if ($Debug) {$cmakeArgs+=@('-DCMAKE_EXE_LINKER_FLAGS_DEBUG=/PDB:NONE','-DCMAKE_SHARED_LINKER_FLAGS_DEBUG=/PDB:NONE')}
    if ($Backend -eq 'botan') {$cmakeArgs+=@('-DCMAKE_C_FLAGS=/DBOTAN_DLL=','-DCMAKE_CXX_FLAGS=/DBOTAN_DLL=')}
    if ($BackendCmakeFlags.Count -gt 0) {$cmakeArgs+=$BackendCmakeFlags}
    Write-Host "=== rnp $Version ($Target, $Backend, $Configuration) ==="
    & cmake $RnpSrc @cmakeArgs
    if ($LASTEXITCODE -ne 0) {throw 'rnp cmake configure failed'}
    & cmake --build . --parallel
    if ($LASTEXITCODE -ne 0) {throw 'rnp build failed'}
    & cmake --install .
    if ($LASTEXITCODE -ne 0) {throw 'rnp install failed'}
} finally {Pop-Location}

$TarballName="rnp-$Version-$Target-$Backend"
if ($Debug) {$TarballName+='-debug'}
$Staging=Join-Path $WorkDir $TarballName
if (Test-Path $Staging) {Remove-Item -Recurse -Force $Staging}
New-Item -ItemType Directory -Force -Path $Staging,(Join-Path $Staging 'include'),(Join-Path $Staging 'lib') | Out-Null
Copy-Item -Recurse -Force (Join-Path $Prefix 'include\*') (Join-Path $Staging 'include\')
$LibSrc=Join-Path $Prefix 'lib'
Get-ChildItem -Path $LibSrc -Filter '*.lib' -ErrorAction SilentlyContinue | Copy-Item -Destination (Join-Path $Staging 'lib')
Get-ChildItem -Path $LibSrc -Filter '*.a' -ErrorAction SilentlyContinue | Copy-Item -Destination (Join-Path $Staging 'lib')
foreach ($sub in @('cmake','pkgconfig')) {
    $src=Join-Path $LibSrc $sub
    if (Test-Path $src) {Copy-Item -Recurse -Force $src (Join-Path $Staging 'lib\')}
}

function Write-SbomManifest {
    param([string]$Name,[string]$ComponentVersion,[string]$License,[string]$Homepage)
    $dir=Join-Path $Staging "share\rnp\components\$Name"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $json=@"
{
  "name": "$Name",
  "version-string": "$ComponentVersion",
  "license": "$License",
  "homepage": "$Homepage"
}
"@
    Set-Content -Path (Join-Path $dir 'vcpkg.json') -Value $json -Encoding utf8
}
function Version-OrDefault([string]$Name,[string]$Fallback) {
    if ($vcpkgVersions[$Name]) {return $vcpkgVersions[$Name]}
    return $Fallback
}
$rnpVer=$Version -replace '^v',''
$sexppVer='0.9.0'
$sexppVerFile=Join-Path $RnpSrc 'src\libsexpp\version.txt'
if (Test-Path $sexppVerFile) {$sexppVer=(Get-Content -Raw $sexppVerFile).Trim()}
$nlohmannVer='3.11.3'
$nlohmannHeader=Join-Path $RnpSrc 'src\lib\nlohmann\nlohmann\json.hpp'
if (Test-Path $nlohmannHeader) {
    $verLine=Select-String -Path $nlohmannHeader -Pattern 'version (\d+\.\d+\.\d+)' | Select-Object -First 1
    if ($verLine) {$nlohmannVer=$verLine.Matches[0].Groups[1].Value}
}
Write-SbomManifest -Name 'rnp' -ComponentVersion $rnpVer -License 'BSD-2-Clause' -Homepage 'https://github.com/rnpgp/rnp'
Write-SbomManifest -Name 'sexpp' -ComponentVersion $sexppVer -License 'MIT' -Homepage 'https://github.com/rnpgp/sexpp'
Write-SbomManifest -Name 'nlohmann-json' -ComponentVersion $nlohmannVer -License 'MIT' -Homepage 'https://github.com/nlohmann/json'
Write-SbomManifest -Name 'zlib' -ComponentVersion (Version-OrDefault 'zlib' '1.3.1') -License 'Zlib' -Homepage 'https://zlib.net'
Write-SbomManifest -Name 'bzip2' -ComponentVersion (Version-OrDefault 'bzip2' '1.0.8') -License 'bzip2-1.0.6' -Homepage 'https://sourceware.org/bzip2/'
if ($Backend -eq 'botan') {
    Write-SbomManifest -Name 'botan' -ComponentVersion (Version-OrDefault 'botan' '3.12.0') -License 'BSD-2-Clause' -Homepage 'https://botan.randombit.net'
} else {
    Write-SbomManifest -Name 'openssl' -ComponentVersion (Version-OrDefault 'openssl' '3.6.0') -License 'Apache-2.0' -Homepage 'https://www.openssl.org'
}
$linkLibs=if ($Backend -eq 'botan') {'rnp.lib sexpp.lib botan-3.lib zlib.lib libbz2.lib'} else {'rnp.lib sexpp.lib libcrypto.lib libssl.lib zlib.lib libbz2.lib'}
$runtimeText=if ($Debug) {'/MTd'} else {'/MT'}
$manifest=@"
rnp $Version -- prebuilt static library bundle (Windows MSVC)

Target:        $Target
Backend:       $Backend
Configuration: $Configuration

Contents
--------
  include\rnp\      public FFI headers (rnp.h, rnp_err.h, rnp_export.h, rnp_ver.h)
  include\botan-3\  (botan backend) or include\openssl\ (openssl backend)
  include\bzlib.h   bzip2 header
  include\zlib.h    zlib header
  lib\rnp.lib       librnp static library
  lib\sexpp.lib     sexpp static library
  lib\botan-3.lib   (botan backend) or libcrypto.lib + libssl.lib (openssl)
  lib\zlib.lib      zlib static library
  lib\libbz2.lib    bzip2 static library
  lib\cmake\rnp\    CMake config (find_package(rnp))
  lib\pkgconfig\    pkg-config files

Linking (MSVC)
--------------
Add include\ to your compiler's header search path, add lib\ to your
linker's library search path, then link against (in order):
  $linkLibs

The static MSVC runtime ($runtimeText) is used by every dep in this bundle.
The consumer must also compile with $runtimeText.

Source
------
Produced by ci/build_prebuilt.ps1 in the rnp repository
(https://github.com/rnpgp/rnp), with vcpkg commit $VcpkgCurrent.
"@
Set-Content -Path (Join-Path $Staging 'MANIFEST.txt') -Value $manifest -Encoding utf8
$Tarball=Join-Path $ArtifactDir "$TarballName.tar.gz"
Write-Host '=== packaging ==='
$WinTar=Join-Path $env:WINDIR 'System32\tar.exe'
if (!(Test-Path $WinTar)) {throw "Windows native tar.exe not found at $WinTar"}
Push-Location $WorkDir
try {
    & $WinTar -czf $Tarball $TarballName
    if ($LASTEXITCODE -ne 0) {throw 'tar failed'}
} finally {Pop-Location}
$hash=(Get-FileHash -Path $Tarball -Algorithm SHA256).Hash.ToLower()
"$hash  $TarballName.tar.gz" | Set-Content -Path (Join-Path $ArtifactDir "$TarballName.sha256") -Encoding ascii
$pgpRequired=($env:RNP_PGP_REQUIRED -eq '1')
if ($Arch -eq 'arm64' -and $env:PROCESSOR_ARCHITECTURE -ne 'ARM64') {
    if ($pgpRequired) {throw 'ARM64 signing requires an ARM64 host or a separate host-native signing tool'}
    Write-Warning 'Skipping ARM64 signing on a non-ARM64 host.'
} else {
    . (Join-Path $ScriptDir 'lib\sign.ps1')
    Invoke-PgpSign $Tarball
}
Write-Host ''
Write-Host "=== Built: $Tarball ==="
Get-Item $Tarball | Format-List Name,Length
