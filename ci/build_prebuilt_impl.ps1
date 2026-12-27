# Windows MSVC static prebuilt bundle implementation. vcpkg manifest mode.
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
$WorkDir=[IO.Path]::GetFullPath($WorkDir)
$ArtifactDir=[IO.Path]::GetFullPath($OutputRoot)
New-Item -ItemType Directory -Force -Path $WorkDir,$ArtifactDir | Out-Null
$Prefix=Join-Path $WorkDir 'prefix'
if (Test-Path $Prefix) {Remove-Item -Recurse -Force $Prefix}
New-Item -ItemType Directory -Force -Path $Prefix | Out-Null
$VcpkgDir=[IO.Path]::GetFullPath((Join-Path $RnpSrc '..\vcpkg'))
$vcpkgExe=Join-Path $VcpkgDir 'vcpkg.exe'
$gitMarker=Join-Path $VcpkgDir '.git'
if (!(Test-Path -LiteralPath $gitMarker)) {
 if (Test-Path -LiteralPath $VcpkgDir) {throw "Existing non-Git vcpkg directory: $VcpkgDir"}
 Write-Host "=== Cloning vcpkg into $VcpkgDir ==="
 & git clone https://github.com/microsoft/vcpkg.git $VcpkgDir
 if ($LASTEXITCODE -ne 0 -or !(Test-Path $gitMarker)) {throw 'vcpkg clone failed'}
}
if (!(Test-Path $vcpkgExe)) {
 $bootstrap=Join-Path $VcpkgDir 'bootstrap-vcpkg.bat'
 if (!(Test-Path $bootstrap)) {throw "Missing $bootstrap"}
 & $bootstrap
 if ($LASTEXITCODE -ne 0 -or !(Test-Path $vcpkgExe)) {throw 'vcpkg bootstrap failed'}
}
$baselineOutput=@(& git -C $VcpkgDir rev-parse HEAD 2>$null)
if ($LASTEXITCODE -ne 0 -or $baselineOutput.Count -eq 0) {throw 'Cannot read vcpkg baseline'}
$vcpkgBaseline=([string]$baselineOutput[0]).Trim()
if ($vcpkgBaseline -notmatch '^[0-9a-fA-F]{40}$') {throw "Invalid baseline: $vcpkgBaseline"}
$Packages=@('bzip2','zlib','getopt','dirent')
if ($Backend -eq 'botan') {$Packages+='botan'} else {$Packages+='openssl'}
$VcpkgWorkDir=Join-Path $WorkDir 'vcpkg-work'
New-Item -ItemType Directory -Force -Path $VcpkgWorkDir | Out-Null
$manifestObject=@{name='rnp-prebuilt-dependencies';'version-string'='1.0.0';'builtin-baseline'=$vcpkgBaseline;dependencies=$Packages}
[IO.File]::WriteAllText((Join-Path $VcpkgWorkDir 'vcpkg.json'),($manifestObject | ConvertTo-Json -Depth 5),(New-Object System.Text.UTF8Encoding($false)))
$VcpkgInstalledRoot=Join-Path $VcpkgWorkDir 'vcpkg_installed'
Push-Location $VcpkgWorkDir
try {
 Write-Host "=== vcpkg manifest install $Triplet ==="
 & $vcpkgExe install --triplet $Triplet
 if ($LASTEXITCODE -ne 0) {throw 'vcpkg manifest install failed'}
} finally {Pop-Location}
$VcpkgInstall=Join-Path $VcpkgInstalledRoot $Triplet
if (!(Test-Path $VcpkgInstall)) {throw "Missing $VcpkgInstall"}
# Keep the chosen configuration's libraries in prefix/lib, because RNP's
# find modules expect that layout. Debug dependencies live in debug/lib.
Copy-Item -Recurse -Force (Join-Path $VcpkgInstall 'include') $Prefix
$selectedLib=if ($Configuration -eq 'Debug') {Join-Path $VcpkgInstall 'debug\lib'} else {Join-Path $VcpkgInstall 'lib'}
if (!(Test-Path $selectedLib)) {throw "Missing $Configuration dependency libraries: $selectedLib"}
Copy-Item -Recurse -Force $selectedLib (Join-Path $Prefix 'lib')
$share=Join-Path $VcpkgInstall 'share'
if (Test-Path $share) {Copy-Item -Recurse -Force $share $Prefix}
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
$statusPath=Join-Path $VcpkgInstalledRoot 'vcpkg\status'
if (Test-Path $statusPath) {
 foreach ($record in ((Get-Content -Raw $statusPath) -split '(?:\r?\n){2,}')) {
  $pkg=[regex]::Match($record,'(?m)^Package:\s*(\S+)')
  $ver=[regex]::Match($record,'(?m)^Version:\s*(\S+)')
  $ar=[regex]::Match($record,'(?m)^Architecture:\s*(\S+)')
  if ($pkg.Success -and $ver.Success -and $ar.Success -and $ar.Groups[1].Value -eq $Triplet) {$vcpkgVersions[$pkg.Groups[1].Value]=$ver.Groups[1].Value}
 }
}
if ($Backend -eq 'openssl') {
 $ossl=$vcpkgVersions['openssl']
 if (!$ossl) {throw 'OpenSSL version missing from vcpkg status'}
 if ($ossl -match '^(\d+\.\d+\.\d+)') {if ([version]$Matches[1] -lt [version]'3.5.0') {throw "OpenSSL $ossl too old"}}
}
$RnpBuild=Join-Path $WorkDir 'rnp-build'
if (Test-Path $RnpBuild) {Remove-Item -Recurse -Force $RnpBuild}
New-Item -ItemType Directory -Force -Path $RnpBuild | Out-Null
Push-Location $RnpBuild
try {
 $runtime=if ($Configuration -eq 'Debug') {'MultiThreadedDebug'} else {'MultiThreaded'}
 $cmakeArgs=@('-G','Ninja',"-DCMAKE_INSTALL_PREFIX=$Prefix","-DCMAKE_BUILD_TYPE=$Configuration",'-DBUILD_SHARED_LIBS=OFF','-DENABLE_SOPV=OFF','-DBUILD_TESTING=OFF',"-DCRYPTO_BACKEND=$Backend","-DCMAKE_PREFIX_PATH=$Prefix","-DCMAKE_TOOLCHAIN_FILE=$VcpkgDir\scripts\buildsystems\vcpkg.cmake","-DVCPKG_TARGET_TRIPLET=$Triplet","-DVCPKG_INSTALLED_DIR=$VcpkgInstalledRoot",'-DVCPKG_MANIFEST_MODE=OFF',"-DCMAKE_MSVC_RUNTIME_LIBRARY=$runtime")
 # ARM64 Debug can exceed MSVC's linker PDB limits (LNK1140).
 # /PDB:NONE is limited to Debug and avoids linker-generated executable PDBs.
 if ($Configuration -eq 'Debug') {
  $cmakeArgs+=@('-DCMAKE_EXE_LINKER_FLAGS_DEBUG=/PDB:NONE','-DCMAKE_SHARED_LINKER_FLAGS_DEBUG=/PDB:NONE')
 }
 if ($Backend -eq 'botan') {$cmakeArgs+=@('-DCMAKE_C_FLAGS=/DBOTAN_IS_BEING_BUILT','-DCMAKE_CXX_FLAGS=/DBOTAN_IS_BEING_BUILT')}
 if ($BackendCmakeFlags.Count -gt 0) {$cmakeArgs+=$BackendCmakeFlags}
 Write-Host "=== rnp $Version / $Target / $Backend / $Configuration ==="
 & cmake $RnpSrc @cmakeArgs
 if ($LASTEXITCODE -ne 0) {throw 'rnp configure failed'}
 & cmake --build . --config $Configuration --parallel
 if ($LASTEXITCODE -ne 0) {throw 'rnp build failed'}
 & cmake --install . --config $Configuration
 if ($LASTEXITCODE -ne 0) {throw 'rnp install failed'}
} finally {Pop-Location}
$TarballName="rnp-$Version-$Target-$Backend-$($Configuration.ToLowerInvariant())"
$Staging=Join-Path $WorkDir $TarballName
if (Test-Path $Staging) {Remove-Item -Recurse -Force $Staging}
New-Item -ItemType Directory -Force -Path $Staging,(Join-Path $Staging 'include'),(Join-Path $Staging 'lib') | Out-Null
Copy-Item -Recurse -Force (Join-Path $Prefix 'include\*') (Join-Path $Staging 'include')
$LibSrc=Join-Path $Prefix 'lib'
Get-ChildItem $LibSrc -Filter '*.lib' -ErrorAction SilentlyContinue | Copy-Item -Destination (Join-Path $Staging 'lib')
Get-ChildItem $LibSrc -Filter '*.a' -ErrorAction SilentlyContinue | Copy-Item -Destination (Join-Path $Staging 'lib')
foreach ($sub in @('cmake','pkgconfig')) {
 $src=Join-Path $LibSrc $sub
 if (Test-Path $src) {Copy-Item -Recurse -Force $src (Join-Path $Staging 'lib')}
}
function Write-SbomManifest {
 param([string]$Name,[string]$ComponentVersion,[string]$License,[string]$Homepage)
 $dir=Join-Path $Staging "share\rnp\components\$Name"
 New-Item -ItemType Directory -Force -Path $dir | Out-Null
 $json=@{name=$Name;'version-string'=$ComponentVersion;license=$License;homepage=$Homepage} | ConvertTo-Json
 Set-Content -Path (Join-Path $dir 'vcpkg.json') -Value $json -Encoding utf8
}
function Version-OrDefault([string]$Name,[string]$Fallback) {if ($vcpkgVersions[$Name]) {return $vcpkgVersions[$Name]} else {return $Fallback}}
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
Write-SbomManifest 'rnp' $rnpVer 'BSD-2-Clause' 'https://github.com/rnpgp/rnp'
Write-SbomManifest 'sexpp' $sexppVer 'MIT' 'https://github.com/rnpgp/sexpp'
Write-SbomManifest 'nlohmann-json' $nlohmannVer 'MIT' 'https://github.com/nlohmann/json'
Write-SbomManifest 'zlib' (Version-OrDefault 'zlib' '1.3.1') 'Zlib' 'https://zlib.net'
Write-SbomManifest 'bzip2' (Version-OrDefault 'bzip2' '1.0.8') 'bzip2-1.0.6' 'https://sourceware.org/bzip2/'
if ($Backend -eq 'botan') {Write-SbomManifest 'botan' (Version-OrDefault 'botan' '3.12.0') 'BSD-2-Clause' 'https://botan.randombit.net'} else {Write-SbomManifest 'openssl' (Version-OrDefault 'openssl' '3.6.0') 'Apache-2.0' 'https://www.openssl.org'}
$linkLibs=if ($Backend -eq 'botan') {'rnp.lib sexpp.lib botan-3.lib libzs.lib bz2.lib'} else {'rnp.lib sexpp.lib libcrypto.lib libssl.lib libzs.lib bz2.lib'}
$manifest=@"
rnp $Version -- prebuilt static library bundle (Windows MSVC)
Target: $Target
Backend: $Backend
Configuration: $Configuration
Runtime: /$(if ($Configuration -eq 'Debug') {'MTd'} else {'MT'})
Contents: include/ public and dependency headers; lib/ static archives and CMake/pkgconfig files.
Link (verify actual filenames): $linkLibs
Source: https://github.com/rnpgp/rnp
"@
Set-Content -Path (Join-Path $Staging 'MANIFEST.txt') -Value $manifest -Encoding utf8
$Tarball=Join-Path $ArtifactDir "$TarballName.tar.gz"
$WinTar=Join-Path $env:WINDIR 'System32\tar.exe'
if (!(Test-Path $WinTar)) {throw "Windows tar.exe not found: $WinTar"}
Push-Location $WorkDir
try {
 & $WinTar -czf $Tarball $TarballName
 if ($LASTEXITCODE -ne 0) {throw 'tar failed'}
} finally {Pop-Location}
$hash=(Get-FileHash -Path $Tarball -Algorithm SHA256).Hash.ToLower()
"$hash  $TarballName.tar.gz" | Set-Content -Path (Join-Path $ArtifactDir "$TarballName.sha256") -Encoding ascii
$RnpExe=Join-Path $RnpBuild 'src\rnp\rnp.exe'
$RnpkeysExe=Join-Path $RnpBuild 'src\rnpkeys\rnpkeys.exe'
$pgpRequired=($env:RNP_PGP_REQUIRED -eq '1')
# ARM64 cross-build cannot execute target-architecture signing tools on x64 host.
if ($Arch -eq 'arm64' -and $env:PROCESSOR_ARCHITECTURE -ne 'ARM64') {
 if ($pgpRequired) {throw 'ARM64 signing requires an ARM64 host or separate host-native signing tool'}
 Write-Warning 'Skipping ARM64 signing on non-ARM64 host.'
} else {
 . (Join-Path $ScriptDir 'lib\sign.ps1')
 Invoke-PgpSign $Tarball
}
Write-Host "=== Built: $Tarball ==="
Get-Item $Tarball | Format-List Name,Length
