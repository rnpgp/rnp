# Windows prebuilt launcher: -Arch amd64|arm64|all -Configuration Release|Debug|all
[CmdletBinding()]
param(
 [ValidateSet('all','amd64','arm64')][string]$Arch='all',
 [Parameter(Mandatory=$true)][ValidateSet('botan','openssl')][string]$Backend,
 [Parameter(Mandatory=$true)][string]$Version,
 [ValidateSet('Release','Debug','all')][string]$Configuration='Release',
 [string]$WorkDir='',
 [string]$OutputRoot=''
)
$ErrorActionPreference='Stop'
$scriptDir=Split-Path -Parent $MyInvocation.MyCommand.Path
$impl=Join-Path $scriptDir 'build_prebuilt_impl.ps1'
if (!(Test-Path $impl)) {throw "Missing $impl"}
$vswhere=Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (!(Test-Path $vswhere)) {throw "Missing $vswhere"}
$vs=(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath | Select-Object -First 1)
if (!$vs) {throw 'No Visual Studio C++ toolchain found'}
$launch=Join-Path $vs 'Common7\Tools\Launch-VsDevShell.ps1'
if (!(Test-Path $launch)) {throw "Missing $launch"}
if (!$WorkDir) {$WorkDir=Join-Path $scriptDir '..\prebuilt-work'}
if (!$OutputRoot) {$OutputRoot=if ($env:RNP_ARTIFACT_DIR) {$env:RNP_ARTIFACT_DIR} else {Join-Path $WorkDir 'artifacts'}}
$WorkDir=[IO.Path]::GetFullPath($WorkDir)
$OutputRoot=[IO.Path]::GetFullPath($OutputRoot)
$targets=if ($Arch -eq 'all') {@('amd64','arm64')} else {@($Arch)}
$configs=if ($Configuration -eq 'all') {@('Release','Debug')} else {@($Configuration)}
foreach ($target in $targets) {
 foreach ($config in $configs) {
  $env:RNP_BUILD_VS_LAUNCH=$launch
  $env:RNP_BUILD_IMPL=$impl
  $env:RNP_BUILD_TARGET=$target
  $env:RNP_BUILD_BACKEND=$Backend
  $env:RNP_BUILD_VERSION=$Version
  $env:RNP_BUILD_CONFIG=$config
  $env:RNP_BUILD_WORK=Join-Path (Join-Path $WorkDir $target) $config.ToLowerInvariant()
  $env:RNP_BUILD_OUTPUT=Join-Path (Join-Path $OutputRoot $target) $config.ToLowerInvariant()
  $child=@'
$ErrorActionPreference='Stop'
& $env:RNP_BUILD_VS_LAUNCH -Arch $env:RNP_BUILD_TARGET -HostArch amd64 -SkipAutomaticLocation
if (!$?) {throw 'MSVC dev shell initialization failed'}
$expected=if ($env:RNP_BUILD_TARGET -eq 'amd64') {'x64'} else {'arm64'}
if ($env:VSCMD_ARG_TGT_ARCH -ne $expected) {throw "Wrong MSVC target: expected $expected, got $env:VSCMD_ARG_TGT_ARCH"}
& $env:RNP_BUILD_IMPL -Arch $env:RNP_BUILD_TARGET -Backend $env:RNP_BUILD_BACKEND -Version $env:RNP_BUILD_VERSION -Configuration $env:RNP_BUILD_CONFIG -WorkDir $env:RNP_BUILD_WORK -OutputRoot $env:RNP_BUILD_OUTPUT
if (!$?) {throw 'Build implementation failed'}
'@
  try {
   Write-Host "=== Building $target / $Backend / $config ==="
   & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command $child
   if ($LASTEXITCODE -ne 0) {throw "Build failed: $target / $config (exit $LASTEXITCODE)"}
  } finally {
   'RNP_BUILD_VS_LAUNCH','RNP_BUILD_IMPL','RNP_BUILD_TARGET','RNP_BUILD_BACKEND','RNP_BUILD_VERSION','RNP_BUILD_CONFIG','RNP_BUILD_WORK','RNP_BUILD_OUTPUT' | ForEach-Object {Remove-Item "Env:$_" -ErrorAction SilentlyContinue}
  }
 }
}
Write-Host 'All requested builds succeeded.'
