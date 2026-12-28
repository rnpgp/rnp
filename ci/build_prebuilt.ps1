# ci/build_prebuilt.ps1
#
# Windows MSVC counterpart to ci/build_prebuilt.sh. Builds the static
# dependency stack with vcpkg and librnp against it, then stages everything
# into a release-ready tarball with the same layout as the Linux/macOS
# builds produced by build_prebuilt.sh.
#
# This is the launcher: it locates Visual Studio, initializes the MSVC
# developer environment for each requested target architecture and runs
# ci/build_prebuilt_impl.ps1 for every architecture/configuration pair in
# its own PowerShell process. The defaults (amd64, Release) produce exactly
# the bundle the release workflow publishes, in the layout it expects.
#
# Usage:
#   ci/build_prebuilt.ps1 -Backend <botan|openssl> -Version <vX.Y.Z>
#                         [-Arch <amd64|arm64|all>]
#                         [-Configuration <Release|Debug|all>]
#                         [-WorkDir <path>] [-OutputRoot <path>]
#
#   -Arch amd64 (default)        x86_64-pc-windows-msvc, built natively
#   -Arch arm64                  aarch64-pc-windows-msvc, cross-compiled
#   -Arch all                    both, in separate processes
#   -Configuration Release       static runtime /MT, vcpkg Release libraries
#   -Configuration Debug         static runtime /MTd, vcpkg Debug libraries
#   -Configuration all           both
#
# Requires:
#   * Visual Studio 2022 (MSVC) — `windows-latest` runner has it.
#   * CMake 3.18+ and Ninja.
#   * vcpkg: $env:VCPKG_ROOT, the preinstalled C:\vcpkg, or a checkout
#     cloned next to the repository (see build_prebuilt_impl.ps1).
#
# Output ($OutputRoot, default $env:RNP_ARTIFACT_DIR or <WorkDir>\artifacts):
#   rnp-<version>-<target>-<backend>[-debug].tar.gz
#   rnp-<version>-<target>-<backend>[-debug].sha256
#   rnp-<version>-<target>-<backend>[-debug].tar.gz.asc      (classical
#   rnp-<version>-<target>-<backend>[-debug].tar.gz.pq.asc   signatures, see lib/sign.ps1)
#
# <target> is x86_64-pc-windows-msvc or aarch64-pc-windows-msvc; -debug is
# appended to Debug bundles only, so the Release names are unchanged.
#
# A single architecture/configuration pair uses <WorkDir> directly (prefix,
# rnp-build, staging), as before; with more than one, each pair gets its own
# <WorkDir>\<arch>\<config> directory.

[CmdletBinding()]
param(
    [ValidateSet('amd64', 'arm64', 'all')]
    [string]$Arch = 'amd64',

    [Parameter(Mandatory = $true)]
    [ValidateSet('botan', 'openssl')]
    [string]$Backend,

    [Parameter(Mandatory = $true)]
    [string]$Version,

    [ValidateSet('Release', 'Debug', 'all')]
    [string]$Configuration = 'Release',

    [string]$WorkDir = "$PWD\prebuilt-work",

    [string]$OutputRoot = ''
)

$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Impl = Join-Path $ScriptDir 'build_prebuilt_impl.ps1'
if (-not (Test-Path $Impl)) {
    throw "Missing $Impl"
}

# Locate Visual Studio and its developer shell launcher.
$VsWhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path $VsWhere)) {
    throw "Missing $VsWhere"
}
$VsRoot = (& $VsWhere -latest -products '*' `
    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
    -property installationPath | Select-Object -First 1)
if (-not $VsRoot) {
    throw 'No Visual Studio C++ toolchain found'
}
$VsLaunch = Join-Path $VsRoot 'Common7\Tools\Launch-VsDevShell.ps1'
if (-not (Test-Path $VsLaunch)) {
    throw "Missing $VsLaunch"
}

$WorkDir = [IO.Path]::GetFullPath($WorkDir)
if (-not $OutputRoot) {
    $OutputRoot = if ($env:RNP_ARTIFACT_DIR) { $env:RNP_ARTIFACT_DIR } else { Join-Path $WorkDir 'artifacts' }
}
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)

$Targets = if ($Arch -eq 'all') { @('amd64', 'arm64') } else { @($Arch) }
$Configs = if ($Configuration -eq 'all') { @('Release', 'Debug') } else { @($Configuration) }
$Single = ($Targets.Count -eq 1 -and $Configs.Count -eq 1)

# Run the children with the PowerShell host that runs this script, so a
# `pwsh` launch stays on pwsh and a Windows PowerShell launch stays on it.
$PowerShellExe = (Get-Process -Id $PID).Path

foreach ($Target in $Targets) {
    foreach ($Config in $Configs) {
        $BuildDir = if ($Single) {
            $WorkDir
        } else {
            Join-Path (Join-Path $WorkDir $Target) $Config.ToLowerInvariant()
        }

        # The child runs in a fresh process with the MSVC environment set up
        # by Launch-VsDevShell.ps1; the parameters travel through the
        # environment because the paths contain spaces.
        $env:RNP_BUILD_VS_LAUNCH = $VsLaunch
        $env:RNP_BUILD_IMPL = $Impl
        $env:RNP_BUILD_ARCH = $Target
        $env:RNP_BUILD_BACKEND = $Backend
        $env:RNP_BUILD_VERSION = $Version
        $env:RNP_BUILD_CONFIG = $Config
        $env:RNP_BUILD_WORK = $BuildDir
        $env:RNP_BUILD_OUTPUT = $OutputRoot

        $Child = @'
$ErrorActionPreference = 'Stop'
& $env:RNP_BUILD_VS_LAUNCH -Arch $env:RNP_BUILD_ARCH -HostArch amd64 -SkipAutomaticLocation
if (-not $?) { throw 'MSVC developer shell initialization failed' }
$expected = if ($env:RNP_BUILD_ARCH -eq 'amd64') { 'x64' } else { 'arm64' }
if ($env:VSCMD_ARG_TGT_ARCH -ne $expected) {
    throw "Wrong MSVC target: expected $expected, got $env:VSCMD_ARG_TGT_ARCH"
}
& $env:RNP_BUILD_IMPL `
    -Arch $env:RNP_BUILD_ARCH `
    -Backend $env:RNP_BUILD_BACKEND `
    -Version $env:RNP_BUILD_VERSION `
    -Configuration $env:RNP_BUILD_CONFIG `
    -WorkDir $env:RNP_BUILD_WORK `
    -OutputRoot $env:RNP_BUILD_OUTPUT
if (-not $?) { throw 'Build implementation failed' }
'@

        try {
            Write-Host "=== Building $Target / $Backend / $Config ==="
            & $PowerShellExe -NoProfile -ExecutionPolicy Bypass -Command $Child
            if ($LASTEXITCODE -ne 0) {
                throw "Build failed: $Target / $Config (exit $LASTEXITCODE)"
            }
        } finally {
            'RNP_BUILD_VS_LAUNCH', 'RNP_BUILD_IMPL', 'RNP_BUILD_ARCH', 'RNP_BUILD_BACKEND',
            'RNP_BUILD_VERSION', 'RNP_BUILD_CONFIG', 'RNP_BUILD_WORK', 'RNP_BUILD_OUTPUT' |
                ForEach-Object { Remove-Item "Env:$_" -ErrorAction SilentlyContinue }
        }
    }
}

Write-Host 'All requested builds succeeded.'
