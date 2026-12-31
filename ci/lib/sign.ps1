# ci/lib/sign.ps1
#
# Detached OpenPGP signatures for the release artifacts on Windows, made with
# the rnp built from the same source tree (the PowerShell counterpart of
# ci/lib/sign.sh). Dot-source this file after setting $RnpExe, $RnpkeysExe
# and $pgpRequired, then call Invoke-PgpSign <path>; or run it directly with
# -Path <file>, in which case the settings come from the environment.
#
# Environment:
#   RNP_CLI, RNPKEYS_CLI         rnp and rnpkeys executables (direct run only)
#   RNP_RELEASE_PGP_KEY          armored secret key(s) of the release PGP key
#   RNP_RELEASE_PGP_KEY_2        second part of the armored secret key, for a
#                                key that exceeds the 48 KB repository secret
#                                limit and is split at a line boundary
#   RNP_RELEASE_PGP_PASSPHRASE   passphrase of the secret key, may be empty
#   RNP_PGP_REQUIRED=1           release build: a missing key, a missing signer
#                                 class or a failed signature is a hard error
#   RNP_PGP_MIN_DAYS=N           reject a signing key that expires within N days
#                                 (0, the default, disables the check)
#
# Every artifact gets <path>.asc (the classical signing keys) and
# <path>.pq.asc (the post-quantum ones), each verified right after it is
# written.

param([string]$Path)

function Invoke-PgpSign([string]$Path) {
    $releaseKey = $env:RNP_RELEASE_PGP_KEY
    if ($env:RNP_RELEASE_PGP_KEY_2) {
        if ($releaseKey) { $releaseKey += "`n" }
        $releaseKey += $env:RNP_RELEASE_PGP_KEY_2
    }
    if (-not $releaseKey) {
        if ($pgpRequired) {
            throw 'RNP_RELEASE_PGP_KEY is not configured; release artifacts must be signed.'
        }
        Write-Host 'RNP_RELEASE_PGP_KEY is not configured; skipping PGP signing.'
        return
    }
    foreach ($exe in $RnpExe, $RnpkeysExe) {
        if (-not (Test-Path $exe)) { throw "$exe is missing; artifacts cannot be signed." }
    }

    # Throwaway keyring holding the secret key, removed on every exit path.
    $tempRoot = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [System.IO.Path]::GetTempPath() }
    $pgpHome = Join-Path $tempRoot ("rnp-pgp-" + [System.IO.Path]::GetRandomFileName())
    New-Item -ItemType Directory -Force -Path $pgpHome | Out-Null
    try {
        $common = @('--homedir', $pgpHome, '--notty')
        if ($env:RNP_RELEASE_PGP_PASSPHRASE) {
            $common += @('--password', $env:RNP_RELEASE_PGP_PASSPHRASE)
        }
        $keyFile = Join-Path $pgpHome 'release-key.asc'
        [System.IO.File]::WriteAllText($keyFile, $releaseKey + "`n")
        & $RnpkeysExe @common --import $keyFile
        if ($LASTEXITCODE -ne 0) { throw 'Importing the release PGP key failed.' }
        Remove-Item -Force $keyFile

        # Signing keys as rnp sees them at the release gate date (if set):
        # rnpkeys reports a key that expired or was revoked by then as such.
        $listArgs = @('--list-keys=gpg', '--secret')
        if ([int]$env:RNP_PGP_MIN_DAYS -gt 0) {
            $listArgs += @('--current-time', (Get-Date).AddDays([int]$env:RNP_PGP_MIN_DAYS).ToString('yyyy-MM-dd'))
        }
        $lines = @(& $RnpkeysExe @common $listArgs)
        if ($LASTEXITCODE -ne 0) { throw 'Listing the release PGP key failed.' }

        $classical = @()
        $pq = @()
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -notmatch '^(sec|ssb|pub|sub)\s+\S+/(?<alg>\S+)\s+\S+\s+\S+\s+(?<rest>.*)$') {
                continue
            }
            $alg = $Matches['alg']
            $rest = $Matches['rest']
            $flags = ''
            if ($rest -match '\[(?<flags>[A-Z]+)\]') { $flags = $Matches['flags'] }
            if ($flags -notmatch 'S') { continue }
            $status = 'valid'
            if ($rest -match '\[EXPIRED ') { $status = 'expired' }
            if ($rest -match '\[REVOKED\]') { $status = 'revoked' }
            $fp = ($lines[$i + 1] -replace '\s', '')
            if ($fp -notmatch '^[0-9A-Fa-f]+$') { continue }
            if ($status -eq 'revoked') {
                Write-Host "Skipping the revoked signing key $fp ($alg)."
                continue
            }
            if ($status -ne 'valid') { throw "The signing key $fp ($alg) is $status." }
            $class = 'classical'
            if ($alg -match 'ML-DSA|SLH-DSA') { $class = 'pq' }
            Write-Host "Release PGP signer ($class): $alg $fp"
            if ($class -eq 'pq') { $pq += $fp } else { $classical += $fp }
        }
        if ($classical.Count + $pq.Count -eq 0) { throw 'The release PGP key has no signing key.' }
        if ($pgpRequired -and $classical.Count -eq 0) {
            throw 'The release PGP key has no classical signing key; release artifacts must carry a classical signature.'
        }
        if ($pgpRequired -and $pq.Count -eq 0) {
            throw 'The release PGP key has no post-quantum signing key; release artifacts must carry a post-quantum signature.'
        }

        foreach ($class in 'classical', 'pq') {
            $signers = if ($class -eq 'pq') { $pq } else { $classical }
            $ext = if ($class -eq 'pq') { '.pq.asc' } else { '.asc' }
            $out = "$Path$ext"
            if ($signers.Count -eq 0) {
                if ($pgpRequired) { throw "No $class signing key is available; cannot write $out." }
                Write-Host "No $class signing key; skipping $(Split-Path $out -Leaf)."
                continue
            }
            $signArgs = @('--homedir', $pgpHome, '--sign', '--detach', '--armor', '--notty', '--overwrite')
            if ($class -eq 'classical') { $signArgs += @('--hash', 'SHA512') }
            if ($env:RNP_RELEASE_PGP_PASSPHRASE) {
                $signArgs += @('--password', $env:RNP_RELEASE_PGP_PASSPHRASE)
            }
            foreach ($fp in $signers) { $signArgs += @('--userid', $fp) }
            $signArgs += @('--output', $out, $Path)
            Write-Host "Signing $(Split-Path $Path -Leaf) with the $class key(s) $($signers -join ' ')"
            & $RnpExe @signArgs
            if ($LASTEXITCODE -ne 0) { throw "Signing $Path with the $class key failed." }
            & $RnpExe --homedir $pgpHome --verify $out --source $Path --notty
            if ($LASTEXITCODE -ne 0) { throw "The $class signature of $Path does not verify." }
        }
    } finally {
        Remove-Item -Recurse -Force $pgpHome -ErrorAction SilentlyContinue
    }
}

# Direct run: sign the file named by -Path with the settings from the environment.
if ($Path) {
    $RnpExe = $env:RNP_CLI
    $RnpkeysExe = $env:RNPKEYS_CLI
    $pgpRequired = ($env:RNP_PGP_REQUIRED -eq '1')
    Invoke-PgpSign $Path
}
