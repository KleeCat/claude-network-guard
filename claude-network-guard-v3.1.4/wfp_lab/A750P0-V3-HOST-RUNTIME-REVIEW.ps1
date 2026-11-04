# Source-only, single-run HOST operation proposal. It has never run a Writer.
# The first executable guard must remain closed until the exact operation is approved.
[CmdletBinding()]
param(
    [string]$PackageRoot = '',
    [string]$ExpectedPackageManifestSha256 = '',
    [string]$ScopeDigest = '',
    [string]$RunNonce = '',
    [string]$ApprovalReference = ''
)
$RuntimeAuthorization = 'NOT_GRANTED'
if ($RuntimeAuthorization -cne 'GRANTED') { throw 'A750P0_V3_RUNTIME_NOT_GRANTED' }

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$expectedSharedManifestSha256 = '8B009503F8346547BC8B563B5F8D7B1419FEA3A0925E7D4F783EA23363281F79'
$expectedRuntimeReviewSha256 = '01F51FC09F4818B687F2F0F85D7369F8D1AF8751D349DF687D567AD5F33C4F8D'
$expectedScopeDigest = '7BD9EF3C949E1F3BA085B462AB7448B418B636AF6100F91B3D4D584C52FC28F4'
# This is a separately reviewed rescue branch, never inferred from a timeout.
$EmergencyPowerOffAuthorization = 'NOT_GRANTED'
$vmId = [guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$expectedDisk = 'D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
$baselineCheckpointId = 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f'
$originalCheckpointId = 'ab477f2d-9128-49e1-925b-4986a78e5d5b'
$hostBudgetSeconds = 420
$rescueBudgetSeconds = 10

function Assert-A750P0V3Nonce {
    param([string]$Value)
    if ($Value -cnotmatch '^[0-9a-f]{32}$') { throw 'A750P0_V3_INVALID_SINGLE_RUN_NONCE' }
}

function Assert-A750P0V3RelativePath {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value) -or $Value.Contains('\') -or
        $Value -cmatch '(^/|//|(^|/)\.\.?(/|$)|[^A-Za-z0-9_./-])') {
        throw 'A750P0_V3_UNSAFE_PACKAGE_PATH'
    }
}

function Get-A750P0V3ExpectedFiles {
    @(
        'a750p0_matrix.hpp', 'a750p0_matrix_test.cpp',
        'a750p0_sixkey_recovery.hpp', 'a750p0_sixkey_recovery_test.cpp',
        'a750p0_sixkey_recovery_windows.hpp', 'a750p0_sixkey_recovery_windows_compile.cpp',
        'a750p0_supervised_worker_windows.hpp', 'a750p0_supervised_worker_fixture.cpp',
        'a750p0_experiment.hpp', 'a750p0_experiment_test.cpp',
        'a750p0_owned_listener_windows.hpp', 'a750p0_owned_listener_windows_compile.cpp',
        'a750p0_event_attribution.hpp', 'a750p0_event_attribution_test.cpp',
        'a750p0_event_attribution_windows.hpp', 'a750p0_event_attribution_windows_compile.cpp',
        'wfp_lab/CNG-WfpLab-A750P0-CorrectedCandidate-NotReady-V3.cpp',
        'a750p0_shared_core_manifest.json', 'a750p0_v3_runtime_review.json',
        'wfp_lab/A750P0-V3-HOST-RUNTIME-REVIEW.ps1',
        'wfp_lab/A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'
    )
}

function Get-A750P0V3Hash {
    param([string]$Path)
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
}

function Assert-A750P0V3NoReparse {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'A750P0_V3_REPARSE_PATH_REJECTED'
        }
        if ($item -is [IO.DirectoryInfo]) { $item = $item.Parent } else { $item = $item.Directory }
    }
}

function Assert-A750P0V3InputPackage {
    param([string]$Root, [string]$IndexHash, [string]$Digest, [string]$DriverPath)
    if ($IndexHash -cnotmatch '^[A-F0-9]{64}$' -or $Digest -cnotmatch '^[A-F0-9]{64}$') {
        throw 'A750P0_V3_APPROVED_PACKAGE_IDENTITIES_REQUIRED'
    }
    $base = (Get-Item -LiteralPath $Root -Force -ErrorAction Stop).FullName.TrimEnd('\')
    Assert-A750P0V3NoReparse $base
    $indexPath = Join-Path $base 'package.json'
    Assert-A750P0V3NoReparse $indexPath
    if ((Get-A750P0V3Hash $indexPath) -cne $IndexHash) { throw 'A750P0_V3_PACKAGE_INDEX_HASH' }
    $index = Get-Content -LiteralPath $indexPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($index.schema -cne 'CNG_A750P0_V3_RUNTIME_SOURCE_BUNDLE_V1' -or
        $index.scope_digest -cne $Digest) { throw 'A750P0_V3_PACKAGE_SCOPE_BINDING' }
    $expected = @(Get-A750P0V3ExpectedFiles | Sort-Object)
    $listed = @($index.files.PSObject.Properties | ForEach-Object { $_.Name } | Sort-Object)
    if (($listed -join '|') -cne ($expected -join '|')) { throw 'A750P0_V3_PACKAGE_INDEX_FILE_SET' }
    $actual = @(Get-ChildItem -LiteralPath $base -Recurse -File -Force -ErrorAction Stop |
        ForEach-Object { $_.FullName.Substring($base.Length + 1).Replace('\', '/') } | Sort-Object)
    $allExpected = @(@($expected) + 'package.json' | Sort-Object)
    if (($actual -join '|') -cne ($allExpected -join '|')) { throw 'A750P0_V3_PACKAGE_ACTUAL_FILE_SET' }
    foreach ($item in @(Get-ChildItem -LiteralPath $base -Recurse -Force -ErrorAction Stop)) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'A750P0_V3_PACKAGE_REPARSE_ENTRY'
        }
    }
    foreach ($relative in $expected) {
        Assert-A750P0V3RelativePath $relative
        $entry = $index.files.PSObject.Properties[$relative].Value
        if ($entry.sha256 -cnotmatch '^[A-F0-9]{64}$' -or
            ($entry.bytes -isnot [int] -and $entry.bytes -isnot [long]) -or $entry.bytes -le 0) {
            throw 'A750P0_V3_PACKAGE_INVALID_IDENTITY'
        }
        $path = Join-Path $base $relative.Replace('/', '\')
        Assert-A750P0V3NoReparse $path
        if ((Get-Item -LiteralPath $path -ErrorAction Stop).Length -ne $entry.bytes -or
            (Get-A750P0V3Hash $path) -cne $entry.sha256) { throw 'A750P0_V3_PACKAGE_INPUT_HASH' }
    }
    if ((Get-A750P0V3Hash (Join-Path $base 'a750p0_shared_core_manifest.json')) -cne $expectedSharedManifestSha256 -or
        (Get-A750P0V3Hash (Join-Path $base 'a750p0_v3_runtime_review.json')) -cne $expectedRuntimeReviewSha256) {
        throw 'A750P0_V3_REVIEW_PIN_MISMATCH'
    }
    $selfPin = $index.files.PSObject.Properties['wfp_lab/A750P0-V3-HOST-RUNTIME-REVIEW.ps1'].Value.sha256
    if ((Get-A750P0V3Hash $DriverPath) -cne $selfPin) { throw 'A750P0_V3_HOST_SCRIPT_NOT_IN_APPROVED_PACKAGE' }
    [pscustomobject]@{ Root = $base; Index = $index; Files = @($expected) }
}

function Assert-A750P0V3HostGuard {
    param([bool]$AllowEmergencyOff = $false)
    $v = Get-VM -Id $vmId -ErrorAction Stop
    $disks = @(Get-VMHardDiskDrive -VM $v -ErrorAction Stop)
    $dvd = @(Get-VMDvdDrive -VM $v -ErrorAction Stop)
    $snapshots = @(Get-VMSnapshot -VM $v -ErrorAction Stop)
    $old = Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldSnapshots = @(Get-VMSnapshot -VM $old -ErrorAction Stop)
    $oldSwitches = @(Get-VMNetworkAdapter -VM $old -ErrorAction Stop |
        Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.SwitchName) })
    $adapters = @(Get-VMNetworkAdapter -VM $v -ErrorAction Stop)
    $stateAllowed = [string]$v.State -ceq 'Running' -or
        ($AllowEmergencyOff -and [string]$v.State -ceq 'Off')
    if ([string]$v.Id -cne [string]$vmId -or $v.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
        -not $stateAllowed -or $adapters.Count -ne 0 -or $disks.Count -ne 1 -or
        -not [string]::Equals([string]$disks[0].Path, $expectedDisk, [StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $expectedDisk -PathType Leaf) -or
        $dvd.Count -ne 1 -or -not [string]::IsNullOrWhiteSpace([string]$dvd[0].Path) -or
        $snapshots.Count -ne 1 -or [string]$snapshots[0].Id -cne $baselineCheckpointId -or
        $snapshots[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or
        [string]$old.State -cne 'Off' -or $oldSnapshots.Count -ne 1 -or
        [string]$oldSnapshots[0].Id -cne $originalCheckpointId -or $oldSwitches.Count -ne 0) {
        throw 'A750P0_V3_HOST_ISOLATION_UNVERIFIED'
    }
    [pscustomobject]@{
        Utc = [DateTime]::UtcNow.ToString('o'); VmId = [string]$v.Id
        State = [string]$v.State; VmAdapters = $adapters.Count
        Disk = [string]$disks[0].Path; BaselineCheckpointId = [string]$snapshots[0].Id
        OriginalVmState = [string]$old.State; OriginalCheckpointId = [string]$oldSnapshots[0].Id
        EmergencyOffAccepted = $AllowEmergencyOff
    }
}

function Write-A750P0V3NewJson {
    param([string]$Path, [object]$Record)
    $bytes = [Text.Encoding]::UTF8.GetBytes(($Record | ConvertTo-Json -Depth 12) + [Environment]::NewLine)
    $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
}

function Get-A750P0V3GuestInvocation {
    # Return a self-contained remote body, not a HOST function name. Process
    # policy belongs to the existing remote process (and inherited children),
    # not just a runspace. No other operation shares this single-use session.
    {
        param([string]$Driver, [string]$Root, [string]$Nonce, [string]$Digest,
            [string]$Reference, [string]$IndexHash, [string]$DriverHash)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        if ($Nonce -cnotmatch '^[0-9a-f]{32}$' -or $DriverHash -cnotmatch '^[A-F0-9]{64}$') {
            throw 'A750P0_V3_GUEST_DRIVER_INVOCATION_IDENTITY'
        }
        # Loading itself must stay on canonical local files; the Guest's
        # full package validator runs only after its script has loaded.
        foreach ($inputPath in @($Root,$Driver)) {
            if ($inputPath -cnotmatch '^[A-Za-z]:\\' -or
                $inputPath.Substring(2).Contains(':') -or $inputPath -match '[%!^&|<>"\r\n]' -or
                $inputPath.EndsWith(' ') -or $inputPath.EndsWith('.')) {
                throw 'A750P0_V3_GUEST_DRIVER_INVOCATION_LOCAL_PATH'
            }
            $canonical = [IO.Path]::GetFullPath($inputPath)
            if (-not [string]::Equals($inputPath.TrimEnd('\'),$canonical.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)) {
                throw 'A750P0_V3_GUEST_DRIVER_INVOCATION_CANONICAL_PATH'
            }
            $item = Get-Item -LiteralPath $canonical -Force -ErrorAction Stop
            while ($null -ne $item) {
                if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw 'A750P0_V3_GUEST_DRIVER_INVOCATION_REPARSE_PATH'
                }
                if ($item -is [IO.DirectoryInfo]) { $item = $item.Parent } else { $item = $item.Directory }
            }
        }
        $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
        $driverFull = [IO.Path]::GetFullPath($Driver)
        $expectedDriver = [IO.Path]::Combine($rootFull,'wfp_lab\A750P0-V3-GUEST-RUNTIME-REVIEW.ps1')
        if (-not [IO.Path]::IsPathRooted($Root) -or
            [IO.Path]::GetFileName($rootFull) -cne ('CNG-A750P0-V3-Package-' + $Nonce) -or
            -not [string]::Equals($driverFull,$expectedDriver,[StringComparison]::OrdinalIgnoreCase)) {
            throw 'A750P0_V3_GUEST_DRIVER_INVOCATION_PATH'
        }
        # A configured managed policy is a stop condition, even if permissive.
        # It is never overridden or silently treated as an execution grant.
        if ([string](Get-ExecutionPolicy -Scope MachinePolicy -ErrorAction Stop) -cne 'Undefined' -or
            [string](Get-ExecutionPolicy -Scope UserPolicy -ErrorAction Stop) -cne 'Undefined') {
            throw 'A750P0_V3_MANAGED_EXECUTION_POLICY_REQUIRES_REVIEW'
        }
        $originalProcess = [string](Get-ExecutionPolicy -Scope Process -ErrorAction Stop)
        $originalEffective = [string](Get-ExecutionPolicy -ErrorAction Stop)
        $originalEnvironment = [Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process')
        $pin = $null
        $restoreRequired = $false
        $primary = $null
        $cleanupErrors = New-Object 'System.Collections.Generic.List[string]'
        function Limit-InvocationFailure {
            param([string]$Text,[int]$Limit)
            if ($Text.Length -le $Limit) { return $Text }
            return ($Text.Substring(0,$Limit - 14) + '...[truncated]')
        }
        $returned = @()
        try {
            # Pin the approved script against writes/deletion before checking its
            # bytes. The Guest's later package validation cannot precede loading.
            $pin = [IO.File]::Open($driverFull,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            if ((Get-FileHash -LiteralPath $driverFull -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant() -cne $DriverHash) {
                throw 'A750P0_V3_GUEST_DRIVER_INVOCATION_HASH'
            }
            $restoreRequired = $true
            Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop
            if ([string](Get-ExecutionPolicy -Scope Process -ErrorAction Stop) -cne 'Bypass' -or
                [string](Get-ExecutionPolicy -ErrorAction Stop) -cne 'Bypass') {
                throw 'A750P0_V3_GUEST_PROCESS_POLICY_NOT_EFFECTIVE'
            }
            # Exactly one invocation; success output is withheld until restoration.
            $returned = @(& $Driver -PackageRoot $Root -RunNonce $Nonce -ScopeDigest $Digest -ApprovalReference $Reference -ExpectedPackageManifestSha256 $IndexHash)
        } catch { $primary = $_ }
        finally {
            if ($restoreRequired) {
                try {
                    Set-ExecutionPolicy -Scope Process -ExecutionPolicy $originalProcess -Force -ErrorAction Stop
                } catch {
                    $cleanupErrors.Add((Limit-InvocationFailure ('POLICY_RESTORE_SET: ' + $_.Exception.Message) 240))
                }
                # Attempt environment restoration even if the cmdlet failed;
                # retain that failure independently and never report success.
                try {
                    if ([Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -cne $originalEnvironment) {
                        [Environment]::SetEnvironmentVariable('PSExecutionPolicyPreference',$originalEnvironment,'Process')
                    }
                } catch {
                    $cleanupErrors.Add((Limit-InvocationFailure ('POLICY_RESTORE_ENVIRONMENT: ' + $_.Exception.Message) 240))
                }
                try {
                    if ([string](Get-ExecutionPolicy -Scope Process -ErrorAction Stop) -cne $originalProcess -or
                        [string](Get-ExecutionPolicy -ErrorAction Stop) -cne $originalEffective -or
                        [Environment]::GetEnvironmentVariable('PSExecutionPolicyPreference','Process') -cne $originalEnvironment) {
                        throw 'A750P0_V3_GUEST_PROCESS_POLICY_RESTORE_UNVERIFIED'
                    }
                } catch {
                    $cleanupErrors.Add((Limit-InvocationFailure ('POLICY_RESTORE_VERIFY: ' + $_.Exception.Message) 240))
                }
            }
            if ($null -ne $pin) {
                try { $pin.Dispose() }
                catch { $cleanupErrors.Add((Limit-InvocationFailure ('DRIVER_PIN_CLEANUP: ' + $_.Exception.Message) 240)) }
            }
        }
        if ($cleanupErrors.Count -ne 0) {
            # Four cleanup fields of at most 240 chars plus the 768-char primary
            # fit inside the HOST's 2048-char Reason limit without hiding cleanup.
            $message = 'A750P0_V3_GUEST_INVOCATION_CLEANUP_FAILED: ' + ($cleanupErrors.ToArray() -join '; ')
            if ($null -ne $primary) {
                $message = 'PRIMARY: ' + (Limit-InvocationFailure $primary.Exception.Message 768) + '; ' + $message
            }
            throw $message
        }
        if ($null -ne $primary) { throw $primary }
        $returned
    }
}

function Export-A750P0V3InlineTextEvidence {
    param([object]$Evidence, [string]$Directory, [string]$Nonce, [string]$Digest)
    Assert-A750P0V3Nonce $Nonce
    if ($Digest -cnotmatch '^[A-F0-9]{64}$') { throw 'A750P0_V3_INLINE_SCOPE_INVALID' }
    function Assert-InlineFields {
        param([object]$Value,[string[]]$Expected)
        if ($null -eq $Value -or $Value -is [string] -or $Value -is [array] -or
            ((@($Value.PSObject.Properties.Name | Sort-Object) -join '|') -cne
             (@($Expected | Sort-Object) -join '|'))) { throw 'A750P0_V3_INLINE_FIELDS' }
    }
    function Test-InlineInteger {
        param([object]$Value)
        return ($Value -is [int] -or $Value -is [long])
    }
    Assert-InlineFields $Evidence @('Schema','RunNonce','ScopeDigest','PerFileLimitBytes','TotalLimitBytes','TotalCapturedBytes','Complete','Files')
    if ($Evidence.Schema -isnot [string] -or $Evidence.Schema -cne 'CNG_A750P0_V3_INLINE_TEXT_EVIDENCE_V1' -or
        $Evidence.RunNonce -isnot [string] -or $Evidence.RunNonce -cne $Nonce -or
        $Evidence.ScopeDigest -isnot [string] -or $Evidence.ScopeDigest -cne $Digest -or
        -not (Test-InlineInteger $Evidence.PerFileLimitBytes) -or $Evidence.PerFileLimitBytes -ne 262144 -or
        -not (Test-InlineInteger $Evidence.TotalLimitBytes) -or $Evidence.TotalLimitBytes -ne 1048576 -or
        -not (Test-InlineInteger $Evidence.TotalCapturedBytes) -or $Evidence.TotalCapturedBytes -lt 0 -or
        $Evidence.TotalCapturedBytes -gt 1048576 -or $Evidence.Complete -isnot [bool] -or
        ($Evidence.Files -isnot [array] -and $Evidence.Files -isnot [Collections.IList])) {
        throw 'A750P0_V3_INLINE_BINDING_OR_LIMITS'
    }
    $names=@('candidate.stdout.txt','candidate.stderr.txt','build.stdout.txt','build.stderr.txt')
    $entries=@($Evidence.Files)
    if ($entries.Count -ne $names.Count) { throw 'A750P0_V3_INLINE_FILE_SET' }
    $decoded=New-Object 'System.Collections.Generic.List[object]'
    $metadata=New-Object 'System.Collections.Generic.List[object]'
    $incomplete=New-Object 'System.Collections.Generic.List[string]'
    $total=0L; $allCaptured=$true; $notObserved=0
    for ($i=0; $i -lt $names.Count; ++$i) {
        $entry=$entries[$i]
        Assert-InlineFields $entry @('Name','State','ObservedBytes','CapturedBytes','CapturedSha256','ContentBase64','Truncated','Error')
        if ($entry.Name -isnot [string] -or $entry.Name -cne $names[$i] -or
            $entry.State -isnot [string] -or $entry.State -cnotin @('Captured','Truncated','Missing','Error','NotObserved') -or
            -not (Test-InlineInteger $entry.CapturedBytes) -or $entry.CapturedBytes -lt 0 -or
            $entry.CapturedBytes -gt 262144 -or $entry.Truncated -isnot [bool]) {
            throw 'A750P0_V3_INLINE_FILE_IDENTITY_OR_SIZE'
        }
        $hasObserved=$null -ne $entry.ObservedBytes
        if ($hasObserved -and (-not (Test-InlineInteger $entry.ObservedBytes) -or $entry.ObservedBytes -lt 0)) {
            throw 'A750P0_V3_INLINE_OBSERVED_SIZE'
        }
        $bytes=$null
        if ($entry.State -cin @('Captured','Truncated')) {
            if (-not $hasObserved -or $entry.CapturedSha256 -isnot [string] -or
                $entry.CapturedSha256 -cnotmatch '^[A-F0-9]{64}$' -or $entry.ContentBase64 -isnot [string] -or
                $null -ne $entry.Error -or
                $entry.ContentBase64.Length -ne (4 * [Math]::Ceiling($entry.CapturedBytes / 3.0))) {
                throw 'A750P0_V3_INLINE_CAPTURE_SHAPE'
            }
            if (($entry.State -ceq 'Captured' -and ($entry.Truncated -or $entry.ObservedBytes -ne $entry.CapturedBytes)) -or
                ($entry.State -ceq 'Truncated' -and (-not $entry.Truncated -or $entry.ObservedBytes -le 262144 -or $entry.CapturedBytes -ne 262144))) {
                throw 'A750P0_V3_INLINE_CAPTURE_STATE'
            }
            $bytes=[Convert]::FromBase64String($entry.ContentBase64)
            if ($bytes.Length -ne $entry.CapturedBytes -or [Convert]::ToBase64String($bytes) -cne $entry.ContentBase64) {
                throw 'A750P0_V3_INLINE_BASE64_LENGTH_OR_CANONICAL'
            }
            $sha=[Security.Cryptography.SHA256]::Create()
            try { $hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
            finally { $sha.Dispose() }
            if ($hash -cne $entry.CapturedSha256) { throw 'A750P0_V3_INLINE_CAPTURE_HASH' }
            $decoded.Add([pscustomobject]@{Name=$entry.Name;Bytes=$bytes})
        } else {
            if ($entry.CapturedBytes -ne 0 -or $null -ne $entry.CapturedSha256 -or
                $null -ne $entry.ContentBase64 -or $entry.Truncated) { throw 'A750P0_V3_INLINE_ABSENCE_DATA' }
            if ($entry.State -ceq 'Error') {
                if ($entry.Error -isnot [string] -or $entry.Error.Length -lt 1 -or $entry.Error.Length -gt 512) {
                    throw 'A750P0_V3_INLINE_ERROR_SHAPE'
                }
            } elseif ($hasObserved -or $null -ne $entry.Error) { throw 'A750P0_V3_INLINE_ABSENCE_STATE' }
            if ($entry.State -ceq 'NotObserved') { $notObserved++ }
        }
        if ($entry.State -cne 'Captured') {
            $allCaptured=$false
            $incomplete.Add($entry.Name + '=' + $entry.State)
        }
        $total += $entry.CapturedBytes
        $metadata.Add([pscustomobject]@{Name=$entry.Name;State=$entry.State;ObservedBytes=$entry.ObservedBytes
            CapturedBytes=$entry.CapturedBytes;CapturedSha256=$entry.CapturedSha256;Truncated=$entry.Truncated;Error=$entry.Error})
    }
    if ($total -gt 1048576 -or $total -ne $Evidence.TotalCapturedBytes -or
        $Evidence.Complete -ne $allCaptured -or ($notObserved -ne 0 -and $notObserved -ne 4)) {
        throw 'A750P0_V3_INLINE_TOTAL_OR_COMPLETENESS'
    }
    # Only this run's pre-existing HOST directory may receive a new fixed child.
    # Validate the entire envelope before creating files; never contact Guest here.
    if ($Directory -cnotmatch '^[A-Za-z]:\\' -or $Directory.Substring(2).Contains(':')) {
        throw 'A750P0_V3_INLINE_HOST_DIRECTORY'
    }
    $full=[IO.Path]::GetFullPath($Directory).TrimEnd('\')
    if (-not [string]::Equals($Directory.TrimEnd('\'),$full,[StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($full) -cne ('CNG-A750P0-V3-Runtime-' + $Nonce)) {
        throw 'A750P0_V3_INLINE_HOST_DIRECTORY'
    }
    Assert-A750P0V3NoReparse $full
    $receiptPath=Join-Path $full 'approval-receipt.json'
    Assert-A750P0V3NoReparse $receiptPath
    $owner=Get-Content -LiteralPath $receiptPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($owner.RunNonce -cne $Nonce -or $owner.ScopeDigest -cne $Digest) { throw 'A750P0_V3_INLINE_HOST_OWNER' }
    $destination=Join-Path $full 'guest-inline-text'
    if (Test-Path -LiteralPath $destination) { throw 'A750P0_V3_INLINE_DESTINATION_ALREADY_EXISTS' }
    New-Item -ItemType Directory -Path $destination -ErrorAction Stop | Out-Null
    Assert-A750P0V3NoReparse $destination
    foreach ($entry in $decoded) {
        $outputPath=Join-Path $destination $entry.Name
        $stream=[IO.File]::Open($outputPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $stream.Write($entry.Bytes,0,$entry.Bytes.Length); $stream.Flush($true) }
        finally { $stream.Dispose() }
        $written=Get-Item -LiteralPath $outputPath -ErrorAction Stop
        $expected=$metadata | Where-Object { $_.Name -ceq $entry.Name }
        if ($written.Length -ne $expected.CapturedBytes -or
            (Get-A750P0V3Hash $outputPath) -cne $expected.CapturedSha256) { throw 'A750P0_V3_INLINE_PERSISTED_BYTES' }
    }
    Write-A750P0V3NewJson (Join-Path $destination 'manifest.json') ([pscustomobject]@{
        Schema='CNG_A750P0_V3_HOST_INLINE_TEXT_MANIFEST_V1';RunNonce=$Nonce;ScopeDigest=$Digest
        PerFileLimitBytes=262144;TotalLimitBytes=1048576;TotalCapturedBytes=$total
        Complete=$allCaptured;Files=@($metadata.ToArray());ManualRedactionReviewRequired=$true
        WriterBinariesExported=$false;GuestRecontacted=$false
    })
    [pscustomobject]@{Exported=$true;Complete=$allCaptured;Directory=$destination;Incomplete=@($incomplete.ToArray())}
}

function Get-A750P0V3JobDiagnostic {
    param([object]$Job, [string]$Nonce, [string]$Role)
    Assert-A750P0V3Nonce $Nonce
    if ($Role -cnotin @('guest-operation','exact-parent-rescue','final-guest-guard')) {
        throw 'A750P0_V3_JOB_DIAGNOSTIC_ROLE'
    }
    if ($null -eq $Job) { throw 'A750P0_V3_JOB_DIAGNOSTIC_REQUIRED' }
    # Project only these fields. Never serialize a Job/ErrorRecord/Exception,
    # credentials, remoting arguments, InvocationInfo or arbitrary job output.
    function Read-DiagnosticField {
        param([object]$Value, [string]$Name)
        if ($null -eq $Value) { return $null }
        $property = $Value.PSObject.Properties[$Name]
        if ($null -eq $property) { return $null }
        return ,$property.Value
    }
    function Limit-DiagnosticText {
        param([object]$Value, [int]$Limit)
        $text = [string]$Value
        [pscustomobject]@{ Text=$text.Substring(0,[Math]::Min($text.Length,$Limit)); Truncated=($text.Length -gt $Limit) }
    }
    function Read-DiagnosticException {
        param([object]$Value, [int]$Limit)
        if ($null -eq $Value) { return $null }
        $message = if ($Value -is [string]) { $Value } else { Read-DiagnosticField $Value 'Message' }
        [pscustomobject]@{
            Type=Limit-DiagnosticText $Value.GetType().FullName 256
            Message=Limit-DiagnosticText $message $Limit
        }
    }
    function Read-DiagnosticNode {
        param([object]$Value)
        $stateInfo = Read-DiagnosticField $Value 'JobStateInfo'
        $state = Read-DiagnosticField $Value 'State'
        if ($null -eq $state) { $state = Read-DiagnosticField $stateInfo 'State' }
        $errors = New-Object 'System.Collections.Generic.List[object]'
        $errorsTruncated = $false
        foreach ($entry in (Read-DiagnosticField $Value 'Error')) {
            if ($null -eq $entry) { continue }
            if ($errors.Count -ge 8) { $errorsTruncated = $true; break }
            $categoryInfo = Read-DiagnosticField $entry 'CategoryInfo'
            $errors.Add([pscustomobject]@{
                Exception=Read-DiagnosticException (Read-DiagnosticField $entry 'Exception') 1024
                FullyQualifiedErrorId=Limit-DiagnosticText (Read-DiagnosticField $entry 'FullyQualifiedErrorId') 256
                Category=Limit-DiagnosticText (Read-DiagnosticField $categoryInfo 'Category') 128
            })
        }
        [pscustomobject]@{
            Id=Limit-DiagnosticText (Read-DiagnosticField $Value 'Id') 128
            State=Limit-DiagnosticText $state 64
            Reason=Read-DiagnosticException (Read-DiagnosticField $stateInfo 'Reason') 2048
            Errors=@($errors.ToArray()); ErrorsTruncated=$errorsTruncated
        }
    }
    $children = New-Object 'System.Collections.Generic.List[object]'
    $childrenTruncated = $false
    foreach ($child in (Read-DiagnosticField $Job 'ChildJobs')) {
        if ($null -eq $child) { continue }
        if ($children.Count -ge 8) { $childrenTruncated = $true; break }
        $children.Add((Read-DiagnosticNode $child))
    }
    [pscustomobject]@{
        Schema='CNG_A750P0_V3_HOST_JOB_DIAGNOSTIC_V1'
        Utc=[DateTime]::UtcNow.ToString('o'); RunNonce=$Nonce; Role=$Role
        Job=Read-DiagnosticNode $Job; Children=@($children.ToArray()); ChildJobsTruncated=$childrenTruncated
        Limits=[pscustomobject]@{ Children=8; ErrorsPerNode=8; ReasonCharacters=2048; ErrorMessageCharacters=1024 }
    }
}

function Save-A750P0V3JobDiagnostic {
    param([object]$Job, [string]$Directory, [string]$Nonce, [string]$Role, [object]$CleanupErrors)
    try {
        $record = Get-A750P0V3JobDiagnostic $Job $Nonce $Role
        Write-A750P0V3NewJson ([IO.Path]::Combine($Directory,($Role + '-job-diagnostic.json'))) $record
    } catch {
        # Persistence must not replace the primary operation failure or bypass
        # process/VM containment. The caller's independent cleanup list retains it.
        $CleanupErrors.Add('JOB_DIAGNOSTIC_PERSISTENCE_' + $Role + ': ' + $_.Exception.Message)
    }
}

function Invoke-A750P0V3ExactParentRescue {
    param([PSCredential]$Credential, [string]$GuestRoot, [string]$Nonce, [string]$Digest)
    # An independent HOST process owns connection setup and the second Direct
    # session, so a blocked Guest cannot block this HOST's ten-second wait.
    $rescue = Start-Job -ArgumentList $vmId,$Credential,$GuestRoot,$Nonce,$Digest -ScriptBlock {
        param([guid]$TargetVm, [PSCredential]$GuestCredential, [string]$Root, [string]$Run, [string]$Scope)
        $ErrorActionPreference = 'Stop'
        Invoke-Command -VMId $TargetVm -Credential $GuestCredential -ArgumentList $Root,$Run,$Scope -ScriptBlock {
            param([string]$Root, [string]$Run, [string]$Scope)
            Set-StrictMode -Version Latest
            $ErrorActionPreference = 'Stop'
            $receiptPath = Join-Path $Root 'run-identity.json'
            $receipt = Get-Content -LiteralPath $receiptPath -Raw -ErrorAction Stop | ConvertFrom-Json
            $full = [IO.Path]::GetFullPath([string]$receipt.ExePath)
            $expectedRun = Join-Path (Split-Path -Parent $Root) ('CNG-A750P0-V3-Run-' + $Run)
            $expectedExe = Join-Path $expectedRun 'CNG-A750P0-Candidate-V3.exe'
            if ($receipt.RunNonce -cne $Run -or $receipt.ScopeDigest -cne $Scope -or
                -not [string]::Equals($full,$expectedExe,[StringComparison]::OrdinalIgnoreCase) -or
                [string]$receipt.ExeSha256 -cnotmatch '^[A-F0-9]{64}$' -or
                [long]$receipt.ProcessId -le 0 -or [long]$receipt.CreationFileTime -le 0) {
                throw 'A750P0_V3_RESCUE_RECEIPT_IDENTITY'
            }
            $item = Get-Item -LiteralPath $full -Force -ErrorAction Stop
            while ($null -ne $item) {
                if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw 'A750P0_V3_RESCUE_REPARSE'
                }
                if ($item -is [IO.DirectoryInfo]) { $item = $item.Parent } else { $item = $item.Directory }
            }
            $process = [Diagnostics.Process]::GetProcessById([int]$receipt.ProcessId)
            try {
                # Acquire the process handle before checking creation identity.
                $null = $process.Handle
                if ($process.HasExited) { throw 'A750P0_V3_RESCUE_PARENT_ALREADY_EXITED' }
                if ($process.StartTime.ToUniversalTime().ToFileTimeUtc() -ne [long]$receipt.CreationFileTime -or
                    -not [string]::Equals([string]$process.MainModule.FileName,$full,[StringComparison]::OrdinalIgnoreCase) -or
                    (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash -cne $receipt.ExeSha256) {
                    throw 'A750P0_V3_RESCUE_EXACT_PROCESS_MISMATCH'
                }
                $process.Kill()
                $exited = $process.WaitForExit(3000)
                [pscustomobject]@{ Attempted = $true; ExactParentStopped = $exited; RunNonce = $Run }
            } finally { $process.Dispose() }
        }
    }
    try {
        $done = Wait-Job -Job $rescue -Timeout $rescueBudgetSeconds
        if ($null -eq $done -or $rescue.State -cne 'Completed') {
            throw 'A750P0_V3_INDEPENDENT_RESCUE_UNVERIFIED'
        }
        $values = @(Receive-Job -Job $rescue -ErrorAction Stop)
        if ($values.Count -ne 1 -or $values[0].RunNonce -cne $Nonce -or
            $values[0].ExactParentStopped -ne $true) { throw 'A750P0_V3_EXACT_PARENT_STOP_UNVERIFIED' }
        $values[0]
    } finally {
        Save-A750P0V3JobDiagnostic $rescue $hostStage $Nonce 'exact-parent-rescue' $cleanupErrors
        # Stopping this HOST job never substitutes for stopping the Guest parent.
        if ($rescue.State -in @('Running','NotStarted')) { Stop-Job -Job $rescue -ErrorAction SilentlyContinue }
        Remove-Job -Job $rescue -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-A750P0V3EmergencyContainment {
    if ($EmergencyPowerOffAuthorization -ceq 'GRANTED') {
        $null = Assert-A750P0V3HostGuard
        $target = Get-VM -Id $vmId -ErrorAction Stop
        Stop-VM -VM $target -TurnOff -Force -Confirm:$false -ErrorAction Stop
        if ([string](Get-VM -Id $vmId -ErrorAction Stop).State -cne 'Off') {
            throw 'A750P0_V3_EMERGENCY_VM_OFF_UNVERIFIED'
        }
        return $true
    }
    throw 'A750P0_V3_EMERGENCY_POWER_OFF_NOT_GRANTED_OPERATOR_REQUIRED'
}

function Export-A750P0V3TextEvidence {
    param([object]$Session, [string]$Directory, [string]$ExpectedDirectory, [string]$Destination)
    if (-not [string]::Equals([IO.Path]::GetFullPath($Directory),$ExpectedDirectory,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'A750P0_V3_EVIDENCE_DIRECTORY_IDENTITY'
    }
    $listing = @(Invoke-Command -Session $Session -ArgumentList $ExpectedDirectory -ErrorAction Stop -ScriptBlock {
        param([string]$Root)
        $base = (Get-Item -LiteralPath $Root -Force -ErrorAction Stop).FullName.TrimEnd('\')
        $rootItem = Get-Item -LiteralPath $base -Force -ErrorAction Stop
        if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'A750P0_V3_EVIDENCE_ROOT_REPARSE'
        }
        $files = @(Get-ChildItem -LiteralPath $base -Recurse -File -Force -ErrorAction Stop |
            Where-Object { $_.Extension -in @('.json','.txt','.log') })
        if ($files.Count -gt 64) { throw 'A750P0_V3_EVIDENCE_FILE_COUNT' }
        [long]$total = 0
        foreach ($file in $files) {
            $item = $file
            while ($null -ne $item) {
                if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw 'A750P0_V3_EVIDENCE_REPARSE'
                }
                if ($item -is [IO.DirectoryInfo]) { $item = $item.Parent } else { $item = $item.Directory }
            }
            $relative = $file.FullName.Substring($base.Length + 1)
            if ($relative -cmatch '(^\\|(^|\\)\.\.?($|\\)|[^A-Za-z0-9_.\\-])' -or $file.Length -gt 2097152) {
                throw 'A750P0_V3_EVIDENCE_PATH_OR_SIZE'
            }
            $total += $file.Length
            if ($total -gt 16777216) { throw 'A750P0_V3_EVIDENCE_TOTAL_SIZE' }
            [pscustomobject]@{ Relative=$relative; Bytes=[long]$file.Length
                SHA256=(Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToUpperInvariant() }
        }
    })
    New-Item -ItemType Directory -Path $Destination -ErrorAction Stop | Out-Null
    foreach ($file in $listing) {
        $source = Join-Path $ExpectedDirectory ([string]$file.Relative)
        $target = Join-Path $Destination ([string]$file.Relative)
        $parent = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -ErrorAction Stop | Out-Null }
        Copy-Item -LiteralPath $source -Destination $target -FromSession $Session -ErrorAction Stop
        if ((Get-Item -LiteralPath $target).Length -ne $file.Bytes -or (Get-A750P0V3Hash $target) -cne $file.SHA256) {
            throw 'A750P0_V3_EXPORTED_EVIDENCE_HASH'
        }
    }
    Write-A750P0V3NewJson (Join-Path $Destination 'export-manifest.json') ([ordered]@{
        Files=@($listing); ManualRedactionReviewRequired=$true; WriterBinariesExported=$false
    })
}

Assert-A750P0V3Nonce $RunNonce
if ($ScopeDigest -cne $expectedScopeDigest -or $expectedScopeDigest -cnotmatch '^[A-F0-9]{64}$' -or
    $expectedSharedManifestSha256 -cnotmatch '^[A-F0-9]{64}$' -or
    $expectedRuntimeReviewSha256 -cnotmatch '^[A-F0-9]{64}$' -or
    [string]::IsNullOrWhiteSpace($ApprovalReference)) { throw 'A750P0_V3_EXACT_REVIEW_AND_APPROVAL_REFERENCE_REQUIRED' }
$package = Assert-A750P0V3InputPackage $PackageRoot $ExpectedPackageManifestSha256 $ScopeDigest $PSCommandPath
Import-Module Hyper-V -ErrorAction Stop
$hostBefore = Assert-A750P0V3HostGuard
$hostStage = Join-Path 'D:\VSBT22' ('CNG-A750P0-V3-Runtime-' + $RunNonce)
if (Test-Path -LiteralPath $hostStage) { throw 'A750P0_V3_RUN_NONCE_ALREADY_CONSUMED' }
New-Item -ItemType Directory -Path $hostStage -ErrorAction Stop | Out-Null
Write-A750P0V3NewJson (Join-Path $hostStage 'approval-receipt.json') ([ordered]@{
    RunNonce = $RunNonce; ScopeDigest = $ScopeDigest; ApprovalReference = $ApprovalReference
    PackageManifestSha256 = $ExpectedPackageManifestSha256; HostBefore = $hostBefore
    Utc = [DateTime]::UtcNow.ToString('o'); ProductionAuthorized = $false
})

$credential = $null
$session = $null
$job = $null
$guestRoot = $null
$guestEvidenceDirectory = $null
$evidenceExported = $false
$rawTextEvidenceExported = $false
$rawTextEvidenceComplete = $false
$guestBefore = $null
$guestAfter = $null
$hostAfter = $null
$result = $null
$primaryError = $null
$cleanupErrors = New-Object 'System.Collections.Generic.List[string]'
$timedOut = $false
$emergencyOff = $false
$rescueRequired = $false
$rescueResult = $null
$guestAccessed = $false
try {
    $credential = Get-Credential -Message 'Approved single-run offline disposable Guest administrator'
    if ($null -eq $credential) { throw 'A750P0_V3_CREDENTIAL_CANCELLED' }
    $session = New-PSSession -VMId $vmId -Credential $credential -ErrorAction Stop
    $guestAccessed = $true
    $guestBefore = Invoke-Command -Session $session -ErrorAction Stop -ScriptBlock {
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
        $paths = @(
            (Join-Path $env:LOCALAPPDATA 'CNG-A750-ReadOnlyBuild\CNG-LabProbe.exe'),
            (Join-Path $env:LOCALAPPDATA 'CNG-A750L-NonTarget-L1\CNG-NonTargetProbe.exe')
        )
        $expected = @('9503769FCE1E431E0DBA804389A8A734C2FB8C4C259599BDDABD9EE1ED7FB2AF',
            'E615B3AA76408AD615E067B7185A73AEE75269F51BA77E40F547FFAC1C4836AE')
        if ($env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or [Environment]::OSVersion.Version.Build -ne 26300 -or
            $cs.Manufacturer -cne 'Microsoft Corporation' -or $cs.Model -cne 'Virtual Machine' -or
            $physical.Count -ne 0 -or [TimeZoneInfo]::Local.Id -cne 'China Standard Time' -or
            -not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
            throw 'A750P0_V3_GUEST_PREFLIGHT_IDENTITY'
        }
        for ($i = 0; $i -lt 2; ++$i) {
            if ((Get-FileHash -LiteralPath $paths[$i] -Algorithm SHA256).Hash -cne $expected[$i]) {
                throw 'A750P0_V3_GUEST_PROBE_HASH'
            }
        }
        [pscustomobject]@{ ComputerName = $env:COMPUTERNAME; Build = [Environment]::OSVersion.Version.Build
            PhysicalNICs = $physical.Count; LocalAppData = $env:LOCALAPPDATA; TimeZone = [TimeZoneInfo]::Local.Id
            Utc = [DateTime]::UtcNow.ToString('o'); LocalTime = [DateTimeOffset]::Now.ToString('o')
            TargetSha256 = $expected[0]; NonTargetSha256 = $expected[1] }
    }
    $guestRoot = Join-Path ([string]$guestBefore.LocalAppData) ('CNG-A750P0-V3-Package-' + $RunNonce)
    $guestEvidenceDirectory = Join-Path ([string]$guestBefore.LocalAppData) ('CNG-A750P0-V3-Run-' + $RunNonce)
    Invoke-Command -Session $session -ArgumentList $guestRoot,$RunNonce,$ScopeDigest -ErrorAction Stop -ScriptBlock {
        param([string]$Root, [string]$Nonce, [string]$Digest)
        if (Test-Path -LiteralPath $Root) { throw 'A750P0_V3_GUEST_NONCE_ALREADY_USED' }
        New-Item -ItemType Directory -Path $Root -ErrorAction Stop | Out-Null
        # Ownership is separate from the source bundle's exact indexed file set.
        $marker = Join-Path (Split-Path -Parent $Root) ('CNG-A750P0-V3-Consumed-' + $Nonce + '.json')
        $stream = [IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes((@{RunNonce=$Nonce;ScopeDigest=$Digest}|ConvertTo-Json))
            $stream.Write($bytes,0,$bytes.Length)
        } finally { $stream.Dispose() }
    } | Out-Null
    foreach ($relative in @($package.Files) + 'package.json') {
        $source = Join-Path $package.Root $relative.Replace('/', '\')
        $destination = Join-Path $guestRoot $relative.Replace('/', '\')
        $parent = Split-Path -Parent $destination
        Invoke-Command -Session $session -ArgumentList $parent -ErrorAction Stop -ScriptBlock {
            param([string]$Path)
            if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path -ErrorAction Stop | Out-Null }
        } | Out-Null
        Copy-Item -LiteralPath $source -Destination $destination -ToSession $session -ErrorAction Stop
        $copied = Invoke-Command -Session $session -ArgumentList $destination -ErrorAction Stop -ScriptBlock {
            param([string]$Path)
            (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToUpperInvariant()
        }
        if ($copied -cne (Get-A750P0V3Hash $source)) { throw 'A750P0_V3_GUEST_SOURCE_TRANSFER_HASH' }
    }
    # Check the local inputs again after transfer, before any Guest build can start.
    $null = Assert-A750P0V3InputPackage $PackageRoot $ExpectedPackageManifestSha256 $ScopeDigest $PSCommandPath
    $driver = Join-Path $guestRoot 'wfp_lab\A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'
    # The result must positively report containment; a broken remoting job or
    # malformed result cannot silently clear this conservative initial state.
    $rescueRequired = $true
    $driverHash = [string]$package.Index.files.PSObject.Properties['wfp_lab/A750P0-V3-GUEST-RUNTIME-REVIEW.ps1'].Value.sha256
    $job = Invoke-Command -Session $session -AsJob -ArgumentList $driver,$guestRoot,$RunNonce,$ScopeDigest,$ApprovalReference,$ExpectedPackageManifestSha256,$driverHash -ScriptBlock (Get-A750P0V3GuestInvocation)
    $done = Wait-Job -Job $job -Timeout $hostBudgetSeconds
    if ($null -eq $done) {
        $timedOut = $true
        $primaryError = 'A750P0_V3_HOST_OPERATION_TIMEOUT_NO_RETRY'
        try { $rescueResult = Invoke-A750P0V3ExactParentRescue $credential $guestRoot $RunNonce $ScopeDigest }
        catch { $cleanupErrors.Add('EXACT_PARENT_RESCUE: ' + $_.Exception.Message) }
        # Parent exit alone is not an independently observed empty Job or fresh
        # six-key recovery. A timeout never turns into a successful experiment.
        $cleanupErrors.Add('TIMEOUT_RECOVERY_UNVERIFIED')
        throw 'A750P0_V3_HOST_OPERATION_TIMEOUT_NO_RETRY'
    }
    if ($job.State -cne 'Completed') { throw 'A750P0_V3_GUEST_OPERATION_JOB_FAILED' }
    $returned = @(Receive-Job -Job $job -ErrorAction Stop)
    if ($returned.Count -ne 1 -or $returned[0].RunNonce -cne $RunNonce -or
        $returned[0].ScopeDigest -cne $ScopeDigest) { throw 'A750P0_V3_GUEST_RESULT_BINDING' }
    $result = $returned[0]
    if ($result.Schema -cne 'CNG_A750P0_V3_GUEST_OPERATION_RESULT_V1' -or
        $result.RescueRequired -isnot [bool] -or $result.TimedOut -isnot [bool] -or
        $result.BuildTimedOut -isnot [bool]) { throw 'A750P0_V3_GUEST_CONTAINMENT_STATUS_UNOBSERVED' }
    $rescueRequired = $result.RescueRequired -or $result.TimedOut -or $result.BuildTimedOut
    Write-A750P0V3NewJson (Join-Path $hostStage 'guest-result.json') $result
    # These bounded bytes already arrived with the result. Persist them before
    # containment without another Guest command or a dependency on Guest disks.
    try {
        $inline = Export-A750P0V3InlineTextEvidence $result.RawTextEvidence $hostStage $RunNonce $ScopeDigest
        $rawTextEvidenceExported = $inline.Exported
        $rawTextEvidenceComplete = $inline.Complete
        if (-not $inline.Complete) {
            $cleanupErrors.Add('INLINE_TEXT_EVIDENCE_INCOMPLETE: ' + ($inline.Incomplete -join ','))
        }
    } catch { $cleanupErrors.Add('INLINE_TEXT_EVIDENCE: ' + $_.Exception.Message) }
    if ($rescueRequired) { throw 'A750P0_V3_GUEST_CONTAINMENT_UNVERIFIED' }
    Export-A750P0V3TextEvidence $session ([string]$result.EvidenceDirectory) $guestEvidenceDirectory (Join-Path $hostStage 'guest-text-evidence')
    $evidenceExported = $true
    if ($result.Schema -cne 'CNG_A750P0_V3_GUEST_OPERATION_RESULT_V1' -or
        $result.TimedOut -ne $false -or $result.BuildTimedOut -ne $false -or
        $null -ne $result.PrimaryError -or @($result.CleanupErrors).Count -ne 0 -or
        $result.ExitCode -ne 3 -or $result.PostGuestGuardPassed -ne $true -or
        $result.ProductionAuthorized -ne $false) { throw 'A750P0_V3_GUEST_REPORTED_FAILURE_OR_INCOMPLETE_OPERATION' }
    # Exit 3 is only the candidate's INCONCLUSIVE outcome. An offline evidence
    # verifier must review its raw records; this launcher never reports approval.
} catch { if ($null -eq $primaryError) { $primaryError = $_.Exception.Message } }
finally {
    if ($null -ne $job) {
        # Capture the terminal failure or still-running timeout before rescue,
        # Stop-Job or Remove-Job can discard the remote job's error records.
        Save-A750P0V3JobDiagnostic $job $hostStage $RunNonce 'guest-operation' $cleanupErrors
    }
    if ($rescueRequired) {
        $cleanupErrors.Add('GUEST_PROCESS_OR_BUILD_SUBTREE_CONTAINMENT_UNVERIFIED')
        if ($null -eq $rescueResult -and -not $timedOut) {
            try { $rescueResult = Invoke-A750P0V3ExactParentRescue $credential $guestRoot $RunNonce $ScopeDigest }
            catch { $cleanupErrors.Add('EXACT_PARENT_RESCUE: ' + $_.Exception.Message) }
        }
        try { $emergencyOff = Invoke-A750P0V3EmergencyContainment }
        catch { $cleanupErrors.Add('EMERGENCY_CONTAINMENT: ' + $_.Exception.Message) }
    }
    # Preserve bounded text evidence on failure too. There is no broad directory
    # copy, executable export, destructive rollback or automatic retry.
    if (-not $evidenceExported -and $null -ne $session -and -not $emergencyOff -and
        -not [string]::IsNullOrWhiteSpace($guestEvidenceDirectory) -and -not $rescueRequired) {
        try {
            Export-A750P0V3TextEvidence $session $guestEvidenceDirectory $guestEvidenceDirectory (Join-Path $hostStage 'guest-text-evidence')
            $evidenceExported = $true
        } catch { $cleanupErrors.Add('TEXT_EVIDENCE_EXPORT: ' + $_.Exception.Message) }
    }
    if ($guestAccessed -and -not $emergencyOff) {
        try {
            $guestAfterJob = Invoke-Command -VMId $vmId -Credential $credential -AsJob -ScriptBlock {
                $physical = @(Get-NetAdapter -Physical -ErrorAction Stop)
                if ($env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or $physical.Count -ne 0 -or
                    [Environment]::OSVersion.Version.Build -ne 26300 -or
                    [TimeZoneInfo]::Local.Id -cne 'China Standard Time') { throw 'A750P0_V3_FINAL_GUEST_GUARD' }
                [pscustomobject]@{ ComputerName=$env:COMPUTERNAME; PhysicalNICs=$physical.Count
                    Utc=[DateTime]::UtcNow.ToString('o'); TimeZone=[TimeZoneInfo]::Local.Id }
            }
            if ($null -eq (Wait-Job -Job $guestAfterJob -Timeout 10) -or $guestAfterJob.State -cne 'Completed') {
                throw 'A750P0_V3_FINAL_GUEST_GUARD_TIMEOUT'
            }
            $observations = @(Receive-Job -Job $guestAfterJob -ErrorAction Stop)
            if ($observations.Count -ne 1) { throw 'A750P0_V3_FINAL_GUEST_GUARD_SHAPE' }
            $guestAfter = $observations[0]
        } catch { $cleanupErrors.Add('FINAL_GUEST_GUARD: ' + $_.Exception.Message) }
        finally {
            if ($null -ne (Get-Variable guestAfterJob -ErrorAction SilentlyContinue)) {
                Save-A750P0V3JobDiagnostic $guestAfterJob $hostStage $RunNonce 'final-guest-guard' $cleanupErrors
                if ($guestAfterJob.State -in @('Running','NotStarted')) { Stop-Job $guestAfterJob -ErrorAction SilentlyContinue }
                Remove-Job $guestAfterJob -Force -ErrorAction SilentlyContinue
            }
        }
    }
    if ($null -ne $job) {
        try {
            if ($job.State -in @('Running','NotStarted')) { Stop-Job -Job $job -ErrorAction Stop }
            Remove-Job -Job $job -Force -ErrorAction Stop
        } catch { $cleanupErrors.Add('HOST_JOB_CLEANUP: ' + $_.Exception.Message) }
    }
    if ($null -ne $session) {
        try { Remove-PSSession -Session $session -ErrorAction Stop }
        catch { $cleanupErrors.Add('SESSION_CLEANUP: ' + $_.Exception.Message) }
    }
    $credential = $null
    try { $hostAfter = Assert-A750P0V3HostGuard -AllowEmergencyOff $emergencyOff }
    catch { $cleanupErrors.Add('FINAL_HOST_GUARD: ' + $_.Exception.Message) }
    $record = [ordered]@{
        RunNonce=$RunNonce; ScopeDigest=$ScopeDigest; PrimaryError=$primaryError
        CleanupErrors=@($cleanupErrors.ToArray()); TimedOut=$timedOut; EmergencyVmOff=$emergencyOff
        RescueRequired=$rescueRequired
        Rescue=$rescueResult; GuestBefore=$guestBefore; GuestAfter=$guestAfter; HostAfter=$hostAfter
        GuestResult=$result; GuestEvidenceDirectory=$guestEvidenceDirectory; TextEvidenceExported=$evidenceExported
        RawTextEvidenceExported=$rawTextEvidenceExported; RawTextEvidenceComplete=$rawTextEvidenceComplete
        Utc=[DateTime]::UtcNow.ToString('o')
        RuntimeAttributionProved=$false; ProductionAuthorized=$false; AutomaticRetry=$false
    }
    try { Write-A750P0V3NewJson (Join-Path $hostStage 'host-result.json') $record }
    catch { $cleanupErrors.Add('HOST_RESULT_PERSISTENCE: ' + $_.Exception.Message) }
}
Write-Output ([pscustomobject]@{
    RunNonce=$RunNonce; EvidenceDirectory=$hostStage; GuestEvidenceDirectory=$guestEvidenceDirectory
    CandidateExitCode=$(if ($null -eq $result) { $null } else { $result.ExitCode })
    PrimaryError=$primaryError; CleanupErrors=@($cleanupErrors.ToArray())
    OperationCompleted=($null -eq $primaryError -and $cleanupErrors.Count -eq 0)
    Classification='REQUIRES_OFFLINE_EVIDENCE_REVIEW'; ProductionAuthorized=$false
})
if ($null -ne $primaryError -or $cleanupErrors.Count -ne 0) { throw 'A750P0_V3_OPERATION_REQUIRES_REVIEW_NO_RETRY' }
