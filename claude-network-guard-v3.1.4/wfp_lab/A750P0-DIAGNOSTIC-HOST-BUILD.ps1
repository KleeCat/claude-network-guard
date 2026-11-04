# One authorized diagnostic build, no diagnostic executable or WFP operation.
# VM start and shutdown belong to the outer operator; this script leaves it Running.
[CmdletBinding()]
param(
    [string]$PackageRoot = '',
    [string]$ExpectedPackageSha256 = '013414C693C6ED4996842503E75A8236E2F95AB706E0C4C09417C50001B60B17',
    [string]$GuestDriverPath = '',
    [string]$ExpectedGuestDriverSha256 = '',
    [string]$RunNonce = '',
    [string]$ApprovalReference = '',
    [string]$OutputRoot = '',
    [PSCredential]$Credential
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-A750DiagnosticNonce {
    param([string]$Value)
    if ($Value -cnotmatch '^[0-9a-f]{32}$') { throw 'A750P0_DIAGNOSTIC_INVALID_NONCE' }
}

function Assert-A750DiagnosticLocalPath {
    param([string]$Path)
    if ($Path -cnotmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':') -or
        $Path -match '[%!^&|<>"\r\n]' -or $Path.EndsWith(' ') -or $Path.EndsWith('.')) {
        throw 'A750P0_DIAGNOSTIC_LOCAL_CANONICAL_PATH_REQUIRED'
    }
    if (-not [string]::Equals($Path.TrimEnd('\'),[IO.Path]::GetFullPath($Path).TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)) {
        throw 'A750P0_DIAGNOSTIC_LOCAL_CANONICAL_PATH_REQUIRED'
    }
}

function Assert-A750DiagnosticNoReparse {
    param([string]$Path)
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    while ($null -ne $item) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A750P0_DIAGNOSTIC_REPARSE_PATH' }
        if ($item -is [IO.DirectoryInfo]) { $item = $item.Parent } else { $item = $item.Directory }
    }
}

function Get-A750DiagnosticHash {
    param([string]$Path)
    (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant()
}

function Get-A750DiagnosticPayloadNames {
    @('a750p0_probe_diagnostics_v2.hpp','a750p0_probe_diagnostics_v2_test.cpp',
      'a750p0_endpoint_snapshot_v1.hpp','a750p0_endpoint_snapshot_v1_test.cpp',
      'a750p0_endpoint_snapshot_v1_windows.hpp','a750p0_endpoint_snapshot_v1_windows_compile.cpp',
      'a750p0_endpoint_snapshot_v1_windows_test.cpp','wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp',
      'wfp_lab/CNG-EndpointSnapshot-Diagnostic-V1.cpp','a750p0_diagnostic_source_review.json','package.json')
}

function Get-A750DiagnosticArtifactNames {
    @('CNG-LabProbe-Diagnostic-V2-Target.exe','CNG-LabProbe-Diagnostic-V2-Target.obj',
      'CNG-LabProbe-Diagnostic-V2-NonTarget.exe','CNG-LabProbe-Diagnostic-V2-NonTarget.obj',
      'CNG-EndpointSnapshot-Diagnostic-V1.exe','CNG-EndpointSnapshot-Diagnostic-V1.obj',
      'target-imports.txt','nontarget-imports.txt','endpoint-imports.txt','winsock-exports.txt')
}

function Assert-A750DiagnosticInputPackage {
    param([string]$Root,[string]$IndexHash)
    if ($IndexHash -cne '013414C693C6ED4996842503E75A8236E2F95AB706E0C4C09417C50001B60B17') {
        throw 'A750P0_DIAGNOSTIC_EXACT_V4_PACKAGE_PIN_REQUIRED'
    }
    Assert-A750DiagnosticLocalPath $Root
    $base=(Get-Item -LiteralPath $Root -Force -ErrorAction Stop).FullName.TrimEnd('\')
    if (-not (Test-Path -LiteralPath $base -PathType Container)) { throw 'A750P0_DIAGNOSTIC_PACKAGE_DIRECTORY' }
    Assert-A750DiagnosticNoReparse $base
    $names=@(Get-A750DiagnosticPayloadNames)
    $entries=@(Get-ChildItem -LiteralPath $base -Recurse -Force -ErrorAction Stop)
    foreach ($entry in $entries) {
        Assert-A750DiagnosticNoReparse $entry.FullName
        if ($entry.PSIsContainer -and $entry.FullName.Substring($base.Length+1) -cne 'wfp_lab') {
            throw 'A750P0_DIAGNOSTIC_PACKAGE_EXTRA_DIRECTORY'
        }
    }
    $actual=@($entries | Where-Object {-not $_.PSIsContainer} |
        ForEach-Object {$_.FullName.Substring($base.Length+1).Replace('\','/')} | Sort-Object)
    if (($actual -join '|') -cne (@($names | Sort-Object) -join '|')) { throw 'A750P0_DIAGNOSTIC_PACKAGE_FILE_SET' }
    $indexPath=Join-Path $base 'package.json'
    if ((Get-A750DiagnosticHash $indexPath) -cne $IndexHash) { throw 'A750P0_DIAGNOSTIC_PACKAGE_INDEX_HASH' }
    $index=Get-Content -LiteralPath $indexPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($index.schema -cne 'CNG_A750P0_DIAGNOSTIC_SOURCE_BUNDLE_V1' -or
        $index.guest_authorized -isnot [bool] -or $index.guest_authorized -ne $false -or
        $index.tool_execution_authorized -isnot [bool] -or $index.tool_execution_authorized -ne $false -or
        $index.contains_executables -isnot [bool] -or $index.contains_executables -ne $false) {
        throw 'A750P0_DIAGNOSTIC_SOURCE_PROPOSAL_SCOPE'
    }
    $indexed=@($names | Where-Object {$_ -cne 'package.json'} | Sort-Object)
    if ((@($index.files.PSObject.Properties.Name | Sort-Object) -join '|') -cne ($indexed -join '|')) {
        throw 'A750P0_DIAGNOSTIC_PACKAGE_INDEX_FILE_SET'
    }
    foreach ($name in $indexed) {
        $identity=$index.files.PSObject.Properties[$name].Value
        if ($identity.sha256 -cnotmatch '^[A-F0-9]{64}$' -or
            ($identity.bytes -isnot [int] -and $identity.bytes -isnot [long]) -or
            $identity.bytes -le 0 -or $identity.bytes -gt 262144) { throw 'A750P0_DIAGNOSTIC_INVALID_INPUT_IDENTITY' }
        $file=Join-Path $base $name.Replace('/','\')
        if ((Get-Item -LiteralPath $file -Force -ErrorAction Stop).Length -ne $identity.bytes -or
            (Get-A750DiagnosticHash $file) -cne $identity.sha256) { throw 'A750P0_DIAGNOSTIC_INPUT_HASH' }
    }
    if ((Get-A750DiagnosticHash (Join-Path $base 'a750p0_diagnostic_source_review.json')) -cne
        '94DA71597ADF42756965D600EE9CDB6CF092C3E92395FDF85037EA1E43C8423A') {
        throw 'A750P0_DIAGNOSTIC_SOURCE_REVIEW_PIN'
    }
    [pscustomobject]@{Root=$base;Files=$names;Index=$index}
}

function Assert-A750DiagnosticGuestDriver {
    param([string]$Path,[string]$Hash)
    Assert-A750DiagnosticLocalPath $Path
    if ($Hash -cnotmatch '^[A-F0-9]{64}$' -or
        [IO.Path]::GetFileName($Path) -cne 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1') { throw 'A750P0_DIAGNOSTIC_GUEST_DRIVER_IDENTITY' }
    Assert-A750DiagnosticNoReparse $Path
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if ($item.PSIsContainer -or $item.Length -le 0 -or $item.Length -gt 262144 -or
        (Get-A750DiagnosticHash $Path) -cne $Hash) { throw 'A750P0_DIAGNOSTIC_GUEST_DRIVER_HASH' }
}

function Assert-A750DiagnosticHostGuard {
    $vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
    $disk='D:\Hyper-V\CNG-A7-Disposable-Offline-20261028\Disk\CNG-A7-Disposable-Offline-20261028_842B8615-6AFA-4820-B9CE-032C39EDB1D1.avhdx'
    $v=Get-VM -Id $vmId -ErrorAction Stop
    $disks=@(Get-VMHardDiskDrive -VM $v -ErrorAction Stop)
    $dvd=@(Get-VMDvdDrive -VM $v -ErrorAction Stop)
    $snapshots=@(Get-VMSnapshot -VM $v -ErrorAction Stop)
    $old=Get-VM -Name 'CNG-WFP-Lab' -ErrorAction Stop
    $oldSnapshots=@(Get-VMSnapshot -VM $old -ErrorAction Stop)
    $oldSwitches=@(Get-VMNetworkAdapter -VM $old -ErrorAction Stop |
        Where-Object {-not [string]::IsNullOrWhiteSpace([string]$_.SwitchName)})
    $adapters=@(Get-VMNetworkAdapter -VM $v -ErrorAction Stop)
    if ([string]$v.Id -cne [string]$vmId -or $v.Name -cne 'CNG-A7-Disposable-Offline-20261028' -or
        [string]$v.State -cne 'Running' -or $adapters.Count -ne 0 -or $disks.Count -ne 1 -or
        -not [string]::Equals([string]$disks[0].Path,$disk,[StringComparison]::OrdinalIgnoreCase) -or
        -not (Test-Path -LiteralPath $disk -PathType Leaf) -or $dvd.Count -ne 1 -or
        -not [string]::IsNullOrWhiteSpace([string]$dvd[0].Path) -or $snapshots.Count -ne 1 -or
        [string]$snapshots[0].Id -cne 'b74326b1-bf1c-4b37-9ecb-f1e7fae35b9f' -or
        $snapshots[0].Name -cne 'A7-Clean-Win11-Offline-Baseline' -or [string]$old.State -cne 'Off' -or
        $oldSnapshots.Count -ne 1 -or [string]$oldSnapshots[0].Id -cne 'ab477f2d-9128-49e1-925b-4986a78e5d5b' -or
        $oldSwitches.Count -ne 0) { throw 'A750P0_DIAGNOSTIC_HOST_ISOLATION_UNVERIFIED' }
    [pscustomobject]@{Utc=[DateTime]::UtcNow.ToString('o');VmId=[string]$v.Id;State=[string]$v.State
        VmAdapters=$adapters.Count;Disk=[string]$disks[0].Path;BaselineCheckpointId=[string]$snapshots[0].Id
        OriginalVmState=[string]$old.State;OriginalCheckpointId=[string]$oldSnapshots[0].Id}
}

function Get-A750DiagnosticGuestPaths {
    param([string]$LocalAppData,[string]$Nonce)
    Assert-A750DiagnosticNonce $Nonce
    Assert-A750DiagnosticLocalPath $LocalAppData
    $local=$LocalAppData.TrimEnd('\')
    [pscustomobject]@{
        Package=Join-Path $local ('CNG-A750P0-Diagnostic-Package-'+$Nonce)
        Driver=Join-Path $local ('CNG-A750P0-Diagnostic-GuestBuild-'+$Nonce+'.ps1')
        Evidence=Join-Path $local ('CNG-A750P0-Diagnostic-Preparation-'+$Nonce)
        Build=Join-Path (Join-Path $local ('CNG-A750P0-Diagnostic-Preparation-'+$Nonce)) 'build'
    }
}

function Write-A750DiagnosticNewBytes {
    param([string]$Path,[byte[]]$Bytes)
    $stream=[IO.File]::Open($Path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try {$stream.Write($Bytes,0,$Bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
}

function Write-A750DiagnosticNewJson {
    param([string]$Path,[object]$Record)
    $json=$Record | ConvertTo-Json -Depth 24
    $bytes=[Text.Encoding]::UTF8.GetBytes($json+[Environment]::NewLine)
    if ($bytes.Length -gt 6291456) { throw 'A750P0_DIAGNOSTIC_RESULT_EXCEEDS_BOUND' }
    Write-A750DiagnosticNewBytes $Path $bytes
}

function New-A750DiagnosticHostStage {
    param([string]$Root,[string]$Nonce,[string]$Reference,[string]$PackageHash,[string]$DriverHash,[object]$Before)
    Assert-A750DiagnosticNonce $Nonce
    $expected='C:\CDKTemp\CNG-Diagnostic-Operation-'+$Nonce
    Assert-A750DiagnosticLocalPath $Root
    if (-not [string]::Equals($Root,$expected,[StringComparison]::OrdinalIgnoreCase)) { throw 'A750P0_DIAGNOSTIC_HOST_OUTPUT_ROOT' }
    Assert-A750DiagnosticNoReparse (Split-Path -Parent $Root)
    if (Test-Path -LiteralPath $Root) { throw 'A750P0_DIAGNOSTIC_HOST_NONCE_CONSUMED' }
    New-Item -ItemType Directory -Path $Root -ErrorAction Stop | Out-Null
    Assert-A750DiagnosticNoReparse $Root
    $owner=[ordered]@{Schema='CNG_A750P0_DIAGNOSTIC_OPERATION_OWNER_V1';RunNonce=$Nonce;ApprovalReference=$Reference
        PackageSha256=$PackageHash;GuestDriverSha256=$DriverHash;HostBefore=$Before
        OperationKind='ONE_BUILD_ONLY_NO_TOOL_EXECUTION';Utc=[DateTime]::UtcNow.ToString('o')}
    Write-A750DiagnosticNewJson (Join-Path $Root 'owner.json') $owner
    $stage=Join-Path $Root 'host-evidence'
    New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
    Write-A750DiagnosticNewJson (Join-Path $stage 'approval-receipt.json') $owner
    return $stage
}

function Get-A750DiagnosticGuestPreflight {
    {
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        $identity=[Security.Principal.WindowsIdentity]::GetCurrent()
        $principal=New-Object Security.Principal.WindowsPrincipal($identity)
        $cs=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $physical=@(Get-NetAdapter -Physical -ErrorAction Stop)
        $admin=$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        if ($env:COMPUTERNAME -cne 'DESKTOP-PKUS0NG' -or [Environment]::OSVersion.Version.Build -ne 26300 -or
            $cs.Manufacturer -cne 'Microsoft Corporation' -or $cs.Model -cne 'Virtual Machine' -or
            $physical.Count -ne 0 -or [TimeZoneInfo]::Local.Id -cne 'China Standard Time' -or -not $admin) {
            throw 'A750P0_DIAGNOSTIC_GUEST_PREFLIGHT_IDENTITY'
        }
        [pscustomobject]@{ComputerName=$env:COMPUTERNAME;Build=[Environment]::OSVersion.Version.Build
            PhysicalNICs=$physical.Count;LocalAppData=$env:LOCALAPPDATA;TimeZone=[TimeZoneInfo]::Local.Id
            Administrator=$admin;Manufacturer=$cs.Manufacturer;Model=$cs.Model;Utc=[DateTime]::UtcNow.ToString('o')}
    }
}

function Get-A750DiagnosticGuestStage {
    {
        param([string]$Nonce,[string]$Reference,[string]$PackageHash,[string]$DriverHash)
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        if ($Nonce -cnotmatch '^[0-9a-f]{32}$' -or [string]::IsNullOrWhiteSpace($Reference)) { throw 'A750P0_DIAGNOSTIC_GUEST_STAGE_IDENTITY' }
        $root=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Package-'+$Nonce)
        $driver=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-GuestBuild-'+$Nonce+'.ps1')
        $run=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Preparation-'+$Nonce)
        $marker=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Consumed-'+$Nonce+'.json')
        foreach ($p in @($root,$driver,$run,$marker)) {
            if (Test-Path -LiteralPath $p) { throw 'A750P0_DIAGNOSTIC_GUEST_NONCE_CONSUMED' }
        }
        $parent=Get-Item -LiteralPath $env:LOCALAPPDATA -Force -ErrorAction Stop
        while ($null -ne $parent) {
            if (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A750P0_DIAGNOSTIC_GUEST_STAGE_REPARSE' }
            $parent=$parent.Parent
        }
        $owner=@{RunNonce=$Nonce;ApprovalReference=$Reference;PackageSha256=$PackageHash;GuestDriverSha256=$DriverHash}
        $bytes=[Text.Encoding]::UTF8.GetBytes(($owner|ConvertTo-Json))
        $stream=[IO.File]::Open($marker,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {$stream.Write($bytes,0,$bytes.Length);$stream.Flush($true)} finally {$stream.Dispose()}
        New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
        New-Item -ItemType Directory -Path (Join-Path $root 'wfp_lab') -ErrorAction Stop | Out-Null
    }
}

function Get-A750DiagnosticGuestUpload {
    {
        param([string]$Nonce,[string]$Relative,[string]$ContentBase64,[string]$Sha256,[long]$Bytes,[bool]$Driver)
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        $names=@('a750p0_probe_diagnostics_v2.hpp','a750p0_probe_diagnostics_v2_test.cpp',
            'a750p0_endpoint_snapshot_v1.hpp','a750p0_endpoint_snapshot_v1_test.cpp',
            'a750p0_endpoint_snapshot_v1_windows.hpp','a750p0_endpoint_snapshot_v1_windows_compile.cpp',
            'a750p0_endpoint_snapshot_v1_windows_test.cpp','wfp_lab/CNG-LabProbe-Diagnostic-V2.cpp',
            'wfp_lab/CNG-EndpointSnapshot-Diagnostic-V1.cpp','a750p0_diagnostic_source_review.json','package.json')
        if ($Nonce -cnotmatch '^[0-9a-f]{32}$' -or $Sha256 -cnotmatch '^[A-F0-9]{64}$' -or
            $Bytes -le 0 -or $Bytes -gt 262144 -or $ContentBase64.Length -gt 349528) { throw 'A750P0_DIAGNOSTIC_UPLOAD_IDENTITY' }
        if ($Driver) {
            if ($Relative -cne 'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1') { throw 'A750P0_DIAGNOSTIC_UPLOAD_DRIVER_NAME' }
            $path=Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-GuestBuild-'+$Nonce+'.ps1')
        } else {
            if ($Relative -cnotin $names) { throw 'A750P0_DIAGNOSTIC_UPLOAD_FILE_SET' }
            $path=Join-Path (Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Package-'+$Nonce)) $Relative.Replace('/','\')
        }
        $parent=Get-Item -LiteralPath (Split-Path -Parent $path) -Force -ErrorAction Stop
        while ($null -ne $parent) {
            if (($parent.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A750P0_DIAGNOSTIC_UPLOAD_REPARSE' }
            $parent=$parent.Parent
        }
        $raw=[Convert]::FromBase64String($ContentBase64)
        $sha=[Security.Cryptography.SHA256]::Create()
        try {$hash=[BitConverter]::ToString($sha.ComputeHash($raw)).Replace('-','')} finally {$sha.Dispose()}
        if ($raw.Length -ne $Bytes -or $hash -cne $Sha256 -or [Convert]::ToBase64String($raw) -cne $ContentBase64) {
            throw 'A750P0_DIAGNOSTIC_UPLOAD_BYTES_OR_HASH'
        }
        $stream=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try {$stream.Write($raw,0,$raw.Length);$stream.Flush($true)} finally {$stream.Dispose()}
        if ((Get-Item -LiteralPath $path -Force -ErrorAction Stop).Length -ne $Bytes -or
            (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant() -cne $Sha256) {
            throw 'A750P0_DIAGNOSTIC_UPLOAD_PERSISTED_IDENTITY'
        }
        [pscustomobject]@{Name=$Relative;Bytes=$Bytes;Sha256=$Sha256}
    }
}

function Get-A750DiagnosticGuestInvocation {
    # Return a self-contained remote body, not a HOST function name. Process
    # policy belongs to the existing remote process (and inherited children),
    # not just a runspace. No other operation shares this single-use session.
    {
        param([string]$Driver, [string]$Root, [string]$Nonce,
            [string]$Reference, [string]$IndexHash, [string]$DriverHash)
        Set-StrictMode -Version Latest
        $ErrorActionPreference = 'Stop'
        if ($Nonce -cnotmatch '^[0-9a-f]{32}$' -or $DriverHash -cnotmatch '^[A-F0-9]{64}$') {
            throw 'A750P0_DIAGNOSTIC_GUEST_DRIVER_INVOCATION_IDENTITY'
        }
        # Loading itself must stay on canonical local files; the Guest's
        # full package validator runs only after its script has loaded.
        foreach ($inputPath in @($Root,$Driver)) {
            if ($inputPath -cnotmatch '^[A-Za-z]:\\' -or
                $inputPath.Substring(2).Contains(':') -or $inputPath -match '[%!^&|<>"\r\n]' -or
                $inputPath.EndsWith(' ') -or $inputPath.EndsWith('.')) {
                throw 'A750P0_DIAGNOSTIC_GUEST_DRIVER_INVOCATION_LOCAL_PATH'
            }
            $canonical = [IO.Path]::GetFullPath($inputPath)
            if (-not [string]::Equals($inputPath.TrimEnd('\'),$canonical.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase)) {
                throw 'A750P0_DIAGNOSTIC_GUEST_DRIVER_INVOCATION_CANONICAL_PATH'
            }
            $item = Get-Item -LiteralPath $canonical -Force -ErrorAction Stop
            while ($null -ne $item) {
                if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                    throw 'A750P0_DIAGNOSTIC_GUEST_DRIVER_INVOCATION_REPARSE_PATH'
                }
                if ($item -is [IO.DirectoryInfo]) { $item = $item.Parent } else { $item = $item.Directory }
            }
        }
        $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
        $driverFull = [IO.Path]::GetFullPath($Driver)
        $expectedDriver = [IO.Path]::Combine((Split-Path -Parent $rootFull),('CNG-A750P0-Diagnostic-GuestBuild-' + $Nonce + '.ps1'))
        if (-not [IO.Path]::IsPathRooted($Root) -or
            [IO.Path]::GetFileName($rootFull) -cne ('CNG-A750P0-Diagnostic-Package-' + $Nonce) -or
            -not [string]::Equals($driverFull,$expectedDriver,[StringComparison]::OrdinalIgnoreCase)) {
            throw 'A750P0_DIAGNOSTIC_GUEST_DRIVER_INVOCATION_PATH'
        }
        # A configured managed policy is a stop condition, even if permissive.
        # It is never overridden or silently treated as an execution grant.
        if ([string](Get-ExecutionPolicy -Scope MachinePolicy -ErrorAction Stop) -cne 'Undefined' -or
            [string](Get-ExecutionPolicy -Scope UserPolicy -ErrorAction Stop) -cne 'Undefined') {
            throw 'A750P0_DIAGNOSTIC_MANAGED_EXECUTION_POLICY_REQUIRES_REVIEW'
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
        $returned = New-Object 'System.Collections.Generic.List[object]'
        try {
            # Pin the approved script against writes/deletion before checking its
            # bytes. The Guest's later package validation cannot precede loading.
            $pin = [IO.File]::Open($driverFull,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
            if ((Get-FileHash -LiteralPath $driverFull -Algorithm SHA256 -ErrorAction Stop).Hash.ToUpperInvariant() -cne $DriverHash) {
                throw 'A750P0_DIAGNOSTIC_GUEST_DRIVER_INVOCATION_HASH'
            }
            $restoreRequired = $true
            Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force -ErrorAction Stop
            if ([string](Get-ExecutionPolicy -Scope Process -ErrorAction Stop) -cne 'Bypass' -or
                [string](Get-ExecutionPolicy -ErrorAction Stop) -cne 'Bypass') {
                throw 'A750P0_DIAGNOSTIC_GUEST_PROCESS_POLICY_NOT_EFFECTIVE'
            }
            # Capture each returned object before a later terminating error can
            # abort an array assignment and erase already produced evidence.
            & $Driver -PackageRoot $Root -RunNonce $Nonce -ApprovalReference $Reference -ExpectedPackageSha256 $IndexHash -OperationKind ONE_BUILD_ONLY_NO_TOOL_EXECUTION |
                ForEach-Object { $returned.Add($_) }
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
                        throw 'A750P0_DIAGNOSTIC_GUEST_PROCESS_POLICY_RESTORE_UNVERIFIED'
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
        # Preserve received evidence on the success stream even when cleanup
        # subsequently fails. HOST saves output before checking failed Job state;
        # this output never clears the invocation failure or containment flag.
        foreach ($item in $returned) { Write-Output $item }
        if ($cleanupErrors.Count -ne 0) {
            # Four cleanup fields of at most 240 chars plus the 768-char primary
            # fit inside the HOST's 2048-char Reason limit without hiding cleanup.
            $message = 'A750P0_DIAGNOSTIC_GUEST_INVOCATION_CLEANUP_FAILED: ' + ($cleanupErrors.ToArray() -join '; ')
            if ($null -ne $primary) {
                $message = 'PRIMARY: ' + (Limit-InvocationFailure $primary.Exception.Message 768) + '; ' + $message
            }
            throw $message
        }
        if ($null -ne $primary) { throw $primary }
    }
}

function Get-A750DiagnosticJobDiagnostic {
    param([object]$Job, [string]$Nonce, [string]$Role)
    Assert-A750DiagnosticNonce $Nonce
    if ($Role -cnotin @('guest-build')) {
        throw 'A750P0_DIAGNOSTIC_JOB_DIAGNOSTIC_ROLE'
    }
    if ($null -eq $Job) { throw 'A750P0_DIAGNOSTIC_JOB_DIAGNOSTIC_REQUIRED' }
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
        Schema='CNG_A750P0_DIAGNOSTIC_HOST_JOB_DIAGNOSTIC_V1'
        Utc=[DateTime]::UtcNow.ToString('o'); RunNonce=$Nonce; Role=$Role
        Job=Read-DiagnosticNode $Job; Children=@($children.ToArray()); ChildJobsTruncated=$childrenTruncated
        Limits=[pscustomobject]@{ Children=8; ErrorsPerNode=8; ReasonCharacters=2048; ErrorMessageCharacters=1024 }
    }
}

function Get-A750DiagnosticHostFailure {
    param([Management.Automation.ErrorRecord]$ErrorRecord,[string]$Nonce,[string]$Stage)
    if ($null -eq $ErrorRecord -or $Stage -cnotmatch '^[A-Z0-9_]{1,64}$') {throw 'A750P0_DIAGNOSTIC_FAILURE_STAGE'}
    # Reuse the fixed-field error projection; arbitrary ErrorRecord fields,
    # TargetObject, invocation arguments and credentials never enter the record.
    $node=[pscustomobject]@{Id='host';State='HostFailure';Error=@($ErrorRecord);ChildJobs=@()
        JobStateInfo=[pscustomobject]@{Reason=$ErrorRecord.Exception}}
    $safe=Get-A750DiagnosticJobDiagnostic $node $Nonce 'guest-build'
    $chain=New-Object 'System.Collections.Generic.List[object]'
    $exception=$ErrorRecord.Exception
    for ($i=0;$i -lt 4 -and $null -ne $exception;$i++) {
        $message=[string]$exception.Message
        $chain.Add([pscustomobject]@{Type=$exception.GetType().FullName;HResult=[int]$exception.HResult
            Message=$message.Substring(0,[Math]::Min(1024,$message.Length));MessageTruncated=($message.Length -gt 1024)})
        $exception=$exception.InnerException
    }
    [pscustomobject]@{Schema='CNG_A750P0_DIAGNOSTIC_HOST_FAILURE_V1';RunNonce=$Nonce;Stage=$Stage
        Utc=[DateTime]::UtcNow.ToString('o');Failure=$safe.Job;ExceptionChain=@($chain.ToArray())
        ExceptionChainTruncated=($null -ne $exception)}
}

function Save-A750DiagnosticJobDiagnostic {
    param([object]$Job, [string]$Directory, [string]$Nonce, [string]$Role, [object]$CleanupErrors)
    try {
        $record = Get-A750DiagnosticJobDiagnostic $Job $Nonce $Role
        Write-A750DiagnosticNewJson ([IO.Path]::Combine($Directory,($Role + '-job-diagnostic.json'))) $record
    } catch {
        # Persistence must not replace the primary operation failure or bypass
        # process/VM containment. The caller's independent cleanup list retains it.
        $CleanupErrors.Add('JOB_DIAGNOSTIC_PERSISTENCE_' + $Role + ': ' + $_.Exception.Message)
    }
}

function Export-A750DiagnosticRawText {
    param([object]$Evidence, [string]$Directory, [string]$Nonce, [string]$Reference, [string]$PackageHash)
    Assert-A750DiagnosticNonce $Nonce
    if ($PackageHash -cnotmatch '^[A-F0-9]{64}$') { throw 'A750P0_DIAGNOSTIC_INLINE_SCOPE_INVALID' }
    function Assert-InlineFields {
        param([object]$Value,[string[]]$Expected)
        if ($null -eq $Value -or $Value -is [string] -or $Value -is [array]) { throw 'A750P0_DIAGNOSTIC_INLINE_FIELDS' }
        $names=if ($Value -is [Collections.IDictionary]) {@($Value.Keys)} else {@($Value.PSObject.Properties.Name)}
        if ((@($names | Sort-Object) -join '|') -cne (@($Expected | Sort-Object) -join '|')) { throw 'A750P0_DIAGNOSTIC_INLINE_FIELDS' }
    }
    function Test-InlineInteger {
        param([object]$Value)
        return ($Value -is [int] -or $Value -is [long])
    }
    Assert-InlineFields $Evidence @('Schema','RunNonce','ApprovalReference','PackageSha256','PerFileLimitBytes','TotalLimitBytes','TotalCapturedBytes','Complete','Files')
    if ($Evidence.Schema -isnot [string] -or $Evidence.Schema -cne 'CNG_A750P0_DIAGNOSTIC_INLINE_TEXT_EVIDENCE_V1' -or
        $Evidence.RunNonce -isnot [string] -or $Evidence.RunNonce -cne $Nonce -or
        $Evidence.ApprovalReference -isnot [string] -or $Evidence.ApprovalReference -cne $Reference -or
        $Evidence.PackageSha256 -isnot [string] -or $Evidence.PackageSha256 -cne $PackageHash -or
        -not (Test-InlineInteger $Evidence.PerFileLimitBytes) -or $Evidence.PerFileLimitBytes -ne 262144 -or
        -not (Test-InlineInteger $Evidence.TotalLimitBytes) -or $Evidence.TotalLimitBytes -ne 2621440 -or
        -not (Test-InlineInteger $Evidence.TotalCapturedBytes) -or $Evidence.TotalCapturedBytes -lt 0 -or
        $Evidence.TotalCapturedBytes -gt 2621440 -or $Evidence.Complete -isnot [bool] -or
        ($Evidence.Files -isnot [array] -and $Evidence.Files -isnot [Collections.IList])) {
        throw 'A750P0_DIAGNOSTIC_INLINE_BINDING_OR_LIMITS'
    }
    $names=@('build-target.stdout.txt','build-target.stderr.txt','build-nontarget.stdout.txt','build-nontarget.stderr.txt',
        'build-endpoint.stdout.txt','build-endpoint.stderr.txt','target-imports.txt','nontarget-imports.txt','endpoint-imports.txt','winsock-exports.txt')
    $entries=@($Evidence.Files)
    if ($entries.Count -ne $names.Count) { throw 'A750P0_DIAGNOSTIC_INLINE_FILE_SET' }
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
            throw 'A750P0_DIAGNOSTIC_INLINE_FILE_IDENTITY_OR_SIZE'
        }
        $hasObserved=$null -ne $entry.ObservedBytes
        if ($hasObserved -and (-not (Test-InlineInteger $entry.ObservedBytes) -or $entry.ObservedBytes -lt 0)) {
            throw 'A750P0_DIAGNOSTIC_INLINE_OBSERVED_SIZE'
        }
        $bytes=$null
        if ($entry.State -cin @('Captured','Truncated')) {
            if (-not $hasObserved -or $entry.CapturedSha256 -isnot [string] -or
                $entry.CapturedSha256 -cnotmatch '^[A-F0-9]{64}$' -or $entry.ContentBase64 -isnot [string] -or
                ($null -ne $entry.Error -and ($entry.Error -isnot [string] -or $entry.Error.Length -lt 1 -or $entry.Error.Length -gt 512)) -or
                $entry.ContentBase64.Length -ne (4 * [Math]::Ceiling($entry.CapturedBytes / 3.0))) {
                throw 'A750P0_DIAGNOSTIC_INLINE_CAPTURE_SHAPE'
            }
            if (($entry.State -ceq 'Captured' -and ($entry.Truncated -or $entry.ObservedBytes -ne $entry.CapturedBytes)) -or
                ($entry.State -ceq 'Truncated' -and (-not $entry.Truncated -or $entry.ObservedBytes -le 262144 -or $entry.CapturedBytes -ne 262144))) {
                throw 'A750P0_DIAGNOSTIC_INLINE_CAPTURE_STATE'
            }
            $bytes=[Convert]::FromBase64String($entry.ContentBase64)
            if ($bytes.Length -ne $entry.CapturedBytes -or [Convert]::ToBase64String($bytes) -cne $entry.ContentBase64) {
                throw 'A750P0_DIAGNOSTIC_INLINE_BASE64_LENGTH_OR_CANONICAL'
            }
            $sha=[Security.Cryptography.SHA256]::Create()
            try { $hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','') }
            finally { $sha.Dispose() }
            if ($hash -cne $entry.CapturedSha256) { throw 'A750P0_DIAGNOSTIC_INLINE_CAPTURE_HASH' }
            $decoded.Add([pscustomobject]@{Name=$entry.Name;Bytes=$bytes})
        } else {
            if ($entry.CapturedBytes -ne 0 -or $null -ne $entry.CapturedSha256 -or
                $null -ne $entry.ContentBase64 -or $entry.Truncated) { throw 'A750P0_DIAGNOSTIC_INLINE_ABSENCE_DATA' }
            if ($entry.State -ceq 'Error') {
                if ($entry.Error -isnot [string] -or $entry.Error.Length -lt 1 -or $entry.Error.Length -gt 512) {
                    throw 'A750P0_DIAGNOSTIC_INLINE_ERROR_SHAPE'
                }
            } elseif ($hasObserved -or $null -ne $entry.Error) { throw 'A750P0_DIAGNOSTIC_INLINE_ABSENCE_STATE' }
            if ($entry.State -ceq 'NotObserved') { $notObserved++ }
        }
        if ($entry.State -cne 'Captured' -or $null -ne $entry.Error) {
            $allCaptured=$false
            $incomplete.Add($entry.Name + '=' + $entry.State + $(if ($null -ne $entry.Error) {'/Error'} else {''}))
        }
        $total += $entry.CapturedBytes
        $metadata.Add([pscustomobject]@{Name=$entry.Name;State=$entry.State;ObservedBytes=$entry.ObservedBytes
            CapturedBytes=$entry.CapturedBytes;CapturedSha256=$entry.CapturedSha256;Truncated=$entry.Truncated;Error=$entry.Error})
    }
    if ($total -gt 2621440 -or $total -ne $Evidence.TotalCapturedBytes -or
        $Evidence.Complete -ne $allCaptured -or ($notObserved -ne 0 -and $notObserved -ne 10)) {
        throw 'A750P0_DIAGNOSTIC_INLINE_TOTAL_OR_COMPLETENESS'
    }
    # Only this run's pre-existing HOST directory may receive a new fixed child.
    # Validate the entire envelope before creating files; never contact Guest here.
    if ($Directory -cnotmatch '^[A-Za-z]:\\' -or $Directory.Substring(2).Contains(':')) {
        throw 'A750P0_DIAGNOSTIC_INLINE_HOST_DIRECTORY'
    }
    $full=[IO.Path]::GetFullPath($Directory).TrimEnd('\')
    if (-not [string]::Equals($Directory.TrimEnd('\'),$full,[StringComparison]::OrdinalIgnoreCase) -or
        [IO.Path]::GetFileName($full) -cne 'host-evidence' -or
        [IO.Path]::GetFileName((Split-Path -Parent $full)) -cne ('CNG-Diagnostic-Operation-' + $Nonce)) {
        throw 'A750P0_DIAGNOSTIC_INLINE_HOST_DIRECTORY'
    }
    Assert-A750DiagnosticNoReparse $full
    $receiptPath=Join-Path $full 'approval-receipt.json'
    Assert-A750DiagnosticNoReparse $receiptPath
    $owner=Get-Content -LiteralPath $receiptPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    if ($owner.RunNonce -cne $Nonce -or $owner.ApprovalReference -cne $Reference -or $owner.PackageSha256 -cne $PackageHash) { throw 'A750P0_DIAGNOSTIC_INLINE_HOST_OWNER' }
    $destination=Join-Path $full 'guest-raw-text'
    if (Test-Path -LiteralPath $destination) { throw 'A750P0_DIAGNOSTIC_INLINE_DESTINATION_ALREADY_EXISTS' }
    New-Item -ItemType Directory -Path $destination -ErrorAction Stop | Out-Null
    Assert-A750DiagnosticNoReparse $destination
    foreach ($entry in $decoded) {
        $outputPath=Join-Path $destination $entry.Name
        $stream=[IO.File]::Open($outputPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
        try { $stream.Write($entry.Bytes,0,$entry.Bytes.Length); $stream.Flush($true) }
        finally { $stream.Dispose() }
        $written=Get-Item -LiteralPath $outputPath -ErrorAction Stop
        $expected=$metadata | Where-Object { $_.Name -ceq $entry.Name }
        if ($written.Length -ne $expected.CapturedBytes -or
            (Get-A750DiagnosticHash $outputPath) -cne $expected.CapturedSha256) { throw 'A750P0_DIAGNOSTIC_INLINE_PERSISTED_BYTES' }
    }
    Write-A750DiagnosticNewJson (Join-Path $destination 'manifest.json') ([pscustomobject]@{
        Schema='CNG_A750P0_DIAGNOSTIC_HOST_INLINE_TEXT_MANIFEST_V1';RunNonce=$Nonce;ApprovalReference=$Reference;PackageSha256=$PackageHash
        PerFileLimitBytes=262144;TotalLimitBytes=2621440;TotalCapturedBytes=$total
        Complete=$allCaptured;Files=@($metadata.ToArray());ManualRedactionReviewRequired=$true
        WriterBinariesExported=$false;GuestRecontacted=$false
    })
    [pscustomobject]@{Exported=$true;Complete=$allCaptured;Directory=$destination;Incomplete=@($incomplete.ToArray())}
}


function Get-A750DiagnosticGuestArtifactReader {
    {
        param([string]$Nonce,[string]$Name,[long]$RemainingBytes)
        Set-StrictMode -Version Latest
        $ErrorActionPreference='Stop'
        $names=@('CNG-LabProbe-Diagnostic-V2-Target.exe','CNG-LabProbe-Diagnostic-V2-Target.obj',
            'CNG-LabProbe-Diagnostic-V2-NonTarget.exe','CNG-LabProbe-Diagnostic-V2-NonTarget.obj',
            'CNG-EndpointSnapshot-Diagnostic-V1.exe','CNG-EndpointSnapshot-Diagnostic-V1.obj',
            'target-imports.txt','nontarget-imports.txt','endpoint-imports.txt','winsock-exports.txt')
        if ($Nonce -cnotmatch '^[0-9a-f]{32}$' -or $Name -cnotin $names -or $RemainingBytes -le 0 -or $RemainingBytes -gt 8388608) { throw 'A750P0_DIAGNOSTIC_EXPORT_ALLOWLIST' }
        # Derive the path afresh; no path supplied in Guest results is used.
        $root=Join-Path (Join-Path $env:LOCALAPPDATA ('CNG-A750P0-Diagnostic-Preparation-'+$Nonce)) 'build'
        $path=Join-Path $root $Name
        $item=Get-Item -LiteralPath $path -Force -ErrorAction Stop
        if ($item.PSIsContainer -or $item.Length -le 0 -or $item.Length -gt 2097152 -or $item.Length -ge $RemainingBytes) { throw 'A750P0_DIAGNOSTIC_EXPORT_FILE_SIZE' }
        $ancestor=$item
        while ($null -ne $ancestor) {
            if (($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'A750P0_DIAGNOSTIC_EXPORT_REPARSE' }
            if ($ancestor -is [IO.DirectoryInfo]) {$ancestor=$ancestor.Parent} else {$ancestor=$ancestor.Directory}
        }
        $pin=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
        try {
            if ($pin.Length -ne $item.Length) { throw 'A750P0_DIAGNOSTIC_EXPORT_CHANGED' }
            $bytes=New-Object byte[] ([int]$pin.Length)
            $offset=0
            while ($offset -lt $bytes.Length) {
                $read=$pin.Read($bytes,$offset,$bytes.Length-$offset)
                if ($read -le 0) { throw 'A750P0_DIAGNOSTIC_EXPORT_SHORT_READ' }
                $offset+=$read
            }
            $sha=[Security.Cryptography.SHA256]::Create()
            try {$hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')} finally {$sha.Dispose()}
            [pscustomobject]@{Name=$Name;Bytes=[long]$bytes.Length;Sha256=$hash;ContentBase64=[Convert]::ToBase64String($bytes)}
        } finally {$pin.Dispose()}
    }
}

function ConvertFrom-A750DiagnosticArtifact {
    param([object]$Record,[string]$ExpectedName)
    if ($ExpectedName -cnotin @(Get-A750DiagnosticArtifactNames) -or $null -eq $Record -or
        $Record.Name -isnot [string] -or $Record.Name -cne $ExpectedName -or
        ($Record.Bytes -isnot [int] -and $Record.Bytes -isnot [long]) -or
        $Record.Bytes -le 0 -or $Record.Bytes -gt 2097152 -or
        $Record.Sha256 -isnot [string] -or $Record.Sha256 -cnotmatch '^[A-F0-9]{64}$' -or
        $Record.ContentBase64 -isnot [string] -or
        $Record.ContentBase64.Length -ne (4*[Math]::Ceiling($Record.Bytes/3.0))) { throw 'A750P0_DIAGNOSTIC_ARTIFACT_ENVELOPE' }
    $bytes=[Convert]::FromBase64String($Record.ContentBase64)
    $sha=[Security.Cryptography.SHA256]::Create()
    try {$hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','')} finally {$sha.Dispose()}
    if ($bytes.Length -ne $Record.Bytes -or $hash -cne $Record.Sha256 -or
        [Convert]::ToBase64String($bytes) -cne $Record.ContentBase64) { throw 'A750P0_DIAGNOSTIC_ARTIFACT_BYTES_OR_HASH' }
    return ,$bytes
}

function Export-A750DiagnosticArtifacts {
    param([object]$Session,[string]$Directory,[string]$Nonce,[object]$Paths,[object[]]$ReportedArtifacts)
    Assert-A750DiagnosticNonce $Nonce
    $destination=Join-Path $Directory 'static-review'
    if (Test-Path -LiteralPath $destination) { throw 'A750P0_DIAGNOSTIC_STATIC_DESTINATION_EXISTS' }
    New-Item -ItemType Directory -Path $destination -ErrorAction Stop | Out-Null
    Assert-A750DiagnosticNoReparse $destination
    $manifest=New-Object 'System.Collections.Generic.List[object]'
    [long]$total=0
    foreach ($name in @(Get-A750DiagnosticArtifactNames)) {
        $records=@(Invoke-Command -Session $Session -ArgumentList $Nonce,$name,([long](8388608-$total)) -ScriptBlock (Get-A750DiagnosticGuestArtifactReader) -ErrorAction Stop)
        if ($records.Count -ne 1) { throw 'A750P0_DIAGNOSTIC_ARTIFACT_RETURN_COUNT' }
        $record=$records[0]
        $bytes=ConvertFrom-A750DiagnosticArtifact $record $name
        $total+=$bytes.Length
        if ($total -ge 8388608) { throw 'A750P0_DIAGNOSTIC_EXPORT_TOTAL_SIZE' }
        $expectedGuestPath=Join-Path $Paths.Build $name
        $reported=@($ReportedArtifacts | Where-Object {
            [string]::Equals([string]$_.Path,$expectedGuestPath,[StringComparison]::OrdinalIgnoreCase)
        })
        if ($reported.Count -ne 1 -or $reported[0].Bytes -ne $bytes.Length -or
            $reported[0].Sha256 -cne $record.Sha256) { throw 'A750P0_DIAGNOSTIC_EXPORT_RESULT_IDENTITY' }
        $outputPath=Join-Path $destination $name
        Write-A750DiagnosticNewBytes $outputPath $bytes
        if ((Get-Item -LiteralPath $outputPath -ErrorAction Stop).Length -ne $bytes.Length -or
            (Get-A750DiagnosticHash $outputPath) -cne $record.Sha256) { throw 'A750P0_DIAGNOSTIC_EXPORT_PERSISTED_IDENTITY' }
        $manifest.Add([pscustomobject]@{Name=$name;GuestPath=$expectedGuestPath;Bytes=[long]$bytes.Length;Sha256=$record.Sha256})
    }
    Write-A750DiagnosticNewJson (Join-Path $destination 'export-manifest.json') ([ordered]@{
        Schema='CNG_A750P0_DIAGNOSTIC_HOST_STATIC_EXPORT_V1';RunNonce=$Nonce;TotalBytes=$total
        Files=@($manifest.ToArray());StaticReviewRequired=$true;ToolsExecuted=$false;WriterBinariesExported=$false})
    [pscustomobject]@{Directory=$destination;TotalBytes=$total;Files=@($manifest.ToArray())}
}

function Assert-A750DiagnosticGuestResultBinding {
    param([object]$Result,[string]$Nonce,[string]$Reference,[string]$PackageHash,[object]$Paths)
    if ($null -eq $Result -or $Result.Schema -cne 'CNG_A750P0_DIAGNOSTIC_GUEST_BUILD_RESULT_V1' -or
        $Result.RunNonce -cne $Nonce -or $Result.ApprovalReference -cne $Reference -or
        $Result.PackageSha256 -cne $PackageHash -or
        $Result.SourceReviewSha256 -cne '94DA71597ADF42756965D600EE9CDB6CF092C3E92395FDF85037EA1E43C8423A' -or
        -not [string]::Equals([string]$Result.PackageRoot,$Paths.Package,[StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals([string]$Result.EvidenceDirectory,$Paths.Evidence,[StringComparison]::OrdinalIgnoreCase)) {
        throw 'A750P0_DIAGNOSTIC_GUEST_RESULT_BINDING'
    }
    foreach ($field in @('Success','BuildStarted','BuildTimedOut','ContainmentUnverified')) {
        if ($Result.$field -isnot [bool]) { throw 'A750P0_DIAGNOSTIC_GUEST_RESULT_BOOLEAN' }
    }
    foreach ($field in @('ToolExecutionCount','EndpointQueryCount','WfpChangeCount')) {
        if (($Result.$field -isnot [int] -and $Result.$field -isnot [long]) -or $Result.$field -ne 0) {
            throw 'A750P0_DIAGNOSTIC_GUEST_FORBIDDEN_OPERATION_REPORTED'
        }
    }
    if ($null -ne $Result.PrimaryError -and ($Result.PrimaryError -isnot [string] -or $Result.PrimaryError.Length -gt 4096)) {
        throw 'A750P0_DIAGNOSTIC_GUEST_ERROR_BOUND'
    }
}

function Assert-A750DiagnosticGuestResult {
    param([object]$Result,[string]$Nonce,[string]$Reference,[string]$PackageHash,[object]$Paths)
    Assert-A750DiagnosticGuestResultBinding $Result $Nonce $Reference $PackageHash $Paths
    if (-not $Result.Success -or -not $Result.BuildStarted -or $Result.BuildTimedOut -or
        $Result.ContainmentUnverified -or $null -ne $Result.PrimaryError -or @($Result.CleanupErrors).Count -ne 0) {
        throw 'A750P0_DIAGNOSTIC_GUEST_REPORTED_FAILURE'
    }
    $expected=@(Get-A750DiagnosticArtifactNames | ForEach-Object {Join-Path $Paths.Build $_} | Sort-Object)
    $actual=@($Result.Artifacts | ForEach-Object {[string]$_.Path} | Sort-Object)
    if (($actual -join '|') -cne ($expected -join '|')) { throw 'A750P0_DIAGNOSTIC_GUEST_ARTIFACT_SET' }
    [long]$totalBytes=0
    foreach ($artifact in $Result.Artifacts) {
        if (($artifact.Bytes -isnot [int] -and $artifact.Bytes -isnot [long]) -or
            $artifact.Bytes -le 0 -or $artifact.Bytes -gt 2097152 -or $artifact.Sha256 -cnotmatch '^[A-F0-9]{64}$') {
            throw 'A750P0_DIAGNOSTIC_GUEST_ARTIFACT_IDENTITY'
        }
        $totalBytes+=$artifact.Bytes
    }
    if ($totalBytes -ge 8388608) {throw 'A750P0_DIAGNOSTIC_GUEST_ARTIFACT_TOTAL_SIZE'}
}

# ApprovalReference records the user's existing authorization; source proposal
# flags remain unchanged and are never repurposed into another confirmation gate.
Assert-A750DiagnosticNonce $RunNonce
if ([string]::IsNullOrWhiteSpace($ApprovalReference) -or $ApprovalReference.Length -gt 2048 -or
    $ApprovalReference -match '[\r\n]') { throw 'A750P0_DIAGNOSTIC_APPROVAL_RECEIPT_REFERENCE_REQUIRED' }
$package=Assert-A750DiagnosticInputPackage $PackageRoot $ExpectedPackageSha256
Assert-A750DiagnosticGuestDriver $GuestDriverPath $ExpectedGuestDriverSha256
if ([string]::IsNullOrWhiteSpace($OutputRoot)) {$OutputRoot='C:\CDKTemp\CNG-Diagnostic-Operation-'+$RunNonce}
Import-Module Hyper-V -ErrorAction Stop
$hostBefore=Assert-A750DiagnosticHostGuard
$hostStage=New-A750DiagnosticHostStage $OutputRoot $RunNonce $ApprovalReference $ExpectedPackageSha256 $ExpectedGuestDriverSha256 $hostBefore
$vmId=[guid]'4fd64c9b-5e10-401a-a834-d3996200e315'
$session=$null;$job=$null;$result=$null;$guestBefore=$null;$guestAfter=$null;$hostAfter=$null;$paths=$null
$primaryError=$null;$timedOut=$false;$treeUnverified=$false;$returned=@();$staticExport=$null
$guestResultSaved=$false;$rawEnvelopeSaved=$false;$rawTextExport=$null;$jobDiagnosticSaved=$false
$cleanupErrors=New-Object 'System.Collections.Generic.List[string]'
$operationStage='HOST_STAGE_READY'
try {
    if ($null -eq $Credential) {
        $Credential=Get-Credential -Message 'Authorized offline disposable Guest administrator: one diagnostic build'
    }
    if ($null -eq $Credential) {throw 'A750P0_DIAGNOSTIC_CREDENTIAL_CANCELLED'}
    $operationStage='SESSION_OPEN'
    $session=New-PSSession -VMId $vmId -Credential $Credential -ErrorAction Stop
    $operationStage='GUEST_PREFLIGHT'
    $facts=@(Invoke-Command -Session $session -ScriptBlock (Get-A750DiagnosticGuestPreflight) -ErrorAction Stop)
    if ($facts.Count -ne 1) {throw 'A750P0_DIAGNOSTIC_GUEST_PREFLIGHT_COUNT'}
    $guestBefore=$facts[0]
    $paths=Get-A750DiagnosticGuestPaths ([string]$guestBefore.LocalAppData) $RunNonce
    Write-A750DiagnosticNewJson (Join-Path $hostStage 'guest-preflight.json') $guestBefore
    $operationStage='GUEST_UPLOAD'
    Invoke-Command -Session $session -ArgumentList $RunNonce,$ApprovalReference,$ExpectedPackageSha256,$ExpectedGuestDriverSha256 -ScriptBlock (Get-A750DiagnosticGuestStage) -ErrorAction Stop | Out-Null
    foreach ($name in $package.Files) {
        $source=Join-Path $package.Root $name.Replace('/','\')
        Assert-A750DiagnosticNoReparse $source
        $bytes=[IO.File]::ReadAllBytes($source)
        $sourceHash=Get-A750DiagnosticHash $source
        $copied=@(Invoke-Command -Session $session -ArgumentList $RunNonce,$name,([Convert]::ToBase64String($bytes)),$sourceHash,([long]$bytes.Length),$false -ScriptBlock (Get-A750DiagnosticGuestUpload) -ErrorAction Stop)
        if ($copied.Count -ne 1 -or $copied[0].Name -cne $name -or $copied[0].Sha256 -cne $sourceHash -or
            $copied[0].Bytes -ne $bytes.Length) {throw 'A750P0_DIAGNOSTIC_PAYLOAD_TRANSFER_IDENTITY'}
    }
    Assert-A750DiagnosticGuestDriver $GuestDriverPath $ExpectedGuestDriverSha256
    $driverBytes=[IO.File]::ReadAllBytes($GuestDriverPath)
    $copied=@(Invoke-Command -Session $session -ArgumentList $RunNonce,'A750P0-DIAGNOSTIC-GUEST-BUILD.ps1',([Convert]::ToBase64String($driverBytes)),$ExpectedGuestDriverSha256,([long]$driverBytes.Length),$true -ScriptBlock (Get-A750DiagnosticGuestUpload) -ErrorAction Stop)
    if ($copied.Count -ne 1 -or $copied[0].Sha256 -cne $ExpectedGuestDriverSha256 -or $copied[0].Bytes -ne $driverBytes.Length) {
        throw 'A750P0_DIAGNOSTIC_DRIVER_TRANSFER_IDENTITY'
    }
    $null=Assert-A750DiagnosticInputPackage $PackageRoot $ExpectedPackageSha256
    $null=Assert-A750DiagnosticHostGuard
    # Exactly one call. A missing/malformed result never proves the build tree empty.
    $treeUnverified=$true
    $operationStage='GUEST_BUILD_JOB'
    $job=Invoke-Command -Session $session -AsJob -ArgumentList $paths.Driver,$paths.Package,$RunNonce,$ApprovalReference,$ExpectedPackageSha256,$ExpectedGuestDriverSha256 -ScriptBlock (Get-A750DiagnosticGuestInvocation) -ErrorAction Stop
    $done=Wait-Job -Job $job -Timeout 300 -ErrorAction Stop
    if ($null -eq $done) {$timedOut=$true}
    Save-A750DiagnosticJobDiagnostic $job $hostStage $RunNonce 'guest-build' $cleanupErrors
    $jobDiagnosticSaved=$true
    $operationStage='BUILD_RETURN'
    $receiveErrors=@()
    $returned=@(Receive-Job -Job $job -Keep -ErrorAction SilentlyContinue -ErrorVariable receiveErrors)
    # Persist the entire bounded return before validation and before any cleanup.
    Write-A750DiagnosticNewJson (Join-Path $hostStage 'guest-returned-output.json') ([ordered]@{RunNonce=$RunNonce;Items=$returned})
    if ($returned.Count -eq 1) {
        $result=$returned[0]
        Write-A750DiagnosticNewJson (Join-Path $hostStage 'guest-result.json') $result
        $guestResultSaved=$true
        $rawProperty=$result.PSObject.Properties['RawTextEvidence']
        if ($result -is [Collections.IDictionary]) {$raw=$result['RawTextEvidence']} elseif ($null -ne $rawProperty) {$raw=$rawProperty.Value} else {$raw=$null}
        Write-A750DiagnosticNewJson (Join-Path $hostStage 'returned-raw-text-evidence.json') ([ordered]@{RunNonce=$RunNonce;RawTextEvidence=$raw})
        $rawEnvelopeSaved=$true
        if ($null -ne $raw) {
            try {
                $rawTextExport=Export-A750DiagnosticRawText $raw $hostStage $RunNonce $ApprovalReference $ExpectedPackageSha256
                if (-not $rawTextExport.Complete) {$cleanupErrors.Add('RAW_TEXT_EVIDENCE_INCOMPLETE: '+($rawTextExport.Incomplete -join ','))}
            }
            catch {$cleanupErrors.Add('RAW_TEXT_EVIDENCE: '+$_.Exception.Message)}
        } else {$cleanupErrors.Add('RAW_TEXT_EVIDENCE_MISSING')}
    }
    if ($timedOut) {throw 'A750P0_DIAGNOSTIC_HOST_BUILD_TIMEOUT_300S_NO_RETRY'}
    if ([string]$job.State -cne 'Completed' -or $receiveErrors.Count -ne 0) {throw 'A750P0_DIAGNOSTIC_GUEST_BUILD_JOB_FAILED'}
    if ($returned.Count -ne 1) {throw 'A750P0_DIAGNOSTIC_GUEST_RETURN_COUNT'}
    # Only this bound result may clear the conservative containment requirement.
    Assert-A750DiagnosticGuestResultBinding $result $RunNonce $ApprovalReference $ExpectedPackageSha256 $paths
    $treeUnverified=$result.ContainmentUnverified
    if ($null -ne $result.PrimaryError) {$primaryError=$result.PrimaryError}
    foreach ($guestCleanup in @($result.CleanupErrors)) {
        if ($null -ne $guestCleanup) {$cleanupErrors.Add('GUEST_CLEANUP: '+[string]$guestCleanup)}
    }
    Assert-A750DiagnosticGuestResult $result $RunNonce $ApprovalReference $ExpectedPackageSha256 $paths
    if ($null -eq $rawTextExport -or -not $rawTextExport.Complete) {throw 'A750P0_DIAGNOSTIC_COMPLETE_RAW_TEXT_REQUIRED'}
    $operationStage='STATIC_EXPORT'
    $staticExport=Export-A750DiagnosticArtifacts $session $hostStage $RunNonce $paths @($result.Artifacts)
    $operationStage='GUEST_POSTCHECK'
    $after=@(Invoke-Command -Session $session -ScriptBlock (Get-A750DiagnosticGuestPreflight) -ErrorAction Stop)
    if ($after.Count -ne 1 -or $after[0].LocalAppData -cne $guestBefore.LocalAppData) {throw 'A750P0_DIAGNOSTIC_FINAL_GUEST_IDENTITY'}
    $guestAfter=$after[0]
} catch {
    if ($null -eq $primaryError) {$primaryError=$_.Exception.Message}
    $failureRecord=$_
    try {Write-A750DiagnosticNewJson (Join-Path $hostStage 'host-failure-diagnostic.json') (Get-A750DiagnosticHostFailure $failureRecord $RunNonce $operationStage)}
    catch {$cleanupErrors.Add('HOST_FAILURE_DIAGNOSTIC: '+$_.Exception.Message)}
} finally {
    if ($null -ne $job -and -not $jobDiagnosticSaved) {
        Save-A750DiagnosticJobDiagnostic $job $hostStage $RunNonce 'guest-build' $cleanupErrors
    }
    if ($treeUnverified) {$cleanupErrors.Add('BUILD_TREE_UNVERIFIED_OUTER_OPERATOR_MUST_CONTAIN_EXACT_VM')}
    # An unverified tree must reach the outer operator promptly. Remote stop
    # and session disposal can block on an unresponsive Guest, so defer both
    # until that operator has contained the exact VM. Never call it recovery.
    if ($null -ne $job -and -not $treeUnverified) {
        try {
            if ([string]$job.State -in @('Running','NotStarted')) {Stop-Job -Job $job -ErrorAction Stop}
            Remove-Job -Job $job -Force -ErrorAction Stop
        } catch {$cleanupErrors.Add('HOST_JOB_CLEANUP: '+$_.Exception.Message)}
    }
    if ($null -ne $session -and -not $treeUnverified) {
        try {Remove-PSSession -Session $session -ErrorAction Stop} catch {$cleanupErrors.Add('SESSION_CLEANUP: '+$_.Exception.Message)}
    }
    $Credential=$null
    try {$hostAfter=Assert-A750DiagnosticHostGuard} catch {$cleanupErrors.Add('FINAL_HOST_GUARD: '+$_.Exception.Message)}
    $record=[ordered]@{Schema='CNG_A750P0_DIAGNOSTIC_HOST_BUILD_RESULT_V1';RunNonce=$RunNonce;ApprovalReference=$ApprovalReference
        PackageSha256=$ExpectedPackageSha256;GuestDriverSha256=$ExpectedGuestDriverSha256;PrimaryError=$primaryError;OperationStage=$operationStage
        CleanupErrors=@($cleanupErrors.ToArray());TimedOut=$timedOut;BuildTreeContainmentUnverified=$treeUnverified
        RequiresExactVmEmergencyOff=$treeUnverified;DeferredRemotingCleanup=$treeUnverified;GuestBefore=$guestBefore;GuestAfter=$guestAfter;HostAfter=$hostAfter
        GuestResultSaved=$guestResultSaved;ReturnedRawTextEnvelopeSaved=$rawEnvelopeSaved;RawTextExport=$rawTextExport;StaticExport=$staticExport
        VmLeftRunning=$true;VmShutdownOwnedByOuterOperator=$true;AutomaticRetry=$false
        OperationCompleted=($null -eq $primaryError -and $cleanupErrors.Count -eq 0)
        Classification='BUILD_ONLY_REQUIRES_HOST_STATIC_REVIEW';ProductionAuthorized=$false;Utc=[DateTime]::UtcNow.ToString('o')}
    try {Write-A750DiagnosticNewJson (Join-Path $hostStage 'host-result.json') $record}
    catch {$cleanupErrors.Add('HOST_RESULT_PERSISTENCE: '+$_.Exception.Message)}
}
Write-Output ([pscustomobject]@{RunNonce=$RunNonce;EvidenceDirectory=$hostStage;PrimaryError=$primaryError
    CleanupErrors=@($cleanupErrors.ToArray());OperationCompleted=($null -eq $primaryError -and $cleanupErrors.Count -eq 0)
    RequiresExactVmEmergencyOff=$treeUnverified;DeferredRemotingCleanup=$treeUnverified;VmShutdownOwnedByOuterOperator=$true;VmLeftRunning=$true
    Classification='BUILD_ONLY_REQUIRES_HOST_STATIC_REVIEW';ProductionAuthorized=$false})
if ($null -ne $primaryError -or $cleanupErrors.Count -ne 0) {throw 'A750P0_DIAGNOSTIC_HOST_BUILD_REQUIRES_REVIEW_NO_RETRY'}
