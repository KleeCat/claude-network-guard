# P0G1 pure in-memory regression tests. Never invoke or dot-source the HOST script.
# Only allowlisted pure function definitions are extracted from its parsed AST.
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$script:checks=0

function Assert-Test([bool]$Condition,[string]$Name){
    if(-not $Condition){throw ('A750P0G1_TEST_FAILED_'+$Name)}
    $script:checks++
}
function Assert-Throws([scriptblock]$Action,[string]$Name){
    $threw=$false
    try{& $Action | Out-Null}catch{$threw=$true}
    Assert-Test $threw $Name
}
function Get-TestHash([byte[]]$Bytes){
    $h=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','')}
    finally{$h.Dispose()}
}

$sourcePath=Join-Path $PSScriptRoot 'wfp_lab/A750P0G1-HOST-READONLY-GUID-COLLISION-PREFLIGHT.ps1'
$tokens=$null
$parseErrors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($sourcePath,[ref]$tokens,[ref]$parseErrors)
Assert-Test (@($parseErrors).Count -eq 0) 'HOST_SOURCE_SYNTAX'
$pureNames=@(
    'Get-A750P0G1ExpectedGuidEntries',
    'Assert-A750P0G1GuidEntries',
    'ConvertFrom-A750P0G1GuidJson',
    'ConvertFrom-A750P0G1SnapshotBytes',
    'Assert-A750P0G1ResultRows',
    'Get-A750P0G1GuidCollisionRows'
)
$allowedCommands=@('Get-A750P0G1ExpectedGuidEntries','Assert-A750P0G1GuidEntries',
    'Assert-A750P0G1ResultRows','ConvertFrom-Json','Where-Object')
$allowedStaticTypes=@('string','int','long','bool','object','object[]','byte[]','array','pscustomobject','guid','Security.Cryptography.SHA256','BitConverter','IO.MemoryStream',
    'IO.StreamReader','Text.Encoding','regex','Text.RegularExpressions.RegexOptions')
$allowedMethods=@('ContainsKey','TryParseExact','Create','ComputeHash','ToString','Replace',
    'Dispose','new','ReadToEnd','Matches','Escape')
$functions=@($ast.FindAll({param($node)
    $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $pureNames -contains $node.Name
},$true))
foreach($name in $pureNames){
    $definitions=@($functions | Where-Object {$_.Name -ceq $name})
    $expectedDefinitions=if($name -ceq 'Assert-A750P0G1ResultRows'){2}else{1}
    Assert-Test ($definitions.Count -eq $expectedDefinitions) ('EXTRACT_COUNT_'+$name)
    if($definitions.Count -eq 2){
        $first=($definitions[0].Extent.Text -split '\r?\n' | ForEach-Object {$_.Trim()}) -join "`n"
        $second=($definitions[1].Extent.Text -split '\r?\n' | ForEach-Object {$_.Trim()}) -join "`n"
        Assert-Test ($first -ceq $second) 'HOST_GUEST_ROW_GUARDS_IDENTICAL'
    }
    foreach($definition in $definitions){
        foreach($command in @($definition.Body.FindAll({param($n)
            $n -is [Management.Automation.Language.CommandAst]
        },$true))){
            $commandName=$command.GetCommandName()
            if([string]::IsNullOrWhiteSpace($commandName) -or $allowedCommands -notcontains $commandName){
                throw ('A750P0G1_UNSAFE_EXTRACTED_COMMAND_'+$commandName)
            }
        }
        foreach($type in @($definition.Body.FindAll({param($n)
            $n -is [Management.Automation.Language.TypeExpressionAst]
        },$true))){
            if($allowedStaticTypes -notcontains $type.TypeName.FullName){
                throw ('A750P0G1_UNSAFE_EXTRACTED_TYPE_'+$type.TypeName.FullName)
            }
        }
        foreach($call in @($definition.Body.FindAll({param($n)
            $n -is [Management.Automation.Language.InvokeMemberExpressionAst]
        },$true))){
            if($call.Member -isnot [Management.Automation.Language.StringConstantExpressionAst] -or
               $allowedMethods -notcontains $call.Member.Value){
                throw 'A750P0G1_UNSAFE_EXTRACTED_METHOD'
            }
        }
    }
    # This scriptblock contains only one inspected pure function definition.
    . ([scriptblock]::Create($definitions[0].Extent.Text))
}
Assert-Test ($functions.Count -eq 7) 'ONLY_SIX_PURE_HELPERS_WITH_DUPLICATE_ROW_GUARD'

$expected=@(Get-A750P0G1ExpectedGuidEntries)
$json=ConvertTo-Json -InputObject $expected -Depth 4 -Compress
$entries=@(ConvertFrom-A750P0G1GuidJson -Json $json)
Assert-Test ($entries.Count -eq 6) 'SIX_JSON_ENTRIES'
for($i=0;$i -lt 6;$i++){
    Assert-Test ($entries[$i].Name -is [string] -and $entries[$i].Guid -is [string] -and
        $entries[$i].Name -ceq $expected[$i].Name -and $entries[$i].Guid -ceq $expected[$i].Guid) ('SCALAR_ENTRY_'+$i)
}

# Reproduce the old false-negative on actual Windows PowerShell 5.1.
# PowerShell 7 changed ConvertFrom-Json enumeration, so this counterexample is edition-scoped.
if($PSVersionTable.PSVersion.Major -eq 5 -and $PSVersionTable.PSVersion.Minor -eq 1){
    $oldEntries=@($json | ConvertFrom-Json -ErrorAction Stop)
    Assert-Test ($oldEntries.Count -eq 1 -and $oldEntries[0] -is [array]) 'LEGACY_NESTED_JSON_ARRAY_REPRODUCED'
    $fixture='<providerKey>{'+$expected[0].Guid+'}</providerKey>'
    $oldRows=@()
    foreach($oldItem in $oldEntries){
        $oldRows+=[regex]::Matches($fixture,[regex]::Escape([string]$oldItem.Guid),
            [Text.RegularExpressions.RegexOptions]::IgnoreCase).Count
    }
    Assert-Test ($oldRows.Count -eq 1 -and $oldRows[0] -eq 0) 'LEGACY_SINGLE_GUID_COLLISION_MISSED'
    Write-Host 'A750P0G1_LEGACY_JSON_WRAPPING_REPRODUCED=True'
}

$cleanRows=@(Get-A750P0G1GuidCollisionRows -Entries $entries -XmlOne '<wfpstate />' -XmlTwo '<wfpstate />')
Assert-Test ($cleanRows.Count -eq 6) 'CLEAN_SIX_ROWS'
Assert-A750P0G1ResultRows -Rows $cleanRows -Expected $expected -RequireAbsent
Assert-Test (@($cleanRows | Where-Object {-not $_.AbsentFromBothSnapshots}).Count -eq 0) 'CLEAN_ABSENCE_FLAGS'
for($i=0;$i -lt 6;$i++){
    # Only the chosen GUID appears; the other five must remain clean.
    $one='<key>{'+$entries[$i].Guid.ToLowerInvariant()+'}</key><key>'+ $entries[$i].Guid+'</key>'
    $rowsOne=@(Get-A750P0G1GuidCollisionRows -Entries $entries -XmlOne $one -XmlTwo '<empty />')
    Assert-Test ($rowsOne.Count -eq 6 -and $rowsOne[$i].SnapshotOneOccurrences -eq 2 -and
        $rowsOne[$i].SnapshotTwoOccurrences -eq 0 -and -not $rowsOne[$i].AbsentFromBothSnapshots) ('SNAPSHOT_ONE_COLLISION_'+$i)
    Assert-Test (@($rowsOne | Where-Object {-not $_.AbsentFromBothSnapshots}).Count -eq 1) ('ONLY_REQUESTED_GUID_COLLIDES_'+$i)
    Assert-Throws {Assert-A750P0G1ResultRows -Rows $rowsOne -Expected $expected -RequireAbsent} ('HOST_REJECTS_ONE_COLLISION_'+$i)
    $rowsTwo=@(Get-A750P0G1GuidCollisionRows -Entries $entries -XmlOne '<empty />' -XmlTwo $one)
    Assert-Test ($rowsTwo[$i].SnapshotOneOccurrences -eq 0 -and $rowsTwo[$i].SnapshotTwoOccurrences -eq 2) ('SNAPSHOT_TWO_COLLISION_'+$i)
    Assert-Throws {Assert-A750P0G1ResultRows -Rows $rowsTwo -Expected $expected -RequireAbsent} ('HOST_REJECTS_TWO_COLLISION_'+$i)
}
$unrelated=@(Get-A750P0G1GuidCollisionRows -Entries $entries -XmlOne '<key>AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE</key>' -XmlTwo '')
Assert-A750P0G1ResultRows -Rows $unrelated -Expected $expected -RequireAbsent
Assert-Test ($unrelated.Count -eq 6) 'UNRELATED_GUID_ALLOWED'

foreach($badJson in @('[]','null','{}','[[]]','not json')){
    Assert-Throws {ConvertFrom-A750P0G1GuidJson -Json $badJson} ('REJECT_JSON_'+$badJson)
}
foreach($variant in @('five','seven','duplicate_name','duplicate_guid','swapped_pair','unknown_name',
                     'name_array','guid_array','missing_name','missing_guid','extra_property','invalid_guid','lowercase_name')){
    $copy=@(Get-A750P0G1ExpectedGuidEntries)
    switch($variant){
        'five' {$copy=@($copy[0..4])}
        'seven' {$copy=@($copy)+@([pscustomobject]@{Name='Extra';Guid='AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE'})}
        'duplicate_name' {$copy[1].Name=$copy[0].Name}
        'duplicate_guid' {$copy[1].Guid=$copy[0].Guid}
        'swapped_pair' {$copy[0].Guid=$copy[1].Guid; $copy[1].Guid=$expected[0].Guid}
        'unknown_name' {$copy[0].Name='Unknown'}
        'name_array' {$copy[0].Name=@('Provider','Sublayer')}
        'guid_array' {$copy[0].Guid=@($expected[0].Guid,$expected[1].Guid)}
        'missing_name' {$copy[0]=[pscustomobject]@{Guid=$expected[0].Guid}}
        'missing_guid' {$copy[0]=[pscustomobject]@{Name='Provider'}}
        'extra_property' {$copy[0]=[pscustomobject]@{Name='Provider';Guid=$expected[0].Guid;Extra='x'}}
        'invalid_guid' {$copy[0].Guid='not-a-guid'}
        'lowercase_name' {$copy[0].Name='provider'}
    }
    $bad=ConvertTo-Json -InputObject $copy -Depth 5 -Compress
    Assert-Throws {ConvertFrom-A750P0G1GuidJson -Json $bad} ('REJECT_ENTRY_'+$variant)
}
Assert-Throws {Get-A750P0G1GuidCollisionRows -Entries @() -XmlOne '' -XmlTwo ''} 'NO_EMPTY_SET_SUCCESS'

foreach($variant in @('zero','five','seven','duplicate','wrong_guid','wrong_name','name_array','guid_array',
                     'negative_count','string_count','fractional_count','boolean_count','wrong_flag','string_flag','missing_field')){
    $rows=@(Get-A750P0G1GuidCollisionRows -Entries $entries -XmlOne '' -XmlTwo '')
    switch($variant){
        'zero' {$rows=@()}
        'five' {$rows=@($rows[0..4])}
        'seven' {$rows=@($rows)+@($rows[0])}
        'duplicate' {$rows[1]=$rows[0]}
        'wrong_guid' {$rows[0].ProposedGuid=$expected[1].Guid}
        'wrong_name' {$rows[0].ObjectName='Unknown'}
        'name_array' {$rows[0].ObjectName=@('Provider','Sublayer')}
        'guid_array' {$rows[0].ProposedGuid=@($expected[0].Guid,$expected[1].Guid)}
        'negative_count' {$rows[0].SnapshotOneOccurrences=-1}
        'string_count' {$rows[0].SnapshotOneOccurrences='0'}
        'fractional_count' {$rows[0].SnapshotOneOccurrences=0.5}
        'boolean_count' {$rows[0].SnapshotOneOccurrences=$false}
        'wrong_flag' {$rows[0].AbsentFromBothSnapshots=$false}
        'string_flag' {$rows[0].AbsentFromBothSnapshots='True'}
        'missing_field' {$rows[0]=[pscustomobject]@{ObjectName='Provider';ProposedGuid=$expected[0].Guid}}
    }
    Assert-Throws {Assert-A750P0G1ResultRows -Rows $rows -Expected $expected -RequireAbsent} ('REJECT_ROW_'+$variant)
}

# File-free byte verification: UTF-8 and UTF-16LE BOM data, including non-ASCII XML text.
$xml='<wfpstate><label>'+[char]0x732B+'</label><key>{'+$entries[5].Guid+'}</key></wfpstate>'
foreach($encoding in @([Text.Encoding]::UTF8,[Text.Encoding]::Unicode)){
    [byte[]]$bytes=@($encoding.GetPreamble())+@($encoding.GetBytes($xml))
    $hash=Get-TestHash $bytes
    $decoded=ConvertFrom-A750P0G1SnapshotBytes -Bytes $bytes -ExpectedHash $hash -ExpectedLength $bytes.LongLength
    Assert-Test ($decoded -ceq $xml) ('DECODE_VERIFIED_BUFFER_'+$encoding.WebName)
    $rows=@(Get-A750P0G1GuidCollisionRows -Entries $entries -XmlOne $decoded -XmlTwo '')
    Assert-Test ($rows[5].SnapshotOneOccurrences -eq 1) ('BUFFER_COLLISION_'+$encoding.WebName)
    Assert-Throws {ConvertFrom-A750P0G1SnapshotBytes -Bytes $bytes -ExpectedHash ('0'*64) -ExpectedLength $bytes.LongLength} ('REJECT_BUFFER_HASH_'+$encoding.WebName)
    Assert-Throws {ConvertFrom-A750P0G1SnapshotBytes -Bytes $bytes -ExpectedHash $hash -ExpectedLength ($bytes.LongLength+1)} ('REJECT_BUFFER_LENGTH_'+$encoding.WebName)
}

# These checks inspect the main AST but never execute any HOST/Guest orchestration.
$credentialCalls=@($ast.FindAll({param($n)
    $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Get-Credential'
},$true))
Assert-Test ($credentialCalls.Count -eq 1) 'SINGLE_CREDENTIAL_PROMPT'
$ancestor=$credentialCalls[0].Parent
while($null -ne $ancestor -and $ancestor -isnot [Management.Automation.Language.TryStatementAst]){$ancestor=$ancestor.Parent}
Assert-Test ($null -ne $ancestor -and $null -ne $ancestor.Finally) 'CREDENTIAL_CANCEL_COVERED_BY_FINALLY'
$cleanupCalls=@($ast.FindAll({param($n)
    $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Remove-PSSession'
},$true))
Assert-Test ($cleanupCalls.Count -eq 1) 'SINGLE_SESSION_CLEANUP'
$cleanupAncestor=$cleanupCalls[0].Parent
while($null -ne $cleanupAncestor -and $cleanupAncestor -isnot [Management.Automation.Language.TryStatementAst]){$cleanupAncestor=$cleanupAncestor.Parent}
Assert-Test ($null -ne $cleanupAncestor -and $null -ne $cleanupAncestor.Finally) 'SESSION_CLEANUP_COVERED_BY_FINALLY'
$cleanupGuards=@($cleanupAncestor.Finally.FindAll({param($n)
    $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Assert-A750P0G1HostGuard'
},$true))
Assert-Test ($cleanupGuards.Count -eq 1) 'FINAL_HOST_GUARD_SURVIVES_CLEANUP_ERROR'
$source=$ast.Extent.Text
Assert-Test ($source.IndexOf("Write-Host 'A750P0G1_PREFLIGHT_COMPLETED=True'") -gt
    $source.LastIndexOf("Write-Host 'A750P0G1_FINAL_HOST_GUARD_PASSED=True'")) 'COMPLETION_AFTER_FINAL_GUARD'
Assert-Test ($source.Contains('SnapshotHashesReverifiedAfterAnalysis=$true') -and
    $source.Contains('A750P0G1_ABORT_SNAPSHOT_CHANGED_DURING_ANALYSIS')) 'SNAPSHOT_POSTREAD_GUARD_PRESENT'
Assert-Test ($source.Contains('$result -isnot [pscustomobject]') -and
    $source.Contains('@($result).Count -ne 1')) 'HOST_REQUIRES_SINGLE_CUSTOM_RESULT'

Write-Host ('A750P0G1_PURE_IN_MEMORY_TESTS_PASSED='+$script:checks)
Write-Host ('A750P0G1_TEST_POWERSHELL_VERSION='+$PSVersionTable.PSVersion.ToString())
Write-Host 'A750P0G1_HOST_SCRIPT_NOT_EXECUTED=True'
Write-Host 'A750P0G1_NO_HYPERV_OR_WFP_OR_NETWORK_OR_CREDENTIAL_OPERATIONS=True'
