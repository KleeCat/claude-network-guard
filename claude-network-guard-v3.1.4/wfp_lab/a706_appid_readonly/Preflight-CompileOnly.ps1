param([Parameter(Mandatory=$true)][string]$CompileRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$utf8=New-Object Text.UTF8Encoding($false,$true)
if ($CompileRoot -cnotmatch '^C:\\CDKTemp\\CNG-A706-CompileOnly-[0-9a-f]{32}$' -or (Test-Path -LiteralPath $CompileRoot)) {throw 'FRESH_COMPILE_ROOT_REQUIRED'}
$errors=$null;$tokens=$null
$ast=[Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot 'Run-ReadOnlyAppId.ps1'),[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) {throw ($errors|Out-String)}
[IO.Directory]::CreateDirectory($CompileRoot)|Out-Null
Add-Type -TypeDefinition ([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'JobSupervisor.cs'),$utf8)) -Language CSharp
$template=[IO.File]::ReadAllText((Join-Path $PSScriptRoot 'IdentityProbe.cs'),$utf8)
foreach($version in @('V1','V2')) {
    $source=$template.Replace('__VERSION__',$version).Replace('namespace CngA706 {',('namespace CngA706'+$version+' {'))
    $compilerParameters=New-Object CodeDom.Compiler.CompilerParameters
    $compilerParameters.CompilerOptions='/platform:x64 /optimize+ /target:winexe'
    $compilerParameters.GenerateExecutable=$true
    $compilerParameters.GenerateInMemory=$false
    $compilerParameters.OutputAssembly=Join-Path $CompileRoot ('compile-'+$version+'.exe')
    $compilerParameters.ReferencedAssemblies.Add('System.dll')|Out-Null
    Add-Type -TypeDefinition $source -Language CSharp -CompilerParameters $compilerParameters
}
[ordered]@{Schema='CNG_A706_COMPILE_ONLY_V1';WindowsVersion=[Environment]::OSVersion.VersionString;PowerShellVersion=[string]$PSVersionTable.PSVersion;Is64BitProcess=[Environment]::Is64BitProcess;AstErrors=$errors.Count;SupervisorCompiled=$true;Versions=@('V1','V2');NativeExecutionPerformed=$false;CompileRoot=$CompileRoot}|ConvertTo-Json -Depth 6 -Compress
