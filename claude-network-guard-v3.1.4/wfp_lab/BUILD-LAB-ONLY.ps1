# Compatibility entrypoint; compile and default dry-run ONLY inside isolated VM.
$ErrorActionPreference = 'Stop'
& (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) 'BUILD-AND-DRYRUN-VM-ONLY.ps1')
