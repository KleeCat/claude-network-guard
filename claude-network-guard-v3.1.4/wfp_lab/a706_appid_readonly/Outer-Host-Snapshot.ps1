Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$utf8=New-Object Text.UTF8Encoding($false,$true)
[Console]::OutputEncoding=$utf8
$snapshot=[ordered]@{
    Schema='CNG_A706_WINDOWS_NETWORK_V1'
    Adapters=@(Get-NetAdapter -IncludeHidden | Sort-Object InterfaceIndex,Name | ForEach-Object {
        [ordered]@{Index=$_.InterfaceIndex;Name=$_.Name;InterfaceGuid=[string]$_.InterfaceGuid;Status=[string]$_.Status;MacAddress=$_.MacAddress}
    })
    Addresses=@(Get-NetIPAddress | Sort-Object InterfaceIndex,AddressFamily,IPAddress | ForEach-Object {
        [ordered]@{Index=$_.InterfaceIndex;Family=[string]$_.AddressFamily;Address=$_.IPAddress;Prefix=$_.PrefixLength;State=[string]$_.AddressState;Origin=[string]$_.PrefixOrigin}
    })
    Routes=@(Get-NetRoute | Sort-Object InterfaceIndex,AddressFamily,DestinationPrefix,NextHop,RouteMetric | ForEach-Object {
        [ordered]@{Index=$_.InterfaceIndex;Family=[string]$_.AddressFamily;Destination=$_.DestinationPrefix;NextHop=$_.NextHop;Metric=$_.RouteMetric;Protocol=[string]$_.Protocol;Store=[string]$_.Store}
    })
    Dns=@(Get-DnsClientServerAddress | Sort-Object InterfaceIndex,AddressFamily | ForEach-Object {
        [ordered]@{Index=$_.InterfaceIndex;Family=[string]$_.AddressFamily;Servers=@($_.ServerAddresses)}
    })
    HostsSha256=(Get-FileHash -LiteralPath 'C:\Windows\System32\drivers\etc\hosts' -Algorithm SHA256).Hash.ToLowerInvariant()
}
$snapshot|ConvertTo-Json -Depth 12 -Compress
