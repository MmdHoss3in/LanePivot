param(
    [string] $EngineExe = (Join-Path $PSScriptRoot '..\target\release\lanepivot.exe'),
    [string] $WinDivertDirectory
)

$ErrorActionPreference = 'Stop'
$archiveBase = 'https://github.com/basil00/WinDivert/releases/download/v2.2.2'
$cache = New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot '..\.toolchain\upstream-windivert')
$destination = New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot 'src-tauri\resources\lanepivot-engine')

function Assert-Sha256([string] $File, [string] $Expected) {
    if ((Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash -ne $Expected) {
        throw "Unexpected SHA-256 for $File. Use the pinned WinDivert release files."
    }
}

function Get-ReleaseArchive([string] $Name, [string] $Expected, [string] $Url) {
    $file = Join-Path $cache.FullName $Name
    if (!(Test-Path -LiteralPath $file)) {
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $file -TimeoutSec 60
    }
    Assert-Sha256 $file $Expected
    return $file
}

if (!$WinDivertDirectory) {
    $binaries = Get-ReleaseArchive 'WinDivert-2.2.2-A.zip' '63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15' "$archiveBase/WinDivert-2.2.2-A.zip"
    $unpacked = Join-Path $cache.FullName 'binary'
    Expand-Archive -LiteralPath $binaries -DestinationPath $unpacked -Force
    $WinDivertDirectory = Join-Path $unpacked 'WinDivert-2.2.2-A\x64'
}

$dll = Join-Path $WinDivertDirectory 'WinDivert.dll'
$driver = Join-Path $WinDivertDirectory 'WinDivert64.sys'
Assert-Sha256 $dll 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
Assert-Sha256 $driver '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
if ((Get-AuthenticodeSignature -LiteralPath $driver).Status -ne 'Valid') {
    throw 'Windows could not verify the signature on the official WinDivert driver.'
}

$source = Get-ReleaseArchive 'WinDivert-2.2.2-Source.zip' '8e904fbeef2a6180ffc533e9b636afd14282af7510e421a9cb381d978302acd9' 'https://reqrypt.org/download/WinDivert-2.2.2-Source.zip'
$sourceTree = Join-Path $cache.FullName 'source'
Expand-Archive -LiteralPath $source -DestinationPath $sourceTree -Force
$licenses = @(Get-ChildItem -LiteralPath $sourceTree -Filter LICENSE -File -Recurse)
if ($licenses.Count -ne 1) { throw 'The upstream WinDivert source archive should contain one LICENSE file.' }

Copy-Item -LiteralPath $EngineExe -Destination (Join-Path $destination.FullName 'lanepivot.exe')
Copy-Item -LiteralPath $dll,$driver,$source -Destination $destination.FullName
Copy-Item -LiteralPath $licenses[0].FullName -Destination (Join-Path $destination.FullName 'WinDivert-LICENSE.txt')
Write-Output 'Staged the LanePivot engine, official WinDivert x64 files, and WinDivert source and license.'
