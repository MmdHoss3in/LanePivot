param(
    [string] $EngineExe = (Join-Path $PSScriptRoot '..\target\release\lanepivot.exe')
)

$ErrorActionPreference = 'Stop'
$lanepivotEngine = Get-Item -LiteralPath $EngineExe
$lanepivotDestination = Join-Path $PSScriptRoot 'src-tauri\resources\lanepivot-engine'

New-Item -ItemType Directory -Force -Path $lanepivotDestination | Out-Null
$lanepivotUnexpected = @(Get-ChildItem -LiteralPath $lanepivotDestination -Force |
    Where-Object { $_.Name -ne 'lanepivot.exe' })
if ($lanepivotUnexpected.Count -ne 0) {
    throw 'The engine resource directory must contain only lanepivot.exe. WinDivert is provided by the verified system installation.'
}
Copy-Item -LiteralPath $lanepivotEngine.FullName -Destination (Join-Path $lanepivotDestination 'lanepivot.exe')
Write-Output "Staged the LanePivot worker in $lanepivotDestination"
