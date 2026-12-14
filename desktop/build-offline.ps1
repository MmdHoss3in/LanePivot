param(
    [Parameter(Mandatory=$true)][string]$WebViewInstaller,
    [ValidateSet('x86_64-pc-windows-gnu','x86_64-pc-windows-msvc')]
    [string]$Target = 'x86_64-pc-windows-gnu'
)

$ErrorActionPreference = 'Stop'
$runtime = (Resolve-Path -LiteralPath $WebViewInstaller).Path
$signature = Get-AuthenticodeSignature -LiteralPath $runtime
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch '^CN=Microsoft Corporation,') {
    throw 'The offline runtime does not have a valid Microsoft Corporation signature.'
}
if ((Get-Item -LiteralPath $runtime).Length -lt 50MB) { throw 'Use the x64 standalone runtime, not the web bootstrapper.' }
$tauri = Join-Path $PSScriptRoot 'src-tauri'
$version = (Get-Content -Raw -LiteralPath (Join-Path $tauri 'tauri.conf.json') | ConvertFrom-Json).version
$root = Join-Path $tauri "target\$Target\release"
$nsis = Join-Path $root 'nsis\x64'
$compiler = Get-ChildItem -Path (Join-Path $tauri 'target\.tauri\NSIS-*\makensis.exe') -File | Sort-Object FullName -Descending | Select-Object -First 1
if (!$compiler) { throw 'Build the normal Tauri NSIS installer first.' }
$source = [IO.File]::ReadAllText((Join-Path $nsis 'installer.nsi'))
$normal = Join-Path $root "bundle\nsis\LanePivot_${version}_x64-setup.exe"
if (!(Test-Path -LiteralPath $normal) -or !$source.Contains('!define VERSION "' + $version + '"')) {
    throw 'The generated NSIS script must match the current version. Rebuild the standard installer.'
}
$release = New-Item -ItemType Directory -Force -Path (Join-Path $PSScriptRoot '..\release')
$out = Join-Path $release.FullName "LanePivot_${version}_x64-offline-setup.exe"
# Reuse the exact Tauri resources and hooks. Only change the runtime source,
# output name and compression, leaving the updater-compatible setup untouched.
$substitutions = [ordered]@{
    '!define INSTALLWEBVIEW2MODE "downloadBootstrapper"' = '!define INSTALLWEBVIEW2MODE "offlineInstaller"'
    '!define WEBVIEW2INSTALLERPATH ""' = '!define WEBVIEW2INSTALLERPATH "' + $runtime + '"'
    '!define OUTFILE "nsis-output.exe"' = '!define OUTFILE "' + $out + '"'
    'SetCompressor /SOLID "lzma"' = 'SetCompressor zlib'
}
foreach ($key in $substitutions.Keys) {
    if (!$source.Contains($key)) { throw "Unexpected NSIS template. Missing $key" }
    $source = $source.Replace($key, $substitutions[$key])
}
$script = Join-Path $nsis 'installer-offline.nsi'
[IO.File]::WriteAllText($script, $source, [Text.UTF8Encoding]::new($true))
& $compiler.FullName /V2 /INPUTCHARSET UTF8 $script
if ($LASTEXITCODE -ne 0 -or (Get-Item -LiteralPath $out).Length -lt 50MB) { throw 'Failed to build offline installer.' }
Copy-Item -LiteralPath $normal -Destination $release.FullName -Force
$checks = foreach ($path in @($normal, $out)) {
    '{0}  {1}' -f (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant(), [IO.Path]::GetFileName($path)
}
$checks | Set-Content -Encoding ascii -LiteralPath (Join-Path $release.FullName "LanePivot_${version}_SHA256SUMS.txt")
$checks
