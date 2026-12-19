[CmdletBinding()]
param([string]$AssetUrl)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'
$version = '0.3.2'
$zipName = "airdrop-$version-x64.zip"
$binary = Join-Path $root 'target\release\airdrop.exe'
if (!(Test-Path -LiteralPath $binary -PathType Leaf)) { throw 'Build the release executable first.' }
$null = New-Item -ItemType Directory -Path $dist -Force
$zip = Join-Path $dist $zipName
Compress-Archive -LiteralPath $binary,(Join-Path $root 'README.md'),(Join-Path $root 'LICENSE') -DestinationPath $zip -Force
$file = Get-Item -LiteralPath $zip
$sha256 = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash.ToLowerInvariant()
$manifest = @{ addons = @(@{
    id = 'airdrop'
    name = 'AirDrop'
    version = $version
    license = 'MIT'
    source = 'https://github.com/3esmit/airdrop-addon'
    by = 'community'
    author = '3esmit'
    experimental = $true
    summary = 'Send and receive files and folders via an existing AirDrop link.'
    description = 'Requires an active AWDL bridge. Installing this add-on does not install a driver.'
    usage = 'Enable the experimental AirDrop context menu switch, or choose Open to use the add-on directly.'
    files = @{ x64 = @{ url = $file.FullName; size = $file.Length; sha256 = $sha256 } }
}) }
function Write-Catalog([string]$Path) {
    [IO.File]::WriteAllText($Path, ($manifest | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
}
Write-Catalog (Join-Path $dist 'addons.local.json')
if ($AssetUrl) {
    $uri = [Uri]$AssetUrl
    if (!$uri.IsAbsoluteUri -or $uri.Scheme -ne 'https') { throw 'The release ZIP URL must use HTTPS.' }
    $manifest.addons[0].files.x64.url = $AssetUrl
    Write-Catalog (Join-Path $dist 'addons.airdrop.json')
}
Get-Item -LiteralPath $zip | Select-Object FullName,Length
"SHA-256 $sha256"
