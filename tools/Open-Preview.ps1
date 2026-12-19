[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$RustyFilesExe,
    [string]$Manifest = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\addons.local.json'),
    [string]$PreviewDir = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\preview')
)
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath $RustyFilesExe).Path
$catalog = (Resolve-Path -LiteralPath $Manifest).Path
$settings = [IO.Path]::GetFullPath((Join-Path $PreviewDir 'settings'))
$folder = [IO.Path]::GetFullPath((Join-Path $PreviewDir 'AirDrop Add-on Preview'))
if (Get-CimInstance Win32_Process -Filter "Name='rustyfiles.exe'" | Where-Object {
    $_.ExecutablePath -eq $exe -and $_.CommandLine.Contains($folder)
}) {
    Write-Output 'The AirDrop Add-on Preview is already open.'
    return
}
$null = New-Item -ItemType Directory -Path $settings,$folder -Force
$config = Join-Path $settings 'settings.toml'
if (!(Test-Path -LiteralPath $config)) {
    @('language = "en"', 'adaptive_offered = true', 'background_offered = true') | Set-Content -LiteralPath $config -Encoding ascii
}
$file = Join-Path $folder 'AirDrop-test.txt'
if (!(Test-Path -LiteralPath $file)) {
    [IO.File]::WriteAllText($file, 'AirDrop test from Windows')
}
$env:RUSTYFILES_CONFIG_DIR = $settings
$env:RUSTYFILES_MULTI_INSTANCE = '1'
$env:RUSTYFILES_ADDONS_MANIFEST = $catalog
$env:RF_INWINDOW_MENU = '1'
Start-Process -FilePath $exe -ArgumentList ('"' + $folder + '"') -WindowStyle Normal -PassThru
