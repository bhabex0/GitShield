param(
    [string]$Configuration = 'Release',
    [string]$DotNetPath = ''
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Root = $PSScriptRoot
$Artifacts = Join-Path $Root 'artifacts'
$PayloadRoot = Join-Path $Artifacts 'payload'
$ResourceRoot = Join-Path $Root 'src\CompanyDmz.Setup\Resources'
$ReleaseRoot = Join-Path $Artifacts 'release'
$GuestProject = Join-Path $Root 'src\CompanyDmz.Guest\CompanyDmz.Guest.csproj'
$SetupProject = Join-Path $Root 'src\CompanyDmz.Setup\CompanyDmz.Setup.csproj'

if ([string]::IsNullOrWhiteSpace($DotNetPath)) {
    $command = Get-Command dotnet.exe -ErrorAction SilentlyContinue
    if ($null -ne $command) {
        $DotNetPath = $command.Source
    } else {
        $candidate = Join-Path $env:LOCALAPPDATA 'Temp\opencode\dotnet-sdk\dotnet.exe'
        if (-not (Test-Path -LiteralPath $candidate)) {
            throw 'dotnet.exe was not found. Install .NET 10 SDK or pass -DotNetPath.'
        }
        $DotNetPath = $candidate
    }
}

New-Item -ItemType Directory -Force -Path $Artifacts, $PayloadRoot, $ResourceRoot, $ReleaseRoot | Out-Null

function Publish-Guest([string]$Runtime, [string]$OutputDirectory) {
    if (Test-Path -LiteralPath $OutputDirectory) {
        Remove-Item -LiteralPath $OutputDirectory -Recurse -Force
    }
    & $DotNetPath publish $GuestProject `
        -c $Configuration `
        -r $Runtime `
        --self-contained true `
        -o $OutputDirectory
    if ($LASTEXITCODE -ne 0) { throw "Guest publish failed for $Runtime." }
    Get-ChildItem -LiteralPath $OutputDirectory -Filter '*.pdb' -File -Recurse |
        Remove-Item -Force
}

Write-Host 'Publishing Windows guest payload...'
Publish-Guest 'win-x64' (Join-Path $PayloadRoot 'win-x64')
Write-Host 'Publishing Linux guest payload...'
Publish-Guest 'linux-x64' (Join-Path $PayloadRoot 'linux-x64')

Copy-Item -LiteralPath (Join-Path $Root 'scripts\install-linux.sh') `
    -Destination (Join-Path $ResourceRoot 'install-linux.sh') -Force
Copy-Item -LiteralPath (Join-Path $Root 'scripts\install-windows.ps1') `
    -Destination (Join-Path $ResourceRoot 'install-windows.ps1') -Force

$WindowsArchive = Join-Path $ResourceRoot 'guest-win-x64.zip'
$LinuxArchive = Join-Path $ResourceRoot 'guest-linux-x64.zip'
foreach ($archive in @($WindowsArchive, $LinuxArchive)) {
    if (Test-Path -LiteralPath $archive) { Remove-Item -LiteralPath $archive -Force }
}
Write-Host 'Creating embedded Windows payload archive...'
Compress-Archive -Path (Join-Path $PayloadRoot 'win-x64\*') -DestinationPath $WindowsArchive -CompressionLevel Optimal
Write-Host 'Creating embedded Linux payload archive...'
Compress-Archive -Path (Join-Path $PayloadRoot 'linux-x64\*') -DestinationPath $LinuxArchive -CompressionLevel Optimal

Write-Host 'Publishing standalone setup executable...'
$SetupPublish = Join-Path $Artifacts 'setup-publish'
if (Test-Path -LiteralPath $SetupPublish) {
    Remove-Item -LiteralPath $SetupPublish -Recurse -Force
}
& $DotNetPath publish $SetupProject `
    -c $Configuration `
    -r win-x64 `
    --self-contained true `
    -o $SetupPublish
if ($LASTEXITCODE -ne 0) { throw 'Setup publish failed.' }

Write-Host 'Running setup self-test...'
& (Join-Path $SetupPublish 'CompanyDmz.Setup.exe') self-test
if ($LASTEXITCODE -ne 0) { throw 'Setup self-test failed.' }

[xml]$ProjectXml = Get-Content -LiteralPath $SetupProject
$VersionText = $ProjectXml.Project.PropertyGroup.Version
if ([string]::IsNullOrWhiteSpace($VersionText)) { $VersionText = '1.0.0' }
$ReleaseName = "CompanyDmz-Setup-$VersionText-win-x64.exe"
$ReleaseExe = Join-Path $ReleaseRoot $ReleaseName
Copy-Item -LiteralPath (Join-Path $SetupPublish 'CompanyDmz.Setup.exe') -Destination $ReleaseExe -Force
$Hash = (Get-FileHash -LiteralPath $ReleaseExe -Algorithm SHA256).Hash.ToLowerInvariant()
"$Hash  $ReleaseName" | Set-Content -LiteralPath (Join-Path $ReleaseRoot ($ReleaseName + '.sha256')) -Encoding ascii

Write-Host ''
Write-Host "Release executable: $ReleaseExe"
Write-Host "SHA-256: $Hash"
Write-Host "Size: $((Get-Item -LiteralPath $ReleaseExe).Length) bytes"
