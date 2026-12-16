param(
    [switch]$ResetOnly,
    [string]$StageDir
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$PayloadDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallRoot = Join-Path $env:ProgramFiles 'CompanyDMZ'
$ReleasesDir = Join-Path $InstallRoot 'releases'
$DataDir = Join-Path $env:ProgramData 'CompanyDMZ'
$SpoolRoot = Join-Path $DataDir 'launch-spool'
$RequestDir = Join-Path $SpoolRoot 'requests'
$AckDir = Join-Path $SpoolRoot 'acks'
$QuarantineDir = Join-Path $SpoolRoot 'quarantine'
$RevocationDir = Join-Path $DataDir 'revocation'
$RevocationFile = Join-Path $RevocationDir 'revoked-sessions.json'
$StorageLockFile = Join-Path $DataDir '.storage-quota.lock'
$BrowserProfile = Join-Path $DataDir 'browser-profile'
$ConfigFile = Join-Path $DataDir 'company-dmz.env'
$PolicyFile = Join-Path $DataDir 'policy.json'
$ProvisionFile = Join-Path $PayloadDir 'provision.env'
$RuntimeDir = Join-Path $PayloadDir 'runtime'
$ServiceUser = 'CompanyDmzSvc'
$ServiceTaskName = 'CompanyDMZService'
$AgentTaskName = 'CompanyDMZBrowserAgent'
$GuestUser = 'dmzkiosk'

if ([string]::IsNullOrWhiteSpace($StageDir)) { $StageDir = $PayloadDir }
$StageDir = [IO.Path]::GetFullPath($StageDir)
$ExpectedStageRoot = [IO.Path]::GetFullPath(
    (Join-Path $env:ProgramData 'CompanyDmzSetup\staging'))
if (-not $StageDir.StartsWith(
        $ExpectedStageRoot + [IO.Path]::DirectorySeparatorChar,
        [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The staging directory is outside the protected staging root.'
}
if (-not (Test-Path -LiteralPath $StageDir -PathType Container)) {
    throw 'The staging directory does not exist.'
}
$stageItem = Get-Item -LiteralPath $StageDir -Force
if (($stageItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'The staging directory cannot be a reparse point.'
}
if (-not (Test-Path -LiteralPath $ProvisionFile)) { throw 'provision.env is missing.' }
if (-not $ResetOnly -and
    -not (Test-Path -LiteralPath (Join-Path $RuntimeDir 'CompanyDmz.Guest.exe'))) {
    throw 'Windows guest payload is missing.'
}

$values = @{}
Get-Content -LiteralPath $ProvisionFile | ForEach-Object {
    $line = $_.Trim()
    if ($line -and -not $line.StartsWith('#') -and $line.Contains('=')) {
        $index = $line.IndexOf('=')
        $values[$line.Substring(0, $index).Trim()] = $line.Substring($index + 1).Trim()
    }
}
foreach ($requiredKey in @(
    'COMPANY_DMZ_USERNAME',
    'COMPANY_DMZ_PUBLIC_PORT',
    'COMPANY_DMZ_PASSWORD_HASH_B64',
    'COMPANY_DMZ_SESSION_SECRET_B64',
    'COMPANY_DMZ_ALLOWED_HOSTS_B64',
    'COMPANY_DMZ_GUEST_USER',
    'COMPANY_DMZ_GUEST_PASSWORD_B64',
    'COMPANY_DMZ_SERVICE_PASSWORD_B64'
)) {
    if (-not $values.ContainsKey($requiredKey) -or [string]::IsNullOrWhiteSpace($values[$requiredKey])) {
        throw "Provisioning value '$requiredKey' is missing."
    }
}

try {
    $PortalUsername = $values['COMPANY_DMZ_USERNAME'].Trim()
    $PublicPortalPort = 0
    if (-not [int]::TryParse(
            $values['COMPANY_DMZ_PUBLIC_PORT'],
            [ref]$PublicPortalPort) -or
        $PublicPortalPort -lt 1024 -or $PublicPortalPort -gt 65535) {
        throw 'The public portal port is invalid.'
    }
    $AllowedHosts = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(
        $values['COMPANY_DMZ_ALLOWED_HOSTS_B64'])).Split(',', [StringSplitOptions]::RemoveEmptyEntries)
    $ManifestGuestUser = $values['COMPANY_DMZ_GUEST_USER'].Trim()
    $GuestPassword = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(
        $values['COMPANY_DMZ_GUEST_PASSWORD_B64']))
    $ServicePassword = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(
        $values['COMPANY_DMZ_SERVICE_PASSWORD_B64']))
} catch [FormatException] {
    throw 'The provisioning manifest contains invalid Base64 data.'
}
if ($AllowedHosts.Count -eq 0) { throw 'Destination allowlist is empty.' }
if ($PortalUsername.Length -lt 1 -or $PortalUsername.Length -gt 100) {
    throw 'The portal username is invalid.'
}
foreach ($hostPattern in $AllowedHosts) {
    if ($hostPattern -notmatch '^[A-Za-z0-9.*-]+$' -or $hostPattern -eq '*') {
        throw 'Destination allowlist contains an invalid pattern.'
    }
}
if ($ManifestGuestUser -ne $GuestUser) {
    throw 'The kiosk username must be dmzkiosk.'
}
if ($GuestPassword.Length -lt 20 -or $ServicePassword.Length -lt 24) {
    throw 'A guest-local credential is too short.'
}

$system = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
$administrators = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$users = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
$trustedStagingSids = @($system.Value, $administrators.Value)
$stagingAcl = Get-Acl -LiteralPath $StageDir
if (-not $stagingAcl.AreAccessRulesProtected) {
    throw 'The staging directory must have a protected access-control list.'
}
if ($stagingAcl.Owner.Value -notin $trustedStagingSids) {
    throw 'The staging directory owner is not an administrator or SYSTEM.'
}
foreach ($rule in $stagingAcl.Access) {
    if ($rule.AccessControlType -eq 'Allow' -and
        $rule.IdentityReference.Value -notin $trustedStagingSids) {
        throw 'The staging directory has an untrusted access-control rule.'
    }
    if ($rule.AccessControlType -eq 'Deny') {
        throw 'The staging directory cannot contain deny rules.'
    }
}

function Secure-RemoveFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if ($item.Length -gt 0 -and $item.Length -le 16777216) {
        $bytes = New-Object byte[] $item.Length
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try {
            $rng.GetBytes($bytes)
        } finally {
            $rng.Dispose()
        }
        [IO.File]::WriteAllBytes($Path, $bytes)
        [Array]::Clear($bytes, 0, $bytes.Length)
    }
    Remove-Item -LiteralPath $Path -Force
}

# The manifest is the only source of guest-local credentials. Remove it as
# soon as it has been decoded so later failures do not leave plaintext secrets.
$secureGuestPassword = ConvertTo-SecureString $GuestPassword -AsPlainText -Force
$secureServicePassword = ConvertTo-SecureString $ServicePassword -AsPlainText -Force
Secure-RemoveFile $ProvisionFile

function New-ProtectedAcl([string]$Path, [bool]$IsContainer) {
    $acl = if ($IsContainer) {
        New-Object System.Security.AccessControl.DirectorySecurity
    } else {
        New-Object System.Security.AccessControl.FileSecurity
    }
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($administrators)
    $inheritance = if ($IsContainer) { 'ContainerInherit,ObjectInherit' } else { 'None' }
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $system, 'FullControl', $inheritance, 'None', 'Allow')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $administrators, 'FullControl', $inheritance, 'None', 'Allow')))
    Set-Acl -LiteralPath $Path -AclObject $acl
    return $acl
}

function Assert-NotReparsePoint([string]$Path, [string]$Label) {
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "$Label cannot be a reparse point."
    }
}

function Resolve-IdentitySid([string]$Identity) {
    if ([string]::IsNullOrWhiteSpace($Identity)) {
        throw 'A scheduled-task identity is missing.'
    }
    try {
        $sid = New-Object System.Security.Principal.SecurityIdentifier -ArgumentList $Identity
        return $sid.Value
    } catch {
        try {
            $account = New-Object System.Security.Principal.NTAccount -ArgumentList $Identity
            return $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
        } catch {
            throw "The scheduled-task identity '$Identity' cannot be resolved."
        }
    }
}

function Assert-ScheduledTaskIdentity(
    $Task,
    [string]$ExpectedSid,
    [string]$Label
) {
    if ($null -eq $Task) {
        throw "The $Label scheduled task is missing."
    }
    if ([string]$Task.Principal.RunLevel -ne 'Limited') {
        throw "The $Label scheduled task does not run with a limited token."
    }
    $actualSid = Resolve-IdentitySid ([string]$Task.Principal.UserId)
    if (-not [string]::Equals(
            $actualSid,
            $ExpectedSid,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "The $Label scheduled task does not use the expected dedicated identity."
    }
}

function Assert-InstalledRuntime([string]$Path) {
    $fullPath = [IO.Path]::GetFullPath($Path)
    $releaseRoot = [IO.Path]::GetFullPath($ReleasesDir) + [IO.Path]::DirectorySeparatorChar
    if (-not $fullPath.StartsWith(
            $releaseRoot,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw 'The scheduled task runtime is outside the protected release directory.'
    }
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw 'The scheduled task runtime executable is missing.'
    }
    $current = $fullPath
    while ($current.StartsWith(
            $releaseRoot,
            [StringComparison]::OrdinalIgnoreCase)) {
        Assert-NotReparsePoint $current 'The installed runtime path'
        $parent = [IO.Path]::GetDirectoryName($current)
        if ([string]::IsNullOrWhiteSpace($parent) -or
            $parent -eq $current) {
            break
        }
        $current = $parent
    }
    return $fullPath
}

function Assert-ScheduledTaskAction(
    $Task,
    [string]$ExpectedExecutable,
    [string]$ExpectedArguments,
    [string]$Label
) {
    $actions = @($Task.Actions)
    if ($actions.Count -ne 1) {
        throw "The $Label scheduled task must have exactly one action."
    }
    $execute = [Environment]::ExpandEnvironmentVariables(
        [string]$actions[0].Execute)
    if (-not [string]::Equals(
            [IO.Path]::GetFullPath($execute),
            [IO.Path]::GetFullPath($ExpectedExecutable),
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "The $Label scheduled task does not use the protected guest runtime."
    }
    if ($ExpectedArguments -ne $null -and
        -not [string]::Equals(
            [string]$actions[0].Arguments,
            $ExpectedArguments,
            [StringComparison]::Ordinal)) {
        throw "The $Label scheduled task has unexpected arguments."
    }
}

function Get-AgentTaskArguments {
    return "--agent --request-dir `"$RequestDir`" --ack-dir `"$AckDir`" --policy-file `"$PolicyFile`""
}

function Set-AllowedLocalGroups(
    [string]$UserName,
    [string]$UserSid,
    [string[]]$AllowedGroups
) {
    foreach ($group in Get-LocalGroup) {
        $members = @(Get-LocalGroupMember -Group $group -ErrorAction SilentlyContinue |
            Where-Object { $_.SID.Value -eq $UserSid })
        if ($members.Count -gt 0 -and $group.Name -notin $AllowedGroups) {
            foreach ($member in $members) {
                Remove-LocalGroupMember -Group $group -Member $member -Confirm:$false
            }
        }
    }
    foreach ($allowedGroup in $AllowedGroups) {
        $member = @(Get-LocalGroupMember -Group $allowedGroup -ErrorAction SilentlyContinue |
            Where-Object { $_.SID.Value -eq $UserSid })
        if ($member.Count -eq 0) {
            Add-LocalGroupMember -Group $allowedGroup -Member $UserName
        }
    }
}

function Verify-LocalGroupMembership(
    [string]$UserName,
    [string]$UserSid,
    [string[]]$AllowedGroups
) {
    foreach ($group in Get-LocalGroup) {
        $members = @(Get-LocalGroupMember -Group $group -ErrorAction SilentlyContinue |
            Where-Object { $_.SID.Value -eq $UserSid })
        if ($members.Count -gt 0 -and $group.Name -notin $AllowedGroups) {
            throw "The account $UserName remains in local group $($group.Name)."
        }
    }
    if (Get-Command Get-ADPrincipalGroupMembership -ErrorAction SilentlyContinue) {
        foreach ($group in @(Get-ADPrincipalGroupMembership -Identity "$env:COMPUTERNAME\$UserName" -ErrorAction Stop)) {
            if ($group.Name -notin $AllowedGroups) {
                throw "The account $UserName remains in domain group $($group.Name)."
            }
        }
    }
}

function Get-TreeHash([string]$Path) {
    $records = @()
    foreach ($file in Get-ChildItem -LiteralPath $Path -File -Recurse | Sort-Object FullName) {
        $relative = $file.FullName.Substring($Path.Length).TrimStart('\').Replace('\', '/')
        $records += ($relative + "`t" + (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash)
    }
    $bytes = [Text.Encoding]::UTF8.GetBytes(($records -join "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '') }
    finally { $sha.Dispose() }
}

# Create dedicated non-administrative interactive and service identities. A
# pre-existing kiosk account is never adopted during initial provisioning.
$existingGuest = Get-LocalUser -Name $GuestUser -ErrorAction SilentlyContinue
if ($null -eq $existingGuest) {
    if ($ResetOnly) { throw 'The dedicated kiosk account does not exist.' }
    New-LocalUser -Name $GuestUser -Password $secureGuestPassword `
        -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword `
        -Description 'Company DMZ isolated kiosk' | Out-Null
} else {
    if (-not $ResetOnly) {
        throw 'The dedicated kiosk account already exists; refusing to reuse it.'
    }
    # Reset mode changes only the portal credential. The existing kiosk
    # password and account policy are intentionally preserved.
}
$guestAccount = New-Object System.Security.Principal.NTAccount($env:COMPUTERNAME, $GuestUser)
$guestSid = $guestAccount.Translate([System.Security.Principal.SecurityIdentifier])

$existingService = Get-LocalUser -Name $ServiceUser -ErrorAction SilentlyContinue
if ($null -eq $existingService) {
    if ($ResetOnly) { throw 'The dedicated service account does not exist.' }
    New-LocalUser -Name $ServiceUser -Password $secureServicePassword `
        -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword `
        -Description 'Company DMZ isolated service' | Out-Null
} else {
    if (-not $ResetOnly) {
        Set-LocalUser -Name $ServiceUser -Password $secureServicePassword `
            -AccountNeverExpires -PasswordNeverExpires -UserMayNotChangePassword
    }
}
$serviceAccount = New-Object System.Security.Principal.NTAccount($env:COMPUTERNAME, $ServiceUser)
$serviceSid = $serviceAccount.Translate([System.Security.Principal.SecurityIdentifier])

function Write-CompanyDmzConfig {
    $envLines = @(
        "COMPANY_DMZ_USERNAME=$PortalUsername",
        "COMPANY_DMZ_PUBLIC_PORT=$PublicPortalPort",
        "COMPANY_DMZ_PASSWORD_HASH_B64=$($values['COMPANY_DMZ_PASSWORD_HASH_B64'])",
        "COMPANY_DMZ_SESSION_SECRET_B64=$($values['COMPANY_DMZ_SESSION_SECRET_B64'])",
        "COMPANY_DMZ_DATA_DIR=$DataDir",
        "COMPANY_DMZ_AUDIT_FILE=$(Join-Path $DataDir 'audit.jsonl')",
        "COMPANY_DMZ_SPOOL_DIR=$RequestDir",
        "COMPANY_DMZ_ACK_DIR=$AckDir",
        "COMPANY_DMZ_QUARANTINE_DIR=$QuarantineDir",
        "COMPANY_DMZ_REVOCATION_FILE=$RevocationFile",
        "COMPANY_DMZ_STORAGE_LOCK_FILE=$StorageLockFile",
        "COMPANY_DMZ_ALLOWED_HOSTS=$($AllowedHosts -join ',')",
        'COMPANY_DMZ_PROXY_URL=http://127.0.0.1:8081',
        'COMPANY_DMZ_URLS=http://0.0.0.0:8080',
        'COMPANY_DMZ_SECURE_COOKIE=0',
        'COMPANY_DMZ_SESSION_TTL_MINUTES=120',
        'COMPANY_DMZ_LOGIN_MAX_ATTEMPTS=5',
        'COMPANY_DMZ_LOGIN_WINDOW_SECONDS=300',
        'COMPANY_DMZ_MAX_APPS=100',
        'COMPANY_DMZ_ALLOW_PRIVATE_HOSTS=0'
    )
    # The temporary file is created in the admin-writable install root, not in
    # the service-writable data root. CreateNew rejects links and collisions,
    # and the protected ACL is applied before secret-bearing content is
    # written.
    $configTemporary = Join-Path $InstallRoot (
        'company-dmz.env.' + [Guid]::NewGuid().ToString('N') + '.new')
    try {
        $created = [IO.File]::Open(
            $configTemporary,
            [IO.FileMode]::CreateNew,
            [IO.FileAccess]::Write,
            [IO.FileShare]::None)
        $created.Dispose()
        $configAcl = New-ProtectedAcl $configTemporary $false
        $configAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
            $serviceSid, 'Read', 'None', 'None', 'Allow')))
        Set-Acl -LiteralPath $configTemporary -AclObject $configAcl
        [IO.File]::WriteAllLines(
            $configTemporary,
            $envLines,
            (New-Object Text.UTF8Encoding($false)))
        Assert-NotReparsePoint $ConfigFile 'The guest configuration file'
        Move-Item -LiteralPath $configTemporary -Destination $ConfigFile -Force
    } finally {
        if (Test-Path -LiteralPath $configTemporary) {
            Remove-Item -LiteralPath $configTemporary -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($ResetOnly) {
    if (-not (Test-Path -LiteralPath $DataDir -PathType Container) -or
        -not (Test-Path -LiteralPath $ConfigFile -PathType Leaf) -or
        -not (Test-Path -LiteralPath $InstallRoot -PathType Container) -or
        -not (Test-Path -LiteralPath $ReleasesDir -PathType Container)) {
        throw 'The installed guest service is incomplete.'
    }
    Assert-NotReparsePoint $DataDir 'The guest data directory'
    Assert-NotReparsePoint $ConfigFile 'The guest configuration file'
    Assert-NotReparsePoint $InstallRoot 'The guest install root'
    Assert-NotReparsePoint $ReleasesDir 'The guest release directory'

    $registeredServiceTask = Get-ScheduledTask -TaskName $ServiceTaskName -ErrorAction SilentlyContinue
    Assert-ScheduledTaskIdentity $registeredServiceTask $serviceSid.Value 'service'
    $serviceActions = @($registeredServiceTask.Actions)
    if ($serviceActions.Count -ne 1) {
        throw 'The Company DMZ service task must have exactly one action.'
    }
    $installedRuntime = Assert-InstalledRuntime ([string]$serviceActions[0].Execute)
    Assert-ScheduledTaskAction `
        $registeredServiceTask $installedRuntime $null 'service'

    $agentTask = Get-ScheduledTask -TaskName $AgentTaskName -ErrorAction SilentlyContinue
    Assert-ScheduledTaskIdentity $agentTask $guestSid.Value 'browser-agent'
    Assert-ScheduledTaskAction `
        $agentTask $installedRuntime (Get-AgentTaskArguments) 'browser-agent'

    Write-CompanyDmzConfig
    Stop-ScheduledTask -TaskName $ServiceTaskName -ErrorAction SilentlyContinue
    Start-ScheduledTask -TaskName $ServiceTaskName
    $resetReady = $false
    for ($attempt = 0; $attempt -lt 45; $attempt++) {
        try {
            $response = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8080/api/status' -TimeoutSec 2
            if ($response.StatusCode -eq 200) { $resetReady = $true; break }
        } catch { }
        Start-Sleep -Seconds 2
    }
    if (-not $resetReady) {
        throw 'The Company DMZ service did not become ready after the credential reset.'
    }
    Write-Output 'Company DMZ portal credentials were reset without reinstalling applications.'
    exit 0
}

Set-AllowedLocalGroups $GuestUser $guestSid.Value @('Users')
Verify-LocalGroupMembership $GuestUser $guestSid.Value @('Users')
Set-AllowedLocalGroups $ServiceUser $serviceSid.Value @()
Verify-LocalGroupMembership $ServiceUser $serviceSid.Value @()

$EdgePath = @(
    (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\Edge\Application\msedge.exe'),
    (Join-Path $env:ProgramFiles 'Microsoft\Edge\Application\msedge.exe')
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if ([string]::IsNullOrWhiteSpace($EdgePath)) { throw 'Microsoft Edge is unavailable.' }

New-Item -ItemType Directory -Force -Path $InstallRoot, $ReleasesDir, $DataDir | Out-Null
$installAcl = New-ProtectedAcl $InstallRoot $true
$installAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $users, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
$installAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $serviceSid, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl -LiteralPath $InstallRoot -AclObject $installAcl

if (-not $ResetOnly) {
    $releaseId = Get-TreeHash $RuntimeDir
    $releaseDir = Join-Path $ReleasesDir $releaseId
    if (Test-Path -LiteralPath $releaseDir) {
        Remove-Item -LiteralPath $releaseDir -Recurse -Force
    }
    New-Item -ItemType Directory -Force -Path $releaseDir | Out-Null
    Copy-Item -Path (Join-Path $RuntimeDir '*') -Destination $releaseDir -Recurse -Force
    $releaseAcl = New-ProtectedAcl $releaseDir $true
    $releaseAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $users, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    $releaseAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $serviceSid, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    Set-Acl -LiteralPath $releaseDir -AclObject $releaseAcl
    $exe = Join-Path $releaseDir 'CompanyDmz.Guest.exe'
    $exeAcl = New-ProtectedAcl $exe $false
    $exeAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $users, 'ReadAndExecute', 'None', 'None', 'Allow')))
    $exeAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $serviceSid, 'ReadAndExecute', 'None', 'None', 'Allow')))
    Set-Acl -LiteralPath $exe -AclObject $exeAcl
} else {
    $exe = Get-ChildItem -LiteralPath $ReleasesDir -Filter 'CompanyDmz.Guest.exe' `
        -File -Recurse | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1 |
        ForEach-Object { $_.FullName }
    if ([string]::IsNullOrWhiteSpace($exe)) {
        throw 'The installed guest runtime is missing.'
    }
}
if (-not (Test-Path -LiteralPath $exe)) { throw 'The guest runtime executable is missing.' }

# Lock down the parent before creating any secret-bearing child. The service
# identity receives only its required data; the kiosk receives only the
# brokered request/ack/profile permissions.
$dataAcl = New-ProtectedAcl $DataDir $true
$dataAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $serviceSid, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
$dataAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $guestSid, 'ReadAndExecute', 'None', 'None', 'Allow')))
Set-Acl -LiteralPath $DataDir -AclObject $dataAcl
New-Item -ItemType Directory -Force -Path $SpoolRoot, $RequestDir, $AckDir, $QuarantineDir, `
    $RevocationDir, $BrowserProfile | Out-Null

$requestAcl = New-ProtectedAcl $RequestDir $true
$requestAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $serviceSid, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
$requestAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $guestSid, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl -LiteralPath $RequestDir -AclObject $requestAcl

$ackAcl = New-ProtectedAcl $AckDir $true
$ackAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $serviceSid, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
$ackAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $guestSid, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl -LiteralPath $AckDir -AclObject $ackAcl

$quarantineAcl = New-ProtectedAcl $QuarantineDir $true
$quarantineAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $serviceSid, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl -LiteralPath $QuarantineDir -AclObject $quarantineAcl

# The kiosk can read persistent revocations and participate in the storage
# lock, but cannot replace or delete either protected file.
$revocationAcl = New-ProtectedAcl $RevocationDir $true
$revocationAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $serviceSid, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
$revocationAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $guestSid, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl -LiteralPath $RevocationDir -AclObject $revocationAcl
if (-not (Test-Path -LiteralPath $RevocationFile -PathType Leaf)) {
    [IO.File]::WriteAllText(
        $RevocationFile,
        '{}',
        (New-Object Text.UTF8Encoding($false)))
}
$revocationFileAcl = New-ProtectedAcl $RevocationFile $false
$revocationFileAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $serviceSid, 'Modify', 'None', 'None', 'Allow')))
$revocationFileAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $guestSid, 'Read', 'None', 'None', 'Allow')))
Set-Acl -LiteralPath $RevocationFile -AclObject $revocationFileAcl

if (-not (Test-Path -LiteralPath $StorageLockFile -PathType Leaf)) {
    [IO.File]::WriteAllBytes($StorageLockFile, [byte[]]@())
}
$storageLockAcl = New-ProtectedAcl $StorageLockFile $false
$storageLockAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $serviceSid, 'Modify', 'None', 'None', 'Allow')))
$storageLockAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $guestSid, 'ReadWrite', 'None', 'None', 'Allow')))
Set-Acl -LiteralPath $StorageLockFile -AclObject $storageLockAcl

$browserAcl = New-ProtectedAcl $BrowserProfile $true
$browserAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
    $guestSid, 'Modify', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
Set-Acl -LiteralPath $BrowserProfile -AclObject $browserAcl

Write-CompanyDmzConfig

$PolicyObject = @{
    allow_private_hosts = $false
    username = $PortalUsername
    allowed_hosts = @($AllowedHosts)
    proxy_url = 'http://127.0.0.1:8081'
    browser_executable = $EdgePath
    browser_profile_directory = $BrowserProfile
    revocation_file = $RevocationFile
    storage_lock_file = $StorageLockFile
}
# Never use a predictable policy.json.new path in the service-writable data
# directory. Create the temporary file in the admin-writable install root with
# CreateNew, protect it before writing, and only then publish it atomically.
$policyTemporary = Join-Path $InstallRoot (
    'policy.' + [Guid]::NewGuid().ToString('N') + '.new')
try {
    $created = [IO.File]::Open(
        $policyTemporary,
        [IO.FileMode]::CreateNew,
        [IO.FileAccess]::Write,
        [IO.FileShare]::None)
    $created.Dispose()
    $policyAcl = New-ProtectedAcl $policyTemporary $false
    $policyAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $users, 'ReadAndExecute', 'None', 'None', 'Allow')))
    Set-Acl -LiteralPath $policyTemporary -AclObject $policyAcl
    [IO.File]::WriteAllText(
        $policyTemporary,
        ($PolicyObject | ConvertTo-Json -Depth 4),
        (New-Object Text.UTF8Encoding($false)))
    Assert-NotReparsePoint $PolicyFile 'The guest policy file'
    Move-Item -LiteralPath $policyTemporary -Destination $PolicyFile -Force
} finally {
    if (Test-Path -LiteralPath $policyTemporary) {
        Remove-Item -LiteralPath $policyTemporary -Force -ErrorAction SilentlyContinue
    }
}

# The HTTP-facing service runs under a dedicated local identity, not SYSTEM.
$mainAction = New-ScheduledTaskAction -Execute $exe -WorkingDirectory (Split-Path -Parent $exe)
$mainTrigger = New-ScheduledTaskTrigger -AtStartup
$mainSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 5 -RestartInterval (New-TimeSpan -Minutes 1)
Stop-ScheduledTask -TaskName $ServiceTaskName -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $ServiceTaskName -Action $mainAction -Trigger $mainTrigger `
    -User "$env:COMPUTERNAME\$ServiceUser" -Password $ServicePassword -RunLevel Limited `
    -Settings $mainSettings -Force | Out-Null
$registeredServiceTask = Get-ScheduledTask -TaskName $ServiceTaskName
Assert-ScheduledTaskIdentity $registeredServiceTask $serviceSid.Value 'service'
Assert-ScheduledTaskAction $registeredServiceTask $exe $null 'service'
$serviceStopped = $false
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    $taskState = (Get-ScheduledTask -TaskName $ServiceTaskName -ErrorAction SilentlyContinue).State
    if ($taskState -ne 'Running') {
        $serviceStopped = $true
        break
    }
    Start-Sleep -Milliseconds 500
}
if (-not $serviceStopped) {
    throw 'The previous Company DMZ service task did not stop cleanly.'
}
Start-ScheduledTask -TaskName $ServiceTaskName

$agentArguments = Get-AgentTaskArguments
$agentAction = New-ScheduledTaskAction -Execute $exe `
    -Argument $agentArguments `
    -WorkingDirectory (Split-Path -Parent $exe)
$agentTrigger = New-ScheduledTaskTrigger -AtLogOn -User $GuestUser
$agentPrincipal = New-ScheduledTaskPrincipal -UserId $GuestUser -LogonType Interactive -RunLevel Limited
$agentSettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 10 -RestartInterval (New-TimeSpan -Minutes 1)
Stop-ScheduledTask -TaskName $AgentTaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $AgentTaskName -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskName $AgentTaskName -Action $agentAction -Trigger $agentTrigger `
    -Principal $agentPrincipal -Settings $agentSettings -Force | Out-Null
$registeredAgentTask = Get-ScheduledTask -TaskName $AgentTaskName
Assert-ScheduledTaskIdentity $registeredAgentTask $guestSid.Value 'browser-agent'
Assert-ScheduledTaskAction `
    $registeredAgentTask $exe $agentArguments 'browser-agent'
Remove-Item -LiteralPath (Join-Path $AckDir 'agent.alive') -Force -ErrorAction SilentlyContinue

# Route Edge and native clients through the guest-local filtering proxy. The
# kiosk account is denied direct outbound access by Windows Firewall.
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' `
    -Name 'ProxyEnable' -Type DWord -Value 1
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' `
    -Name 'ProxyServer' -Type String -Value '127.0.0.1:8081'
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings' `
    -Name 'ProxyOverride' -Type String -Value ''
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Force | Out-Null
$edgeProxySettings = @{
    ProxyMode = 'fixed_servers'
    ProxyServer = 'http://127.0.0.1:8081'
    ProxyBypassList = '<-loopback>'
} | ConvertTo-Json -Compress
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' `
    -Name 'ProxySettings' -Type String -Value $edgeProxySettings
$appliedEdgeProxy = Get-ItemPropertyValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' `
    -Name 'ProxySettings' | ConvertFrom-Json
if ($appliedEdgeProxy.ProxyMode -ne 'fixed_servers' -or
    $appliedEdgeProxy.ProxyServer -ne 'http://127.0.0.1:8081' -or
    $appliedEdgeProxy.ProxyBypassList -ne '<-loopback>') {
    throw 'The Microsoft Edge fixed-proxy policy could not be verified.'
}
foreach ($deprecatedProxyPolicy in @('ProxyMode', 'ProxyServer', 'ProxyBypassList')) {
    Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' `
        -Name $deprecatedProxyPolicy -ErrorAction SilentlyContinue
}
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Name 'QuicAllowed' -Type DWord -Value 0

Get-NetFirewallRule -DisplayName 'Company DMZ Kiosk Outbound Block' -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'Company DMZ Kiosk Outbound Block' -Direction Outbound `
    -Action Block -LocalUser $guestSid.Value -Profile Any | Out-Null
if (-not (Get-NetFirewallRule -DisplayName 'Company DMZ Kiosk Outbound Block' `
        -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' })) {
    throw 'The kiosk outbound firewall rule could not be verified.'
}

# Guest Additions exposes Windows shared folders through the separate VBoxSF
# kernel driver and VBoxMRXNP network provider. VBoxService is a different
# service and must remain running for host guest-control.
$vboxSfDriver = Get-CimInstance Win32_SystemDriver -Filter "Name='VBoxSF'" `
    -ErrorAction SilentlyContinue
if ($null -ne $vboxSfDriver) {
    Set-Service -Name 'VBoxSF' -StartupType Disabled
    & "$env:SystemRoot\System32\sc.exe" stop VBoxSF 2>&1 | Out-Null
}
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' `
    -Name 'VBoxMRXNP' -ErrorAction SilentlyContinue
$vboxNetworkProvider = 'HKLM:\SYSTEM\CurrentControlSet\Services\VBoxSF\NetworkProvider'
foreach ($valueName in @('DeviceName', 'Name', 'ProviderPath')) {
    Remove-ItemProperty -Path $vboxNetworkProvider -Name $valueName `
        -ErrorAction SilentlyContinue
}
$networkProviderOrderPath = 'HKLM:\SYSTEM\CurrentControlSet\Control\NetworkProvider\Order'
try {
    $providerOrder = @(Get-ItemPropertyValue -Path $networkProviderOrderPath `
        -Name 'ProviderOrder' -ErrorAction Stop)
    $filteredProviderOrder = @($providerOrder | Where-Object { $_ -ne 'VBoxSF' })
    if ($filteredProviderOrder.Count -ne $providerOrder.Count) {
        if ($filteredProviderOrder.Count -eq 0) {
            Remove-ItemProperty -Path $networkProviderOrderPath -Name 'ProviderOrder' `
                -ErrorAction SilentlyContinue
        } else {
            Set-ItemProperty -Path $networkProviderOrderPath -Name 'ProviderOrder' `
                -Type MultiString -Value $filteredProviderOrder
        }
    }
} catch [System.Management.Automation.ItemNotFoundException] {
}
$vboxSfDriver = Get-CimInstance Win32_SystemDriver -Filter "Name='VBoxSF'" `
    -ErrorAction SilentlyContinue
if ($null -ne $vboxSfDriver -and
    ($vboxSfDriver.StartMode -ne 'Disabled' -or $vboxSfDriver.State -ne 'Stopped')) {
    throw 'The VirtualBox shared-folder kernel driver is not disabled and stopped.'
}
foreach ($valueName in @('DeviceName', 'Name', 'ProviderPath')) {
    if ($null -ne (Get-ItemPropertyValue -Path $vboxNetworkProvider -Name $valueName `
            -ErrorAction SilentlyContinue)) {
        throw "The VirtualBox shared-folder network-provider value '$valueName' is still registered."
    }
}
try {
    $providerOrder = @(Get-ItemPropertyValue -Path $networkProviderOrderPath `
        -Name 'ProviderOrder' -ErrorAction Stop)
    if ($providerOrder -contains 'VBoxSF') {
        throw 'The VirtualBox shared-folder network provider is still in the provider order.'
    }
} catch [System.Management.Automation.ItemNotFoundException] {
}
$vboxGuestService = Get-Service -Name 'VBoxService' -ErrorAction SilentlyContinue
if ($null -eq $vboxGuestService -or $vboxGuestService.Status -ne 'Running') {
    throw 'VirtualBox Guest Additions control service is not running.'
}

# Remove unnecessary remote-management listeners on the fresh appliance.
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' `
    -Name 'fDenyTSConnections' -Type DWord -Value 1
Stop-Service -Name WinRM -Force -ErrorAction SilentlyContinue
Set-Service -Name WinRM -StartupType Disabled -ErrorAction SilentlyContinue
Stop-Service -Name RemoteRegistry -Force -ErrorAction SilentlyContinue
Set-Service -Name RemoteRegistry -StartupType Disabled -ErrorAction SilentlyContinue
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' `
    -Name 'fAllowToGetHelp' -Type DWord -Value 0 -ErrorAction SilentlyContinue
Set-NetFirewallProfile -Profile Domain, Private, Public `
    -DefaultInboundAction Block -DefaultOutboundAction Allow

$ipv4Address = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object { $_.IPAddress -eq '10.0.2.15' -and $_.PrefixOrigin -eq 'Dhcp' } |
    Select-Object -First 1
if ($null -eq $ipv4Address) {
    throw 'The VirtualBox NAT interface did not receive the expected 10.0.2.15 address.'
}
Get-NetFirewallRule -DisplayName 'Company DMZ NAT Management' -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'Company DMZ NAT Management' -Direction Inbound -Action Allow `
    -Protocol TCP -LocalPort 8080 -RemoteAddress 10.0.2.2 -Profile Any | Out-Null

try {
    Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false
    $defender = Get-MpComputerStatus
    if (-not $defender.AntivirusEnabled -or
        -not $defender.RealTimeProtectionEnabled -or
        -not $defender.BehaviorMonitorEnabled) {
        throw 'Microsoft Defender real-time protection is not fully enabled.'
    }
} catch {
    throw "Microsoft Defender could not be verified: $($_.Exception.Message)"
}

if (-not $ResetOnly) {
    $companyAppsLog = Join-Path $DataDir 'company-apps-install.log'
    "Company apps installation started: $(Get-Date -Format o)" |
        Out-File -Append -LiteralPath $companyAppsLog
    $winget = Get-Command winget.exe -ErrorAction SilentlyContinue
    if ($null -ne $winget) {
        foreach ($packageId in @('Microsoft.Teams', 'Microsoft.Outlook')) {
            & $winget.Source install --id $packageId --exact --source winget --scope machine `
                --accept-source-agreements --accept-package-agreements --silent 2>&1 |
                Out-File -Append -LiteralPath $companyAppsLog
            if ($LASTEXITCODE -ne 0) {
                "winget could not install $packageId (exit $LASTEXITCODE); web access remains available." |
                    Out-File -Append -LiteralPath $companyAppsLog
            }
        }
    } else {
        'winget is unavailable; install Microsoft Teams and Outlook inside the guest.' |
            Out-File -Append -LiteralPath $companyAppsLog
    }
    "Company apps installation finished: $(Get-Date -Format o)" |
        Out-File -Append -LiteralPath $companyAppsLog

    # Direct application shortcuts would bypass the authenticated queue and
    # session-cancellation boundary. Remove any shortcuts created by an
    # earlier appliance version; applications are launched only from the
    # portal.
    $commonDesktop = Join-Path $env:Public 'Desktop'
    Remove-Item -LiteralPath (Join-Path $commonDesktop 'Microsoft Teams.lnk') `
        -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath (Join-Path $commonDesktop 'Company Mail.lnk') `
        -Force -ErrorAction SilentlyContinue

    # The current unattended session uses the Administrator account. Configure
    # a one-time switch to the non-administrative kiosk, then reboot. A SYSTEM
    # task removes the Winlogon password immediately after the first logon.
    $winlogonPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    Set-ItemProperty -Path $winlogonPath -Name 'AutoAdminLogon' -Type String -Value '1'
    Set-ItemProperty -Path $winlogonPath -Name 'DefaultUserName' -Type String -Value $GuestUser
    Set-ItemProperty -Path $winlogonPath -Name 'DefaultDomainName' -Type String -Value $env:COMPUTERNAME
    Set-ItemProperty -Path $winlogonPath -Name 'DefaultPassword' -Type String -Value $GuestPassword
    Set-ItemProperty -Path $winlogonPath -Name 'DontDisplayLastUserName' -Type DWord -Value 1

    Unregister-ScheduledTask -TaskName 'CompanyDMZClearAutologonPassword' `
        -Confirm:$false -ErrorAction SilentlyContinue
    $clearCommand = "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'AutoAdminLogon' -Type String -Value '0'; Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'DefaultPassword' -Force -ErrorAction SilentlyContinue"
    $clearAction = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoLogo -NoProfile -NonInteractive -Command `"$clearCommand`""
    $clearTrigger = New-ScheduledTaskTrigger -AtLogOn
    $clearPrincipal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName 'CompanyDMZClearAutologonPassword' -Action $clearAction `
        -Trigger $clearTrigger -Principal $clearPrincipal -Force | Out-Null
}

$ready = $false
for ($attempt = 0; $attempt -lt 45; $attempt++) {
    try {
        $response = Invoke-WebRequest -UseBasicParsing -Uri 'http://127.0.0.1:8080/api/status' -TimeoutSec 2
        if ($response.StatusCode -eq 200) { $ready = $true; break }
    } catch { }
    Start-Sleep -Seconds 2
}
if (-not $ready) {
    throw 'The Company DMZ service did not become ready. Inspect task CompanyDMZService.'
}

if ($ResetOnly) {
    Write-Output 'Company DMZ portal credentials were reset without reinstalling applications.'
    exit 0
}

Write-Output 'Company DMZ service is ready; rebooting into the isolated kiosk session.'
& "$env:SystemRoot\System32\shutdown.exe" /r /t 20 /d p:4:1 /c 'Company DMZ kiosk activation'
if ($LASTEXITCODE -ne 0) {
    throw 'The guest could not schedule its kiosk activation reboot.'
}
