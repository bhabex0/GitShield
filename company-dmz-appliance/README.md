# Company DMZ Appliance

A standalone Windows setup executable that provisions an isolated Oracle VirtualBox appliance for approved company applications. It supports:

- **Debian 13** with Firefox ESR and Microsoft Teams/Outlook web applications.
- **Windows 11 Pro** with Microsoft Edge and in-guest native Teams/Outlook installation when `winget` is available.
- A host-local management portal, a separate non-administrative kiosk account, guest-side browser launch brokering, encrypted VM disks, and lifecycle commands.

The setup is a native .NET executable. It does **not** run the appliance from a Python server.

## Release artifact

The distributable files are generated under `artifacts\release`:

```text
artifacts\release\CompanyDmz-Setup-1.0.0-win-x64.exe
artifacts\release\CompanyDmz-Setup-1.0.0-win-x64.exe.sha256
```

Verify the binary before use:

```powershell
Get-FileHash -Algorithm SHA256 .\CompanyDmz-Setup-1.0.0-win-x64.exe
Get-Content .\CompanyDmz-Setup-1.0.0-win-x64.exe.sha256
```

The current build was tested against **Oracle VirtualBox 7.2.22r175245**. VirtualBox 7.2 is required.

## Prerequisites

### Host

- Windows 10/11 x64.
- Oracle VirtualBox 7.2, with Guest Additions support.
- At least 6 GiB of RAM available to the VM and approximately 70 GiB of free disk space.
- A VirtualBox installation that does not require Group Policy or MDM to permit the requested VM configuration.

The setup binary is self-contained; the .NET runtime does not need to be installed on the host.

### Debian

Debian is downloaded by default from the official Debian image service. This build uses the pinned Debian 13.7.0 amd64 netinst image and verifies it against the digest embedded in the setup executable:

```text
a7ef94ac2fb9a7fec454552abd629b7cc9d5155c886165a45649f5ce6167e355
```

A newer Debian point release is not selected automatically because the setup does not contain a trusted digest for it. A local image may instead be supplied:

```powershell
CompanyDmz-Setup-1.0.0-win-x64.exe debian `
  --iso C:\Images\debian-13.7.0-amd64-netinst.iso `
  --sha256 <expected-sha256>
```

When a local ISO is supplied, the setup records and verifies its hash but cannot independently prove that the file came from Debian unless the user supplies a trusted expected digest.

### Windows 11

Windows provisioning requires a **user-supplied official Windows 11 Pro ISO**. Obtain it through the official Microsoft download or your organization's licensed media process. The setup accepts:

```powershell
CompanyDmz-Setup-1.0.0-win-x64.exe windows `
  --iso C:\Images\Windows11_24H2_English_x64.iso `
  --sha256 <trusted-sha256> `
  --key <product-key>
```

- If `--image-index` is omitted, the setup uses VirtualBox's machine-readable unattended detection to select a Windows 11 Pro image.
- `--no-key` installs without entering a product key.
- A product key is optional but Windows remains unactivated without one.
- Windows licensing, activation, and compliance with Microsoft's license terms remain the user's responsibility.
- A product key passed with `--key` is transiently visible in local process arguments because VirtualBox does not provide an unattended key-file option. Prefer an organization-managed licensing process on systems where command-line inspection is a concern.
- Microsoft Teams and Outlook package installation is attempted **inside the guest** with `winget`. The setup does not install company applications on the host.

## Quick start

### Debian

```powershell
.\CompanyDmz-Setup-1.0.0-win-x64.exe debian
```

After installation, open:

```text
http://127.0.0.1:18080/
```

The management portal username is `dmzadmin`. The default `credentials` command displays account names and the portal URL but hides passwords. To display the generated secrets from the DPAPI-protected local receipt:

```powershell
.\CompanyDmz-Setup-1.0.0-win-x64.exe credentials debian --show-secrets
```

Secret output is printed to the console. Do not paste it into tickets, chat, logs, or shell transcripts.

### Debian and Windows

```powershell
.\CompanyDmz-Setup-1.0.0-win-x64.exe both `
  --windows-iso C:\Images\Windows11_24H2_English_x64.iso
```

The default host portal ports are:

| Variant | Portal |
|---|---|
| Debian | `http://127.0.0.1:18080/` |
| Windows | `http://127.0.0.1:18081/` |

## CLI

```text
CompanyDmz.Setup.exe debian [--iso <debian.iso>] [--sha256 <hash>]
CompanyDmz.Setup.exe windows --iso <official-win11.iso> [--sha256 <hash>] [--key <product-key>]
CompanyDmz.Setup.exe both --windows-iso <official-win11.iso> [--windows-key <key>]
CompanyDmz.Setup.exe status
CompanyDmz.Setup.exe start [debian|windows|both] [--gui]
CompanyDmz.Setup.exe stop [debian|windows|both]
CompanyDmz.Setup.exe remove [debian|windows|both] [--purge]
CompanyDmz.Setup.exe credentials [debian|windows|both]
CompanyDmz.Setup.exe reset-credentials [debian|windows|both]
CompanyDmz.Setup.exe version
CompanyDmz.Setup.exe self-test
```

Useful options:

| Option | Meaning |
|---|---|
| `--portal-port <port>` | Base host port; default `18080`. `both` assigns the next port to Windows. |
| `--memory-mb <MiB>` | Guest memory; default `6144`, minimum `4096`. |
| `--disk-size-gb <GiB>` | Virtual disk size; default and minimum `64`. |
| `--timeout-minutes <min>` | Guest installation/provisioning timeout; default `90`. |
| `--allowed-hosts <list>` | Comma-separated destination hostname allowlist. |
| `--image-index <index>` | Explicit Windows image index. |
| `--no-prompt` | Never prompt for the Windows ISO or product key. |
| `--no-key` | Do not prompt for a Windows product key. |
| `--show-secrets` | With `credentials`, display stored local passwords. Use only on a trusted console. |
| `--vbox <path>` | Explicit `VBoxManage.exe` path. |
| `--verbose` | Print the full exception chain. |

`remove` deletes the managed VM and its disk. Without `--purge`, it retains the DPAPI-protected credential receipt and cached verified ISO. With `--purge`, it also removes that receipt and a cached ISO managed by the setup.

## Architecture

```text
Host browser
    |
    | HTTP, bound only to 127.0.0.1
    v
VirtualBox NAT port forward
    |
    | Guest service on 10.0.2.15:8080
    v
Privileged guest service
    |-- validates sessions, CSRF, URLs, and workspace data
    |-- writes service-owned launch requests
    |-- owns audit and revocation state
    |
    v
Non-administrative desktop agent
    |-- reads requests but cannot create or delete them
    |-- atomically claims each request
    |-- starts the approved browser
    `-- writes terminal acknowledgements
             |
             v
      Guest-local filtering proxy
      |-- hostname allowlist
      |-- rejects private/reserved/special-purpose addresses
      |-- pins the validated IPv4 destination
      `-- supports HTTPS CONNECT on port 443 only
```

### Portal port model

The guest portal always listens on guest TCP port `8080`. `--portal-port` selects the **host-side public port** exposed through the exact VirtualBox NAT rule:

```text
127.0.0.1:<host-port> -> 10.0.2.15:8080
```

The guest service validates the request host against that public port to resist DNS-rebinding and confused-host requests. `both` assigns the base port to Debian and the next port to Windows. Changing the public port does not change the guest listener or filtering-proxy port.

### Host-side data

Host state is stored under:

```text
%LOCALAPPDATA%\CompanyDmz\
├── state.json          # non-secret VM/provisioning metadata
├── credentials.bin     # DPAPI-protected generated local credentials
├── isos\               # cached verified Debian image
├── vms\                # managed VM disks
├── vbox-profile\       # isolated VirtualBox configuration and service log
├── diagnostics\        # credential-free failure evidence
└── work\               # transient provisioning workspace
```

`credentials.bin` is encrypted with Windows DPAPI for the Windows user who ran the setup. It contains only generated local portal, guest-administrator, kiosk, Windows service-identity, and VM-encryption credentials. It does **not** contain Microsoft/company account credentials.

### Guest-side data

Linux uses `/etc/company-dmz`, `/var/lib/company-dmz`, and `/var/log/company-dmz`. Windows uses `%ProgramData%\CompanyDMZ` and `%ProgramFiles%\CompanyDMZ`.

The Linux portal service runs as the dedicated non-login `companydmz` account. The Windows portal service runs as the dedicated non-administrative `CompanyDmzSvc` account. The interactive `dmzkiosk` account is non-administrative on both variants and has no access to guest service secrets. Provisioning administrators remain `dmzadmin` on Debian and `Administrator` on Windows.

## Credential custody

There are three separate credential classes:

1. **Portal credentials** — generated by the setup for the local management portal.
2. **Guest OS and kiosk credentials** — generated locally for guest administration and the interactive kiosk.
3. **Company application credentials** — entered by the user in the guest browser or native Teams/Outlook client.

Only the first two classes are stored in the host-side DPAPI receipt. Company application credentials are never requested by the setup and are never stored host-side by this appliance.

The setup does place generated local credentials in transient host provisioning files while Guest Additions control is active. Those files are deleted in `finally` cleanup paths, but storage-device forensics can still recover remnants from unencrypted host storage. Use full-disk encryption and restrictive host access.

## Security controls

### VirtualBox boundary

- NAT-only networking; no bridged, host-only, or externally bound guest interface.
- The management forward binds to host loopback `127.0.0.1` only.
- VirtualBox full-VM encryption uses AES-256. The setup uses Oracle's documented `encryptvm addpassword` operation before a stopped VM is started, and does not pass encryption passwords to `showvminfo` or `startvm`.
- Windows enables UEFI Secure Boot and enrolls the Microsoft and Oracle signing certificates.
- Clipboard, drag-and-drop, USB passthrough/card-reader access, VRDE, video recording, and automatic VM start are disabled.
- No per-VM shared folder is configured.

### Guest boundary

- The service-owned data paths and the non-administrative kiosk account are separated.
- The kiosk can read, but cannot write or delete, the service-owned request directory.
- The kiosk can write only its acknowledgement directory; malformed evidence is quarantined by the privileged service in a directory inaccessible to the kiosk.
- Launch requests are bound to a session and expiry and are cancelled on logout.
- A create-only durable claim prevents duplicate browser launches after an agent restart. A crash after the claim is intentionally treated as **at-most-once**: the request is not silently relaunched.
- Private/reserved destination rejection is unconditional. There is no supported option to enable private hosts.
- DNS answers containing any special-purpose IPv4/IPv6 address are rejected. The filtering proxy uses validated IPv4 destinations only, preventing IPv6/NAT64 translation paths from bypassing the policy.
- Linux blocks the `vboxsf` module and removes the kiosk from the shared-folder group. Windows disables the separate `VBoxSF` kernel driver/network provider while retaining `VBoxService` for Guest Additions control.
- Firefox and Edge proxy policy is pinned to the guest-local filtering proxy. Chromium's implicit loopback bypass is explicitly removed.
- Linux and Windows deny direct outbound traffic from the kiosk identity while permitting loopback access to the filtering proxy.
- The portal uses signed, expiring sessions, CSRF protection, PBKDF2 password hashing, bounded login throttling, restrictive browser headers, and durable audit/revocation state.

## Isolation guarantees and limits

This appliance provides **risk reduction and a strong administrative boundary**. It does not guarantee that a compromised guest can never affect the host.

Important limits include:

- A successful guest-kernel or privileged-guest compromise can attack the VirtualBox process, shared folders, or the host.
- The isolated `VBOX_USER_HOME` directory is an administrative separation inside the same Windows user account, not a separate security principal. Malware or an administrator running as that Windows user can access the profile, VM media, service log, and DPAPI-protected receipt.
- VirtualBox's hypervisor boundary is a security boundary, not an absolute guarantee against future VirtualBox or host-kernel vulnerabilities.
- The setup executable is not Authenticode-signed. Verify the published SHA-256 receipt and obtain the binary through a trusted channel before running it.
- The setup cannot protect the host from malicious media or a tampered guest ISO/image when the user cannot verify its provenance.
- The host-to-guest management link uses HTTP. It is reachable only through the host-local NAT forward and guest firewall, but it is not independently TLS-encrypted. The VirtualBox NAT leg is therefore treated as a trusted host boundary.
- The setup does not change VirtualBox's global shared-folder mappings because they may belong to unrelated VMs. `status` reports any global mapping as a warning.
- Browser traffic policy does not replace endpoint security, patching, application allowlisting inside Microsoft services, or organizational conditional-access policy.
- The guest filtering proxy is enforced for the managed browsers. Native Teams or Outlook clients are not guaranteed to use the browser proxy and can have different update, authentication, or background-network behavior. On Windows, direct kiosk egress is blocked, so a native client may not connect even when installation succeeds.
- Company applications may redirect to additional Microsoft-owned hosts. The default allowlist is broad enough for common Microsoft 365 flows; narrow it to the organization's actual dependencies when known.
- A user with administrative access to the guest can alter guest configuration. The kiosk account is intentionally non-administrative, but privileged guest recovery is available to the administrator.
- A compromised kiosk process can write misleading launch acknowledgements because the acknowledgement directory must be writable by the desktop agent. The service validates identity, status, and state transitions, but an acknowledgement is not cryptographic proof that a browser displayed content.

### Global shared-folder warning

VirtualBox currently has at least one global shared folder on the development host. The setup deliberately does not modify it because doing so could break an unrelated VM. Debian blocks `vboxsf`; Windows disables its shared-folder driver. Nevertheless, complete host-folder isolation cannot be claimed while a global mapping remains configured.

For a deployment where no other VM needs global shares, remove them with VirtualBox's own management UI or `VBoxManage sharedfolder remove --name <name>`, then verify with:

```powershell
& 'C:\Program Files\Oracle\VirtualBox\VBoxManage.exe' list sharedfolders
```

## Recovery and operations

### Start and stop

```powershell
.\CompanyDmz-Setup-1.0.0-win-x64.exe start debian --gui
.\CompanyDmz-Setup-1.0.0-win-x64.exe stop debian
```

`stop` first requests ACPI shutdown. If the guest does not acknowledge it within two minutes, the setup powers the VM off.

### Inspect status

```powershell
.\CompanyDmz-Setup-1.0.0-win-x64.exe status
```

The output includes the tracked VM state, provisioning phase, encryption state, portal URL, and any VirtualBox global shared-folder warning.

### Reset the portal password

```powershell
.\CompanyDmz-Setup-1.0.0-win-x64.exe reset-credentials debian
```

This starts the VM if needed, reprovisions the guest service with a new portal password and session secret, and updates the DPAPI receipt. It does not reset Microsoft/company application credentials.

### Recover a failed installation

A failed install is intentionally preserved for diagnostics. The state file records the failed phase. After inspecting the guest, remove it before retrying:

```powershell
.\CompanyDmz-Setup-1.0.0-win-x64.exe remove debian
.\CompanyDmz-Setup-1.0.0-win-x64.exe debian
```

Do not unregister or modify unrelated VirtualBox VMs. The setup refuses to adopt an existing VM with a managed name.

### Backup and restore

Do not copy a running encrypted VDI as a backup. Stop the VM first and use VirtualBox's supported clone/export or snapshot workflow. Protect exported media because they can contain browser profiles, session cookies, and company application data.

A host DPAPI receipt cannot be decrypted by another Windows user or restored on another computer without the appropriate DPAPI key material. Treat `credentials.bin` as sensitive.

## Validation

The setup's `self-test` command verifies:

- Windows DPAPI protect/unprotect round-trip behavior.
- VirtualBox command execution and CRLF-safe VM discovery.
- Reserved fully qualified unattended hostnames.
- LF-only guest provisioning manifests.
- Current embedded Linux and Windows installer content.
- Embedded Windows guest address, URL, launch-claim, and quarantine tests.

The guest self-test exercises special/private address vectors, HTTPS/allowlist rules, malformed-request quarantine, atomic concurrent launch claims, and terminal acknowledgement consumption.

A full Windows image test requires a licensed official Windows 11 Pro ISO and must be performed on the target VirtualBox version. A full Debian validation must confirm Guest Additions control, portal login, agent heartbeat, browser launch, firewall isolation, encryption, reboot persistence, lifecycle commands, staging cleanup, ISO detachment, and credential reset.

## Building from source

Prerequisites:

- .NET 10 SDK.
- PowerShell 7 or Windows PowerShell 5.1.
- Oracle VirtualBox 7.2 for the setup self-test.

```powershell
.\build-release.ps1 -DotNetPath C:\Path\To\dotnet.exe
```

The build publishes self-contained Windows and Linux guest payloads, embeds them and the installers in the setup executable, runs setup self-tests, and writes the SHA-256 receipt.

Do not edit the APK pentest project at `C:\Users\bhabe\Documents\PROJECTS\apk-pentest-platform\run.py`; it is unrelated to this appliance.

## References

- Oracle VirtualBox manual: <https://www.virtualbox.org/manual/>
- Debian CD image verification: <https://www.debian.org/CD/verify>
- Microsoft Edge `ProxySettings` policy: <https://learn.microsoft.com/deployedge/microsoft-edge-policies/proxysettings>
- Microsoft `New-NetFirewallRule`: <https://learn.microsoft.com/powershell/module/netsecurity/new-netfirewallrule>
- IANA IPv4 Special-Purpose Address Registry: <https://www.iana.org/assignments/iana-ipv4-special-registry/>
- IANA IPv6 Special-Purpose Address Registry: <https://www.iana.org/assignments/iana-ipv6-special-registry/>
