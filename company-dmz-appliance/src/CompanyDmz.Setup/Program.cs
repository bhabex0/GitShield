using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using CompanyDmz.Setup;

var parsed = CliArguments.Parse(args);
if (parsed.ShowHelp || parsed.Command.Length == 0)
{
    PrintHelp();
    return parsed.Command.Length == 0 && !parsed.ShowHelp ? 2 : 0;
}

using var cancellation = new CancellationTokenSource();
Console.CancelKeyPress += (_, eventArgs) =>
{
    eventArgs.Cancel = true;
    cancellation.Cancel();
};

try
{
    var paths = new AppPaths();
    var stateStore = new StateStore(paths.StateFile);
    var credentialStore = new CredentialStore(paths.CredentialFile);
    VirtualBoxClient? virtualBox = null;
    Provisioner? provisioner = null;
    PayloadManager? payloadManager = null;
    if (!string.Equals(parsed.Command, "credentials", StringComparison.OrdinalIgnoreCase))
    {
        virtualBox = new VirtualBoxClient(
            parsed.GetOption("--vbox"),
            paths.VirtualBoxProfileRoot,
            paths.VmRoot);
        virtualBox.EnsureSupportedVersion();
        payloadManager = new PayloadManager();
        provisioner = new Provisioner(
            paths,
            stateStore,
            credentialStore,
            virtualBox,
            payloadManager);
    }

    switch (parsed.Command)
    {
        case "debian":
            virtualBox!.EnsureProfileAvailable();
            await InstallSingleAsync(
                provisioner!,
                ApplianceVariant.Debian,
                parsed,
                cancellation.Token);
            break;
        case "windows":
            virtualBox!.EnsureProfileAvailable();
            await InstallSingleAsync(
                provisioner!,
                ApplianceVariant.Windows,
                parsed,
                cancellation.Token);
            break;
        case "both":
            virtualBox!.EnsureProfileAvailable();
            await InstallBothAsync(provisioner!, parsed, cancellation.Token);
            break;
        case "status":
            virtualBox!.EnsureProfileAvailable();
            PrintStatus(provisioner!);
            break;
        case "start":
            virtualBox!.EnsureProfileAvailable();
            using (var operation = OperationLock.Acquire())
            {
                foreach (var variant in SelectVariants(parsed))
                {
                    provisioner!.StartLocked(variant, parsed.GetFlag("--gui"));
                }
            }
            break;
        case "stop":
            virtualBox!.EnsureProfileAvailable();
            using (var operation = OperationLock.Acquire())
            {
                foreach (var variant in SelectVariants(parsed))
                {
                    provisioner!.StopLocked(variant);
                }
            }
            break;
        case "remove":
            virtualBox!.EnsureProfileAvailable();
            using (var operation = OperationLock.Acquire())
            {
                foreach (var variant in SelectVariants(parsed))
                {
                    provisioner!.RemoveLocked(variant, parsed.GetFlag("--purge"));
                }
            }
            break;
        case "credentials":
            PrintCredentials(
                stateStore,
                credentialStore,
                SelectVariants(parsed),
                parsed.GetFlag("--show-secrets"));
            break;
        case "reset-credentials":
            virtualBox!.EnsureProfileAvailable();
            foreach (var variant in SelectVariants(parsed))
            {
                await provisioner!.ResetPortalCredentialAsync(variant);
            }
            break;
        case "version":
            Console.WriteLine($"CompanyDmz.Setup {typeof(Program).Assembly.GetName().Version?.ToString() ?? "1.0.0"}");
            Console.WriteLine($"VirtualBox: {virtualBox!.Version()}");
            break;
        case "self-test":
            virtualBox!.EnsureProfileAvailable();
            RunSelfTest(virtualBox!, payloadManager!);
            break;
        default:
            Console.Error.WriteLine($"Unknown command '{parsed.Command}'.");
            PrintHelp();
            return 2;
    }
    return 0;
}
catch (OperationCanceledException)
{
    Console.Error.WriteLine("Operation cancelled.");
    return 130;
}
catch (Exception exception)
{
    Console.Error.WriteLine("ERROR: " + exception.Message);
    if (parsed.GetFlag("--verbose"))
    {
        Console.Error.WriteLine(exception);
    }
    return 1;
}

static async Task InstallSingleAsync(
    Provisioner provisioner,
    ApplianceVariant variant,
    CliArguments parsed,
    CancellationToken cancellationToken)
{
    var request = BuildInstallRequest(variant, parsed);
    await provisioner!.InstallAsync(variant, request, cancellationToken).ConfigureAwait(false);
}

static async Task InstallBothAsync(
    Provisioner provisioner,
    CliArguments parsed,
    CancellationToken cancellationToken)
{
    var windowsIso = parsed.GetOption("--windows-iso");
    var windowsSha256 = parsed.GetOption("--windows-sha256");
    if (string.IsNullOrWhiteSpace(windowsIso) && !parsed.GetFlag("--no-prompt"))
    {
        Console.Write("Path to an official Windows 11 Pro ISO: ");
        windowsIso = Console.ReadLine();
    }
    if (string.IsNullOrWhiteSpace(windowsIso) || !File.Exists(windowsIso))
    {
        throw new InvalidOperationException(
            "Windows 11 requires a user-supplied official ISO. Specify --windows-iso <path>.");
    }
    if (string.IsNullOrWhiteSpace(windowsSha256))
    {
        throw new InvalidOperationException(
            "The 'both' command requires a trusted --windows-sha256 digest.");
    }

    var basePort = parsed.GetInt("--portal-port", 18080);
    if (basePort is < 1024 or > 65533)
    {
        throw new ArgumentOutOfRangeException(
            nameof(basePort),
            "The 'both' portal base port must be between 1024 and 65533.");
    }
    var debianRequest = BuildInstallRequest(ApplianceVariant.Debian, parsed) with
    {
        IsoPath = parsed.GetOption("--debian-iso") ?? parsed.GetOption("--iso"),
        IsoSha256 = parsed.GetOption("--debian-sha256") ?? parsed.GetOption("--sha256"),
        PortalPort = basePort,
    };
    var windowsRequest = BuildInstallRequest(ApplianceVariant.Windows, parsed) with
    {
        IsoPath = windowsIso,
        IsoSha256 = windowsSha256,
        ProductKey = parsed.GetOption("--windows-key") ?? parsed.GetOption("--key"),
        PortalPort = basePort + 1,
    };

    using var operation = OperationLock.Acquire();
    await provisioner!.InstallLockedAsync(ApplianceVariant.Debian, debianRequest, cancellationToken)
        .ConfigureAwait(false);
    await provisioner!.InstallLockedAsync(ApplianceVariant.Windows, windowsRequest, cancellationToken)
        .ConfigureAwait(false);
}

static InstallRequest BuildInstallRequest(
    ApplianceVariant variant,
    CliArguments parsed)
{
    var isoPath = variant == ApplianceVariant.Windows
        ? parsed.GetOption("--iso") ?? parsed.GetOption("--windows-iso")
        : parsed.GetOption("--iso") ?? parsed.GetOption("--debian-iso");
    var isoSha256 = variant == ApplianceVariant.Windows
        ? parsed.GetOption("--windows-sha256") ?? parsed.GetOption("--sha256")
        : parsed.GetOption("--debian-sha256") ?? parsed.GetOption("--sha256");
    var productKey = variant == ApplianceVariant.Windows
        ? parsed.GetOption("--key") ?? parsed.GetOption("--windows-key")
        : null;
    if (variant == ApplianceVariant.Windows
        && string.IsNullOrWhiteSpace(productKey)
        && !parsed.GetFlag("--no-prompt")
        && !parsed.GetFlag("--no-key"))
    {
        productKey = ReadMaskedSecret("Windows 11 Pro product key (press Enter to install unactivated): ");
        if (string.IsNullOrWhiteSpace(productKey))
        {
            productKey = null;
        }
    }

    var portalPort = parsed.GetInt("--portal-port", 18080);
    var memory = parsed.GetInt("--memory-mb", 6144);
    var disk = parsed.GetInt("--disk-size-gb", 64);
    var timeout = parsed.GetInt("--timeout-minutes", 90);
    if (portalPort is < 1024 or > 65534)
    {
        throw new ArgumentOutOfRangeException(nameof(portalPort), "The portal port must be between 1024 and 65534.");
    }
    if (memory < 4096)
    {
        throw new ArgumentOutOfRangeException(nameof(memory), "Windows 11 requires at least 4096 MiB of guest memory.");
    }
    if (disk < 64)
    {
        throw new ArgumentOutOfRangeException(nameof(disk), "Windows 11 requires at least 64 GiB of virtual storage.");
    }
    if (timeout < 15)
    {
        throw new ArgumentOutOfRangeException(nameof(timeout), "The provisioning timeout must be at least 15 minutes.");
    }
    var imageIndex = parsed.GetNullableInt("--image-index");
    var allowedHosts = parsed.GetOption("--allowed-hosts")?
        .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
    if (allowedHosts is { Length: 0 })
    {
        throw new ArgumentException("--allowed-hosts must contain at least one hostname pattern.");
    }
    foreach (var hostPattern in allowedHosts ?? [])
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(hostPattern, "^[A-Za-z0-9.*-]+$")
            || hostPattern == "*")
        {
            throw new ArgumentException($"Invalid destination hostname pattern '{hostPattern}'.");
        }
    }
    return new InstallRequest(
        isoPath,
        isoSha256,
        productKey,
        imageIndex,
        portalPort,
        memory,
        disk,
        timeout,
        allowedHosts);
}

static IReadOnlyList<ApplianceVariant> SelectVariants(CliArguments parsed)
{
    if (parsed.Positionals.Count == 0)
    {
        return ApplianceVariants.All;
    }
    if (parsed.Positionals.Count > 1)
    {
        throw new ArgumentException("Specify at most one variant: debian, windows, or both.");
    }
    var value = parsed.Positionals[0].ToLowerInvariant();
    return value == "both"
        ? ApplianceVariants.All
        : [ApplianceVariants.Parse(value)];
}

static void PrintStatus(Provisioner provisioner)
{
    var results = provisioner!.Status();
    if (results.Count == 0)
    {
        Console.WriteLine("No Company DMZ appliances are installed.");
    }
    foreach (var result in results)
    {
        var (_, state, vmState, encryption, exists) = result;
        Console.WriteLine($"{state.Variant.ToUpperInvariant()}:");
        Console.WriteLine($"  VM: {state.VmName} ({(exists ? vmState : "missing")})");
        Console.WriteLine($"  Provisioning: {state.Phase}");
        Console.WriteLine($"  Encryption: {encryption}");
        Console.WriteLine($"  Portal: http://127.0.0.1:{state.PortalPort}/");
    }
    var isolatedShares = provisioner!.GlobalSharedFolderNames();
    if (isolatedShares.Count > 0)
    {
        Console.WriteLine();
        Console.WriteLine(
            "WARNING: The isolated appliance profile contains shared-folder mappings: " +
            string.Join(", ", isolatedShares));
        Console.WriteLine("This is unexpected and should be investigated before starting the appliance.");
    }
}

static void PrintCredentials(
    StateStore stateStore,
    CredentialStore credentialStore,
    IReadOnlyList<ApplianceVariant> variants,
    bool showSecrets)
{
    ApplianceStateDocument state;
    var stateAvailable = true;
    try
    {
        state = stateStore.Load();
    }
    catch (Exception exception) when (
        exception is IOException or UnauthorizedAccessException or InvalidDataException)
    {
        // Credential recovery must remain available even if the non-secret
        // lifecycle state is damaged. The receipt is the authoritative source
        // for the generated credentials.
        state = new ApplianceStateDocument();
        stateAvailable = false;
    }
    var receipt = credentialStore.Load();
    foreach (var variant in variants)
    {
        if (!receipt.Appliances.TryGetValue(variant.Key(), out var credentials))
        {
            Console.WriteLine($"{variant.Key().ToUpperInvariant()}: no DPAPI-protected credential receipt exists.");
            Console.WriteLine();
            continue;
        }
        Console.WriteLine($"{variant.Key().ToUpperInvariant()} credentials (DPAPI-protected receipt):");
        Console.WriteLine($"  Portal username: {credentials.PortalUsername}");
        Console.WriteLine($"  Guest OS administrator: {credentials.GuestUsername}");
        Console.WriteLine($"  Kiosk username: {credentials.KioskUsername}");
        if (!string.IsNullOrWhiteSpace(credentials.ServiceUsername))
        {
            Console.WriteLine($"  Guest service username: {credentials.ServiceUsername}");
        }
        if (state.Appliances.TryGetValue(variant.Key(), out var appliance))
        {
            Console.WriteLine($"  Portal URL: http://127.0.0.1:{appliance.PortalPort}/");
        }
        else
        {
            Console.WriteLine("  Portal URL: unavailable (the appliance is not tracked in state.json)");
        }
        if (showSecrets)
        {
            Console.WriteLine($"  Portal password: {credentials.PortalPassword}");
            Console.WriteLine($"  Guest OS administrator password: {credentials.GuestPassword}");
            Console.WriteLine($"  Kiosk password: {credentials.KioskPassword}");
            if (!string.IsNullOrWhiteSpace(credentials.ServicePassword))
            {
                Console.WriteLine($"  Guest service password: {credentials.ServicePassword}");
            }
            Console.WriteLine($"  VM encryption password: {credentials.EncryptionPassword}");
            Console.WriteLine("Keep this output private.");
        }
        else
        {
            Console.WriteLine("  Secrets hidden. Re-run with --show-secrets to display them.");
        }
        if (receipt.PendingAppliances.ContainsKey(variant.Key()))
        {
            Console.WriteLine(
                "  WARNING: A pending credential reset exists; run reset-credentials to reconcile it.");
        }
        Console.WriteLine("Company Teams/mail credentials are not stored here.");
        Console.WriteLine();
    }
}

static void RunSelfTest(VirtualBoxClient virtualBox, PayloadManager payloadManager)
{
    var probe = RandomNumberGenerator.GetBytes(64);
    byte[]? protectedProbe = null;
    byte[]? unprotectedProbe = null;
    var payloadRoot = Path.Combine(
        Path.GetTempPath(),
        "CompanyDmz.Setup-self-test-" + Guid.NewGuid().ToString("N"));
    PayloadLayout? payload = null;
    try
    {
        protectedProbe = WindowsDpapi.Protect(probe);
        unprotectedProbe = WindowsDpapi.Unprotect(protectedProbe);
        if (!CryptographicOperations.FixedTimeEquals(probe, unprotectedProbe))
        {
            throw new CryptographicException("The DPAPI round-trip did not preserve the test value.");
        }
        var parserProbe = VirtualBoxClient.ParseVirtualMachines(
            "\"probe-one\" {11111111-2222-3333-4444-555555555555}\r\n" +
            "\"probe-two\" {aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee}\r\n");
        if (parserProbe.Count != 2
            || parserProbe[0].Name != "probe-one"
            || parserProbe[1].Uuid != "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        {
            throw new InvalidDataException("VirtualBox VM-list parsing did not preserve CRLF output.");
        }
        var natProbe = VirtualBoxClient.ParseMachineReadableSettings(
            "Forwarding(0)=\"companydmzportal,tcp,127.0.0.1,18080,10.0.2.15,8080\"\r\n"
            + "localhostReachable=\"off\"\r\n"
            + "forwardBroadcast=\"off\"\r\n"
            + "enableTFTP=\"off\"\r\n");
        if (!Provisioner.HasExpectedPortalForwarding(natProbe, 18080)
            || Provisioner.HasExpectedPortalForwarding(natProbe, 18081))
        {
            throw new InvalidDataException("The exact VirtualBox NAT forwarding regression check failed.");
        }
        natProbe["Forwarding(1)"] =
            "companydmzextra,tcp,127.0.0.1,18081,10.0.2.15,8080";
        if (Provisioner.HasExpectedPortalForwarding(natProbe, 18080))
        {
            throw new InvalidDataException("An extra VirtualBox NAT forwarding rule was accepted.");
        }
        var showArguments = VirtualBoxClient.BuildShowVirtualMachineArguments(
            "{11111111-2222-3333-4444-555555555555}",
            details: false);
        if (!showArguments.SequenceEqual(new[]
            {
                "showvminfo",
                "{11111111-2222-3333-4444-555555555555}",
                "--machinereadable",
            })
            || showArguments.Any(argument =>
                argument.Contains("--password", StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidDataException(
                "The VirtualBox showvminfo arguments must not pass an encryption password.");
        }
        var addPasswordArguments = VirtualBoxClient.BuildAddEncryptionPasswordArguments(
            "{11111111-2222-3333-4444-555555555555}",
            @"C:\protected\encryption-password.txt",
            "CompanyDMZ");
        if (!addPasswordArguments.SequenceEqual(new[]
            {
                "encryptvm",
                "{11111111-2222-3333-4444-555555555555}",
                "addpassword",
                "--password",
                @"C:\protected\encryption-password.txt",
                "--password-id",
                "CompanyDMZ",
            }))
        {
            throw new InvalidDataException(
                "The documented full-VM-encryption addpassword argument sequence is incorrect.");
        }
        var startArguments = VirtualBoxClient.BuildStartVirtualMachineArguments(
            "{11111111-2222-3333-4444-555555555555}",
            gui: false);
        if (!startArguments.SequenceEqual(new[]
            {
                "startvm",
                "--type=headless",
                "{11111111-2222-3333-4444-555555555555}",
            })
            || startArguments.Any(argument =>
                argument.Contains("--password", StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidDataException(
                "The encrypted VirtualBox start command must not embed the password.");
        }
        var launchProbe = ManagedProcessTracker.ParseLaunchRecord(
            "00:00:00.100000 main     Log opened 2026-11-21T05:00:00.0000000Z\r\n"
            + "00:00:01.250000          Launched VM: 123 pid: 4242 (0x1092) frontend: headless name: CompanyDMZ-Debian13\r\n",
            "CompanyDMZ-Debian13");
        if (launchProbe is null
            || launchProbe.ProcessId != 4242
            || launchProbe.LaunchedUtc != new DateTimeOffset(2026, 11, 21, 5, 0, 1, 250, TimeSpan.Zero))
        {
            throw new InvalidDataException("The managed VirtualBox launch-record parser failed.");
        }
        if (ManagedProcessTracker.ParseLaunchRecord(
                "00:00:01.250000          Launched VM: 123 pid: 4242 (0x1092) frontend: headless name: OtherVM\r\n",
                "CompanyDMZ-Debian13") is not null)
        {
            throw new InvalidDataException("A VirtualBox launch record for another VM name was accepted.");
        }
        foreach (var variant in ApplianceVariants.All)
        {
            var hostname = Provisioner.Hostname(variant);
            if (!hostname.Contains('.', StringComparison.Ordinal)
                || !hostname.EndsWith(".invalid", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    "The unattended guest hostname is not a reserved fully qualified hostname.");
            }
        }
        Directory.CreateDirectory(payloadRoot);
        payload = payloadManager.Prepare(
            ApplianceVariant.Debian,
            payloadRoot,
            new ProvisionSecrets(
                "dmzadmin",
                "self-test-password",
                "pbkdf2-sha256$210000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH",
                "dmzkiosk",
                "self-test-kiosk-password",
                "self-test-service-password-32-chars",
                18080,
                ["teams.microsoft.com"]));
        var manifestBytes = File.ReadAllBytes(payload.ProvisionFilePath);
        var manifestText = Encoding.UTF8.GetString(manifestBytes);
        if (manifestBytes.Contains((byte)'\r')
            || !manifestText.StartsWith("COMPANY_DMZ_USERNAME=dmzadmin\n", StringComparison.Ordinal)
            || !manifestText.Contains("COMPANY_DMZ_PUBLIC_PORT=18080\n", StringComparison.Ordinal))
        {
            throw new InvalidDataException("The guest provisioning manifest is not LF-only or is incomplete.");
        }
        var linuxInstaller = File.ReadAllText(payload.InstallScriptPath);
        if (!linuxInstaller.Contains("--request-dir", StringComparison.Ordinal)
            || !linuxInstaller.Contains("/etc/company-dmz-agent", StringComparison.Ordinal)
            || !linuxInstaller.Contains("COMPANY_DMZ_QUARANTINE_DIR", StringComparison.Ordinal)
            || !linuxInstaller.Contains("blacklist vboxsf", StringComparison.Ordinal)
            || !linuxInstaller.Contains("--reset-only", StringComparison.Ordinal)
            || !linuxInstaller.Contains("COMPANY_DMZ_PUBLIC_PORT", StringComparison.Ordinal)
            || !linuxInstaller.Contains("COMPANY_DMZ_STORAGE_LOCK_FILE", StringComparison.Ordinal)
            || !linuxInstaller.Contains("COMPANY_DMZ_REVOCATION_FILE", StringComparison.Ordinal)
            || !linuxInstaller.Contains("\"policies\"", StringComparison.Ordinal)
            || !linuxInstaller.Contains("COMPANY_DMZ_KIOSK", StringComparison.Ordinal)
            || linuxInstaller.Contains("Exec=firefox-esr", StringComparison.Ordinal)
            || linuxInstaller.Contains("--spool ", StringComparison.Ordinal))
        {
            throw new InvalidDataException("The embedded Linux installer is stale or incomplete.");
        }
        var windowsPayload = payloadManager.Prepare(
            ApplianceVariant.Windows,
            payloadRoot,
            new ProvisionSecrets(
                "dmzadmin",
                "self-test-password",
                "pbkdf2-sha256$210000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH",
                "dmzkiosk",
                "self-test-kiosk-password",
                "self-test-service-password-32-chars",
                18080,
                ["teams.microsoft.com"]));
        var windowsInstaller = File.ReadAllText(windowsPayload.InstallScriptPath);
        if (!windowsInstaller.Contains("COMPANY_DMZ_QUARANTINE_DIR", StringComparison.Ordinal)
            || !windowsInstaller.Contains("COMPANY_DMZ_PUBLIC_PORT", StringComparison.Ordinal)
            || !windowsInstaller.Contains("COMPANY_DMZ_SERVICE_PASSWORD_B64", StringComparison.Ordinal)
            || !windowsInstaller.Contains("COMPANY_DMZ_STORAGE_LOCK_FILE", StringComparison.Ordinal)
            || !windowsInstaller.Contains("COMPANY_DMZ_REVOCATION_FILE", StringComparison.Ordinal)
            || !windowsInstaller.Contains("CompanyDmzSvc", StringComparison.Ordinal)
            || !windowsInstaller.Contains("ProxySettings", StringComparison.Ordinal)
            || !windowsInstaller.Contains("Win32_SystemDriver", StringComparison.Ordinal)
            || !windowsInstaller.Contains("VBoxService", StringComparison.Ordinal)
            || !windowsInstaller.Contains("$ResetOnly", StringComparison.Ordinal)
            || !windowsInstaller.Contains(
                "-Name 'AutoAdminLogon' -Type String -Value '0'",
                StringComparison.Ordinal)
            || windowsInstaller.Contains("$shortcut.TargetPath = $EdgePath", StringComparison.Ordinal)
            || windowsInstaller.Contains("RandomNumberGenerator]::Fill", StringComparison.Ordinal))
        {
            throw new InvalidDataException("The embedded Windows installer is stale or incomplete.");
        }
        SetupSelfTest.Run(payloadRoot, linuxInstaller, windowsInstaller);
        RunGuestSelfTest(Path.Combine(windowsPayload.RuntimePath, "CompanyDmz.Guest.exe"));
        payloadManager.Cleanup(windowsPayload);
        var version = virtualBox!.Version();
        var registeredMachines = virtualBox.ListVirtualMachines();
        Console.WriteLine("DPAPI credential protection: OK");
        Console.WriteLine($"VirtualBox command channel: OK ({version})");
        Console.WriteLine($"VirtualBox VM discovery: OK ({registeredMachines.Count} registered)");
        Console.WriteLine("Embedded guest payload: OK");
    }
    finally
    {
        CryptographicOperations.ZeroMemory(probe);
        if (protectedProbe is not null)
        {
            CryptographicOperations.ZeroMemory(protectedProbe);
        }
        if (unprotectedProbe is not null)
        {
            CryptographicOperations.ZeroMemory(unprotectedProbe);
        }
        payloadManager.Cleanup(payload);
        SecureFiles.DeleteDirectory(payloadRoot);
    }
}

static void RunGuestSelfTest(string executable)
{
    if (!File.Exists(executable))
    {
        throw new FileNotFoundException("The embedded Windows guest self-test executable is missing.", executable);
    }
    var startInfo = new ProcessStartInfo
    {
        FileName = executable,
        UseShellExecute = false,
        CreateNoWindow = true,
        RedirectStandardOutput = true,
        RedirectStandardError = true,
    };
    startInfo.ArgumentList.Add("--self-test");
    using var process = Process.Start(startInfo)
        ?? throw new InvalidOperationException("The embedded guest self-test could not be started.");
    var standardOutput = process.StandardOutput.ReadToEndAsync();
    var standardError = process.StandardError.ReadToEndAsync();
    if (!process.WaitForExit((int)TimeSpan.FromMinutes(2).TotalMilliseconds))
    {
        try
        {
            process.Kill(entireProcessTree: true);
        }
        catch (InvalidOperationException)
        {
        }
        throw new TimeoutException("The embedded guest self-test timed out.");
    }
    Task.WaitAll(standardOutput, standardError);
    if (process.ExitCode != 0)
    {
        throw new InvalidDataException(
            "The embedded guest self-test failed: " +
            standardOutput.GetAwaiter().GetResult() +
            standardError.GetAwaiter().GetResult());
    }
}

static string ReadMaskedSecret(string prompt)
{
    Console.Write(prompt);
    var value = new StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter)
        {
            Console.WriteLine();
            return value.ToString();
        }
        if (key.Key == ConsoleKey.Backspace)
        {
            if (value.Length > 0)
            {
                value.Length--;
                Console.Write("\b \b");
            }
            continue;
        }
        if (!char.IsControl(key.KeyChar))
        {
            value.Append(key.KeyChar);
            Console.Write('*');
        }
    }
}

static void PrintHelp()
{
    Console.WriteLine("Company DMZ appliance setup");
    Console.WriteLine();
    Console.WriteLine("Usage:");
    Console.WriteLine("  CompanyDmz.Setup.exe debian [--iso <debian.iso>] [--sha256 <hash>]");
    Console.WriteLine("  CompanyDmz.Setup.exe windows --iso <official-win11.iso> [--sha256 <hash>] [--key <product-key>]");
    Console.WriteLine("  CompanyDmz.Setup.exe both --windows-iso <official-win11.iso> [--windows-key <key>]");
    Console.WriteLine("  CompanyDmz.Setup.exe status");
    Console.WriteLine("  CompanyDmz.Setup.exe start [debian|windows|both] [--gui]");
    Console.WriteLine("  CompanyDmz.Setup.exe stop [debian|windows|both]");
    Console.WriteLine("  CompanyDmz.Setup.exe remove [debian|windows|both] [--purge]");
    Console.WriteLine("  CompanyDmz.Setup.exe credentials [debian|windows|both]");
    Console.WriteLine("  CompanyDmz.Setup.exe reset-credentials [debian|windows|both]");
    Console.WriteLine("  CompanyDmz.Setup.exe version");
    Console.WriteLine("  CompanyDmz.Setup.exe self-test");
    Console.WriteLine();
    Console.WriteLine("Options:");
    Console.WriteLine("  --portal-port <port>       Debian host port (default 18080; Windows uses port+1 for 'both')");
    Console.WriteLine("  --memory-mb <MiB>          Guest memory (default 6144)");
    Console.WriteLine("  --disk-size-gb <GiB>       Virtual disk size (default 64)");
    Console.WriteLine("  --timeout-minutes <min>    Unattended provisioning timeout (default 90)");
    Console.WriteLine("  --image-index <index>      Windows image index; otherwise Windows 11 Pro is detected");
    Console.WriteLine("  --allowed-hosts <list>     Comma-separated destination allowlist (default: Microsoft 365 patterns)");
    Console.WriteLine("  --no-prompt                Never prompt for the Windows ISO or product key");
    Console.WriteLine("  --no-key                   Do not prompt for a Windows product key");
    Console.WriteLine("  --vbox <path>              Path to VBoxManage.exe");
    Console.WriteLine("  --verbose                  Print full exception details");
    Console.WriteLine("  --show-secrets             Display stored appliance secrets (use privately)");
    Console.WriteLine();
    Console.WriteLine("Debian is downloaded from and verified against the official Debian image server.");
    Console.WriteLine("Windows requires a user-supplied official ISO; licensing and activation remain the user's responsibility.");
    Console.WriteLine("Company Teams and mail credentials are entered only in the guest and are never stored by this setup.");
}

internal sealed class CliArguments
{
    private static readonly HashSet<string> FlagNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "--help", "--gui", "--purge", "--no-prompt", "--no-key", "--verbose", "--show-secrets",
    };

    private static readonly HashSet<string> ValueNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "--iso", "--debian-iso", "--windows-iso", "--sha256", "--debian-sha256",
        "--windows-sha256", "--key", "--windows-key", "--image-index", "--portal-port",
        "--memory-mb", "--disk-size-gb", "--timeout-minutes", "--vbox", "--allowed-hosts",
    };

    private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);

    public string Command { get; private set; } = string.Empty;
    public List<string> Positionals { get; } = [];
    public bool ShowHelp { get; private set; }

    public static CliArguments Parse(string[] args)
    {
        var result = new CliArguments();
        var index = 0;
        if (args.Length > 0 && !args[0].StartsWith('-'))
        {
            result.Command = args[0].ToLowerInvariant();
            index = 1;
        }
        for (; index < args.Length; index++)
        {
            var argument = args[index];
            if (argument is "-h" or "--help")
            {
                result.ShowHelp = true;
                continue;
            }
            if (argument.StartsWith("--", StringComparison.Ordinal))
            {
                var equals = argument.IndexOf('=', StringComparison.Ordinal);
                var name = equals >= 0 ? argument[..equals] : argument;
                if (FlagNames.Contains(name))
                {
                    if (equals >= 0)
                    {
                        throw new ArgumentException($"Option '{name}' does not accept a value.");
                    }
                    result._values[name] = "true";
                    continue;
                }
                if (!ValueNames.Contains(name))
                {
                    throw new ArgumentException($"Unknown option '{name}'.");
                }
                string value;
                if (equals >= 0)
                {
                    value = argument[(equals + 1)..];
                }
                else
                {
                    if (index + 1 >= args.Length)
                    {
                        throw new ArgumentException($"Option '{name}' requires a value.");
                    }
                    value = args[++index];
                }
                result._values[name] = value;
                continue;
            }
            result.Positionals.Add(argument);
        }
        return result;
    }

    public string? GetOption(string name) =>
        _values.TryGetValue(name, out var value) && value.Length > 0 ? value : null;

    public bool GetFlag(string name) =>
        _values.TryGetValue(name, out var value)
        && (string.Equals(value, "true", StringComparison.OrdinalIgnoreCase)
            || string.Equals(value, "1", StringComparison.Ordinal));

    public int GetInt(string name, int fallback)
    {
        var value = GetOption(name);
        if (value is null)
        {
            return fallback;
        }
        if (!int.TryParse(value, out var parsed))
        {
            throw new ArgumentException($"Option '{name}' must be an integer.");
        }
        return parsed;
    }

    public int? GetNullableInt(string name)
    {
        var value = GetOption(name);
        if (value is null)
        {
            return null;
        }
        if (!int.TryParse(value, out var parsed))
        {
            throw new ArgumentException($"Option '{name}' must be an integer.");
        }
        return parsed;
    }
}
