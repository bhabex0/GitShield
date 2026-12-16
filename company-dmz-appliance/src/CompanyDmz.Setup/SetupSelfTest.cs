using System.Diagnostics;
using System.Text;

namespace CompanyDmz.Setup;

internal static class SetupSelfTest
{
    public static void Run(string root, string linuxInstaller, string windowsInstaller)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        ArgumentNullException.ThrowIfNull(linuxInstaller);
        ArgumentNullException.ThrowIfNull(windowsInstaller);

        TestProfileSentinelMatching();
        TestEncryptedRemovalArguments();
        TestGuestControlCopySemantics(root);
        TestRemovalOrdering(root);
        TestStateMigration(root);
        TestManagedProcessCleanup(root);
        TestCredentialClonePreservesIsoOwnership();
        TestResetOnlyInstallerSemantics(linuxInstaller, windowsInstaller);
    }

    private static void TestProfileSentinelMatching()
    {
        const string sentinel = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        if (!VirtualBoxClient.ProfileSentinelsMatch(sentinel, sentinel)
            || VirtualBoxClient.ProfileSentinelsMatch(sentinel, sentinel.Replace('0', '1'))
            || VirtualBoxClient.ProfileSentinelsMatch(sentinel, null)
            || VirtualBoxClient.ProfileSentinelsMatch(null, sentinel)
            || VirtualBoxClient.ProfileSentinelsMatch(" ", sentinel))
        {
            throw new InvalidDataException("The isolated VirtualBox profile sentinel checks failed.");
        }
    }

    private static void TestEncryptedRemovalArguments()
    {
        const string uuid = "{11111111-2222-3333-4444-555555555555}";
        const string passwordFile = @"C:\protected\encryption-password.txt";
        const string passwordId = "CompanyDMZ";
        var sequence = VirtualBoxClient.BuildEncryptedUnregisterSequence(
            uuid,
            passwordFile,
            passwordId,
            delete: true);
        if (sequence.Count != 2
            || !sequence[0].SequenceEqual(new[]
            {
                "encryptvm",
                uuid,
                "addpassword",
                "--password",
                passwordFile,
                "--password-id",
                passwordId,
            })
            || !sequence[1].SequenceEqual(new[] { "unregistervm", uuid, "--delete" }))
        {
            throw new InvalidDataException(
                "The encrypted VirtualBox unlock/removal command sequence is incorrect.");
        }
        if (!Provisioner.CanAcceptUnregisterFailure(exactUuidStillRegistered: false)
            || Provisioner.CanAcceptUnregisterFailure(exactUuidStillRegistered: true))
        {
            throw new InvalidDataException(
                "The exact-UUID unregister reconciliation check failed.");
        }
    }

    private static void TestGuestControlCopySemantics(string root)
    {
        var runtime = Path.Combine(root, "copy-runtime");
        Directory.CreateDirectory(runtime);
        var source = VirtualBoxClient.BuildDirectoryContentsSourcePath(runtime);
        if (!source.EndsWith(
                Path.DirectorySeparatorChar.ToString(),
                StringComparison.Ordinal)
            || source.Contains(
                new string(Path.DirectorySeparatorChar, 2),
                StringComparison.Ordinal))
        {
            throw new InvalidDataException(
                "The VirtualBox guest-control directory source does not request directory-content copying.");
        }
        var alreadyDelimited = VirtualBoxClient.BuildDirectoryContentsSourcePath(
            source);
        if (!string.Equals(source, alreadyDelimited, StringComparison.Ordinal))
        {
            throw new InvalidDataException(
                "The VirtualBox guest-control directory source delimiter is not stable.");
        }
    }

    private static void TestRemovalOrdering(string root)
    {
        var order = new List<string>();
        Provisioner.ExecuteRemovalCleanup(
            purgeCredentials: true,
            cleanupVmAndWorkspaces: () => order.Add("vm-and-workspaces"),
            cleanupSetupOwnedIso: () => order.Add("setup-owned-iso"),
            purgeCredentialReceipt: () => order.Add("credential-receipt"),
            commitLifecycleState: () => order.Add("state-commit"));
        if (!order.SequenceEqual(new[]
            {
                "vm-and-workspaces",
                "setup-owned-iso",
                "credential-receipt",
                "state-commit",
            }))
        {
            throw new InvalidDataException(
                "Credential purge was not ordered after VM, media, and workspace cleanup.");
        }

        var isoRoot = Path.Combine(root, "iso-cache");
        var cachedIso = Path.Combine(isoRoot, "debian.iso");
        Directory.CreateDirectory(isoRoot);
        File.WriteAllText(cachedIso, "test");
        Provisioner.DeleteSetupOwnedCachedIso(cachedIso, ownedBySetup: true, isoRoot);
        if (File.Exists(cachedIso))
        {
            throw new InvalidDataException("The setup-owned cached ISO was not purged.");
        }
        try
        {
            Provisioner.DeleteSetupOwnedCachedIso(
                Path.Combine(root, "outside.iso"),
                ownedBySetup: true,
                isoRoot);
            throw new InvalidDataException(
                "A setup-owned ISO path outside the protected cache was accepted.");
        }
        catch (InvalidDataException exception) when (
            exception.Message.Contains("protected ISO cache", StringComparison.OrdinalIgnoreCase))
        {
        }

        var failureOrder = new List<string>();
        try
        {
            Provisioner.ExecuteRemovalCleanup(
                purgeCredentials: true,
                cleanupVmAndWorkspaces: () => failureOrder.Add("vm-and-workspaces"),
                cleanupSetupOwnedIso: () => throw new IOException("simulated ISO cleanup failure"),
                purgeCredentialReceipt: () => failureOrder.Add("credential-receipt"),
                commitLifecycleState: () => failureOrder.Add("state-commit"));
            throw new InvalidDataException("A removal cleanup failure was ignored.");
        }
        catch (IOException)
        {
        }
        if (!failureOrder.SequenceEqual(new[] { "vm-and-workspaces" }))
        {
            throw new InvalidDataException(
                "Credential or state cleanup continued after VM/media cleanup failed.");
        }
    }

    private static void TestStateMigration(string root)
    {
        var directory = Path.Combine(root, "state-migration");
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "state.json");
        File.WriteAllText(
            path,
            "{\"schemaVersion\":1,\"appliances\":{\"debian\":{"
            + "\"variant\":\"debian\",\"vmName\":\"CompanyDMZ-Debian13\","
            + "\"vmUuid\":\"11111111-2222-3333-4444-555555555555\"}}}",
            new UTF8Encoding(false));
        var store = new StateStore(path);
        var migrated = store.Load();
        if (migrated.SchemaVersion != 4
            || migrated.Appliances.Count != 1
            || !migrated.Appliances.TryGetValue("debian", out var appliance)
            || appliance.ManagedHeadlessProcesses is null
            || appliance.ManagedHeadlessProcesses.Count != 0)
        {
            throw new InvalidDataException("The schema-1 appliance state was not migrated safely.");
        }
        store.Save(migrated);
        var reloaded = store.Load();
        if (reloaded.SchemaVersion != 4
            || !reloaded.Appliances.TryGetValue("debian", out var reloadedAppliance)
            || reloadedAppliance.ManagedHeadlessProcesses.Count != 0)
        {
            throw new InvalidDataException("The migrated appliance state did not round-trip.");
        }

        File.WriteAllText(
            path,
            "{\"schemaVersion\":5,\"appliances\":{}}",
            new UTF8Encoding(false));
        try
        {
            store.Load();
            throw new InvalidDataException("An unsupported appliance state schema was accepted.");
        }
        catch (InvalidDataException exception) when (
            exception.Message.Contains("schema version", StringComparison.OrdinalIgnoreCase))
        {
        }

        File.WriteAllText(path, "{not-valid-json", new UTF8Encoding(false));
        try
        {
            store.Load();
            throw new InvalidDataException("Malformed appliance state was accepted.");
        }
        catch (InvalidDataException exception) when (
            exception.Message.Contains("corrupt", StringComparison.OrdinalIgnoreCase))
        {
        }
    }

    private static void TestManagedProcessCleanup(string root)
    {
        var source = Path.Combine(Environment.SystemDirectory, "ping.exe");
        if (!File.Exists(source))
        {
            throw new FileNotFoundException("The managed-process cleanup test helper is missing.", source);
        }
        var directory = Path.Combine(root, "managed-process");
        Directory.CreateDirectory(directory);
        var target = Path.Combine(directory, "VBoxHeadless.exe");
        File.Copy(source, target, overwrite: true);
        var startInfo = new ProcessStartInfo
        {
            FileName = target,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        startInfo.ArgumentList.Add("-t");
        startInfo.ArgumentList.Add("127.0.0.1");
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("The managed-process cleanup test helper did not start.");
        var output = process.StandardOutput.ReadToEndAsync();
        var error = process.StandardError.ReadToEndAsync();
        try
        {
            process.Refresh();
            var identity = new ManagedProcessIdentity
            {
                ProcessId = process.Id,
                ParentProcessId = 0,
                StartedUtc = new DateTimeOffset(
                    process.StartTime.ToUniversalTime(),
                    TimeSpan.Zero),
            };
            if (!ManagedProcessTracker.MatchesIdentity(identity, process))
            {
                throw new InvalidDataException(
                    "A verified VBoxHeadless-shaped test process did not match its protected identity.");
            }
            ManagedProcessTracker.Terminate([identity]);
            if (!process.WaitForExit(5000))
            {
                throw new InvalidDataException(
                    "The verified lingering VirtualBox process could not be terminated.");
            }
            Task.WaitAll(output, error);
        }
        finally
        {
            try
            {
                if (!process.HasExited)
                {
                    process.Kill(entireProcessTree: true);
                }
            }
            catch (InvalidOperationException)
            {
            }
        }
    }

    private static void TestCredentialClonePreservesIsoOwnership()
    {
        var source = new VariantCredentials
        {
            GuestUsername = "dmzadmin",
            GuestPassword = "guest-secret",
            KioskUsername = "dmzkiosk",
            KioskPassword = "kiosk-secret",
            ServiceUsername = "CompanyDmzSvc",
            ServicePassword = "service-secret",
            PortalUsername = "dmzadmin",
            PortalPassword = "portal-secret",
            PortalSessionSecret = "session-secret",
            EncryptionPassword = "encryption-secret",
            EncryptionPasswordId = "CompanyDMZ",
            CachedIsoPath = @"C:\Users\test\AppData\Local\CompanyDmz\isos\debian.iso",
            CachedIsoOwnedBySetup = true,
        };
        var clone = Provisioner.CloneCredentials(source);
        if (!string.Equals(
                clone.CachedIsoPath,
                source.CachedIsoPath,
                StringComparison.Ordinal)
            || clone.CachedIsoOwnedBySetup != source.CachedIsoOwnedBySetup)
        {
            throw new InvalidDataException(
                "Credential cloning did not preserve cached-ISO ownership metadata.");
        }
    }

    private static void TestResetOnlyInstallerSemantics(
        string linuxInstaller,
        string windowsInstaller)
    {
        const string linuxStart = "if [[ \"$RESET_ONLY\" == true ]]; then";
        var linuxStartIndex = linuxInstaller.IndexOf(linuxStart, StringComparison.Ordinal);
        var linuxExitIndex = linuxInstaller.IndexOf("exit 0", linuxStartIndex, StringComparison.Ordinal);
        if (linuxStartIndex < 0 || linuxExitIndex < 0)
        {
            throw new InvalidDataException("The Linux reset-only branch could not be located.");
        }
        var linuxReset = linuxInstaller[linuxStartIndex..linuxExitIndex];
        if (!linuxReset.Contains("write_service_config", StringComparison.Ordinal)
            || !linuxReset.Contains("systemctl restart company-dmz.service", StringComparison.Ordinal)
            || !linuxReset.Contains("verify_current_release", StringComparison.Ordinal)
            || linuxReset.Contains("apt-get", StringComparison.Ordinal)
            || linuxReset.Contains("chpasswd", StringComparison.Ordinal)
            || linuxReset.Contains("write_policy", StringComparison.Ordinal)
            || !linuxInstaller.Contains(
                "ln -s \"releases/$release_id\" \"$CURRENT_RELEASE\"",
                StringComparison.Ordinal)
            || linuxInstaller.Contains("ln -sfn", StringComparison.Ordinal))
        {
            throw new InvalidDataException(
                "The Linux reset-only branch or release-link validation is incorrect.");
        }

        const string windowsStart =
            "if ($ResetOnly) {\n    if (-not (Test-Path -LiteralPath $DataDir";
        var windowsStartIndex = windowsInstaller.IndexOf(windowsStart, StringComparison.Ordinal);
        var windowsExitIndex = windowsInstaller.IndexOf("exit 0", windowsStartIndex, StringComparison.Ordinal);
        if (windowsStartIndex < 0 || windowsExitIndex < 0)
        {
            throw new InvalidDataException("The Windows reset-only branch could not be located.");
        }
        var windowsReset = windowsInstaller[windowsStartIndex..windowsExitIndex];
        if (!windowsReset.Contains("Write-CompanyDmzConfig", StringComparison.Ordinal)
            || !windowsReset.Contains("Start-ScheduledTask", StringComparison.Ordinal)
            || !windowsReset.Contains(
                "Assert-ScheduledTaskIdentity $agentTask $guestSid.Value",
                StringComparison.Ordinal)
            || windowsReset.Contains("Copy-Item", StringComparison.Ordinal)
            || windowsReset.Contains("New-NetFirewallRule", StringComparison.Ordinal)
            || windowsReset.Contains("winget", StringComparison.Ordinal)
            || windowsInstaller.Contains("$PolicyFile + '.new'", StringComparison.Ordinal)
            || !windowsInstaller.Contains("[IO.FileMode]::CreateNew", StringComparison.Ordinal))
        {
            throw new InvalidDataException(
                "The Windows reset-only branch or protected temporary-file handling is incorrect.");
        }
    }
}
