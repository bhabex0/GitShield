using System.ComponentModel;
using System.Net;
using System.Text;
using System.Text.Json;

namespace CompanyDmz.Setup;

internal sealed record InstallRequest(
    string? IsoPath,
    string? IsoSha256,
    string? ProductKey,
    int? ImageIndex,
    int PortalPort = 18080,
    int MemoryMb = 6144,
    int DiskSizeGb = 64,
    int ProvisionTimeoutMinutes = 90,
    string[]? AllowedHosts = null);

internal sealed class Provisioner
{
    private readonly AppPaths _paths;
    private readonly StateStore _stateStore;
    private readonly CredentialStore _credentialStore;
    private readonly VirtualBoxClient _virtualBox;
    private readonly PayloadManager _payloadManager;
    private readonly HttpClient _httpClient;

    public Provisioner(
        AppPaths paths,
        StateStore stateStore,
        CredentialStore credentialStore,
        VirtualBoxClient virtualBox,
        PayloadManager payloadManager)
    {
        _paths = paths;
        _stateStore = stateStore;
        _credentialStore = credentialStore;
        _virtualBox = virtualBox;
        _payloadManager = payloadManager;
        _httpClient = new HttpClient(new HttpClientHandler
        {
            UseProxy = false,
        })
        {
            Timeout = TimeSpan.FromSeconds(10),
        };
    }

    public async Task<ApplianceState> InstallAsync(
        ApplianceVariant variant,
        InstallRequest request,
        CancellationToken cancellationToken = default)
    {
        using var operation = OperationLock.Acquire();
        return await InstallLockedAsync(variant, request, cancellationToken).ConfigureAwait(false);
    }

    internal async Task<ApplianceState> InstallLockedAsync(
        ApplianceVariant variant,
        InstallRequest request,
        CancellationToken cancellationToken = default)
    {
        var key = variant.Key();
        var state = _stateStore.Load();
        EnsureIsolatedProfileOwnership();
        if (state.Appliances.ContainsKey(key))
        {
            throw new InvalidOperationException(
                $"The {key} appliance is already tracked. Use 'remove {key}' before installing it again.");
        }
        var vmName = VmName(variant);
        if (_virtualBox.FindVirtualMachineByName(vmName) is not null)
        {
            throw new InvalidOperationException(
                $"A VirtualBox VM named '{vmName}' already exists but is not managed by this setup. Refusing to modify it.");
        }
        // Persist the UUID before creating the VM. If the process is interrupted
        // between createvm and the next state write, lifecycle commands still
        // have an exact identifier and never need a name-based fallback.
        var vmUuid = Guid.NewGuid().ToString("D");
        if (_virtualBox.FindVirtualMachineByUuid(vmUuid) is not null)
        {
            throw new InvalidOperationException("The generated VirtualBox UUID already exists; retry the installation.");
        }
        EnsurePortalPortAvailable(request.PortalPort);

        var iso = await ResolveIsoAsync(variant, request, cancellationToken).ConfigureAwait(false);
        var credentials = CreateCredentials(variant);
        credentials.PortalSessionSecret = CredentialGenerator.Token(48);
        // Preserve cache-ownership metadata in the DPAPI receipt so a later
        // 'remove --purge' can delete the setup-owned ISO even if the VM state
        // was already removed by an earlier non-purge removal.
        credentials.CachedIsoPath = iso.Path;
        credentials.CachedIsoOwnedBySetup = iso.OwnedBySetup;
        var credentialDocument = _credentialStore.Load();
        credentialDocument.Appliances[key] = credentials;
        credentialDocument.PendingAppliances.Remove(key);
        _credentialStore.Save(credentialDocument);

        var appliance = new ApplianceState
        {
            Variant = key,
            VmName = vmName,
            VmUuid = vmUuid,
            GuestUsername = credentials.GuestUsername,
            KioskUsername = credentials.KioskUsername,
            PortalUsername = credentials.PortalUsername,
            IsoPath = iso.Path,
            IsoSha256 = iso.Sha256,
            IsoOwnedBySetup = iso.OwnedBySetup,
            WindowsImageIndex = iso.ImageIndex,
            PortalPort = request.PortalPort,
            MemoryMb = request.MemoryMb,
            DiskSizeGb = request.DiskSizeGb,
            AllowedHosts = (request.AllowedHosts ?? DefaultPolicy.AllowedHosts)
                .Where(host => !string.IsNullOrWhiteSpace(host))
                .Select(host => host.Trim().TrimEnd('.').ToLowerInvariant())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray(),
            Phase = "creating",
        };
        state.Appliances[key] = appliance;
        _stateStore.Save(state);

        var workRoot = Path.Combine(_paths.WorkRoot, key + "-" + Guid.NewGuid().ToString("N"));
        SecureFiles.ProtectDirectory(workRoot);
        PayloadLayout? payload = null;
        var completed = false;
        var operationFailed = false;
        var cleanupFailures = new List<string>();
        string? diagnosticTarget = null;
        var localPasswordFile = string.Empty;
        var encryptionPasswordFile = string.Empty;
        var safeToDeleteUnattendedMedia = true;
        try
        {
            localPasswordFile = WriteSecretFile(workRoot, "local-password.txt", credentials.GuestPassword);
            encryptionPasswordFile = WriteSecretFile(workRoot, "encryption-password.txt", credentials.EncryptionPassword);
            var emptyPasswordFile = WriteSecretFile(workRoot, "empty-password.txt", string.Empty);

            Console.WriteLine($"Creating the encrypted {key} VirtualBox VM...");
            PrepareManagedVmDirectory(vmName);
            _virtualBox.CreateVirtualMachine(vmName, OsType(variant), _paths.VmRoot, vmUuid);
            SecureFiles.ProtectDirectory(Path.Combine(_paths.VmRoot, vmName));
            var vm = _virtualBox.FindVirtualMachineByUuid(vmUuid)
                ?? throw new InvalidOperationException("The newly created VM could not be found by its exact UUID.");
            if (!string.Equals(vm.Name, vmName, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    "The newly created VM did not use the expected managed name.");
            }
            appliance.VmUuid = vm.Uuid;
            appliance.UpdatedUtc = DateTimeOffset.UtcNow;
            _stateStore.Save(state);
            var vmTarget = CanonicalUuid(vm.Uuid);
            diagnosticTarget = vmTarget;

            ApplyVirtualMachineHardening(variant, request, vmTarget);
            _virtualBox.AddStorageController(vmTarget);
            var diskPath = Path.Combine(_paths.VmRoot, vmName, "disk.vdi");
            _virtualBox.CreateDisk(vmTarget, diskPath, request.DiskSizeGb);
            _virtualBox.AttachDisk(vmTarget, diskPath);
            if (variant == ApplianceVariant.Windows)
            {
                _virtualBox.InitializeSecureBoot(vmTarget);
            }
            _virtualBox.EncryptVirtualMachine(
                vmTarget,
                emptyPasswordFile,
                encryptionPasswordFile,
                credentials.EncryptionPasswordId);
            _virtualBox.CheckEncryptionPassword(vmTarget, encryptionPasswordFile);

            appliance.Phase = "installing-os";
            appliance.UpdatedUtc = DateTimeOffset.UtcNow;
            _stateStore.Save(state);

            var unattendedRoot = Path.Combine(workRoot, "unattended");
            // From this point onward, VirtualBox may have created an
            // auxiliary VISO containing the unattended credentials. Never
            // delete that backing file until the VM is stopped and the
            // optical attachment has been independently verified absent.
            safeToDeleteUnattendedMedia = false;
            _virtualBox.ConfigureUnattended(
                vmTarget,
                iso.Path,
                credentials.GuestUsername,
                localPasswordFile,
                localPasswordFile,
                Hostname(variant),
                request.ProductKey,
                iso.ImageIndex,
                unattendedRoot,
                iso.Locale,
                "US",
                "UTC");

            appliance.Phase = "booting";
            appliance.UpdatedUtc = DateTimeOffset.UtcNow;
            _stateStore.Save(state);
            // VBoxManage unattended install rewrites boot order, network
            // settings, and integration controls while it attaches its
            // remastered auxiliary ISO. Reassert every hardened setting
            // immediately afterward; otherwise the installer can select the
            // blank disk or restore default NAT behavior.
            ApplyVirtualMachineHardening(variant, request, vmTarget);
            _virtualBox.ModifyVirtualMachine(
                vmTarget,
                "--boot4=none",
                "--recording=off");
            VerifyEffectiveVirtualMachineSettings(
                variant,
                request,
                vmTarget,
                "dvd");
            var unattendedLaunchStartedUtc = DateTimeOffset.UtcNow;
            _virtualBox.StartVirtualMachine(
                vmTarget,
                encryptionPasswordFile,
                credentials.EncryptionPasswordId);
            CaptureManagedProcesses(
                appliance,
                unattendedLaunchStartedUtc.AddSeconds(-2),
                replaceExisting: true,
                "the unattended installation VM");

            Console.WriteLine("Waiting for the unattended guest installation and Guest Additions...");
            await WaitForGuestControlAsync(
                variant,
                vmTarget,
                localPasswordFile,
                TimeSpan.FromMinutes(request.ProvisionTimeoutMinutes),
                cancellationToken).ConfigureAwait(false);

            appliance.Phase = "provisioning-service";
            appliance.UpdatedUtc = DateTimeOffset.UtcNow;
            _stateStore.Save(state);

            var secrets = new ProvisionSecrets(
                credentials.PortalUsername,
                credentials.PortalPassword,
                CredentialGenerator.HashPortalPassword(credentials.PortalPassword),
                credentials.PortalSessionSecret,
                credentials.KioskUsername,
                credentials.KioskPassword,
                credentials.ServicePassword,
                request.PortalPort,
                appliance.AllowedHosts);
            payload = _payloadManager.Prepare(variant, workRoot, secrets);
            await ProvisionGuestAsync(
                variant,
                vmTarget,
                credentials,
                localPasswordFile,
                payload,
                resetOnly: false,
                cancellationToken).ConfigureAwait(false);

            // VirtualBox's unattended helper attaches the auxiliary installer
            // medium to an IDE controller, which cannot be hot-unplugged.
            // Stop the installed guest, detach the medium safely, enforce a
            // disk-only boot order, and then start the provisioned appliance
            // again for end-to-end portal validation.
            StopVirtualMachine(variant, vmTarget);
            TerminateManagedProcesses(
                appliance,
                vmTarget,
                "the provisioned guest before media detachment");
            _virtualBox.UnlockVirtualMachine(
                vmTarget,
                encryptionPasswordFile,
                credentials.EncryptionPasswordId);
            _virtualBox.DetachIsoMedia(vmTarget);
            _virtualBox.ModifyVirtualMachine(
                vmTarget,
                "--boot1=disk",
                "--boot2=none",
                "--boot3=none",
                "--boot4=none",
                "--recording=off");
            if (_virtualBox.HasOpticalInstallationMedia(vmTarget))
            {
                throw new InvalidOperationException(
                    "Installation media remained attached after guest provisioning.");
            }
            safeToDeleteUnattendedMedia = true;
            VerifyFinalVirtualMachineSettings(variant, request, vmTarget);
            var finalLaunchStartedUtc = DateTimeOffset.UtcNow;
            _virtualBox.StartVirtualMachine(
                vmTarget,
                encryptionPasswordFile,
                credentials.EncryptionPasswordId);
            CaptureManagedProcesses(
                appliance,
                finalLaunchStartedUtc.AddSeconds(-2),
                replaceExisting: true,
                "the provisioned appliance");

            appliance.Phase = "verifying";
            appliance.UpdatedUtc = DateTimeOffset.UtcNow;
            _stateStore.Save(state);
            await WaitForPortalAsync(request.PortalPort, TimeSpan.FromMinutes(5), cancellationToken)
                .ConfigureAwait(false);

            appliance.Provisioned = true;
            appliance.Phase = "ready";
            appliance.UpdatedUtc = DateTimeOffset.UtcNow;
            _stateStore.Save(state);
            completed = true;

            Console.WriteLine($"The {key} appliance is ready: http://127.0.0.1:{request.PortalPort}/");
            Console.WriteLine($"Portal username: {credentials.PortalUsername}");
            Console.WriteLine(
                "Portal password: run 'credentials "
                + key
                + " --show-secrets' to display it from the DPAPI-protected receipt.");
            return appliance;
        }
        catch (Exception exception)
        {
            operationFailed = true;
            appliance.Phase = "failed";
            appliance.UpdatedUtc = DateTimeOffset.UtcNow;
            _stateStore.Save(state);
            if (diagnosticTarget is not null)
            {
                CaptureDiagnostics(diagnosticTarget, key);
                var stopped = StopFailedVirtualMachine(diagnosticTarget);
                if (stopped)
                {
                    try
                    {
                        TerminateManagedProcesses(
                            appliance,
                            diagnosticTarget,
                            "the failed installation VM");
                    }
                    catch (Exception processException) when (
                        processException is InvalidOperationException or VirtualBoxException)
                    {
                        Console.Error.WriteLine(
                            "WARNING: A verified failed-installation VirtualBox process "
                            + "could not be terminated: " + processException.Message);
                    }
                }
                if (stopped)
                {
                    try
                    {
                        // IDE optical media cannot be hot-unplugged. Stop the VM
                        // before detaching the auxiliary unattended installation
                        // medium and deleting its host-side backing file.
                        _virtualBox.UnlockVirtualMachine(
                            diagnosticTarget,
                            encryptionPasswordFile,
                            credentials.EncryptionPasswordId);
                        _virtualBox.DetachIsoMedia(diagnosticTarget);
                        safeToDeleteUnattendedMedia =
                            !_virtualBox.HasOpticalInstallationMedia(diagnosticTarget);
                    }
                    catch (Exception detachException) when (
                        detachException is VirtualBoxException or TimeoutException)
                    {
                        Console.Error.WriteLine(
                            "WARNING: Installation media could not be detached after failure: "
                            + detachException.Message);
                    }
                }
                else
                {
                    Console.Error.WriteLine(
                        "WARNING: The failed VM did not reach a powered-off state; its "
                        + "installation media and backing VISO were retained.");
                }
            }
            else
            {
                safeToDeleteUnattendedMedia = true;
            }
            throw new InvalidOperationException(
                $"The {key} appliance could not be completed. The VM was preserved for diagnostics. {exception.Message}",
                exception);
        }
        finally
        {
            try
            {
                _payloadManager.Cleanup(payload);
            }
            catch (Exception cleanupException)
            {
                cleanupFailures.Add(cleanupException.Message);
            }
            foreach (var secretName in new[]
                     {
                         "local-password.txt",
                         "encryption-password.txt",
                         "empty-password.txt",
                     })
            {
                if (!SecureFiles.DeleteFile(Path.Combine(workRoot, secretName)))
                {
                    cleanupFailures.Add("The secret file '" + secretName + "' could not be removed.");
                }
            }
            if (safeToDeleteUnattendedMedia)
            {
                if (!SecureFiles.DeleteDirectory(Path.Combine(workRoot, "unattended")))
                {
                    cleanupFailures.Add("The unattended installation media could not be removed.");
                }
                if (!SecureFiles.DeleteDirectory(workRoot))
                {
                    cleanupFailures.Add("The provisioning workspace could not be removed.");
                }
            }
            else
            {
                Console.Error.WriteLine(
                    "WARNING: The protected provisioning workspace and unattended VISO were "
                    + "retained because the VM did not stop or the installation medium could "
                    + "not be detached safely: " + workRoot);
            }
            if (!completed)
            {
                Console.WriteLine(
                    "Credential-free diagnostics were retained under the protected CompanyDmz diagnostics directory.");
            }
            if (cleanupFailures.Count > 0)
            {
                var message = "Host provisioning cleanup failed: " + string.Join(" ", cleanupFailures);
                if (operationFailed)
                {
                    Console.Error.WriteLine("WARNING: " + message);
                }
                else
                {
                    throw new IOException(message);
                }
            }
        }
    }

    public void Start(ApplianceVariant variant, bool gui = false)
    {
        using var operation = OperationLock.Acquire();
        StartLocked(variant, gui);
    }

    internal void StartLocked(ApplianceVariant variant, bool gui = false) => StartCore(variant, gui);

    private void StartCore(ApplianceVariant variant, bool gui = false)
    {
        var state = RequireState(variant);
        if (!state.Provisioned)
        {
            throw new InvalidOperationException($"The {variant.Key()} appliance is not fully provisioned.");
        }
        EnsureIsolatedProfileOwnership();
        if (_virtualBox.ProfileSharedFolderNames().Count > 0)
        {
            throw new InvalidOperationException(
                "The isolated VirtualBox profile contains shared-folder mappings; refusing to start.");
        }
        var target = ManagedTarget(state);
        var credentials = RequireCredentials(variant);
        var work = Path.Combine(_paths.WorkRoot, variant.Key() + "-start-" + Guid.NewGuid().ToString("N"));
        SecureFiles.ProtectDirectory(work);
        var passwordFile = WriteSecretFile(work, "encryption-password.txt", credentials.EncryptionPassword);
        try
        {
            // Never add an encryption password to a running encrypted VM.
            // VirtualBox 7.2 routes that operation through the live console
            // and can wedge VBoxSVC on affected hosts. A powered-off VM is
            // unlocked with Oracle's documented encryptvm addpassword command.
            if (!_virtualBox.IsVirtualMachineRunning(target))
            {
                _virtualBox.UnlockVirtualMachine(
                    target,
                    passwordFile,
                    credentials.EncryptionPasswordId);
            }
            var currentState = _virtualBox.GetVmState(target);
            if (string.Equals(currentState, "running", StringComparison.OrdinalIgnoreCase)
                || string.Equals(currentState, "starting", StringComparison.OrdinalIgnoreCase))
            {
                VerifyFinalVirtualMachineSettings(
                    variant,
                    RequestFromState(state),
                    target);
                CaptureManagedProcesses(
                    state,
                    state.CreatedUtc,
                    replaceExisting: false,
                    "the already-running appliance");
                Console.WriteLine($"The {variant.Key()} appliance is already running.");
                return;
            }
            if (string.Equals(currentState, "paused", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"The {variant.Key()} appliance is paused. Run 'stop {variant.Key()}' before starting it again.");
            }
            if (string.Equals(currentState, "saved", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"The {variant.Key()} appliance has a saved state. Run 'stop {variant.Key()}' to discard it before starting again.");
            }
            if (string.Equals(currentState, "stopping", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"The {variant.Key()} appliance is still stopping. Retry after it reaches the powered-off state.");
            }

            // VirtualBox 7.2 does not persist localhostReachable=false across
            // a VBoxSVC.exe restart. Reapply and verify the NAT restrictions
            // in the same service session immediately before every start.
            ApplyVirtualMachineNetworkHardening(RequestFromState(state), target);
            VerifyFinalVirtualMachineSettings(
                variant,
                RequestFromState(state),
                target);
            state.ManagedHeadlessProcesses = [];
            state.UpdatedUtc = DateTimeOffset.UtcNow;
            SaveApplianceState(state);
            var launchStartedUtc = DateTimeOffset.UtcNow;
            _virtualBox.StartVirtualMachine(
                target,
                passwordFile,
                credentials.EncryptionPasswordId,
                gui);
            if (!gui)
            {
                CaptureManagedProcesses(
                    state,
                    launchStartedUtc.AddSeconds(-2),
                    replaceExisting: true,
                    "the newly started appliance");
            }
            Console.WriteLine($"Started the {variant.Key()} appliance ({(gui ? "GUI" : "headless")}).");
        }
        finally
        {
            if (!SecureFiles.DeleteDirectory(work))
            {
                throw new IOException("The start workspace containing the encryption password could not be removed.");
            }
        }
    }

    public void Stop(ApplianceVariant variant)
    {
        using var operation = OperationLock.Acquire();
        StopLocked(variant);
    }

    internal void StopLocked(ApplianceVariant variant) => StopCore(variant);

    private void StopCore(ApplianceVariant variant)
    {
        var state = RequireState(variant);
        var target = ManagedTarget(state);
        var registeredMachine = _virtualBox.FindVirtualMachineByUuid(target);
        if (registeredMachine is null)
        {
            throw new InvalidOperationException($"The tracked VM '{state.VmName}' no longer exists.");
        }
        if (!IsInaccessibleVmName(registeredMachine.Name)
            && !string.Equals(registeredMachine.Name, state.VmName, StringComparison.Ordinal))
        {
            throw new InvalidOperationException(
                $"The registered VM UUID '{target}' uses the unexpected name '{registeredMachine.Name}'.");
        }
        CaptureManagedProcesses(
            state,
            state.CreatedUtc,
            replaceExisting: false,
            "the running appliance");
        StopVirtualMachine(variant, target);
        TerminateManagedProcesses(
            state,
            target,
            "the stopped appliance");
    }

    public void Remove(ApplianceVariant variant, bool purgeCredentials = false)
    {
        using var operation = OperationLock.Acquire();
        RemoveLocked(variant, purgeCredentials);
    }

    internal void RemoveLocked(ApplianceVariant variant, bool purgeCredentials = false)
    {
        var state = _stateStore.Load();
        var key = variant.Key();
        if (!state.Appliances.TryGetValue(key, out var appliance))
        {
            if (purgeCredentials)
            {
                var credentials = _credentialStore.Load();
                var orphanedCredentials = credentials.Appliances.TryGetValue(key, out var active)
                    ? active
                    : credentials.PendingAppliances.TryGetValue(key, out var pending)
                        ? pending
                        : null;
                foreach (var workDirectory in Directory.EnumerateDirectories(_paths.WorkRoot))
                {
                    if (Path.GetFileName(workDirectory).StartsWith(
                            key + "-",
                            StringComparison.OrdinalIgnoreCase)
                        && !SecureFiles.DeleteDirectory(workDirectory))
                    {
                        throw new IOException(
                            "An orphaned provisioning workspace could not be removed; "
                            + "the credential receipt has been retained.");
                    }
                }
                if (orphanedCredentials is not null)
                {
                    DeleteSetupOwnedCachedIso(
                        orphanedCredentials.CachedIsoPath,
                        orphanedCredentials.CachedIsoOwnedBySetup,
                        _paths.IsoRoot);
                }
                var removed = credentials.Appliances.Remove(key);
                removed |= credentials.PendingAppliances.Remove(key);
                if (removed)
                {
                    _credentialStore.Save(credentials);
                }
                Console.WriteLine(
                    $"No tracked {key} appliance exists; orphaned credential, cached-ISO, and workspace data were purged.");
            }
            else
            {
                Console.WriteLine($"No tracked {key} appliance exists.");
            }
            return;
        }
        var target = ManagedTarget(appliance);
        var registeredMachine = _virtualBox.FindVirtualMachineByUuid(target);
        if (registeredMachine is not null)
        {
            if (!IsInaccessibleVmName(registeredMachine.Name)
                && !string.Equals(registeredMachine.Name, appliance.VmName, StringComparison.Ordinal))
            {
                throw new InvalidOperationException(
                    $"The registered VM UUID '{target}' uses the unexpected name '{registeredMachine.Name}'. "
                    + "Refusing to delete it.");
            }
            var credentials = RequireCredentials(variant);
            try
            {
                StopCore(variant);
            }
            catch (Exception exception) when (exception is InvalidOperationException or VirtualBoxException)
            {
                throw new InvalidOperationException(
                    "The managed VM could not be stopped and its verified VirtualBox processes "
                    + "could not be cleaned up. Refusing to unregister it; the credential receipt "
                    + "has been retained for a safe retry.",
                    exception);
            }

            // VirtualBox's headless frontend can take a few seconds to release
            // the VM log handles after the machine reaches the powered-off
            // state. Wait before unregistering so --delete can remove the
            // complete media set deterministically.
            Thread.Sleep(TimeSpan.FromSeconds(5));

            var work = Path.Combine(_paths.WorkRoot, key + "-remove-" + Guid.NewGuid().ToString("N"));
            SecureFiles.ProtectDirectory(work);
            var passwordFile = WriteSecretFile(work, "encryption-password.txt", credentials.EncryptionPassword);
            try
            {
                // Encrypted VirtualBox media cannot be reliably unregistered
                // after a VBoxSVC.exe restart unless the password identifier
                // and password are supplied in the same service session.
                _virtualBox.UnregisterVirtualMachine(
                    target,
                    delete: true,
                    encryptionPasswordFile: passwordFile,
                    encryptionPasswordId: credentials.EncryptionPasswordId);
            }
            catch (Exception exception) when (
                exception is VirtualBoxException or TimeoutException)
            {
                // VirtualBox can remove the registry entry and then report a
                // media-deletion error (for example, when a log was already
                // removed). Treat that as success only when the exact managed
                // UUID is independently absent from the isolated registry.
                var exactUuidStillRegistered = _virtualBox.FindVirtualMachineByUuid(target) is not null;
                if (!CanAcceptUnregisterFailure(exactUuidStillRegistered))
                {
                    throw;
                }
                Console.WriteLine(
                    "VirtualBox reported a media cleanup error after removing the managed "
                    + "VM registration; the exact UUID is absent and cleanup will continue: "
                    + exception.Message);
            }
            finally
            {
                if (!SecureFiles.DeleteDirectory(work))
                {
                    throw new IOException(
                        "The removal workspace containing the encryption password could not be removed.");
                }
            }

            var unregisterDeadline = DateTimeOffset.UtcNow.AddSeconds(10);
            while (DateTimeOffset.UtcNow < unregisterDeadline
                && _virtualBox.FindVirtualMachineByUuid(target) is not null)
            {
                Thread.Sleep(500);
            }
            if (_virtualBox.FindVirtualMachineByUuid(target) is not null)
            {
                throw new InvalidOperationException(
                    "VirtualBox still reports the managed VM as registered after unregistering it.");
            }
        }
        else
        {
            if (_virtualBox.ListVirtualMachines().Any(machine =>
                    string.Equals(machine.Name, appliance.VmName, StringComparison.OrdinalIgnoreCase)))
            {
                throw new InvalidOperationException(
                    $"A VM named '{appliance.VmName}' exists but does not match the managed UUID. "
                    + "Refusing to delete it.");
            }

            // The registry entry may already be absent while a verified
            // headless frontend still owns the VM log or disk. Terminate only
            // the protected PID/start-time identities before deleting media.
            TerminateOrphanedManagedProcesses(
                appliance,
                "the unregistered managed appliance");
        }

        ExecuteRemovalCleanup(
            purgeCredentials,
            () =>
            {
                var vmDirectory = Path.Combine(_paths.VmRoot, appliance.VmName);
                if (Directory.Exists(vmDirectory) && !SecureFiles.DeleteDirectory(vmDirectory))
                {
                    throw new IOException("The managed VM directory could not be removed completely.");
                }
                foreach (var workDirectory in Directory.EnumerateDirectories(_paths.WorkRoot))
                {
                    var name = Path.GetFileName(workDirectory);
                    if (name.StartsWith(key + "-", StringComparison.OrdinalIgnoreCase)
                        && !SecureFiles.DeleteDirectory(workDirectory))
                    {
                        throw new IOException(
                            "A provisioning workspace containing possible secrets could not be removed.");
                    }
                }
            },
            () =>
            {
                // Purge host-side secrets only after the VM and all transient
                // secret-bearing workspaces have been removed successfully. If
                // cleanup fails, retain the receipt so the user can retry the
                // removal without losing the VM encryption key.
                DeleteSetupOwnedCachedIso(
                    appliance.IsoPath,
                    appliance.IsoOwnedBySetup,
                    _paths.IsoRoot);
            },
            () =>
            {
                var credentials = _credentialStore.Load();
                var removed = credentials.Appliances.Remove(key);
                removed |= credentials.PendingAppliances.Remove(key);
                if (removed)
                {
                    _credentialStore.Save(credentials);
                }
            },
            () =>
            {
                // Commit the lifecycle transition only after destructive
                // cleanup has succeeded. A retry can therefore reconcile any
                // interrupted removal.
                state.Appliances.Remove(key);
                _stateStore.Save(state);
            });
        Console.WriteLine($"Removed the {key} appliance.");
        if (purgeCredentials)
        {
            Console.WriteLine("The variant's DPAPI-protected credential receipt and cached ISO were removed.");
        }
        else
        {
            Console.WriteLine("The DPAPI-protected credential receipt was retained; use --purge to delete it.");
        }
    }

    public async Task ResetPortalCredentialAsync(ApplianceVariant variant)
    {
        using var operation = OperationLock.Acquire();
        var state = RequireState(variant);
        if (!state.Provisioned)
        {
            throw new InvalidOperationException($"The {variant.Key()} appliance is not fully provisioned.");
        }
        EnsureIsolatedProfileOwnership();
        if (_virtualBox.ProfileSharedFolderNames().Count > 0)
        {
            throw new InvalidOperationException(
                "The isolated VirtualBox profile contains shared-folder mappings; refusing to start.");
        }
        var target = ManagedTarget(state);
        StartCore(variant);
        var key = variant.Key();
        var credentialDocument = _credentialStore.Load();
        if (!credentialDocument.Appliances.TryGetValue(key, out var activeCredentials))
        {
            throw new InvalidOperationException("The DPAPI-protected credential receipt is missing.");
        }

        // A pending generation is a durable write-ahead journal entry. If a
        // previous reset stopped after changing the guest but before the
        // receipt promotion, retrying converges the guest to that same
        // generation instead of silently creating a third password.
        var resuming = credentialDocument.PendingAppliances.TryGetValue(
            key,
            out var pendingCredentials);
        var credentials = CloneCredentials(resuming ? pendingCredentials! : activeCredentials);
        if (!resuming)
        {
            credentials.PortalPassword = CredentialGenerator.Password(24);
            credentials.PortalSessionSecret = CredentialGenerator.Token(48);
            EnsureServicePassword(variant, credentials);
            credentialDocument.PendingAppliances[key] = CloneCredentials(credentials);
            _credentialStore.Save(credentialDocument);
        }

        try
        {
            await ApplyPortalCredentialsAsync(
                variant,
                state,
                target,
                credentials).ConfigureAwait(false);
        }
        catch (Exception resetFailure)
        {
            if (!resuming
                && !string.IsNullOrWhiteSpace(activeCredentials.PortalSessionSecret))
            {
                try
                {
                    await ApplyPortalCredentialsAsync(
                        variant,
                        state,
                        target,
                        activeCredentials).ConfigureAwait(false);
                    credentialDocument.PendingAppliances.Remove(key);
                    _credentialStore.Save(credentialDocument);
                    throw new InvalidOperationException(
                        $"The {key} portal credential reset failed, but the previous active credential was restored.",
                        resetFailure);
                }
                catch (Exception rollbackFailure) when (rollbackFailure is not InvalidOperationException)
                {
                    throw new InvalidOperationException(
                        $"The {key} portal credential reset failed and the previous credential could not be restored. "
                        + "The pending generation remains in the protected receipt; run reset-credentials again.",
                        new AggregateException(resetFailure, rollbackFailure));
                }
            }
            throw new InvalidOperationException(
                $"The {key} portal credential reset failed. The pending generation remains in the protected receipt; "
                + "run reset-credentials again to reconcile it.",
                resetFailure);
        }

        credentialDocument.Appliances[key] = CloneCredentials(credentials);
        credentialDocument.PendingAppliances.Remove(key);
        _credentialStore.Save(credentialDocument);
        Console.WriteLine($"The {variant.Key()} portal password was reset. Display it with 'credentials'.");
    }

    private async Task ApplyPortalCredentialsAsync(
        ApplianceVariant variant,
        ApplianceState state,
        string target,
        VariantCredentials credentials)
    {
        var secrets = new ProvisionSecrets(
            credentials.PortalUsername,
            credentials.PortalPassword,
            CredentialGenerator.HashPortalPassword(credentials.PortalPassword),
            credentials.PortalSessionSecret,
            credentials.KioskUsername,
            credentials.KioskPassword,
            EnsureServicePassword(variant, credentials),
            state.PortalPort,
            state.AllowedHosts);
        var workRoot = Path.Combine(
            _paths.WorkRoot,
            variant.Key() + "-reset-" + Guid.NewGuid().ToString("N"));
        SecureFiles.ProtectDirectory(workRoot);
        PayloadLayout? payload = null;
        try
        {
            payload = _payloadManager.Prepare(variant, workRoot, secrets);
            var localPasswordFile = WriteSecretFile(
                workRoot,
                "local-password.txt",
                credentials.GuestPassword);
            await ProvisionGuestAsync(
                variant,
                target,
                credentials,
                localPasswordFile,
                payload,
                resetOnly: true,
                CancellationToken.None).ConfigureAwait(false);
        }
        finally
        {
            var cleanupFailures = new List<string>();
            try
            {
                _payloadManager.Cleanup(payload);
            }
            catch (Exception cleanupException)
            {
                cleanupFailures.Add(cleanupException.Message);
            }
            if (!SecureFiles.DeleteDirectory(workRoot))
            {
                cleanupFailures.Add("The reset workspace could not be removed.");
            }
            if (cleanupFailures.Count > 0)
            {
                throw new IOException(
                    "The reset workspace cleanup failed: " + string.Join(" ", cleanupFailures));
            }
        }
    }

    internal static VariantCredentials CloneCredentials(VariantCredentials source) => new()
    {
        GuestUsername = source.GuestUsername,
        GuestPassword = source.GuestPassword,
        KioskUsername = source.KioskUsername,
        KioskPassword = source.KioskPassword,
        ServiceUsername = source.ServiceUsername,
        ServicePassword = source.ServicePassword,
        PortalUsername = source.PortalUsername,
        PortalPassword = source.PortalPassword,
        PortalSessionSecret = source.PortalSessionSecret,
        EncryptionPassword = source.EncryptionPassword,
        EncryptionPasswordId = source.EncryptionPasswordId,
        CachedIsoPath = source.CachedIsoPath,
        CachedIsoOwnedBySetup = source.CachedIsoOwnedBySetup,
    };

    public IReadOnlyList<(ApplianceVariant Variant, ApplianceState State, string VmState, string Encryption, bool VmExists)> Status()
    {
        var state = _stateStore.Load();
        var results = new List<(ApplianceVariant, ApplianceState, string, string, bool)>();
        foreach (var variant in ApplianceVariants.All)
        {
            if (!state.Appliances.TryGetValue(variant.Key(), out var appliance))
            {
                continue;
            }
            var target = ManagedTarget(appliance);
            var exists = _virtualBox.FindVirtualMachineByUuid(target) is not null;
            var vmState = "missing";
            var encryption = "unknown";
            if (exists)
            {
                var work = Path.Combine(
                    _paths.WorkRoot,
                    variant.Key() + "-status-" + Guid.NewGuid().ToString("N"));
                SecureFiles.ProtectDirectory(work);
                try
                {
                    var credentialDocument = _credentialStore.Load();
                    var credentials = credentialDocument.Appliances.GetValueOrDefault(variant.Key());
                    if (credentials is not null
                        && !_virtualBox.IsVirtualMachineRunning(target))
                    {
                        var passwordFile = WriteSecretFile(
                            work,
                            "encryption-password.txt",
                            credentials.EncryptionPassword);
                        _virtualBox.UnlockVirtualMachine(
                            target,
                            passwordFile,
                            credentials.EncryptionPasswordId);
                    }
                    var values = _virtualBox.ShowVirtualMachine(target);
                    vmState = values.TryGetValue("VMState", out var foundState) ? foundState : "unknown";
                    encryption = values.TryGetValue("encryption", out var foundEncryption) ? foundEncryption : "unknown";
                }
                catch (Exception exception) when (
                    exception is VirtualBoxException or InvalidOperationException or IOException)
                {
                    vmState = "unavailable";
                    encryption = "unknown";
                }
                finally
                {
                    if (!SecureFiles.DeleteDirectory(work))
                    {
                        throw new IOException(
                            "The status workspace containing the encryption password could not be removed.");
                    }
                }
            }
            results.Add((variant, appliance, vmState, encryption, exists));
        }
        return results;
    }

    public IReadOnlyList<string> GlobalSharedFolderNames()
    {
        var names = new HashSet<string>(
            _virtualBox.ProfileSharedFolderNames(),
            StringComparer.OrdinalIgnoreCase);
        foreach (var machine in _virtualBox.ListVirtualMachines())
        {
            Dictionary<string, string> values;
            try
            {
                values = _virtualBox.ShowVirtualMachine(CanonicalUuid(machine.Uuid));
            }
            catch (VirtualBoxException)
            {
                continue;
            }
            foreach (var (key, value) in values)
            {
                if (key.StartsWith("SharedFolderNameGlobalMapping", StringComparison.OrdinalIgnoreCase)
                    && value.Length > 0)
                {
                    names.Add(value);
                }
            }
        }
        return names.Order(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public ApplianceState RequireState(ApplianceVariant variant)
    {
        var state = _stateStore.Load();
        if (!state.Appliances.TryGetValue(variant.Key(), out var appliance))
        {
            throw new InvalidOperationException($"The {variant.Key()} appliance has not been installed.");
        }
        return appliance;
    }

    public VariantCredentials RequireCredentials(ApplianceVariant variant)
    {
        var credentials = _credentialStore.Load();
        if (!credentials.Appliances.TryGetValue(variant.Key(), out var value))
        {
            throw new InvalidOperationException(
                $"The {variant.Key()} DPAPI-protected credential receipt is missing. Reinstall the appliance to recover.");
        }
        return value;
    }

    private async Task<ProvisionedIso> ResolveIsoAsync(
        ApplianceVariant variant,
        InstallRequest request,
        CancellationToken cancellationToken)
    {
        if (variant == ApplianceVariant.Windows)
        {
            if (string.IsNullOrWhiteSpace(request.IsoPath))
            {
                throw new InvalidOperationException(
                    "Windows 11 requires a user-supplied official ISO. Specify --iso <path-to-Win11.iso>.");
            }
            var windowsIso = Path.GetFullPath(request.IsoPath);
            if (!File.Exists(windowsIso))
            {
                throw new FileNotFoundException("The Windows 11 ISO was not found.", windowsIso);
            }
            if (string.IsNullOrWhiteSpace(request.IsoSha256))
            {
                throw new InvalidOperationException(
                    "Windows unattended installation requires a trusted --sha256 digest for the supplied ISO.");
            }
            var actualHash = await DebianReleaseClient.ComputeSha256Async(windowsIso, cancellationToken)
                .ConfigureAwait(false);
            if (!string.Equals(actualHash, request.IsoSha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The Windows ISO SHA-256 does not match --sha256.");
            }
            var detection = _virtualBox.DetectUnattended(windowsIso);
            var imageIndex = request.ImageIndex ?? detection.ImageIndex;
            if (!imageIndex.HasValue)
            {
                throw new InvalidOperationException(
                    "The Windows Pro image index could not be detected. Specify --image-index explicitly.");
            }
            if (!detection.Images.TryGetValue(imageIndex.Value, out var imageName)
                || !UnattendedDetection.IsWindows11ProName(imageName))
            {
                throw new InvalidOperationException(
                    $"Windows image index {imageIndex.Value} is not a detected Windows 11 Pro image.");
            }
            Console.WriteLine(
                $"Using Windows installation image index {imageIndex.Value} ({imageName}).");
            return new ProvisionedIso(
                windowsIso,
                actualHash,
                imageIndex,
                detection.Locale.Length >= 2 ? detection.Locale : "en_US",
                detection.Language,
                OwnedBySetup: false);
        }

        if (!string.IsNullOrWhiteSpace(request.IsoPath))
        {
            var supplied = Path.GetFullPath(request.IsoPath);
            if (!File.Exists(supplied))
            {
                throw new FileNotFoundException("The Debian ISO was not found.", supplied);
            }
            if (string.IsNullOrWhiteSpace(request.IsoSha256))
            {
                throw new InvalidOperationException(
                    "A user-supplied Debian ISO requires a trusted --sha256 digest.");
            }
            var hash = await DebianReleaseClient.ComputeSha256Async(supplied, cancellationToken)
                .ConfigureAwait(false);
            if (!string.Equals(hash, request.IsoSha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The Debian ISO SHA-256 does not match --sha256.");
            }
            return new ProvisionedIso(supplied, hash, null, "en_US", "en-US", OwnedBySetup: false);
        }

        var client = new DebianReleaseClient();
        var release = await client.DiscoverLatestAsync(cancellationToken).ConfigureAwait(false);
        var cachedIso = Path.Combine(_paths.IsoRoot, release.IsoName);
        if (File.Exists(cachedIso))
        {
            SecureFiles.EnsureRegularFile(cachedIso, "cached Debian ISO");
            var cachedHash = await DebianReleaseClient.ComputeSha256Async(cachedIso, cancellationToken)
                .ConfigureAwait(false);
            if (string.Equals(cachedHash, release.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine($"Using verified cached ISO {release.IsoName}.");
                // Every Debian image in the setup-owned ISO cache was placed
                // there by this setup. Record that ownership so a later
                // 'remove --purge' can delete the cached image deterministically.
                return new ProvisionedIso(cachedIso, cachedHash, null, "en_US", "en-US", OwnedBySetup: true);
            }
            if (!SecureFiles.DeleteFile(cachedIso))
            {
                throw new IOException("The invalid cached Debian ISO could not be removed safely.");
            }
        }
        await client.DownloadAsync(release, cachedIso, cancellationToken).ConfigureAwait(false);
        return new ProvisionedIso(cachedIso, release.Sha256, null, "en_US", "en-US", OwnedBySetup: true);
    }

    private static VariantCredentials CreateCredentials(ApplianceVariant variant)
    {
        return new VariantCredentials
        {
            GuestUsername = variant == ApplianceVariant.Debian ? "dmzadmin" : "Administrator",
            GuestPassword = CredentialGenerator.Password(30),
            KioskUsername = "dmzkiosk",
            KioskPassword = CredentialGenerator.Password(30),
            ServiceUsername = "CompanyDmzSvc",
            ServicePassword = variant == ApplianceVariant.Windows
                ? CredentialGenerator.Password(32)
                : string.Empty,
            PortalUsername = "dmzadmin",
            PortalPassword = CredentialGenerator.Password(24),
            EncryptionPassword = CredentialGenerator.Password(44),
            EncryptionPasswordId = "CompanyDMZ",
        };
    }

    private static string EnsureServicePassword(
        ApplianceVariant variant,
        VariantCredentials credentials)
    {
        if (variant != ApplianceVariant.Windows)
        {
            return string.Empty;
        }
        if (string.IsNullOrWhiteSpace(credentials.ServicePassword))
        {
            credentials.ServicePassword = CredentialGenerator.Password(32);
        }
        return credentials.ServicePassword;
    }

    private static string VmName(ApplianceVariant variant) => variant switch
    {
        ApplianceVariant.Debian => "CompanyDMZ-Debian13",
        ApplianceVariant.Windows => "CompanyDMZ-Windows11",
        _ => throw new ArgumentOutOfRangeException(nameof(variant)),
    };

    private static string OsType(ApplianceVariant variant) => variant switch
    {
        ApplianceVariant.Debian => "Debian13_64",
        ApplianceVariant.Windows => "Windows11_64",
        _ => throw new ArgumentOutOfRangeException(nameof(variant)),
    };

    internal static string Hostname(ApplianceVariant variant) => variant switch
    {
        // VirtualBox 7.2 requires an FQDN for unattended installation. The
        // reserved .invalid TLD guarantees that the guest hostname cannot
        // accidentally resolve to a real external domain.
        ApplianceVariant.Debian => "dmz-debian.company-dmz.invalid",
        ApplianceVariant.Windows => "dmz-windows.company-dmz.invalid",
        _ => throw new ArgumentOutOfRangeException(nameof(variant)),
    };

    private static string ControlUsername(ApplianceVariant variant) => variant switch
    {
        ApplianceVariant.Debian => "root",
        ApplianceVariant.Windows => "Administrator",
        _ => throw new ArgumentOutOfRangeException(nameof(variant)),
    };

    private void ApplyVirtualMachineHardening(
        ApplianceVariant variant,
        InstallRequest request,
        string vmTarget)
    {
        ApplyVirtualMachineNetworkHardening(request, vmTarget);
        var options = new List<string>
        {
            $"--memory={request.MemoryMb}",
            "--cpus=2",
            "--vram=128",
            // VirtualBox 7.2's Debian unattended remaster changes the BIOS
            // ISOLINUX path, but Debian 13's UEFI GRUB path remains unchanged
            // and boots the interactive menu. Use BIOS for the Debian installer
            // so the generated VBoxUnatendedInstall entry is actually selected.
            $"--firmware={(variant == ApplianceVariant.Windows ? "efi" : "bios")}",
            "--chipset=ich9",
            "--graphicscontroller=vmsvga",
            "--mouse=usbtablet",
            "--audio-enabled=off",
            "--audio-driver=none",
            "--clipboard-mode=disabled",
            "--clipboard-file-transfers=disabled",
            "--drag-and-drop=disabled",
            "--usb-ehci=off",
            "--usb-ohci=off",
            "--usb-xhci=off",
            "--usb-card-reader=off",
            "--vrde=off",
            "--recording=off",
            "--autostart-enabled=off",
            "--uart1=off",
            "--uart2=off",
            "--boot1=dvd",
            "--boot2=disk",
            "--boot3=none",
        };
        if (variant == ApplianceVariant.Windows)
        {
            options.Add("--tpm-type=2.0");
        }
        _virtualBox.ModifyVirtualMachine(vmTarget, options.ToArray());
    }

    private void ApplyVirtualMachineNetworkHardening(
        InstallRequest request,
        string vmTarget)
    {
        var options = new List<string>
        {
            "--nic1=nat",
            "--cable-connected1=on",
            "--nat-net1=default",
            // Do not bind all guest egress sockets to 127.0.0.1: that address
            // is only valid for the host-side forwarding listener. The guest
            // must be able to reach the filtering proxy's external destinations.
            "--nat-localhostreachable1=off",
            "--nat-dns-pass-domain1=off",
            "--nat-dns-proxy1=on",
            "--nat-dns-host-resolver1=off",
            "--nat-forward-broadcast1=off",
            "--nat-enable-tftp1=off",
            "--nic-promisc1=deny",
        };
        for (var adapter = 2; adapter <= 8; adapter++)
        {
            options.Add($"--nic{adapter}=none");
        }
        _virtualBox.ModifyVirtualMachine(vmTarget, options.ToArray());
        ReplaceNatForwardingRule(request.PortalPort, vmTarget);
    }

    private void ReplaceNatForwardingRule(
        int portalPort,
        string vmTarget)
    {
        var existingRules = _virtualBox.ShowVirtualMachine(vmTarget)
            .Where(entry => entry.Key.StartsWith("Forwarding(", StringComparison.OrdinalIgnoreCase))
            .Select(entry => entry.Value.Split(',', 2)[0].Trim())
            .Where(name => name.Length > 0)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        if (existingRules.Length > 0)
        {
            // VirtualBox 7.2 requires the delete action and rule name as
            // separate arguments. The documented-looking
            // "--nat-pf1=delete=rule-name" form is parsed as a malformed
            // forwarding tuple by VBoxManage 7.2.22.
            foreach (var name in existingRules)
            {
                _virtualBox.ModifyVirtualMachine(vmTarget, "--nat-pf1", "delete", name);
            }
        }
        _virtualBox.ModifyVirtualMachine(
            vmTarget,
            "--nat-pf1=companydmzportal,tcp,127.0.0.1," + portalPort + ",10.0.2.15,8080");
    }

    private void VerifyEffectiveVirtualMachineSettings(
        ApplianceVariant variant,
        InstallRequest request,
        string vmTarget,
        string expectedBoot1)
    {
        var values = _virtualBox.ShowVirtualMachine(vmTarget);
        string Value(string key) => values.TryGetValue(key, out var value) ? value : string.Empty;

        if (!string.Equals(Value("encryption"), "enabled", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Value("enc_cipher"), "AES-256", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("VirtualBox did not apply AES-256 VM encryption.");
        }
        if (!string.Equals(Value("clipboard"), "disabled", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Value("draganddrop"), "disabled", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Value("usb"), "off", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Value("vrde"), "off", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Value("recording_enabled"), "off", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("One or more VirtualBox integration controls are not disabled.");
        }
        var nics = values
            .Where(entry => entry.Key.StartsWith("nic", StringComparison.OrdinalIgnoreCase)
                && entry.Key.Length > 3
                && int.TryParse(entry.Key[3..], out _))
            .ToArray();
        if (nics.Length == 0
            || !string.Equals(Value("nic1"), "nat", StringComparison.OrdinalIgnoreCase)
            || nics.Any(entry =>
            {
                var index = int.Parse(entry.Key[3..]);
                return index > 1
                    && !string.Equals(entry.Value, "none", StringComparison.OrdinalIgnoreCase);
            }))
        {
            throw new InvalidOperationException("The appliance is not restricted to a single NAT interface.");
        }
        // VirtualBox 7.2 does not expose NAT hostIP, DNS-pass-domain, or
        // promiscuous-policy values in --machinereadable output. The values
        // below are the observable equivalents it does emit. HostIP is not
        // used because binding all guest egress to 127.0.0.1 would break the
        // filtering proxy's external connections; the host-facing listener
        // itself remains bound exactly to 127.0.0.1.
        if (!IsDisabled(Value("localhostReachable"))
            || !IsDisabled(Value("forwardBroadcast"))
            || !IsDisabled(Value("enableTFTP")))
        {
            throw new InvalidOperationException("The VirtualBox NAT isolation settings were not applied.");
        }
        var details = _virtualBox.ShowVirtualMachineDetails(vmTarget);
        if (!details.Contains("Promisc Policy: deny", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The VirtualBox promiscuous-mode policy was not applied.");
        }
        if (!string.Equals(Value("boot1"), expectedBoot1, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Value("boot3"), "none", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The VirtualBox boot order was not applied as required.");
        }
        if (!string.Equals(Value("autostart-enabled"), "off", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("VirtualBox auto-start is not disabled.");
        }
        if (!HasExpectedPortalForwarding(values, request.PortalPort))
        {
            throw new InvalidOperationException(
                "The appliance must have exactly one VirtualBox NAT forwarding rule matching "
                + "the configured loopback tuple.");
        }
        if (values.Any(entry =>
                entry.Key.StartsWith("SharedFolderNameGlobalMapping", StringComparison.OrdinalIgnoreCase)
                && entry.Value.Length > 0))
        {
            throw new InvalidOperationException(
                "The isolated VirtualBox profile unexpectedly contains a global shared-folder mapping.");
        }
        if (variant == ApplianceVariant.Windows
            && (!string.Equals(Value("firmware"), "efi", StringComparison.OrdinalIgnoreCase)
                || !string.Equals(Value("SecureBoot"), "on", StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidOperationException("Windows UEFI Secure Boot is not enabled.");
        }
        if (variant == ApplianceVariant.Debian
            && !string.Equals(Value("firmware"), "bios", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The Debian unattended installer is not configured for BIOS boot.");
        }
    }

    internal static bool CanAcceptUnregisterFailure(bool exactUuidStillRegistered) =>
        !exactUuidStillRegistered;

    internal static void DeleteSetupOwnedCachedIso(
        string isoPath,
        bool ownedBySetup,
        string isoRoot)
    {
        if (!ownedBySetup)
        {
            return;
        }
        if (string.IsNullOrWhiteSpace(isoPath))
        {
            throw new InvalidDataException("The setup-owned cached ISO path is missing.");
        }
        var cachedIso = Path.GetFullPath(isoPath);
        var root = Path.GetFullPath(isoRoot) + Path.DirectorySeparatorChar;
        if (!cachedIso.StartsWith(root, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                "The setup-owned cached ISO path is outside the protected ISO cache.");
        }
        if (File.Exists(cachedIso) && !SecureFiles.DeleteFile(cachedIso))
        {
            throw new IOException("The setup-owned cached ISO could not be removed.");
        }
    }

    internal static void ExecuteRemovalCleanup(
        bool purgeCredentials,
        Action cleanupVmAndWorkspaces,
        Action cleanupSetupOwnedIso,
        Action purgeCredentialReceipt,
        Action commitLifecycleState)
    {
        ArgumentNullException.ThrowIfNull(cleanupVmAndWorkspaces);
        ArgumentNullException.ThrowIfNull(cleanupSetupOwnedIso);
        ArgumentNullException.ThrowIfNull(purgeCredentialReceipt);
        ArgumentNullException.ThrowIfNull(commitLifecycleState);

        cleanupVmAndWorkspaces();
        if (purgeCredentials)
        {
            cleanupSetupOwnedIso();
            purgeCredentialReceipt();
        }
        commitLifecycleState();
    }

    internal static bool HasExpectedPortalForwarding(
        IReadOnlyDictionary<string, string> values,
        int portalPort)
    {
        var forwarding = values
            .Where(entry => entry.Key.StartsWith("Forwarding(", StringComparison.OrdinalIgnoreCase))
            .ToArray();
        if (forwarding.Length != 1)
        {
            return false;
        }
        var parts = forwarding[0].Value.Split(',', StringSplitOptions.TrimEntries);
        return parts.Length == 6
            && string.Equals(parts[0], "companydmzportal", StringComparison.Ordinal)
            && string.Equals(parts[1], "tcp", StringComparison.OrdinalIgnoreCase)
            && string.Equals(parts[2], "127.0.0.1", StringComparison.Ordinal)
            && string.Equals(parts[3], portalPort.ToString(), StringComparison.Ordinal)
            && string.Equals(parts[4], "10.0.2.15", StringComparison.Ordinal)
            && string.Equals(parts[5], "8080", StringComparison.Ordinal);
    }

    internal static bool IsDisabled(string value) =>
        value.Equals("0", StringComparison.Ordinal)
        || value.Equals("off", StringComparison.OrdinalIgnoreCase)
        || value.Equals("false", StringComparison.OrdinalIgnoreCase)
        || value.Equals("disabled", StringComparison.OrdinalIgnoreCase);

    private void VerifyFinalVirtualMachineSettings(
        ApplianceVariant variant,
        InstallRequest request,
        string vmTarget)
    {
        VerifyEffectiveVirtualMachineSettings(
            variant,
            request,
            vmTarget,
            "disk");
        var values = _virtualBox.ShowVirtualMachine(vmTarget);
        string Value(string key) => values.TryGetValue(key, out var value) ? value : string.Empty;
        if (!string.Equals(Value("boot1"), "disk", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Value("boot2"), "none", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Value("boot3"), "none", StringComparison.OrdinalIgnoreCase)
            || !string.Equals(Value("boot4"), "none", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The post-install disk-only boot order was not applied.");
        }
        if (_virtualBox.HasOpticalInstallationMedia(vmTarget))
        {
            throw new InvalidOperationException("Installation media is still attached to the appliance VM.");
        }
    }

    private void CaptureManagedProcesses(
        ApplianceState state,
        DateTimeOffset minimumStartUtc,
        bool replaceExisting,
        string description)
    {
        try
        {
            var captured = _virtualBox.CaptureManagedHeadlessProcesses(
                state.VmName,
                minimumStartUtc);
            if (captured.Count > 0 || replaceExisting)
            {
                state.ManagedHeadlessProcesses = captured
                    .Select(identity => new ManagedProcessIdentity
                    {
                        ProcessId = identity.ProcessId,
                        ParentProcessId = identity.ParentProcessId,
                        StartedUtc = identity.StartedUtc,
                    })
                    .ToList();
                state.UpdatedUtc = DateTimeOffset.UtcNow;
                SaveApplianceState(state);
            }
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or VirtualBoxException
                or InvalidOperationException or Win32Exception)
        {
            // Process tracking improves cleanup reliability but must never
            // turn a successful VM start into an ambiguous failure. The
            // protected state retains any previously verified identities.
            Console.Error.WriteLine(
                "WARNING: The VirtualBox process identities for " + description
                + " could not be recorded: " + exception.Message);
        }
    }

    private string GetVmStateForLifecycle(string vmTarget)
    {
        try
        {
            return _virtualBox.GetVmState(vmTarget);
        }
        catch (VirtualBoxException)
        {
            // A powered-off encrypted VM can be inaccessible after a
            // VBoxSVC.exe restart. list runningvms remains a safe, passwordless
            // way to distinguish that state without adding a password to a
            // potentially running console.
            return _virtualBox.IsVirtualMachineRunning(vmTarget)
                ? "running"
                : "poweroff";
        }
    }

    private void TerminateManagedProcesses(
        ApplianceState state,
        string vmTarget,
        string description)
    {
        if (state.ManagedHeadlessProcesses.Count == 0)
        {
            return;
        }
        var vmState = GetVmStateForLifecycle(vmTarget);
        if (VirtualBoxClient.IsLiveVmState(vmState))
        {
            throw new InvalidOperationException(
                "Refusing to terminate VirtualBox processes while " + description
                + " is in the '" + vmState + "' state.");
        }
        _virtualBox.TerminateManagedHeadlessProcesses(
            state.ManagedHeadlessProcesses);
        state.ManagedHeadlessProcesses = [];
        state.UpdatedUtc = DateTimeOffset.UtcNow;
        SaveApplianceState(state);
    }

    private void TerminateOrphanedManagedProcesses(
        ApplianceState state,
        string description)
    {
        if (state.ManagedHeadlessProcesses.Count == 0)
        {
            return;
        }

        // The VM registration is already absent, so VirtualBox cannot report
        // a powered state. The protected identities include the PID, parent
        // PID and process start time captured from the isolated VBoxSVC log;
        // the tracker re-verifies the executable name and start time before
        // terminating anything. Retain the state on failure so removal can
        // be retried without losing the only safe process identities.
        _virtualBox.TerminateManagedHeadlessProcesses(
            state.ManagedHeadlessProcesses);
        state.ManagedHeadlessProcesses = [];
        state.UpdatedUtc = DateTimeOffset.UtcNow;
        SaveApplianceState(state);
        Console.WriteLine(
            "Terminated the verified orphaned VirtualBox processes for " + description + ".");
    }

    private void SaveApplianceState(ApplianceState appliance)
    {
        var document = _stateStore.Load();
        document.Appliances[appliance.Variant] = appliance;
        _stateStore.Save(document);
    }

    private void StopVirtualMachine(
        ApplianceVariant variant,
        string vmTarget)
    {
        var currentState = GetVmStateForLifecycle(vmTarget);
        if (string.Equals(currentState, "saved", StringComparison.OrdinalIgnoreCase))
        {
            _virtualBox.ControlVirtualMachine(vmTarget, "discardstate");
            var discardDeadline = DateTimeOffset.UtcNow.AddSeconds(30);
            while (DateTimeOffset.UtcNow < discardDeadline)
            {
                Thread.Sleep(500);
                currentState = GetVmStateForLifecycle(vmTarget);
                if (!string.Equals(currentState, "saved", StringComparison.OrdinalIgnoreCase))
                {
                    Console.WriteLine($"Discarded the saved state for the {variant.Key()} appliance.");
                    return;
                }
            }
            throw new InvalidOperationException(
                $"The {variant.Key()} appliance did not discard its saved state.");
        }
        if (string.Equals(currentState, "stopping", StringComparison.OrdinalIgnoreCase))
        {
            var stoppingDeadline = DateTimeOffset.UtcNow.AddMinutes(2);
            while (DateTimeOffset.UtcNow < stoppingDeadline)
            {
                Thread.Sleep(500);
                currentState = GetVmStateForLifecycle(vmTarget);
                if (!VirtualBoxClient.IsLiveVmState(currentState))
                {
                    Console.WriteLine($"Stopped the {variant.Key()} appliance.");
                    Thread.Sleep(TimeSpan.FromSeconds(3));
                    return;
                }
            }
            throw new InvalidOperationException(
                $"The {variant.Key()} appliance is still stopping. Retry after it reaches the powered-off state.");
        }
        if (string.Equals(currentState, "starting", StringComparison.OrdinalIgnoreCase))
        {
            var startingDeadline = DateTimeOffset.UtcNow.AddMinutes(2);
            while (DateTimeOffset.UtcNow < startingDeadline
                && string.Equals(currentState, "starting", StringComparison.OrdinalIgnoreCase))
            {
                Thread.Sleep(500);
                currentState = GetVmStateForLifecycle(vmTarget);
            }
            if (!VirtualBoxClient.IsLiveVmState(currentState))
            {
                Console.WriteLine($"The {variant.Key()} appliance stopped during startup.");
                return;
            }
        }
        if (!VirtualBoxClient.IsLiveVmState(currentState))
        {
            Console.WriteLine($"The {variant.Key()} appliance is already stopped.");
            return;
        }

        if (string.Equals(currentState, "running", StringComparison.OrdinalIgnoreCase))
        {
            _virtualBox.ControlVirtualMachine(vmTarget, "acpipowerbutton");
            var deadline = DateTimeOffset.UtcNow.AddMinutes(2);
            while (DateTimeOffset.UtcNow < deadline)
            {
                Thread.Sleep(2000);
                currentState = GetVmStateForLifecycle(vmTarget);
                if (!VirtualBoxClient.IsLiveVmState(currentState))
                {
                    Console.WriteLine($"Stopped the {variant.Key()} appliance.");
                    Thread.Sleep(TimeSpan.FromSeconds(3));
                    return;
                }
            }
            Console.WriteLine("The guest did not acknowledge ACPI shutdown; forcing power off.");
        }

        _virtualBox.ControlVirtualMachine(vmTarget, "poweroff");
        var forcedDeadline = DateTimeOffset.UtcNow.AddSeconds(30);
        while (DateTimeOffset.UtcNow < forcedDeadline)
        {
            Thread.Sleep(500);
            currentState = GetVmStateForLifecycle(vmTarget);
            if (!VirtualBoxClient.IsLiveVmState(currentState))
            {
                Console.WriteLine($"Stopped the {variant.Key()} appliance.");
                Thread.Sleep(TimeSpan.FromSeconds(3));
                return;
            }
        }
        throw new InvalidOperationException(
            $"The {variant.Key()} appliance did not stop after a forced power-off.");
    }

    private bool StopFailedVirtualMachine(string vmTarget)
    {
        try
        {
            var vmState = GetVmStateForLifecycle(vmTarget);
            if (string.Equals(vmState, "saved", StringComparison.OrdinalIgnoreCase))
            {
                _virtualBox.ControlVirtualMachine(vmTarget, "discardstate");
                vmState = GetVmStateForLifecycle(vmTarget);
                return !string.Equals(vmState, "saved", StringComparison.OrdinalIgnoreCase);
            }
            if (!VirtualBoxClient.IsLiveVmState(vmState))
            {
                return true;
            }
            if (string.Equals(vmState, "running", StringComparison.OrdinalIgnoreCase)
                || string.Equals(vmState, "paused", StringComparison.OrdinalIgnoreCase))
            {
                _virtualBox.ControlVirtualMachine(vmTarget, "poweroff");
            }
            var deadline = DateTimeOffset.UtcNow.AddSeconds(30);
            while (DateTimeOffset.UtcNow < deadline)
            {
                Thread.Sleep(500);
                vmState = GetVmStateForLifecycle(vmTarget);
                if (!VirtualBoxClient.IsLiveVmState(vmState))
                {
                    return true;
                }
            }
            Console.Error.WriteLine(
                "WARNING: The failed VM did not stop within 30 seconds; installation media may remain attached.");
            return false;
        }
        catch (Exception exception) when (
            exception is VirtualBoxException or TimeoutException)
        {
            Console.Error.WriteLine(
                "WARNING: The failed VM could not be stopped automatically: " + exception.Message);
            return false;
        }
    }

    private void CaptureDiagnostics(
        string vmTarget,
        string key)
    {
        try
        {
            var directory = Path.Combine(
                _paths.DiagnosticsRoot,
                key + "-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss"));
            SecureFiles.ProtectDirectory(directory);
            try
            {
                var values = _virtualBox.ShowVirtualMachine(vmTarget);
                var lines = values.Select(entry => entry.Key + "=" + entry.Value);
                File.WriteAllLines(
                    Path.Combine(directory, "virtualbox-settings.txt"),
                    lines,
                    new UTF8Encoding(false));
            }
            catch (Exception exception) when (
                exception is VirtualBoxException
                or TimeoutException
                or IOException
                or UnauthorizedAccessException)
            {
                Console.Error.WriteLine(
                    "WARNING: VirtualBox settings could not be captured: " + exception.Message);
            }
            try
            {
                _virtualBox.CaptureScreenshot(
                    vmTarget,
                    Path.Combine(directory, "console.png"));
            }
            catch (Exception exception) when (
                exception is VirtualBoxException
                or TimeoutException
                or IOException
                or UnauthorizedAccessException)
            {
                Console.Error.WriteLine(
                    "WARNING: A console screenshot could not be captured: " + exception.Message);
            }
            Console.WriteLine("Diagnostic artifacts: " + directory);
        }
        catch (Exception exception) when (
            exception is VirtualBoxException
            or TimeoutException
            or IOException
            or UnauthorizedAccessException)
        {
            Console.Error.WriteLine(
                "WARNING: Diagnostic artifacts could not be captured: " + exception.Message);
        }
    }

    private static void EnsurePortalPortAvailable(int port)
    {
        var listener = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, port);
        listener.Server.ExclusiveAddressUse = true;
        try
        {
            listener.Start();
        }
        catch (System.Net.Sockets.SocketException exception)
        {
            throw new InvalidOperationException(
                $"The host portal port {port} is already in use.", exception);
        }
        finally
        {
            listener.Stop();
        }
    }

    private void EnsureIsolatedProfileOwnership()
    {
        var state = _stateStore.Load();
        var expected = state.Appliances.Values
            .Where(appliance => Guid.TryParse(appliance.VmUuid, out _))
            .Select(appliance => (
                Uuid: Guid.Parse(appliance.VmUuid),
                Name: appliance.VmName))
            .ToArray();
        foreach (var machine in _virtualBox.ListVirtualMachines())
        {
            if (!Guid.TryParse(machine.Uuid, out var uuid)
                || !expected.Any(item => item.Uuid == uuid
                    && (string.Equals(item.Name, machine.Name, StringComparison.Ordinal)
                        || IsInaccessibleVmName(machine.Name))))
            {
                throw new InvalidOperationException(
                    $"The isolated VirtualBox profile contains an unmanaged VM '{machine.Name}'. Refusing to continue.");
            }
        }
    }

    private void PrepareManagedVmDirectory(string vmName)
    {
        var path = Path.GetFullPath(Path.Combine(_paths.VmRoot, vmName));
        var root = Path.GetFullPath(_paths.VmRoot) + Path.DirectorySeparatorChar;
        if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The managed VM directory is outside the protected VM root.");
        }
        if (File.Exists(path))
        {
            throw new InvalidOperationException("The managed VM path is an existing file.");
        }
        if (Directory.Exists(path)
            && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException("The managed VM directory cannot be a reparse point.");
        }
        Directory.CreateDirectory(path);
        SecureFiles.ProtectDirectory(path);
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new InvalidOperationException("The managed VM directory changed into a reparse point.");
        }
    }

    private static InstallRequest RequestFromState(ApplianceState state) => new(
        IsoPath: null,
        IsoSha256: null,
        ProductKey: null,
        ImageIndex: state.WindowsImageIndex,
        PortalPort: state.PortalPort,
        MemoryMb: state.MemoryMb,
        DiskSizeGb: state.DiskSizeGb,
        ProvisionTimeoutMinutes: 90,
        AllowedHosts: state.AllowedHosts);

    private static string ManagedTarget(ApplianceState state)
    {
        if (!Guid.TryParse(state.VmUuid, out var uuid))
        {
            throw new InvalidOperationException(
                "The managed VM UUID is missing or invalid; refusing a name-based operation.");
        }
        return CanonicalUuid(uuid.ToString("D"));
    }

    private static bool IsInaccessibleVmName(string value) =>
        value.Equals("<inaccessible>", StringComparison.OrdinalIgnoreCase);

    private static string CanonicalUuid(string value) =>
        "{" + Guid.Parse(value).ToString("D") + "}";

    private async Task WaitForGuestControlAsync(
        ApplianceVariant variant,
        string vmName,
        string passwordFile,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        var attempt = 0;
        Exception? lastFailure = null;
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            attempt++;
            var executable = variant == ApplianceVariant.Debian
                ? "/bin/true"
                : "C:\\Windows\\System32\\cmd.exe";
            var arguments = variant == ApplianceVariant.Debian
                ? Array.Empty<string>()
                : new[] { "/c", "exit", "0" };
            try
            {
                var result = _virtualBox.GuestControlRun(
                    vmName,
                    ControlUsername(variant),
                    passwordFile,
                    executable,
                    arguments,
                    TimeSpan.FromSeconds(30));
                if (result.ExitCode == 0)
                {
                    Console.WriteLine("Guest Additions control channel is ready.");
                    return;
                }
            }
            catch (Exception exception) when (
                exception is VirtualBoxException or TimeoutException)
            {
                // Guest Additions is normally unavailable for a significant
                // portion of an unattended OS installation. VBoxManage reports
                // that condition as a failed guestcontrol command, so keep
                // polling until the provisioning deadline instead of treating
                // the first probe as a fatal installation failure.
                lastFailure = exception;
            }

            var vmState = GetVmStateForLifecycle(vmName);
            if (!string.Equals(vmState, "running", StringComparison.OrdinalIgnoreCase)
                && !string.Equals(vmState, "starting", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"The guest stopped before Guest Additions became ready (VM state: {vmState})."
                    + (lastFailure is null
                        ? string.Empty
                        : Environment.NewLine + lastFailure.Message));
            }
            if (attempt == 1 || attempt % 4 == 0)
            {
                Console.WriteLine($"  Waiting for Guest Additions (attempt {attempt})...");
            }
            await Task.Delay(TimeSpan.FromSeconds(15), cancellationToken).ConfigureAwait(false);
        }
        throw new TimeoutException(
            "Guest Additions did not become ready before the provisioning timeout."
            + (lastFailure is null
                ? string.Empty
                : Environment.NewLine + "Last guest-control error: " + lastFailure.Message));
    }

    private async Task ProvisionGuestAsync(
        ApplianceVariant variant,
        string vmName,
        VariantCredentials credentials,
        string localPasswordFile,
        PayloadLayout payload,
        bool resetOnly,
        CancellationToken cancellationToken)
    {
        var guestStage = variant == ApplianceVariant.Debian
            ? "/root/company-dmz-stage-" + Guid.NewGuid().ToString("N")
            : "C:\\ProgramData\\CompanyDmzSetup\\staging\\" + Guid.NewGuid().ToString("N");
        var controlUsername = ControlUsername(variant);
        try
        {
            if (variant == ApplianceVariant.Debian)
            {
                _virtualBox.GuestControlMkdir(
                    vmName,
                    controlUsername,
                    localPasswordFile,
                    guestStage,
                    "0700");
            }
            else
            {
                _virtualBox.PrepareWindowsStaging(
                    vmName,
                    controlUsername,
                    localPasswordFile,
                    guestStage);
            }
            var guestRuntime = variant == ApplianceVariant.Debian
                ? guestStage + "/runtime"
                : guestStage + "\\runtime";
            _virtualBox.GuestControlMkdir(
                vmName,
                controlUsername,
                localPasswordFile,
                guestRuntime,
                variant == ApplianceVariant.Debian ? "0700" : null);
            _virtualBox.GuestControlCopyDirectoryContentsTo(
                vmName,
                controlUsername,
                localPasswordFile,
                payload.RuntimePath,
                guestRuntime);
            var scriptName = variant == ApplianceVariant.Debian
                ? "install-linux.sh"
                : "install-windows.ps1";
            _virtualBox.GuestControlCopyTo(
                vmName,
                controlUsername,
                localPasswordFile,
                payload.InstallScriptPath,
                guestStage);
            _virtualBox.GuestControlCopyTo(
                vmName,
                controlUsername,
                localPasswordFile,
                payload.ProvisionFilePath,
                guestStage);

            if (variant == ApplianceVariant.Debian)
            {
                _virtualBox.GuestControlRun(
                    vmName,
                    controlUsername,
                    localPasswordFile,
                    "/bin/chmod",
                    ["0755", guestStage + "/" + scriptName, guestStage + "/runtime/CompanyDmz.Guest"],
                    TimeSpan.FromMinutes(3));
                var scriptArguments = new List<string> { guestStage + "/" + scriptName };
                if (resetOnly)
                {
                    scriptArguments.Add("--reset-only");
                }
                var result = _virtualBox.GuestControlRun(
                    vmName,
                    controlUsername,
                    localPasswordFile,
                    "/bin/bash",
                    scriptArguments,
                    TimeSpan.FromMinutes(45));
                if (!string.IsNullOrWhiteSpace(result.CombinedOutput))
                {
                    Console.WriteLine(result.CombinedOutput.Trim());
                }
            }
            else
            {
                var scriptArguments = new List<string>
                {
                    "-NoLogo",
                    "-NoProfile",
                    "-NonInteractive",
                    "-ExecutionPolicy", "Bypass",
                    "-File", guestStage + "\\" + scriptName,
                };
                if (resetOnly)
                {
                    scriptArguments.Add("-ResetOnly");
                }
                var result = _virtualBox.GuestControlRun(
                    vmName,
                    controlUsername,
                    localPasswordFile,
                    "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                    scriptArguments,
                    TimeSpan.FromMinutes(45));
                if (!string.IsNullOrWhiteSpace(result.CombinedOutput))
                {
                    Console.WriteLine(result.CombinedOutput.Trim());
                }
            }
        }
        finally
        {
            try
            {
                _virtualBox.GuestControlRemoveDirectory(
                    vmName,
                    controlUsername,
                    localPasswordFile,
                    guestStage);
            }
            catch (Exception exception) when (exception is VirtualBoxException or TimeoutException)
            {
                Console.Error.WriteLine(
                    "WARNING: The guest staging directory could not be removed automatically: " + exception.Message);
            }
        }
    }

    private async Task WaitForPortalAsync(
        int portalPort,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        var uri = new Uri($"http://127.0.0.1:{portalPort}/api/status");
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var response = await _httpClient.GetAsync(uri, cancellationToken).ConfigureAwait(false);
                if (response.IsSuccessStatusCode)
                {
                    using var document = JsonDocument.Parse(await response.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false));
                    var agentReady = document.RootElement.TryGetProperty("security", out var security)
                        && security.TryGetProperty("agent_ready", out var agent)
                        && agent.ValueKind == JsonValueKind.True;
                    if (agentReady)
                    {
                        await ValidatePortalShellAsync(portalPort, cancellationToken).ConfigureAwait(false);
                        return;
                    }
                }
            }
            catch (HttpRequestException)
            {
            }
            await Task.Delay(TimeSpan.FromSeconds(3), cancellationToken).ConfigureAwait(false);
        }
        throw new TimeoutException("The guest service did not become reachable through the host loopback forward.");
    }

    private async Task ValidatePortalShellAsync(
        int portalPort,
        CancellationToken cancellationToken)
    {
        using var shellResponse = await _httpClient.GetAsync(
            new Uri($"http://127.0.0.1:{portalPort}/"),
            cancellationToken).ConfigureAwait(false);
        if (!shellResponse.IsSuccessStatusCode)
        {
            throw new InvalidDataException("The guest portal shell could not be loaded through the host forward.");
        }
        var shell = await shellResponse.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);
        if (shell.Length == 0
            || !Encoding.UTF8.GetString(shell).Contains("Company DMZ", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("The guest portal shell is empty or unexpected.");
        }
        using var scriptResponse = await _httpClient.GetAsync(
            new Uri($"http://127.0.0.1:{portalPort}/app.js"),
            cancellationToken).ConfigureAwait(false);
        if (!scriptResponse.IsSuccessStatusCode
            || (await scriptResponse.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false)).Length == 0)
        {
            throw new InvalidDataException("The guest portal JavaScript asset could not be loaded.");
        }
    }

    private static string WriteSecretFile(string directory, string name, string value)
    {
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, name);
        using (var stream = new FileStream(
                   path,
                   FileMode.CreateNew,
                   FileAccess.Write,
                   FileShare.None))
        using (var writer = new StreamWriter(stream, new UTF8Encoding(false)))
        {
            writer.Write(value);
            writer.Write('\n');
            writer.Flush();
            stream.Flush(flushToDisk: true);
        }
        SecureFiles.ProtectFile(path);
        return path;
    }

    private sealed record ProvisionedIso(
        string Path,
        string Sha256,
        int? ImageIndex,
        string Locale,
        string Language,
        bool OwnedBySetup);
}
