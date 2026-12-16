using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace CompanyDmz.Setup;

internal sealed record VirtualBoxResult(int ExitCode, string StandardOutput, string StandardError)
{
    public string CombinedOutput => string.IsNullOrWhiteSpace(StandardError)
        ? StandardOutput
        : StandardOutput + Environment.NewLine + StandardError;
}

internal sealed record VirtualMachineInfo(string Name, string Uuid);

internal sealed class VirtualBoxException : Exception
{
    public VirtualBoxException(string message)
        : base(message)
    {
    }

    public VirtualBoxException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

internal sealed partial class VirtualBoxClient
{
    private const string ProfileSentinelKey = "CompanyDmz/ProfileSentinel";
    private readonly string _executable;
    private readonly string _profileRoot;
    private readonly string _expectedMachineFolder;
    private readonly string _profileSentinelPath;
    private readonly HashSet<string> _sensitiveValues = new(StringComparer.Ordinal);
    private readonly object _sensitiveLock = new();

    public VirtualBoxClient(
        string? executable = null,
        string? profileRoot = null,
        string? expectedMachineFolder = null)
    {
        _executable = executable ?? FindDefaultExecutable();
        if (!File.Exists(_executable))
        {
            throw new VirtualBoxException($"VirtualBox was not found at '{_executable}'.");
        }
        _profileRoot = Path.GetFullPath(profileRoot ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "CompanyDmz",
            "vbox-profile"));
        _expectedMachineFolder = Path.GetFullPath(expectedMachineFolder ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "CompanyDmz",
            "vms"));
        _profileSentinelPath = Path.Combine(_profileRoot, "profile-sentinel.txt");
        SecureFiles.ProtectDirectory(_profileRoot);
        SecureFiles.ProtectDirectory(_expectedMachineFolder);
    }

    public string Executable => _executable;

    public static string FindDefaultExecutable()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Oracle", "VirtualBox", "VBoxManage.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Oracle", "VirtualBox", "VBoxManage.exe"),
        };
        return candidates.FirstOrDefault(File.Exists)
            ?? throw new VirtualBoxException("Oracle VirtualBox 7.2 is required, but VBoxManage.exe was not found.");
    }

    public string Version()
    {
        var result = Run(["--version"], TimeSpan.FromMinutes(1));
        return result.StandardOutput.Trim();
    }

    public void EnsureSupportedVersion()
    {
        var version = Version();
        var match = SupportedVersionRegex().Match(version);
        if (!match.Success
            || !int.TryParse(match.Groups["major"].Value, out var major)
            || !int.TryParse(match.Groups["minor"].Value, out var minor)
            || major != 7
            || minor != 2)
        {
            throw new VirtualBoxException(
                "Oracle VirtualBox 7.2 is required. Detected: " + version);
        }
    }

    public void EnsureProfileAvailable()
    {
        try
        {
            EnsureProfileIdentity();
            _ = ListVirtualMachines();
        }
        catch (TimeoutException exception)
        {
            throw new VirtualBoxException(
                "The isolated VirtualBox profile did not respond. Close VirtualBox Manager and all "
                + "other VirtualBox clients, stop any unrelated running VMs safely, and ensure no "
                + "VBoxSVC.exe process from another VirtualBox profile remains before retrying. "
                + "The appliance never stops or modifies unrelated VMs automatically.",
                exception);
        }
    }

    private void EnsureProfileIdentity()
    {
        var localSentinel = ReadLocalProfileSentinel();
        if (localSentinel is null)
        {
            // The first run initializes a marker in both the protected local
            // profile and the active VirtualBox configuration. A running
            // VBoxSVC.exe may already belong to another profile, so never
            // mutate an active configuration until that ambiguity is removed.
            if (HasRunningVirtualBoxService())
            {
                throw new VirtualBoxException(
                    "VirtualBox is already running for this Windows user. Close VirtualBox Manager "
                    + "and every other VirtualBox client, stop any unrelated running VMs safely, and "
                    + "retry. The setup will not terminate a shared VBoxSVC.exe process or modify an "
                    + "unrelated VirtualBox profile.");
            }

            // A fresh VBOX_USER_HOME profile initially uses VirtualBox's
            // normal per-user default machine folder. Configure the protected
            // CompanyDmz folder before creating the sentinel. Do not adopt a
            // profile that already contains VMs or shared folders.
            var preExistingMachines = ListVirtualMachines();
            if (preExistingMachines.Count > 0)
            {
                throw new VirtualBoxException(
                    "The uninitialized isolated VirtualBox profile already contains registered VMs. "
                    + "Refusing to adopt it. Remove those VMs explicitly or restore the matching "
                    + "CompanyDmz profile marker before retrying.");
            }
            if (ProfileSharedFolderNames().Count > 0)
            {
                throw new VirtualBoxException(
                    "The uninitialized isolated VirtualBox profile already contains shared-folder "
                    + "mappings. Refusing to adopt it.");
            }
            Run(
                ["setproperty", "machinefolder", _expectedMachineFolder],
                TimeSpan.FromMinutes(2));
            var freshConfiguredFolder = ConfiguredProfileMachineFolder();
            var freshActiveFolder = ActiveDefaultMachineFolder();
            if (!string.Equals(
                    freshConfiguredFolder,
                    _expectedMachineFolder,
                    StringComparison.OrdinalIgnoreCase)
                || !string.Equals(
                    freshActiveFolder,
                    _expectedMachineFolder,
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new VirtualBoxException(
                    "The fresh isolated VirtualBox profile could not be assigned the protected "
                    + "CompanyDmz machine folder.");
            }

            var generatedSentinel = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
            Run(
                ["setextradata", "global", ProfileSentinelKey, generatedSentinel],
                TimeSpan.FromMinutes(2));
            var activeSentinel = ReadActiveProfileSentinel();
            if (!ProfileSentinelsMatch(activeSentinel, generatedSentinel))
            {
                throw new VirtualBoxException(
                    "The isolated VirtualBox profile marker could not be verified. The active profile "
                    + "was not modified further.");
            }
            WriteLocalProfileSentinel(generatedSentinel);
            localSentinel = generatedSentinel;
        }
        else
        {
            var activeSentinel = ReadActiveProfileSentinel();
            if (!ProfileSentinelsMatch(activeSentinel, localSentinel))
            {
                throw new VirtualBoxException(
                    "VirtualBox is serving a different configuration profile for this Windows user. "
                    + "Close VirtualBox Manager and every other VirtualBox client, stop any unrelated "
                    + "running VMs safely, and retry. The setup will not terminate a shared VBoxSVC.exe "
                    + "process or modify an unrelated VirtualBox profile.");
            }
        }

        var configuredFolder = ConfiguredProfileMachineFolder();
        if (!string.Equals(
                configuredFolder,
                _expectedMachineFolder,
                StringComparison.OrdinalIgnoreCase))
        {
            Run(
                ["setproperty", "machinefolder", _expectedMachineFolder],
                TimeSpan.FromMinutes(2));
            configuredFolder = ConfiguredProfileMachineFolder();
        }
        var activeFolder = ActiveDefaultMachineFolder();
        if (!string.Equals(
                configuredFolder,
                _expectedMachineFolder,
                StringComparison.OrdinalIgnoreCase)
            || !string.Equals(
                activeFolder,
                _expectedMachineFolder,
                StringComparison.OrdinalIgnoreCase))
        {
            throw new VirtualBoxException(
                "The active VirtualBox configuration is not the isolated CompanyDmz profile. "
                + "Close all VirtualBox clients and retry; the setup will not modify the active profile.");
        }
    }

    internal static bool ProfileSentinelsMatch(string? localSentinel, string? activeSentinel) =>
        !string.IsNullOrWhiteSpace(localSentinel)
        && !string.IsNullOrWhiteSpace(activeSentinel)
        && string.Equals(localSentinel, activeSentinel, StringComparison.Ordinal);

    private string? ReadLocalProfileSentinel()
    {
        if (!File.Exists(_profileSentinelPath))
        {
            return null;
        }
        SecureFiles.EnsureRegularFile(_profileSentinelPath, "isolated VirtualBox profile marker");
        var bytes = SecureFiles.ReadBoundedFile(
            _profileSentinelPath,
            256,
            "isolated VirtualBox profile marker");
        var value = Encoding.UTF8.GetString(bytes).Trim();
        if (value.Length != 64 || !value.All(Uri.IsHexDigit))
        {
            throw new InvalidDataException("The isolated VirtualBox profile marker is invalid.");
        }
        return value;
    }

    private void WriteLocalProfileSentinel(string value)
    {
        var temporary = _profileSentinelPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temporary, value, new UTF8Encoding(false));
            SecureFiles.ProtectFile(temporary);
            File.Move(temporary, _profileSentinelPath, true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    private string? ReadActiveProfileSentinel()
    {
        var result = Run(
            ["getextradata", "global", ProfileSentinelKey],
            TimeSpan.FromMinutes(2));
        foreach (var rawLine in result.StandardOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            const string label = "Value:";
            if (line.StartsWith(label, StringComparison.OrdinalIgnoreCase))
            {
                return line[label.Length..].Trim();
            }
        }
        return null;
    }

    private string ConfiguredProfileMachineFolder()
    {
        var path = Path.Combine(_profileRoot, "VirtualBox.xml");
        if (!File.Exists(path))
        {
            return string.Empty;
        }
        SecureFiles.EnsureRegularFile(path, "isolated VirtualBox profile");
        var bytes = SecureFiles.ReadBoundedFile(path, 4 * 1024 * 1024, "isolated VirtualBox profile");
        var document = XDocument.Parse(System.Text.Encoding.UTF8.GetString(bytes));
        var properties = document
            .Descendants()
            .FirstOrDefault(element => element.Name.LocalName.Equals(
                "SystemProperties",
                StringComparison.Ordinal));
        return properties is null
            ? string.Empty
            : (string?)properties.Attribute("defaultMachineFolder") ?? string.Empty;
    }

    private string ActiveDefaultMachineFolder()
    {
        var result = Run(["list", "systemproperties"], TimeSpan.FromMinutes(2));
        foreach (var rawLine in result.StandardOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            const string label = "Default machine folder:";
            if (line.StartsWith(label, StringComparison.OrdinalIgnoreCase))
            {
                return line[label.Length..].Trim();
            }
        }
        return string.Empty;
    }

    private static bool HasRunningVirtualBoxService()
    {
        var processes = Process.GetProcessesByName("VBoxSVC");
        try
        {
            return processes.Length > 0;
        }
        finally
        {
            foreach (var process in processes)
            {
                process.Dispose();
            }
        }
    }

    public IReadOnlyList<VirtualMachineInfo> ListVirtualMachines()
    {
        var result = Run(["list", "vms"], TimeSpan.FromMinutes(2));
        return ParseVirtualMachines(result.StandardOutput);
    }

    public IReadOnlyList<VirtualMachineInfo> ListRunningVirtualMachines()
    {
        var result = Run(["list", "runningvms"], TimeSpan.FromMinutes(2));
        return ParseVirtualMachines(result.StandardOutput);
    }

    public bool IsVirtualMachineRunning(string nameOrUuid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nameOrUuid);
        var running = ListRunningVirtualMachines();
        if (Guid.TryParse(nameOrUuid, out var targetUuid))
        {
            return running.Any(machine =>
                Guid.TryParse(machine.Uuid, out var candidateUuid)
                && candidateUuid == targetUuid);
        }
        return running.Any(machine =>
            string.Equals(machine.Name, nameOrUuid, StringComparison.Ordinal));
    }

    internal static IReadOnlyList<VirtualMachineInfo> ParseVirtualMachines(string output)
    {
        var machines = new List<VirtualMachineInfo>();
        foreach (var rawLine in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var match = VmLineRegex().Match(rawLine.Trim());
            if (match.Success)
            {
                machines.Add(new VirtualMachineInfo(
                    match.Groups["name"].Value,
                    match.Groups["uuid"].Value));
            }
        }
        return machines;
    }

    public VirtualMachineInfo? FindVirtualMachineByName(string name)
    {
        return ListVirtualMachines().FirstOrDefault(machine =>
            string.Equals(machine.Name, name, StringComparison.Ordinal));
    }

    public VirtualMachineInfo? FindVirtualMachineByUuid(string uuid, string? expectedName = null)
    {
        if (!Guid.TryParse(uuid, out var parsed))
        {
            return null;
        }
        return ListVirtualMachines().FirstOrDefault(machine =>
            Guid.TryParse(machine.Uuid, out var candidate)
            && candidate == parsed
            && (expectedName is null
                || string.Equals(machine.Name, expectedName, StringComparison.Ordinal)));
    }

    public IReadOnlyList<string> ProfileSharedFolderNames()
    {
        var path = Path.Combine(_profileRoot, "VirtualBox.xml");
        if (!File.Exists(path))
        {
            return [];
        }
        var bytes = SecureFiles.ReadBoundedFile(path, 4 * 1024 * 1024, "isolated VirtualBox profile");
        var document = XDocument.Parse(System.Text.Encoding.UTF8.GetString(bytes));
        return document
            .Descendants()
            .Where(element => element.Name.LocalName.Equals("SharedFolder", StringComparison.Ordinal))
            .Select(element => (string?)element.Attribute("name"))
            .Where(name => !string.IsNullOrWhiteSpace(name))
            .Select(name => name!)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Order(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public Dictionary<string, string> ShowVirtualMachine(string nameOrUuid)
    {
        var arguments = BuildShowVirtualMachineArguments(nameOrUuid, details: false);
        var result = Run(arguments, TimeSpan.FromMinutes(2));
        return ParseMachineReadableSettings(result.StandardOutput);
    }

    internal static IReadOnlyList<string> BuildShowVirtualMachineArguments(
        string nameOrUuid,
        bool details)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nameOrUuid);
        return
        [
            "showvminfo",
            nameOrUuid,
            details ? "--details" : "--machinereadable",
        ];
    }

    public string ShowVirtualMachineDetails(string nameOrUuid)
    {
        var arguments = BuildShowVirtualMachineArguments(nameOrUuid, details: true);
        return Run(arguments, TimeSpan.FromMinutes(2)).StandardOutput;
    }

    internal static Dictionary<string, string> ParseMachineReadableSettings(string output)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawLine in output.Split('\r', '\n'))
        {
            var line = rawLine.Trim();
            var separator = line.IndexOf('=', StringComparison.Ordinal);
            if (separator <= 0)
            {
                continue;
            }
            var key = line[..separator].Trim('"');
            var value = line[(separator + 1)..].Trim();
            if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
            {
                value = value[1..^1]
                    .Replace("\\\"", "\"", StringComparison.Ordinal)
                    .Replace("\\\\", "\\", StringComparison.Ordinal);
            }
            values[key] = value;
        }
        return values;
    }

    public void UnlockVirtualMachine(
        string nameOrUuid,
        string encryptionPasswordFile,
        string encryptionPasswordId)
    {
        bool running;
        try
        {
            var state = GetVmState(nameOrUuid);
            running = IsStartBlockedVmState(state);
        }
        catch (VirtualBoxException)
        {
            // An encrypted VM can be inaccessible after a VBoxSVC restart.
            // Fall back to the passwordless running-VM registry before adding
            // the password through the live-console-sensitive API.
            running = IsVirtualMachineRunning(nameOrUuid);
        }
        if (running)
        {
            throw new InvalidOperationException(
                "Refusing to add an encryption password to a running VirtualBox VM. "
                + "The documented full-VM-encryption unlock operation is only used while the VM is stopped.");
        }
        RegisterSecretFile(encryptionPasswordFile);
        Run(
            BuildAddEncryptionPasswordArguments(
                nameOrUuid,
                encryptionPasswordFile,
                encryptionPasswordId),
            TimeSpan.FromMinutes(2));
    }

    internal static bool IsLiveVmState(string state) =>
        state.Equals("running", StringComparison.OrdinalIgnoreCase)
        || state.Equals("starting", StringComparison.OrdinalIgnoreCase)
        || state.Equals("stopping", StringComparison.OrdinalIgnoreCase)
        || state.Equals("paused", StringComparison.OrdinalIgnoreCase);

    internal static bool IsStartBlockedVmState(string state) =>
        IsLiveVmState(state)
        || state.Equals("saved", StringComparison.OrdinalIgnoreCase);

    internal static IReadOnlyList<string> BuildAddEncryptionPasswordArguments(
        string nameOrUuid,
        string encryptionPasswordFile,
        string encryptionPasswordId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nameOrUuid);
        ArgumentException.ThrowIfNullOrWhiteSpace(encryptionPasswordFile);
        ArgumentException.ThrowIfNullOrWhiteSpace(encryptionPasswordId);
        return
        [
            "encryptvm",
            nameOrUuid,
            "addpassword",
            "--password",
            encryptionPasswordFile,
            "--password-id",
            encryptionPasswordId,
        ];
    }

    public string GetVmState(string nameOrUuid)
    {
        var values = ShowVirtualMachine(nameOrUuid);
        return values.TryGetValue("VMState", out var state) ? state : "unknown";
    }

    public void CreateVirtualMachine(string name, string osType, string baseFolder, string uuid)
    {
        Directory.CreateDirectory(baseFolder);
        Run(
            [
                "createvm", "--name", name, "--ostype", osType,
                "--basefolder", baseFolder, "--uuid", uuid, "--register",
            ],
            TimeSpan.FromMinutes(2));
    }

    public void ModifyVirtualMachine(string name, params string[] options)
    {
        var arguments = new List<string> { "modifyvm", name };
        arguments.AddRange(options);
        Run(arguments, TimeSpan.FromMinutes(3));
    }

    public void AddStorageController(string name, int portCount = 2)
    {
        Run(
            ["storagectl", name, "--name", "SATA", "--add", "sata", "--controller", "IntelAhci", "--portcount", portCount.ToString()],
            TimeSpan.FromMinutes(2));
    }

    public void CreateDisk(string name, string path, int sizeGb)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        Run(
            ["createmedium", "--filename", path, "--size", (sizeGb * 1024).ToString(), "--format", "VDI", "--variant", "Standard"],
            TimeSpan.FromMinutes(5));
    }

    public void AttachDisk(string name, string path)
    {
        Run(
            ["storageattach", name, "--storagectl", "SATA", "--port", "0", "--device", "0", "--type", "hdd", "--medium", path],
            TimeSpan.FromMinutes(2));
    }

    public void EncryptVirtualMachine(string name, string oldPasswordFile, string newPasswordFile, string passwordId)
    {
        RegisterSecretFile(oldPasswordFile);
        RegisterSecretFile(newPasswordFile);
        Run(
            [
                "encryptvm", name, "setencryption",
                "--old-password", oldPasswordFile,
                "--cipher", "AES-256",
                "--new-password", newPasswordFile,
                "--new-password-id", passwordId,
                "--force",
            ],
            TimeSpan.FromMinutes(10));
        // Keep the encrypted VM accessible through the documented
        // full-VM-encryption password operation. Subsequent starts use the
        // same addpassword-then-start sequence without passing a password to
        // showvminfo or startvm.
        UnlockVirtualMachine(name, newPasswordFile, passwordId);
    }

    public void InitializeSecureBoot(string name)
    {
        Run(["modifynvram", name, "inituefivarstore"], TimeSpan.FromMinutes(2));
        Run(["modifynvram", name, "enrollmssignatures"], TimeSpan.FromMinutes(2));
        Run(["modifynvram", name, "enrollorclpk"], TimeSpan.FromMinutes(2));
        Run(["modifynvram", name, "secureboot", "--enable"], TimeSpan.FromMinutes(2));
    }

    public void ConfigureUnattended(
        string name,
        string isoPath,
        string userName,
        string passwordFile,
        string adminPasswordFile,
        string hostname,
        string? productKey,
        int? imageIndex,
        string auxiliaryBasePath,
        string locale,
        string country,
        string timeZone)
    {
        RegisterSecretFile(passwordFile);
        RegisterSecretFile(adminPasswordFile);
        if (!string.IsNullOrWhiteSpace(productKey))
        {
            RegisterSecret(productKey);
        }
        Directory.CreateDirectory(auxiliaryBasePath);
        var arguments = new List<string>
        {
            "unattended", "install", name,
            "--iso", isoPath,
            "--user", userName,
            "--user-password-file", passwordFile,
            "--admin-password-file", adminPasswordFile,
            "--full-user-name", "Company DMZ",
            "--install-additions",
            "--locale", locale,
            "--country", country,
            "--time-zone", timeZone,
            "--hostname", hostname,
            "--auxiliary-base-path", auxiliaryBasePath,
            "--start-vm", "none",
        };
        if (!string.IsNullOrWhiteSpace(productKey))
        {
            arguments.Add("--key");
            arguments.Add(productKey);
        }
        if (imageIndex.HasValue)
        {
            arguments.Add("--image-index");
            arguments.Add(imageIndex.Value.ToString());
        }
        Run(arguments, TimeSpan.FromMinutes(15));
    }

    public UnattendedDetection DetectUnattended(string isoPath)
    {
        var result = Run(
            ["unattended", "detect", "--iso", isoPath, "--machine-readable"],
            TimeSpan.FromMinutes(5));
        return UnattendedDetection.Parse(result.StandardOutput);
    }

    public void StartVirtualMachine(
        string name,
        string encryptionPasswordFile,
        string encryptionPasswordId,
        bool gui = false)
    {
        if (IsVirtualMachineRunning(name))
        {
            throw new InvalidOperationException(
                "The managed VirtualBox VM is already running; refusing to start it again.");
        }
        // Oracle documents this sequence for full VM encryption: add the
        // password to the VBoxSVC machine key store, then start the VM without
        // embedding the password in the startvm command.
        UnlockVirtualMachine(name, encryptionPasswordFile, encryptionPasswordId);
        Run(
            BuildStartVirtualMachineArguments(name, gui),
            TimeSpan.FromMinutes(3));
    }

    internal static IReadOnlyList<string> BuildStartVirtualMachineArguments(
        string name,
        bool gui)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        return gui
            ? ["startvm", name]
            : ["startvm", "--type=headless", name];
    }

    public IReadOnlyList<ManagedProcessIdentity> CaptureManagedHeadlessProcesses(
        string vmName,
        DateTimeOffset minimumStartUtc)
    {
        var serviceLogPath = Path.Combine(_profileRoot, "VBoxSVC.log");
        return ManagedProcessTracker.Capture(serviceLogPath, vmName, minimumStartUtc);
    }

    public void TerminateManagedHeadlessProcesses(
        IReadOnlyList<ManagedProcessIdentity> identities)
    {
        ManagedProcessTracker.Terminate(identities);
    }

    public void ControlVirtualMachine(string name, string action, bool force = false)
    {
        var arguments = new List<string> { "controlvm", name, action };
        if (force)
        {
            arguments.Add("--force");
        }
        Run(arguments, TimeSpan.FromMinutes(2));
    }

    public void UnregisterVirtualMachine(
        string name,
        bool delete,
        string? encryptionPasswordFile = null,
        string? encryptionPasswordId = null)
    {
        if (encryptionPasswordFile is not null)
        {
            if (IsVirtualMachineRunning(name))
            {
                throw new InvalidOperationException(
                    "Refusing to unregister a running VirtualBox VM.");
            }
            // VirtualBox 7.2 requires the encrypted VM to be unlocked in the
            // same VBoxSVC session before its media can be unregistered. Use
            // Oracle's documented addpassword operation rather than passing a
            // password to showvminfo.
            RegisterSecretFile(encryptionPasswordFile);
            var sequence = BuildEncryptedUnregisterSequence(
                name,
                encryptionPasswordFile,
                encryptionPasswordId ?? string.Empty,
                delete);
            Run(sequence[0], TimeSpan.FromMinutes(2));
            Run(sequence[1], TimeSpan.FromMinutes(10));
            return;
        }
        var arguments = BuildUnregisterVirtualMachineArguments(name, delete);
        Run(arguments, TimeSpan.FromMinutes(10));
    }

    internal static IReadOnlyList<IReadOnlyList<string>> BuildEncryptedUnregisterSequence(
        string name,
        string encryptionPasswordFile,
        string encryptionPasswordId,
        bool delete)
    {
        return
        [
            BuildAddEncryptionPasswordArguments(
                name,
                encryptionPasswordFile,
                encryptionPasswordId),
            BuildUnregisterVirtualMachineArguments(name, delete),
        ];
    }

    internal static IReadOnlyList<string> BuildUnregisterVirtualMachineArguments(
        string name,
        bool delete)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(name);
        var arguments = new List<string> { "unregistervm", name };
        if (delete)
        {
            arguments.Add("--delete");
        }
        return arguments;
    }

    public void GuestControlMkdir(
        string name,
        string username,
        string passwordFile,
        string guestDirectory,
        string? mode = null)
    {
        RegisterSecretFile(passwordFile);
        var arguments = new List<string>
        {
            "guestcontrol", name, "mkdir", "--parents", "--username", username,
            "--passwordfile", passwordFile, "--quiet",
        };
        if (!string.IsNullOrWhiteSpace(mode))
        {
            arguments.Add("--mode=" + mode);
        }
        arguments.Add(guestDirectory);
        Run(arguments, TimeSpan.FromMinutes(5));
    }

    public void PrepareWindowsStaging(
        string name,
        string username,
        string passwordFile,
        string stagePath)
    {
        if (!stagePath.StartsWith(
                @"C:\ProgramData\CompanyDmzSetup\staging\",
                StringComparison.OrdinalIgnoreCase))
        {
            throw new VirtualBoxException("The Windows staging path is outside the protected staging root.");
        }
        var literalStagePath = stagePath.Replace("'", "''", StringComparison.Ordinal);
        var script = $@"
$ErrorActionPreference = 'Stop'
$adminSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')
$systemSid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')
function Protect-Directory([string]$Path) {{
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {{
        throw 'A reparse point cannot be used as a staging directory.'
    }}
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($adminSid)
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $adminSid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule(
        $systemSid, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    Set-Acl -LiteralPath $Path -AclObject $acl
}}
$setupRoot = 'C:\ProgramData\CompanyDmzSetup'
$stagingRoot = 'C:\ProgramData\CompanyDmzSetup\staging'
$stage = '{literalStagePath}'
New-Item -ItemType Directory -Force -Path $setupRoot | Out-Null
Protect-Directory $setupRoot
New-Item -ItemType Directory -Force -Path $stagingRoot | Out-Null
Protect-Directory $stagingRoot
if (Test-Path -LiteralPath $stage) {{
    throw 'The randomized staging path already exists.'
}}
New-Item -ItemType Directory -Path $stage | Out-Null
Protect-Directory $stage
$acl = Get-Acl -LiteralPath $stage
if ($acl.AreAccessRulesProtected -eq $false -or $acl.Owner.Value -ne $adminSid.Value) {{
    throw 'The staging directory access-control verification failed.'
}}
foreach ($rule in $acl.Access) {{
    if ($rule.AccessControlType -eq 'Allow' -and
        $rule.IdentityReference.Value -notin @($adminSid.Value, $systemSid.Value)) {{
        throw 'The staging directory has an untrusted access-control rule.'
    }}
}}
";
        var encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes(script));
        GuestControlRun(
            name,
            username,
            passwordFile,
            "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            ["-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded],
            TimeSpan.FromMinutes(5));
    }

    public void GuestControlCopyTo(
        string name,
        string username,
        string passwordFile,
        string hostSource,
        string guestTargetDirectory,
        bool recursive = false)
    {
        RegisterSecretFile(passwordFile);
        var arguments = new List<string>
        {
            "guestcontrol", name, "copyto", "--username", username,
            "--passwordfile", passwordFile, "--quiet",
        };
        if (recursive)
        {
            arguments.Add("--recursive");
        }
        arguments.Add("--target-directory=" + guestTargetDirectory);
        arguments.Add(hostSource);
        Run(arguments, TimeSpan.FromMinutes(15));
    }

    public void GuestControlCopyDirectoryContentsTo(
        string name,
        string username,
        string passwordFile,
        string hostSourceDirectory,
        string guestTargetDirectory)
    {
        GuestControlCopyTo(
            name,
            username,
            passwordFile,
            BuildDirectoryContentsSourcePath(hostSourceDirectory),
            guestTargetDirectory,
            recursive: true);
    }

    internal static string BuildDirectoryContentsSourcePath(string hostSourceDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostSourceDirectory);
        var fullPath = Path.GetFullPath(hostSourceDirectory);
        return fullPath.EndsWith(
                Path.DirectorySeparatorChar.ToString(),
                StringComparison.Ordinal)
            ? fullPath
            : fullPath + Path.DirectorySeparatorChar;
    }

    public VirtualBoxResult GuestControlRun(
        string name,
        string username,
        string passwordFile,
        string executable,
        IEnumerable<string> arguments,
        TimeSpan timeout)
    {
        RegisterSecretFile(passwordFile);
        var command = new List<string>
        {
            "guestcontrol", name, "run",
            "--exe", executable,
            "--username", username,
            "--passwordfile", passwordFile,
            "--wait-stdout",
            "--wait-stderr",
            $"--timeout={(int)timeout.TotalMilliseconds}",
        };
        command.Add("--");
        command.AddRange(arguments);
        return Run(command, timeout + TimeSpan.FromMinutes(2));
    }

    public void GuestControlRemoveFile(
        string name,
        string username,
        string passwordFile,
        string guestPath)
    {
        RegisterSecretFile(passwordFile);
        Run(
            [
                "guestcontrol", name, "rm", "--force", "--username", username,
                "--passwordfile", passwordFile, "--quiet", guestPath,
            ],
            TimeSpan.FromMinutes(3));
    }

    public void GuestControlRemoveDirectory(
        string name,
        string username,
        string passwordFile,
        string guestPath)
    {
        RegisterSecretFile(passwordFile);
        Run(
            [
                "guestcontrol", name, "rmdir", "--recursive", "--username", username,
                "--passwordfile", passwordFile, "--quiet", guestPath,
            ],
            TimeSpan.FromMinutes(5));
    }

    public void DetachIsoMedia(string name)
    {
        Dictionary<string, string> values;
        try
        {
            values = ShowVirtualMachine(name);
        }
        catch (VirtualBoxException)
        {
            return;
        }
        foreach (var (key, value) in values)
        {
            var match = OpticalAttachmentRegex().Match(key);
            if (!match.Success
                || (!value.EndsWith(".iso", StringComparison.OrdinalIgnoreCase)
                    && !value.EndsWith(".viso", StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }
            Run(
                [
                    "storageattach", name, "--storagectl", match.Groups["controller"].Value,
                    "--port", match.Groups["port"].Value,
                    "--device", match.Groups["device"].Value,
                    "--medium", "none",
                ],
                TimeSpan.FromMinutes(2));
        }
    }

    public bool HasOpticalInstallationMedia(string name)
    {
        var values = ShowVirtualMachine(name);
        return values.Any(entry =>
            OpticalAttachmentRegex().IsMatch(entry.Key)
            && (entry.Value.EndsWith(".iso", StringComparison.OrdinalIgnoreCase)
                || entry.Value.EndsWith(".viso", StringComparison.OrdinalIgnoreCase)));
    }

    public string CaptureScreenshot(string name, string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        Run(
            ["controlvm", name, "screenshotpng", path],
            TimeSpan.FromMinutes(2));
        return path;
    }

    public void CheckEncryptionPassword(string name, string passwordFile)
    {
        RegisterSecretFile(passwordFile);
        Run(
            ["encryptvm", name, "checkpassword", passwordFile],
            TimeSpan.FromMinutes(2));
    }

    public VirtualBoxResult Run(IReadOnlyList<string> arguments, TimeSpan timeout)
    {
        var result = TryRun(arguments, timeout);
        if (result.ExitCode != 0)
        {
            var output = result.CombinedOutput.Trim();
            if (output.Length > 6000)
            {
                output = output[^6000..];
            }
            throw new VirtualBoxException(
                $"VBoxManage {arguments.FirstOrDefault() ?? "command"} failed with exit code {result.ExitCode}." +
                Environment.NewLine + output);
        }
        return result;
    }

    public VirtualBoxResult TryRun(IReadOnlyList<string> arguments, TimeSpan timeout)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = _executable,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        // A dedicated VirtualBox profile prevents global shared-folder mappings
        // and unrelated VMs from entering the appliance's host-side trust boundary.
        startInfo.Environment["VBOX_USER_HOME"] = _profileRoot;
        foreach (var argument in arguments)
        {
            startInfo.ArgumentList.Add(argument);
        }

        using var process = new Process { StartInfo = startInfo };
        if (!process.Start())
        {
            throw new VirtualBoxException("VBoxManage.exe could not be started.");
        }
        var standardOutput = process.StandardOutput.ReadToEndAsync();
        var standardError = process.StandardError.ReadToEndAsync();
        if (!process.WaitForExit((int)timeout.TotalMilliseconds))
        {
            try
            {
                process.Kill(entireProcessTree: true);
            }
            catch (InvalidOperationException)
            {
            }
            throw new TimeoutException($"VBoxManage {arguments.FirstOrDefault() ?? "command"} timed out.");
        }
        Task.WaitAll(standardOutput, standardError);
        return new VirtualBoxResult(
            process.ExitCode,
            RedactSensitiveOutput(standardOutput.GetAwaiter().GetResult()),
            RedactSensitiveOutput(standardError.GetAwaiter().GetResult()));
    }

    private void RegisterSecretFile(string path)
    {
        try
        {
            var value = File.ReadAllText(path).TrimEnd('\r', '\n');
            RegisterSecret(value);
        }
        catch (IOException)
        {
            // The caller will receive the original command failure.
        }
        catch (UnauthorizedAccessException)
        {
            // The caller will receive the original command failure.
        }
    }

    private void RegisterSecret(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return;
        }
        lock (_sensitiveLock)
        {
            _sensitiveValues.Add(value);
        }
    }

    private string RedactSensitiveOutput(string output)
    {
        string[] secrets;
        lock (_sensitiveLock)
        {
            secrets = _sensitiveValues.ToArray();
        }
        foreach (var secret in secrets.OrderByDescending(value => value.Length))
        {
            output = output.Replace(secret, "[REDACTED]", StringComparison.Ordinal);
        }
        return SensitiveOutputRegex().Replace(output, "${label}[REDACTED]");
    }

    [GeneratedRegex("^\\\"(?<name>[^\\\"]+)\\\"\\s+\\{(?<uuid>[0-9a-fA-F-]+)\\}$")]
    private static partial Regex VmLineRegex();

    [GeneratedRegex("^(?<controller>SATA|IDE|SCSI)-(?<port>\\d+)-(?<device>\\d+)$", RegexOptions.IgnoreCase)]
    private static partial Regex OpticalAttachmentRegex();

    [GeneratedRegex(@"^(?:Version\s+)?(?<major>\d+)\.(?<minor>\d+)(?:\.\d+)?", RegexOptions.IgnoreCase)]
    private static partial Regex SupportedVersionRegex();

    [GeneratedRegex(
        @"^(?<label>\s*(?:(?:(?:old|new|encryption|service|kiosk|user|admin|root|guest)\s+)?(?:password|secret)(?:\s+file)?|product\s*key|productKey)\s*[:=]\s*).*$",
        RegexOptions.IgnoreCase | RegexOptions.Multiline)]
    private static partial Regex SensitiveOutputRegex();
}

internal sealed record UnattendedDetection(
    string Locale,
    string Language,
    int? ImageIndex,
    IReadOnlyList<string> ImageNames,
    IReadOnlyDictionary<int, string> Images)
{
    public static bool IsWindows11ProName(string name)
    {
        var normalized = name.Replace(" ", string.Empty, StringComparison.Ordinal);
        return normalized.Equals("Windows11Pro", StringComparison.OrdinalIgnoreCase)
            || (normalized.Contains("Windows11", StringComparison.OrdinalIgnoreCase)
                && normalized.Contains("Pro", StringComparison.OrdinalIgnoreCase)
                && !normalized.Contains("ProN", StringComparison.OrdinalIgnoreCase));
    }

    public static UnattendedDetection Parse(string output)
    {
        var locale = ReadValue(output, "detectedOSLocale") ?? "en_US";
        var language = ReadValue(output, "detectedOSLanguage") ?? "en-US";
        var names = ParseArray(ReadValue(output, "imageNames"));
        var indices = ParseArray(ReadValue(output, "imageIndices"))
            .Select(value => int.TryParse(value, out var parsed) ? parsed : (int?)null)
            .Where(value => value.HasValue)
            .Select(value => value!.Value)
            .ToArray();
        var images = new Dictionary<int, string>();
        for (var index = 0; index < Math.Min(names.Count, indices.Length); index++)
        {
            images[indices[index]] = names[index];
        }
        int? imageIndex = null;
        foreach (var image in images)
        {
            if (IsWindows11ProName(image.Value))
            {
                imageIndex = image.Key;
                break;
            }
        }
        return new UnattendedDetection(locale, language, imageIndex, names, images);
    }

    private static string? ReadValue(string output, string key)
    {
        var match = Regex.Match(
            output,
            $"^\\s*{Regex.Escape(key)}\\s*=\\s*(?:\"(?<quoted>[^\"]*)\"|(?<plain>[^\\r\\n]*))\\s*$",
            RegexOptions.Multiline | RegexOptions.IgnoreCase);
        if (!match.Success)
        {
            return null;
        }
        var value = match.Groups["quoted"].Success
            ? match.Groups["quoted"].Value
            : match.Groups["plain"].Value.Trim();
        return value.Length == 0 ? null : value;
    }

    private static IReadOnlyList<string> ParseArray(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return [];
        }
        var trimmed = value.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']'))
        {
            trimmed = trimmed[1..^1];
        }
        return Regex.Matches(trimmed, "\"(?<value>(?:[^\"\\\\]|\\\\.)*)\"")
            .Select(match => match.Groups["value"].Value.Replace("\\\"", "\"", StringComparison.Ordinal))
            .ToArray();
    }
}
