using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text.Json;

namespace CompanyDmz.Setup;

internal sealed class AppPaths
{
    public AppPaths()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        Root = Path.Combine(local, "CompanyDmz");
        VmRoot = Path.Combine(Root, "vms");
        IsoRoot = Path.Combine(Root, "isos");
        WorkRoot = Path.Combine(Root, "work");
        DiagnosticsRoot = Path.Combine(Root, "diagnostics");
        VirtualBoxProfileRoot = Path.Combine(Root, "vbox-profile");
        StateFile = Path.Combine(Root, "state.json");
        CredentialFile = Path.Combine(Root, "credentials.bin");
        SecureFiles.ProtectDirectory(Root);
        SecureFiles.ProtectDirectory(VmRoot);
        SecureFiles.ProtectDirectory(IsoRoot);
        SecureFiles.ProtectDirectory(WorkRoot);
        SecureFiles.ProtectDirectory(DiagnosticsRoot);
        SecureFiles.ProtectDirectory(VirtualBoxProfileRoot);
    }

    public string Root { get; }
    public string VmRoot { get; }
    public string IsoRoot { get; }
    public string WorkRoot { get; }
    public string DiagnosticsRoot { get; }
    public string VirtualBoxProfileRoot { get; }
    public string StateFile { get; }
    public string CredentialFile { get; }
}

internal sealed class StateStore
{
    private readonly string _path;

    public StateStore(string path)
    {
        _path = path;
    }

    public ApplianceStateDocument Load()
    {
        if (!File.Exists(_path))
        {
            return new ApplianceStateDocument();
        }
        SecureFiles.EnsureRegularFile(_path, "appliance state");
        var bytes = SecureFiles.ReadBoundedFile(_path, 1024 * 1024, "appliance state");
        ApplianceStateDocument document;
        try
        {
            document = JsonSerializer.Deserialize<ApplianceStateDocument>(
                bytes, JsonDefaults.Options) ?? new ApplianceStateDocument();
        }
        catch (JsonException exception)
        {
            throw new InvalidDataException("The appliance state is corrupt.", exception);
        }
        if (document.SchemaVersion is < 1 or > 4)
        {
            throw new InvalidDataException("The appliance state schema version is not supported.");
        }
        // Older documents are upgraded in memory. New writes always use the
        // current schema and retain the original VM UUID/phase fields.
        document.SchemaVersion = 4;
        document.Appliances = new Dictionary<string, ApplianceState>(
            document.Appliances ?? new Dictionary<string, ApplianceState>(),
            StringComparer.OrdinalIgnoreCase);
        foreach (var appliance in document.Appliances.Values)
        {
            appliance.ManagedHeadlessProcesses ??= [];
            if (appliance.ManagedHeadlessProcesses.Count > 32)
            {
                throw new InvalidDataException(
                    "The appliance state contains too many managed VirtualBox process identities.");
            }
            foreach (var identity in appliance.ManagedHeadlessProcesses)
            {
                if (identity is null
                    || identity.ProcessId <= 0
                    || identity.ParentProcessId < 0
                    || identity.StartedUtc == default)
                {
                    throw new InvalidDataException(
                        "The appliance state contains an invalid managed VirtualBox process identity.");
                }
            }
        }
        return document;
    }

    public void Save(ApplianceStateDocument document)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var temporary = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(document, JsonDefaults.Options);
            using (var stream = new FileStream(
                       temporary,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       4096,
                       FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            SecureFiles.ProtectFile(temporary);
            File.Move(temporary, _path, true);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }
}

internal static class SecureFiles
{
    public static void EnsureRegularFile(string path, string description)
    {
        var attributes = File.GetAttributes(path);
        if ((attributes & FileAttributes.ReparsePoint) != 0
            || (attributes & FileAttributes.Directory) != 0)
        {
            throw new IOException($"The {description} file must be a regular non-reparse file.");
        }
    }

    public static byte[] ReadBoundedFile(string path, int maximumLength, string description)
    {
        var info = new FileInfo(path);
        if (info.Length > maximumLength)
        {
            throw new InvalidDataException($"The {description} file exceeds the permitted size.");
        }
        var bytes = File.ReadAllBytes(path);
        if (bytes.Length > maximumLength)
        {
            throw new InvalidDataException($"The {description} file exceeds the permitted size.");
        }
        return bytes;
    }

    public static bool DeleteFile(string path)
    {
        FileAttributes initialAttributes;
        try
        {
            initialAttributes = File.GetAttributes(path);
        }
        catch (FileNotFoundException)
        {
            return true;
        }
        catch (DirectoryNotFoundException)
        {
            return true;
        }
        try
        {
            var attributes = initialAttributes;
            if ((attributes & FileAttributes.ReparsePoint) == 0
                && (attributes & FileAttributes.Directory) == 0)
            {
                var length = new FileInfo(path).Length;
                if (length is > 0 and <= 16 * 1024 * 1024)
                {
                    using var stream = new FileStream(
                        path,
                        FileMode.Open,
                        FileAccess.Write,
                        FileShare.None);
                    stream.Position = 0;
                    stream.Write(RandomNumberGenerator.GetBytes((int)length));
                    stream.Flush(true);
                    stream.Position = 0;
                    stream.Write(new byte[length]);
                    stream.Flush(true);
                }
            }
        }
        catch (IOException)
        {
            // Best effort. The file is still removed below.
        }
        catch (UnauthorizedAccessException)
        {
            // Best effort. The caller will report cleanup failures.
        }
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: false);
            }
            else
            {
                File.Delete(path);
            }
            return true;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    public static bool DeleteDirectory(string path)
    {
        FileAttributes initialAttributes;
        try
        {
            initialAttributes = File.GetAttributes(path);
        }
        catch (FileNotFoundException)
        {
            return true;
        }
        catch (DirectoryNotFoundException)
        {
            return true;
        }
        if ((initialAttributes & FileAttributes.ReparsePoint) != 0)
        {
            // Never enumerate or recurse through a directory reparse point.
            // Delete only the link itself so an attacker cannot redirect the
            // recursive cleanup operation outside the intended tree.
            try
            {
                if ((initialAttributes & FileAttributes.Directory) != 0)
                {
                    Directory.Delete(path, recursive: false);
                }
                else
                {
                    File.Delete(path);
                }
                return true;
            }
            catch (IOException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
        }
        if ((initialAttributes & FileAttributes.Directory) == 0)
        {
            return DeleteFile(path);
        }
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                DeleteDirectoryContents(path);
                Directory.Delete(path, recursive: false);
                return true;
            }
            catch (IOException)
            {
                Thread.Sleep(100 * (attempt + 1));
            }
            catch (UnauthorizedAccessException)
            {
                Thread.Sleep(100 * (attempt + 1));
            }
        }
        return !Directory.Exists(path);
    }

    private static void DeleteDirectoryContents(string path)
    {
        foreach (var entry in new DirectoryInfo(path).EnumerateFileSystemInfos())
        {
            if ((entry.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                if (entry is DirectoryInfo)
                {
                    Directory.Delete(entry.FullName, recursive: false);
                }
                else
                {
                    File.Delete(entry.FullName);
                }
                continue;
            }
            if (entry is DirectoryInfo directory)
            {
                DeleteDirectoryContents(directory.FullName);
                Directory.Delete(directory.FullName, recursive: false);
            }
            else
            {
                DeleteFile(entry.FullName);
            }
        }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Interoperability",
        "CA1416",
        Justification = "The setup executable targets Windows and checks the platform before use.")]
    public static void ProtectFile(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows access-control protection is required.");
        }
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("A protected file cannot be a reparse point.");
        }
        var current = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("The current Windows identity could not be determined.");
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(current);
        AddFileRule(security, current);
        AddFileRule(security, system);
        AddFileRule(security, administrators);
        FileSystemAclExtensions.SetAccessControl(new FileInfo(path), security);
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Interoperability",
        "CA1416",
        Justification = "The setup executable targets Windows and checks the platform before use.")]
    public static void ProtectDirectory(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows access-control protection is required.");
        }
        Directory.CreateDirectory(path);
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
        {
            throw new IOException("A protected directory cannot be a reparse point.");
        }
        var current = WindowsIdentity.GetCurrent().User
            ?? throw new InvalidOperationException("The current Windows identity could not be determined.");
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        security.SetOwner(current);
        AddDirectoryRule(security, current);
        AddDirectoryRule(security, system);
        AddDirectoryRule(security, administrators);
        FileSystemAclExtensions.SetAccessControl(new DirectoryInfo(path), security);

        var applied = new DirectoryInfo(path).GetAccessControl();
        if (!applied.AreAccessRulesProtected)
        {
            throw new IOException("The directory access-control list is not protected from inheritance.");
        }
        var allowedSids = new HashSet<string>(
            new[] { current.Value, system.Value, administrators.Value },
            StringComparer.OrdinalIgnoreCase);
        foreach (var rule in applied
                     .GetAccessRules(true, false, typeof(SecurityIdentifier))
                     .Cast<FileSystemAccessRule>())
        {
            if (rule.AccessControlType != AccessControlType.Allow
                || !allowedSids.Contains(rule.IdentityReference.Value))
            {
                throw new IOException("The directory access-control list contains an untrusted rule.");
            }
        }
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Interoperability",
        "CA1416",
        Justification = "The setup executable targets Windows and checks the platform before use.")]
    private static void AddDirectoryRule(DirectorySecurity security, SecurityIdentifier identity)
    {
        security.AddAccessRule(new FileSystemAccessRule(
            identity,
            FileSystemRights.FullControl,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
    }

    [System.Diagnostics.CodeAnalysis.SuppressMessage(
        "Interoperability",
        "CA1416",
        Justification = "The setup executable targets Windows and checks the platform before use.")]
    private static void AddFileRule(FileSecurity security, SecurityIdentifier identity)
    {
        security.AddAccessRule(new FileSystemAccessRule(
            identity,
            FileSystemRights.FullControl,
            InheritanceFlags.None,
            PropagationFlags.None,
            AccessControlType.Allow));
    }
}
