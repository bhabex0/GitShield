using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace CompanyDmz.Guest;

internal sealed class ApplianceOptions
{
    public const string ConfigFileName = "company-dmz.env";

    public string Username { get; private set; } = "dmzadmin";
    public string PasswordHash { get; private set; } = string.Empty;
    public string SessionSecret { get; private set; } = string.Empty;
    public string DataDirectory { get; private set; } = string.Empty;
    public string AuditFile { get; private set; } = string.Empty;
    public string SpoolDirectory { get; private set; } = string.Empty;
    public string AckDirectory { get; private set; } = string.Empty;
    public string QuarantineDirectory { get; private set; } = string.Empty;
    public string RevocationFile { get; private set; } = string.Empty;
    public string StorageLockFile { get; private set; } = string.Empty;
    public string Urls { get; private set; } = "http://0.0.0.0:8080";
    public int PortalPort { get; private set; } = 8080;
    public int PublicPortalPort { get; internal set; } = 8080;
    public bool RequireSecureCookie { get; private set; }
    public int SessionTtlMinutes { get; private set; } = 120;
    public int LoginMaxAttempts { get; private set; } = 5;
    public int LoginWindowSeconds { get; private set; } = 300;
    public int MaxApps { get; private set; } = 100;
    public bool AllowPrivateHosts { get; private set; }
    public string ProxyUrl { get; private set; } = string.Empty;
    public string BrowserExecutable { get; private set; } = string.Empty;
    public string BrowserProfileDirectory { get; private set; } = string.Empty;
    public HashSet<string> AllowedHosts { get; private set; } = new(StringComparer.OrdinalIgnoreCase);

    public string AppsFile => Path.Combine(DataDirectory, "apps.json");
    public string GuestIdentity => Environment.MachineName;

    public static ApplianceOptions Load(bool requireAuthentication = true)
    {
        var values = LoadEnvironmentFile();
        string Read(string key, string fallback = "")
        {
            if (values.TryGetValue(key, out var fileValue) && !string.IsNullOrWhiteSpace(fileValue))
            {
                return fileValue.Trim();
            }
            return Environment.GetEnvironmentVariable(key)?.Trim() is { Length: > 0 } envValue
                ? envValue
                : fallback;
        }

        bool ReadBool(string key, bool fallback = false)
        {
            var value = Read(key);
            if (value.Length == 0)
            {
                return fallback;
            }
            if (value.Equals("1", StringComparison.OrdinalIgnoreCase)
                || value.Equals("true", StringComparison.OrdinalIgnoreCase)
                || value.Equals("yes", StringComparison.OrdinalIgnoreCase)
                || value.Equals("on", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (value.Equals("0", StringComparison.OrdinalIgnoreCase)
                || value.Equals("false", StringComparison.OrdinalIgnoreCase)
                || value.Equals("no", StringComparison.OrdinalIgnoreCase)
                || value.Equals("off", StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
            throw new InvalidOperationException(
                $"{key} must be one of 1/0, true/false, yes/no, or on/off.");
        }

        int ReadInt(string key, int fallback, int minimum, int maximum)
        {
            return int.TryParse(Read(key), out var parsed)
                ? Math.Clamp(parsed, minimum, maximum)
                : fallback;
        }

        int ReadPort(string key, int fallback)
        {
            var value = Read(key);
            if (value.Length == 0)
            {
                return fallback;
            }
            if (!int.TryParse(value, out var parsed) || parsed is < 1 or > 65535)
            {
                throw new InvalidOperationException($"{key} must contain a valid TCP port.");
            }
            return parsed;
        }

        string ReadEncoded(string encodedKey, string rawKey)
        {
            var encoded = Read(encodedKey);
            if (encoded.Length > 0)
            {
                try
                {
                    return Encoding.UTF8.GetString(Convert.FromBase64String(encoded));
                }
                catch (FormatException)
                {
                    throw new InvalidOperationException($"{encodedKey} is not valid Base64.");
                }
            }
            return Read(rawKey);
        }

        var isWindows = OperatingSystem.IsWindows();
        var defaultData = isWindows
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CompanyDMZ")
            : "/var/lib/company-dmz";
        var defaultAudit = isWindows
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CompanyDMZ", "audit.jsonl")
            : "/var/log/company-dmz/audit.jsonl";
        var defaultSpool = isWindows
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CompanyDMZ", "launch-spool", "requests")
            : "/var/lib/company-dmz/launch-spool/requests";
        var defaultAck = isWindows
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CompanyDMZ", "launch-spool", "acks")
            : "/var/lib/company-dmz/launch-spool/acks";
        var defaultQuarantine = isWindows
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CompanyDMZ", "launch-spool", "quarantine")
            : "/var/lib/company-dmz/launch-spool/quarantine";
        var defaultRevocation = isWindows
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CompanyDMZ", "revocation", "revoked-sessions.json")
            : "/var/lib/company-dmz/revocation/revoked-sessions.json";
        var defaultStorageLock = isWindows
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CompanyDMZ", ".storage-quota.lock")
            : "/var/lib/company-dmz/.storage-quota.lock";

        if (ReadBool("COMPANY_DMZ_ALLOW_PRIVATE_HOSTS"))
        {
            throw new InvalidOperationException(
                "Private and reserved destinations cannot be enabled in this appliance.");
        }

        var servicePort = ReadServicePort(Read("COMPANY_DMZ_URLS", "http://0.0.0.0:8080"));
        var publicPortalPort = ReadPort("COMPANY_DMZ_PUBLIC_PORT", servicePort);
        var options = new ApplianceOptions
        {
            Username = Read("COMPANY_DMZ_USERNAME", "dmzadmin"),
            PasswordHash = ReadEncoded("COMPANY_DMZ_PASSWORD_HASH_B64", "COMPANY_DMZ_PASSWORD_HASH"),
            SessionSecret = ReadEncoded("COMPANY_DMZ_SESSION_SECRET_B64", "COMPANY_DMZ_SESSION_SECRET"),
            DataDirectory = Read("COMPANY_DMZ_DATA_DIR", defaultData),
            AuditFile = Read("COMPANY_DMZ_AUDIT_FILE", defaultAudit),
            SpoolDirectory = Read("COMPANY_DMZ_SPOOL_DIR", defaultSpool),
            AckDirectory = Read("COMPANY_DMZ_ACK_DIR", defaultAck),
            QuarantineDirectory = Read("COMPANY_DMZ_QUARANTINE_DIR", defaultQuarantine),
            RevocationFile = Read("COMPANY_DMZ_REVOCATION_FILE", defaultRevocation),
            StorageLockFile = Read("COMPANY_DMZ_STORAGE_LOCK_FILE", defaultStorageLock),
            Urls = Read("COMPANY_DMZ_URLS", "http://0.0.0.0:8080"),
            PortalPort = servicePort,
            PublicPortalPort = publicPortalPort,
            RequireSecureCookie = ReadBool("COMPANY_DMZ_SECURE_COOKIE"),
            SessionTtlMinutes = ReadInt("COMPANY_DMZ_SESSION_TTL_MINUTES", 120, 5, 1440),
            LoginMaxAttempts = ReadInt("COMPANY_DMZ_LOGIN_MAX_ATTEMPTS", 5, 1, 20),
            LoginWindowSeconds = ReadInt("COMPANY_DMZ_LOGIN_WINDOW_SECONDS", 300, 30, 3600),
            MaxApps = ReadInt("COMPANY_DMZ_MAX_APPS", 100, 1, 500),
            AllowPrivateHosts = false,
            ProxyUrl = Read("COMPANY_DMZ_PROXY_URL", "http://127.0.0.1:8081"),
        };

        options.AllowedHosts = Read("COMPANY_DMZ_ALLOWED_HOSTS")
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(host => host.TrimEnd('.').ToLowerInvariant())
            .Where(host => host.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (options.Username.Length is < 1 or > 100)
        {
            throw new InvalidOperationException("COMPANY_DMZ_USERNAME must contain 1-100 characters.");
        }
        if (requireAuthentication && !PasswordHasher.IsSupportedHash(options.PasswordHash))
        {
            throw new InvalidOperationException(
                "The workspace password hash is missing or unsupported. Refusing to start without an access gate.");
        }
        if (requireAuthentication && options.SessionSecret.Length < 32)
        {
            throw new InvalidOperationException(
                "COMPANY_DMZ_SESSION_SECRET must contain at least 32 characters. Refusing to start.");
        }
        if (requireAuthentication && options.SessionSecret.Distinct().Count() < 8)
        {
            throw new InvalidOperationException(
                "COMPANY_DMZ_SESSION_SECRET does not contain sufficient entropy. Refusing to start.");
        }
        EnsureDistinctDirectories(
            options.SpoolDirectory,
            options.AckDirectory,
            options.QuarantineDirectory);
        if (!Path.IsPathFullyQualified(options.RevocationFile)
            || !Path.IsPathFullyQualified(options.StorageLockFile)
            || string.Equals(
                Path.GetFullPath(options.RevocationFile),
                Path.GetFullPath(options.StorageLockFile),
                PathComparison))
        {
            throw new InvalidOperationException(
                "The revocation and storage-lock paths must be distinct absolute paths.");
        }
        if (IsPathWithin(options.StorageLockFile, options.AckDirectory)
            || IsPathWithin(options.RevocationFile, options.AckDirectory))
        {
            throw new InvalidOperationException(
                "The revocation and storage-lock files cannot reside in the guest-writable acknowledgement directory.");
        }

        if (requireAuthentication)
        {
            Directory.CreateDirectory(options.DataDirectory);
            Directory.CreateDirectory(options.SpoolDirectory);
            Directory.CreateDirectory(options.AckDirectory);
            Directory.CreateDirectory(options.QuarantineDirectory);
            var auditParent = Path.GetDirectoryName(options.AuditFile);
            if (!string.IsNullOrWhiteSpace(auditParent))
            {
                Directory.CreateDirectory(auditParent);
            }
        }
        return options;
    }

    private static int ReadServicePort(string urls)
    {
        var first = urls
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .FirstOrDefault();
        if (!Uri.TryCreate(first, UriKind.Absolute, out var uri)
            || uri.Port is < 1 or > 65535)
        {
            throw new InvalidOperationException("COMPANY_DMZ_URLS must contain a valid service URL and port.");
        }
        return uri.Port;
    }

    public static ApplianceOptions LoadAgent(
        string requestDirectory,
        string ackDirectory,
        string policyFile)
    {
        if (string.IsNullOrWhiteSpace(requestDirectory))
        {
            throw new InvalidOperationException("The desktop agent requires a request directory path.");
        }
        if (string.IsNullOrWhiteSpace(ackDirectory))
        {
            throw new InvalidOperationException("The desktop agent requires an acknowledgement directory path.");
        }
        if (string.IsNullOrWhiteSpace(policyFile))
        {
            throw new InvalidOperationException("The desktop agent requires a policy file path.");
        }
        if (!File.Exists(policyFile))
        {
            throw new InvalidOperationException("The desktop agent policy file is missing or inaccessible.");
        }

        var options = new ApplianceOptions
        {
            Username = "dmzadmin",
            SpoolDirectory = requestDirectory.Trim(),
            AckDirectory = ackDirectory.Trim(),
            RevocationFile = Path.Combine(
                Path.GetDirectoryName(Path.GetFullPath(ackDirectory.Trim()))!,
                "revocation",
                "revoked-sessions.json"),
            StorageLockFile = Path.Combine(
                Path.GetDirectoryName(Path.GetFullPath(ackDirectory.Trim()))!,
                ".storage-quota.lock"),
            AllowPrivateHosts = false,
            ProxyUrl = "http://127.0.0.1:8081",
            BrowserExecutable = OperatingSystem.IsWindows()
                ? @"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
                : "/usr/bin/firefox-esr",
        };
        try
        {
            var policyBytes = JsonSafety.ReadBoundedFile(policyFile, JsonSafety.MaxPolicyBytes);
            using var document = JsonDocument.Parse(
                policyBytes,
                new JsonDocumentOptions { MaxDepth = 16 });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidOperationException("The desktop-agent policy root must be a JSON object.");
            }
            if (root.TryGetProperty("allow_private_hosts", out var privateHosts)
                && privateHosts.ValueKind == JsonValueKind.True)
            {
                throw new InvalidOperationException(
                    "Private and reserved destinations cannot be enabled in the desktop-agent policy.");
            }
            if (root.TryGetProperty("username", out var username))
            {
                if (username.ValueKind != JsonValueKind.String
                    || username.GetString() is not { Length: > 0 } configuredUsername)
                {
                    throw new InvalidOperationException(
                        "The desktop-agent policy contains an invalid portal username.");
                }
                options.Username = configuredUsername;
            }
            if (root.TryGetProperty("proxy_url", out var proxyUrl))
            {
                if (proxyUrl.ValueKind != JsonValueKind.String
                    || proxyUrl.GetString() is not { Length: > 0 } configuredProxy)
                {
                    throw new InvalidOperationException(
                        "The desktop-agent policy contains an invalid proxy address.");
                }
                options.ProxyUrl = configuredProxy;
            }
            if (!IsLoopbackHttpProxy(options.ProxyUrl))
            {
                throw new InvalidOperationException(
                    "The desktop-agent proxy must be a loopback HTTP filtering proxy.");
            }
            if (root.TryGetProperty("browser_executable", out var browser))
            {
                if (browser.ValueKind != JsonValueKind.String
                    || browser.GetString() is not { Length: > 0 } configuredBrowser)
                {
                    throw new InvalidOperationException(
                        "The desktop-agent policy contains an invalid browser path.");
                }
                options.BrowserExecutable = configuredBrowser;
            }
            if (root.TryGetProperty("browser_profile_directory", out var profile))
            {
                if (profile.ValueKind != JsonValueKind.String
                    || profile.GetString() is not { Length: > 0 } configuredProfile)
                {
                    throw new InvalidOperationException(
                        "The desktop-agent policy contains an invalid browser-profile path.");
                }
                options.BrowserProfileDirectory = configuredProfile;
            }
            if (root.TryGetProperty("revocation_file", out var revocationFile))
            {
                if (revocationFile.ValueKind != JsonValueKind.String
                    || revocationFile.GetString() is not { Length: > 0 } configuredRevocation)
                {
                    throw new InvalidOperationException(
                        "The desktop-agent policy contains an invalid revocation-file path.");
                }
                options.RevocationFile = configuredRevocation;
            }
            if (root.TryGetProperty("storage_lock_file", out var storageLockFile))
            {
                if (storageLockFile.ValueKind != JsonValueKind.String
                    || storageLockFile.GetString() is not { Length: > 0 } configuredLock)
                {
                    throw new InvalidOperationException(
                        "The desktop-agent policy contains an invalid storage-lock path.");
                }
                options.StorageLockFile = configuredLock;
            }
            if (root.TryGetProperty("allowed_hosts", out var allowedHosts))
            {
                if (allowedHosts.ValueKind != JsonValueKind.Array)
                {
                    throw new InvalidOperationException(
                        "The desktop-agent policy allowed_hosts value must be an array.");
                }
                var hosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var count = 0;
                foreach (var item in allowedHosts.EnumerateArray())
                {
                    count++;
                    if (count > 1000 || item.ValueKind != JsonValueKind.String)
                    {
                        throw new InvalidOperationException(
                            "The desktop-agent policy contains an invalid hostname allowlist.");
                    }
                    var host = item.GetString()?.Trim().TrimEnd('.').ToLowerInvariant() ?? string.Empty;
                    if (host.Length is < 1 or > 253)
                    {
                        throw new InvalidOperationException(
                            "The desktop-agent policy contains an invalid hostname allowlist.");
                    }
                    hosts.Add(host);
                }
                options.AllowedHosts = hosts;
            }
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            throw new InvalidOperationException("The desktop agent policy file could not be read.", exception);
        }
        if (!Path.IsPathFullyQualified(options.BrowserExecutable)
            || (options.BrowserProfileDirectory.Length > 0
                && !Path.IsPathFullyQualified(options.BrowserProfileDirectory)))
        {
            throw new InvalidOperationException("The desktop-agent browser paths must be absolute.");
        }
        if (options.Username.Length is < 1 or > 100)
        {
            throw new InvalidOperationException("The desktop-agent portal username is invalid.");
        }
        if (!Path.IsPathFullyQualified(options.RevocationFile)
            || !Path.IsPathFullyQualified(options.StorageLockFile)
            || string.Equals(
                Path.GetFullPath(options.RevocationFile),
                Path.GetFullPath(options.StorageLockFile),
                PathComparison))
        {
            throw new InvalidOperationException(
                "The desktop-agent revocation and storage-lock paths must be distinct absolute paths.");
        }
        if (IsPathWithin(options.StorageLockFile, options.AckDirectory)
            || IsPathWithin(options.RevocationFile, options.AckDirectory))
        {
            throw new InvalidOperationException(
                "The desktop-agent revocation and storage-lock files cannot reside in the guest-writable acknowledgement directory.");
        }
        if (options.AllowedHosts.Count == 0)
        {
            throw new InvalidOperationException("The desktop-agent policy has an empty destination allowlist.");
        }
        EnsureDistinctDirectories(options.SpoolDirectory, options.AckDirectory);
        Directory.CreateDirectory(options.SpoolDirectory);
        Directory.CreateDirectory(options.AckDirectory);
        return options;
    }

    internal static ApplianceOptions CreateForSelfTest(
        string root,
        IEnumerable<string> allowedHosts)
    {
        var options = new ApplianceOptions
        {
            Username = "dmzadmin",
            PasswordHash = PasswordHasher.CreateHash("self-test-password"),
            SessionSecret = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGH",
            DataDirectory = root,
            AuditFile = Path.Combine(root, "audit.jsonl"),
            SpoolDirectory = Path.Combine(root, "requests"),
            AckDirectory = Path.Combine(root, "acks"),
            QuarantineDirectory = Path.Combine(root, "quarantine"),
            RevocationFile = Path.Combine(root, "revocation", "revoked-sessions.json"),
            StorageLockFile = Path.Combine(root, ".storage-quota.lock"),
            AllowedHosts = allowedHosts
                .Select(host => host.Trim().TrimEnd('.').ToLowerInvariant())
                .ToHashSet(StringComparer.OrdinalIgnoreCase),
        };
        Directory.CreateDirectory(options.SpoolDirectory);
        Directory.CreateDirectory(options.AckDirectory);
        Directory.CreateDirectory(options.QuarantineDirectory);
        return options;
    }

    private static StringComparison PathComparison =>
        OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

    private static bool IsPathWithin(string candidatePath, string directoryPath)
    {
        var candidate = Path.GetFullPath(candidatePath)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var directory = Path.GetFullPath(directoryPath)
            .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return candidate.Equals(directory, PathComparison)
            || candidate.StartsWith(directory + Path.DirectorySeparatorChar, PathComparison);
    }

    private static void EnsureDistinctDirectories(params string[] directories)
    {
        var normalized = directories
            .Where(directory => !string.IsNullOrWhiteSpace(directory))
            .Select(directory => Path.GetFullPath(directory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
            .ToArray();
        for (var left = 0; left < normalized.Length; left++)
        {
            for (var right = left + 1; right < normalized.Length; right++)
            {
                var first = normalized[left];
                var second = normalized[right];
                if (first.Equals(second, StringComparison.OrdinalIgnoreCase)
                    || first.StartsWith(second + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
                    || second.StartsWith(first + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidOperationException(
                        "The request, acknowledgement, and quarantine directories must be distinct and non-overlapping.");
                }
            }
        }
    }

    private static bool IsLoopbackHttpProxy(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            || !IPAddress.TryParse(uri.Host, out var address)
            || !IPAddress.IsLoopback(address)
            || uri.Port is < 1 or > 65535)
        {
            return false;
        }
        return true;
    }

    private static Dictionary<string, string> LoadEnvironmentFile()
    {
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var isWindows = OperatingSystem.IsWindows();
        var path = isWindows
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "CompanyDMZ", ConfigFileName)
            : "/etc/company-dmz/company-dmz.env";
        if (!File.Exists(path))
        {
            return result;
        }
        foreach (var rawLine in File.ReadLines(path))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }
            var separator = line.IndexOf('=', StringComparison.Ordinal);
            if (separator <= 0)
            {
                continue;
            }
            var key = line[..separator].Trim();
            var value = line[(separator + 1)..].Trim();
            if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
            {
                value = value[1..^1];
            }
            result[key] = value;
        }
        return result;
    }
}

internal static class PasswordHasher
{
    private const int Iterations = 210_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;
    private const string Prefix = "pbkdf2-sha256";

    public static string CreateHash(string password, RandomNumberGenerator? random = null)
    {
        ArgumentException.ThrowIfNullOrEmpty(password);
        var salt = new byte[SaltBytes];
        if (random is null)
        {
            RandomNumberGenerator.Fill(salt);
        }
        else
        {
            random.GetBytes(salt);
        }
        var hash = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            Iterations,
            HashAlgorithmName.SHA256,
            HashBytes);
        return string.Join('$', Prefix, Iterations, Convert.ToBase64String(salt), Convert.ToBase64String(hash));
    }

    public static bool IsSupportedHash(string encoded)
    {
        if (string.IsNullOrWhiteSpace(encoded))
        {
            return false;
        }
        var parts = encoded.Split('$', StringSplitOptions.None);
        if (parts.Length != 4
            || parts[0] != Prefix
            || !int.TryParse(parts[1], out var iterations)
            || iterations is < 100_000 or > 2_000_000)
        {
            return false;
        }
        try
        {
            var salt = Convert.FromBase64String(parts[2]);
            var hash = Convert.FromBase64String(parts[3]);
            return salt.Length == SaltBytes && hash.Length == HashBytes;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    public static bool Verify(string password, string encoded)
    {
        if (!IsSupportedHash(encoded))
        {
            return false;
        }
        try
        {
            var parts = encoded.Split('$', StringSplitOptions.None);
            var iterations = int.Parse(parts[1]);
            var salt = Convert.FromBase64String(parts[2]);
            var expected = Convert.FromBase64String(parts[3]);
            var actual = Rfc2898DeriveBytes.Pbkdf2(
                Encoding.UTF8.GetBytes(password),
                salt,
                iterations,
                HashAlgorithmName.SHA256,
                expected.Length);
            return CryptographicOperations.FixedTimeEquals(actual, expected);
        }
        catch (FormatException)
        {
            return false;
        }
    }
}
