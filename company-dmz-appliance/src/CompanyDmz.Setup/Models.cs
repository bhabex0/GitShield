using System.Text.Json;
using System.Text.Json.Serialization;

namespace CompanyDmz.Setup;

internal enum ApplianceVariant
{
    Debian,
    Windows,
}

internal static class ApplianceVariants
{
    public const string Debian = "debian";
    public const string Windows = "windows";

    public static string Key(this ApplianceVariant variant) => variant switch
    {
        ApplianceVariant.Debian => Debian,
        ApplianceVariant.Windows => Windows,
        _ => throw new ArgumentOutOfRangeException(nameof(variant)),
    };

    public static ApplianceVariant Parse(string value) => value.ToLowerInvariant() switch
    {
        Debian or "debian13" => ApplianceVariant.Debian,
        Windows or "win11" or "windows11" => ApplianceVariant.Windows,
        _ => throw new ArgumentException($"Unknown appliance variant '{value}'."),
    };

    public static IReadOnlyList<ApplianceVariant> All { get; } =
        [ApplianceVariant.Debian, ApplianceVariant.Windows];
}

internal sealed class ApplianceStateDocument
{
    public int SchemaVersion { get; set; } = 4;
    public Dictionary<string, ApplianceState> Appliances { get; set; } =
        new(StringComparer.OrdinalIgnoreCase);
}

internal sealed class ApplianceState
{
    public string Variant { get; set; } = string.Empty;
    public string VmName { get; set; } = string.Empty;
    public string VmUuid { get; set; } = string.Empty;
    public string GuestUsername { get; set; } = string.Empty;
    public string KioskUsername { get; set; } = "dmzkiosk";
    public string PortalUsername { get; set; } = "dmzadmin";
    public string IsoPath { get; set; } = string.Empty;
    public string IsoSha256 { get; set; } = string.Empty;
    public bool IsoOwnedBySetup { get; set; }
    public int? WindowsImageIndex { get; set; }
    public int PortalPort { get; set; } = 18080;
    public int MemoryMb { get; set; } = 6144;
    public int DiskSizeGb { get; set; } = 64;
    public string[] AllowedHosts { get; set; } = [];
    public bool Provisioned { get; set; }
    public string Phase { get; set; } = "created";
    public List<ManagedProcessIdentity> ManagedHeadlessProcesses { get; set; } = [];
    public DateTimeOffset CreatedUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset UpdatedUtc { get; set; } = DateTimeOffset.UtcNow;
}

internal sealed class ManagedProcessIdentity
{
    public int ProcessId { get; set; }
    public int ParentProcessId { get; set; }
    public DateTimeOffset StartedUtc { get; set; }
}

internal sealed class CredentialDocument
{
    public int SchemaVersion { get; set; } = 3;
    public Dictionary<string, VariantCredentials> Appliances { get; set; } =
        new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, VariantCredentials> PendingAppliances { get; set; } =
        new(StringComparer.OrdinalIgnoreCase);
}

internal sealed class VariantCredentials
{
    public string GuestUsername { get; set; } = string.Empty;
    public string GuestPassword { get; set; } = string.Empty;
    public string KioskUsername { get; set; } = "dmzkiosk";
    public string KioskPassword { get; set; } = string.Empty;
    public string ServiceUsername { get; set; } = "CompanyDmzSvc";
    public string ServicePassword { get; set; } = string.Empty;
    public string PortalUsername { get; set; } = "dmzadmin";
    public string PortalPassword { get; set; } = string.Empty;
    public string PortalSessionSecret { get; set; } = string.Empty;
    public string EncryptionPassword { get; set; } = string.Empty;
    public string EncryptionPasswordId { get; set; } = "CompanyDMZ";
    public string CachedIsoPath { get; set; } = string.Empty;
    public bool CachedIsoOwnedBySetup { get; set; }
}

internal static class DefaultPolicy
{
    public static readonly string[] AllowedHosts =
    [
        "teams.microsoft.com",
        "outlook.office.com",
        "outlook.office365.com",
        "www.microsoft365.com",
        "*.microsoft.com",
        "*.office.com",
        "*.office365.com",
        "*.live.com",
        "*.sharepoint.com",
        "*.microsoftonline.com",
        "*.msauth.net",
        "*.msftauth.net",
        "*.msft.net",
        "*.azureedge.net",
        "*.windows.net",
    ];
}

internal static class JsonDefaults
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };
}
