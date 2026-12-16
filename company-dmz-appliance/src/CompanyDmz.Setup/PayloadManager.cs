using System.IO.Compression;
using System.Reflection;
using System.Text;

namespace CompanyDmz.Setup;

internal sealed record ProvisionSecrets(
    string PortalUsername,
    string PortalPassword,
    string PasswordHash,
    string SessionSecret,
    string KioskUsername,
    string KioskPassword,
    string ServicePassword,
    int PublicPortalPort,
    IReadOnlyList<string> AllowedHosts);

internal sealed class PayloadLayout
{
    public required string RootPath { get; init; }
    public required string RuntimePath { get; init; }
    public required string InstallScriptPath { get; init; }
    public required string ProvisionFilePath { get; init; }
}

internal sealed class PayloadManager
{
    private readonly Assembly _assembly = typeof(PayloadManager).Assembly;

    public PayloadLayout Prepare(
        ApplianceVariant variant,
        string workRoot,
        ProvisionSecrets secrets)
    {
        var root = Path.Combine(workRoot, "payload-" + variant.Key());
        if (!SecureFiles.DeleteDirectory(root))
        {
            throw new IOException("The previous guest payload directory could not be removed safely.");
        }
        Directory.CreateDirectory(root);
        SecureFiles.ProtectDirectory(root);
        var runtime = Path.Combine(root, "runtime");
        Directory.CreateDirectory(runtime);

        var archiveName = variant == ApplianceVariant.Debian
            ? "guest-linux-x64.zip"
            : "guest-win-x64.zip";
        using (var archive = OpenResource(archiveName))
        using (var zip = new ZipArchive(archive, ZipArchiveMode.Read))
        {
            foreach (var entry in zip.Entries)
            {
                if (string.IsNullOrEmpty(entry.Name))
                {
                    Directory.CreateDirectory(ResolveWithin(runtime, entry.FullName));
                    continue;
                }
                var destination = ResolveWithin(runtime, entry.FullName);
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                entry.ExtractToFile(destination, overwrite: true);
            }
        }

        var executableName = variant == ApplianceVariant.Debian
            ? "CompanyDmz.Guest"
            : "CompanyDmz.Guest.exe";
        var executablePath = Path.Combine(runtime, executableName);
        if (!File.Exists(executablePath))
        {
            throw new InvalidDataException($"The embedded {variant.Key()} guest runtime is incomplete.");
        }
        foreach (var requiredAsset in new[] { "index.html", "app.js", "app.css" })
        {
            var assetPath = Path.Combine(runtime, "wwwroot", requiredAsset);
            if (!File.Exists(assetPath) || new FileInfo(assetPath).Length == 0)
            {
                throw new InvalidDataException(
                    $"The embedded {variant.Key()} guest runtime is missing '{requiredAsset}'.");
            }
        }
        using (var executable = File.OpenRead(executablePath))
        {
            Span<byte> signature = stackalloc byte[4];
            var read = executable.Read(signature);
            var validSignature = variant == ApplianceVariant.Debian
                ? read >= 4 && signature[0] == 0x7f && signature[1] == (byte)'E'
                    && signature[2] == (byte)'L' && signature[3] == (byte)'F'
                : read >= 2 && signature[0] == (byte)'M' && signature[1] == (byte)'Z';
            if (!validSignature)
            {
                throw new InvalidDataException(
                    $"The embedded {variant.Key()} guest executable has the wrong platform format.");
            }
        }

        var scriptName = variant == ApplianceVariant.Debian
            ? "install-linux.sh"
            : "install-windows.ps1";
        var scriptPath = Path.Combine(root, scriptName);
        using (var resource = OpenResource(scriptName))
        using (var file = new FileStream(scriptPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            resource.CopyTo(file);
        }

        var provisionPath = Path.Combine(root, "provision.env");
        var provisionLines = new List<string>
        {
            "COMPANY_DMZ_USERNAME=" + secrets.PortalUsername,
            "COMPANY_DMZ_PUBLIC_PORT=" + secrets.PublicPortalPort.ToString(System.Globalization.CultureInfo.InvariantCulture),
            "COMPANY_DMZ_PASSWORD_HASH_B64=" + Convert.ToBase64String(Encoding.UTF8.GetBytes(secrets.PasswordHash)),
            "COMPANY_DMZ_SESSION_SECRET_B64=" + Convert.ToBase64String(Encoding.UTF8.GetBytes(secrets.SessionSecret)),
            "COMPANY_DMZ_ALLOWED_HOSTS_B64=" + Convert.ToBase64String(Encoding.UTF8.GetBytes(string.Join(',', secrets.AllowedHosts))),
            "COMPANY_DMZ_GUEST_USER=" + secrets.KioskUsername,
            "COMPANY_DMZ_GUEST_PASSWORD_B64=" + Convert.ToBase64String(Encoding.UTF8.GetBytes(secrets.KioskPassword)),
        };
        if (variant == ApplianceVariant.Windows)
        {
            if (string.IsNullOrWhiteSpace(secrets.ServicePassword))
            {
                throw new InvalidDataException("The Windows service credential is missing.");
            }
            provisionLines.Add(
                "COMPANY_DMZ_SERVICE_PASSWORD_B64=" +
                Convert.ToBase64String(Encoding.UTF8.GetBytes(secrets.ServicePassword)));
        }
        // The manifest is parsed by Bash on Debian. Write explicit LF-only line
        // endings so a Windows-built setup cannot inject CR into Base64 input.
        var provision = string.Join('\n', provisionLines) + "\n";
        File.WriteAllText(provisionPath, provision, new UTF8Encoding(false));
        SecureFiles.ProtectFile(provisionPath);

        return new PayloadLayout
        {
            RootPath = root,
            RuntimePath = runtime,
            InstallScriptPath = scriptPath,
            ProvisionFilePath = provisionPath,
        };
    }

    public void Cleanup(PayloadLayout? layout)
    {
        if (layout is not null && !SecureFiles.DeleteDirectory(layout.RootPath))
        {
            throw new IOException("The guest payload cleanup did not complete.");
        }
    }

    private Stream OpenResource(string fileName)
    {
        var resourceName = _assembly.GetManifestResourceNames()
            .FirstOrDefault(name => name.EndsWith(fileName, StringComparison.OrdinalIgnoreCase));
        if (resourceName is null)
        {
            throw new InvalidDataException(
                $"Embedded resource '{fileName}' is missing. Build the release with build-release.ps1.");
        }
        return _assembly.GetManifestResourceStream(resourceName)
            ?? throw new InvalidDataException($"Embedded resource '{resourceName}' could not be opened.");
    }

    private static string ResolveWithin(string root, string relativePath)
    {
        var fullRoot = Path.GetFullPath(root) + Path.DirectorySeparatorChar;
        var destination = Path.GetFullPath(Path.Combine(root, relativePath));
        if (!destination.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException("The embedded payload contains an unsafe path.");
        }
        return destination;
    }
}
