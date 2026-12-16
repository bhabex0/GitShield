using System.Text.Json;
using System.Text.Json.Serialization;

namespace CompanyDmz.Guest;

internal sealed record AppShortcut
{
    public string Id { get; init; } = string.Empty;
    public string Name { get; init; } = string.Empty;
    public string Category { get; init; } = "Apps";
    public string Url { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public bool Enabled { get; init; } = true;
    public string CreatedAt { get; init; } = string.Empty;
    public string UpdatedAt { get; init; } = string.Empty;
}

internal sealed record AppShortcutRequest(
    string Name,
    string Category,
    string Url,
    string Description,
    bool Enabled);

internal sealed class WorkspaceStore
{
    private const int MaxNameLength = 80;
    private const int MaxCategoryLength = 40;
    private const int MaxDescriptionLength = 240;
    private readonly object _sync = new();
    private readonly ApplianceOptions _options;
    private readonly JsonSerializerOptions _jsonOptions = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        MaxDepth = 16,
    };

    public WorkspaceStore(ApplianceOptions options)
    {
        _options = options;
    }

    public IReadOnlyList<AppShortcut> List()
    {
        lock (_sync)
        {
            return Load();
        }
    }

    public AppShortcut Create(AppShortcutRequest request)
    {
        var name = Clean(request.Name, MaxNameLength);
        var category = Clean(request.Category, MaxCategoryLength, "Apps");
        var description = Clean(request.Description, MaxDescriptionLength);
        if (name.Length == 0)
        {
            throw new WorkspaceValidationException("Application name is required.");
        }
        var url = UrlPolicy.ValidateAndNormalize(request.Url, _options);
        lock (_sync)
        {
            var apps = Load();
            if (apps.Count >= _options.MaxApps)
            {
                throw new WorkspaceValidationException($"Workspace is limited to {_options.MaxApps} applications.");
            }
            if (apps.Any(app => app.Enabled && app.Url == url))
            {
                throw new DuplicateApplicationException("This application URL is already configured.");
            }
            var now = DateTimeOffset.UtcNow.ToString("O");
            var app = new AppShortcut
            {
                Id = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(8)).ToLowerInvariant(),
                Name = name,
                Category = category,
                Url = url,
                Description = description,
                Enabled = request.Enabled,
                CreatedAt = now,
                UpdatedAt = now,
            };
            apps.Add(app);
            Save(apps);
            return app;
        }
    }

    public AppShortcut Update(string id, AppShortcutRequest request)
    {
        var name = Clean(request.Name, MaxNameLength);
        var category = Clean(request.Category, MaxCategoryLength, "Apps");
        var description = Clean(request.Description, MaxDescriptionLength);
        if (name.Length == 0)
        {
            throw new WorkspaceValidationException("Application name is required.");
        }
        var url = UrlPolicy.ValidateAndNormalize(request.Url, _options);
        lock (_sync)
        {
            var apps = Load();
            var index = apps.FindIndex(app => app.Id == id);
            if (index < 0)
            {
                throw new ApplicationNotFoundException();
            }
            if (apps.Any(app => app.Id != id && app.Enabled && app.Url == url))
            {
                throw new DuplicateApplicationException("This application URL is already configured.");
            }
            var existing = apps[index];
            var updated = existing with
            {
                Name = name,
                Category = category,
                Url = url,
                Description = description,
                Enabled = request.Enabled,
                UpdatedAt = DateTimeOffset.UtcNow.ToString("O"),
            };
            apps[index] = updated;
            Save(apps);
            return updated;
        }
    }

    public AppShortcut Delete(string id)
    {
        lock (_sync)
        {
            var apps = Load();
            var existing = apps.FirstOrDefault(app => app.Id == id);
            if (existing is null)
            {
                throw new ApplicationNotFoundException();
            }
            apps.RemoveAll(app => app.Id == id);
            Save(apps);
            return existing;
        }
    }

    public AppShortcut Get(string id)
    {
        lock (_sync)
        {
            return Load().FirstOrDefault(app => app.Id == id)
                ?? throw new ApplicationNotFoundException();
        }
    }

    private List<AppShortcut> Load()
    {
        if (!File.Exists(_options.AppsFile))
        {
            return DefaultApps();
        }
        try
        {
            var bytes = JsonSafety.ReadBoundedFile(
                _options.AppsFile,
                JsonSafety.MaxCatalogBytes);
            JsonSafety.ValidateCatalogEnvelope(
                bytes,
                Math.Min(JsonSafety.MaxCatalogRecords, _options.MaxApps));
            var document = JsonSerializer.Deserialize<CatalogDocument>(bytes, _jsonOptions);
            if (document?.Apps is null)
            {
                throw new InvalidDataException("The workspace catalog is empty or malformed.");
            }
            if (document.Apps.Count > _options.MaxApps)
            {
                throw new InvalidDataException("The workspace catalog exceeds the configured application limit.");
            }
            var clean = new List<AppShortcut>();
            var identifiers = new HashSet<string>(StringComparer.Ordinal);
            foreach (var app in document.Apps)
            {
                if (app is null)
                {
                    throw new InvalidDataException("The workspace catalog contains a null application.");
                }
                try
                {
                    var url = UrlPolicy.ValidateAndNormalize(app.Url, _options);
                    var id = Clean(app.Id, 64);
                    if (id.Length == 0
                        || id.Any(character => !char.IsAsciiLetterOrDigit(character)
                            && character is not ('.' or '_' or '-')))
                    {
                        throw new InvalidDataException("The workspace catalog contains an invalid application identifier.");
                    }
                    if (!identifiers.Add(id))
                    {
                        throw new InvalidDataException("The workspace catalog contains duplicate application identifiers.");
                    }
                    clean.Add(app with
                    {
                        Id = id,
                        Name = Clean(app.Name, MaxNameLength),
                        Category = Clean(app.Category, MaxCategoryLength, "Apps"),
                        Url = url,
                        Description = Clean(app.Description, MaxDescriptionLength),
                    });
                }
                catch (Exception exception) when (exception is WorkspaceValidationException or InvalidDataException)
                {
                    throw new InvalidDataException(
                        "The workspace catalog contains an invalid application and was not overwritten.",
                        exception);
                }
            }
            return clean;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new InvalidDataException(
                "The workspace catalog could not be read safely and was not overwritten.",
                exception);
        }
    }

    private void Save(List<AppShortcut> apps)
    {
        var path = _options.AppsFile;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        var payload = new CatalogDocument
        {
            Version = 1,
            UpdatedAt = DateTimeOffset.UtcNow.ToString("O"),
            Apps = apps,
        };
        try
        {
            var bytes = JsonSerializer.SerializeToUtf8Bytes(payload, _jsonOptions);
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
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(temporary, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            DurableFiles.Replace(temporary, path);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    private static string Clean(string? value, int maximum, string fallback = "")
    {
        var text = string.Join(' ', (value ?? string.Empty).Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        return text.Length <= maximum ? text : text[..maximum];
    }

    private List<AppShortcut> DefaultApps()
    {
        var defaults = new List<AppShortcut>
        {
            new()
            {
                Id = "teams",
                Name = "Microsoft Teams",
                Category = "Teams",
                Url = "https://teams.microsoft.com/",
                Description = "Team chat, meetings, channels, and shared files in the guest browser.",
                Enabled = true,
                CreatedAt = "2026-01-01T00:00:00+00:00",
                UpdatedAt = "2026-01-01T00:00:00+00:00",
            },
            new()
            {
                Id = "outlook",
                Name = "Company Mail",
                Category = "Mail",
                Url = "https://outlook.office.com/mail/",
                Description = "Microsoft 365 email and calendar in the isolated guest browser.",
                Enabled = true,
                CreatedAt = "2026-01-01T00:00:00+00:00",
                UpdatedAt = "2026-01-01T00:00:00+00:00",
            },
            new()
            {
                Id = "microsoft365",
                Name = "Microsoft 365",
                Category = "Apps",
                Url = "https://www.microsoft365.com/",
                Description = "Company productivity applications and secure app launcher.",
                Enabled = true,
                CreatedAt = "2026-01-01T00:00:00+00:00",
                UpdatedAt = "2026-01-01T00:00:00+00:00",
            },
        };
        return defaults.Where(app =>
        {
            try
            {
                UrlPolicy.ValidateAndNormalize(app.Url, _options);
                return true;
            }
            catch (WorkspaceValidationException)
            {
                return false;
            }
        }).ToList();
    }

    private sealed class CatalogDocument
    {
        public int Version { get; init; } = 1;
        public string UpdatedAt { get; init; } = string.Empty;
        public List<AppShortcut> Apps { get; init; } = [];
    }
}

internal sealed class ApplicationNotFoundException : Exception;
internal sealed class DuplicateApplicationException(string message) : Exception(message);
