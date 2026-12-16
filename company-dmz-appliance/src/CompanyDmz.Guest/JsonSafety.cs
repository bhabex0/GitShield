using System.Text.Json;

namespace CompanyDmz.Guest;

internal static class JsonSafety
{
    internal const int MaxCatalogBytes = 2 * 1024 * 1024;
    internal const int MaxRevocationBytes = 1024 * 1024;
    internal const int MaxRequestBytes = 64 * 1024;
    internal const int MaxAcknowledgementBytes = 16 * 1024;
    internal const int MaxPolicyBytes = 256 * 1024;
    internal const int MaxCatalogRecords = 500;
    internal const int MaxRevocationRecords = 10_000;
    internal const int MaxRequestProperties = 8;
    internal const int MaxAcknowledgementProperties = 5;

    internal static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = true,
        MaxDepth = 16,
    };

    public static byte[] ReadBoundedFile(string path, int maximumBytes)
    {
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            4096,
            FileOptions.SequentialScan);
        if (stream.Length > maximumBytes)
        {
            throw new InvalidDataException("The JSON file exceeds the permitted byte size.");
        }
        var bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        if (stream.Length > maximumBytes)
        {
            throw new InvalidDataException("The JSON file grew beyond the permitted byte size while it was read.");
        }
        return bytes;
    }

    public static async Task<byte[]> ReadBoundedFileAsync(
        string path,
        int maximumBytes,
        CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            4096,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        if (stream.Length > maximumBytes)
        {
            throw new InvalidDataException("The JSON file exceeds the permitted byte size.");
        }
        var bytes = new byte[checked((int)stream.Length)];
        await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
        if (stream.Length > maximumBytes)
        {
            throw new InvalidDataException("The JSON file grew beyond the permitted byte size while it was read.");
        }
        return bytes;
    }

    public static void ValidateCatalogEnvelope(byte[] bytes, int maximumRecords)
    {
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("The catalog root must be an object.");
        }
        var root = UniqueProperties(document.RootElement, "catalog");
        Require(root, "version", "catalog");
        Require(root, "updatedAt", "catalog");
        var apps = Require(root, "apps", "catalog");
        if (apps.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException("The catalog apps member must be an array.");
        }
        var count = 0;
        foreach (var app in apps.EnumerateArray())
        {
            count++;
            if (count > maximumRecords)
            {
                throw new InvalidDataException("The catalog exceeds the configured application limit.");
            }
            if (app.ValueKind != JsonValueKind.Object)
            {
                throw new InvalidDataException("A catalog application record is not an object.");
            }
            var properties = UniqueProperties(app, "catalog application");
            foreach (var required in new[]
                     {
                         "id", "name", "category", "url", "description", "enabled", "createdAt", "updatedAt",
                     })
            {
                Require(properties, required, "catalog application");
            }
            if (properties["enabled"].ValueKind is not (JsonValueKind.True or JsonValueKind.False))
            {
                throw new InvalidDataException("A catalog application has a non-boolean enabled value.");
            }
        }
    }

    public static void ValidateRevocationEnvelope(byte[] bytes, int maximumRecords)
    {
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("The revocation root must be an object.");
        }
        var count = 0;
        foreach (var property in document.RootElement.EnumerateObject())
        {
            count++;
            if (count > maximumRecords)
            {
                throw new InvalidDataException("The revocation document exceeds the configured session limit.");
            }
            if (property.Value.ValueKind != JsonValueKind.String)
            {
                throw new InvalidDataException("A revocation expiry is not a JSON string.");
            }
        }
        var properties = UniqueProperties(document.RootElement, "revocation");
        foreach (var property in properties.Values)
        {
            if (!DateTimeOffset.TryParse(
                    property.GetString(),
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.AssumeUniversal
                        | System.Globalization.DateTimeStyles.AdjustToUniversal,
                    out _))
            {
                throw new InvalidDataException("A revocation expiry is not a valid timestamp.");
            }
        }
    }

    public static void ValidateRequestEnvelope(byte[] bytes)
    {
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("The launch request root must be an object.");
        }
        var properties = UniqueProperties(document.RootElement, "launch request");
        if (properties.Count != MaxRequestProperties)
        {
            throw new InvalidDataException("The launch request must contain exactly the expected properties.");
        }
        foreach (var required in new[]
                 {
                     "id", "url", "user", "sessionId", "expiresAt", "appId", "application", "requestedAt",
                 })
        {
            Require(properties, required, "launch request");
        }

        var id = RequireString(properties, "id", "launch request", maximumLength: 64);
        if (!LaunchQueueMonitor.IsValidLaunchId(id))
        {
            throw new InvalidDataException("The launch request identifier is invalid.");
        }
        var url = RequireString(properties, "url", "launch request", UrlPolicy.MaxUrlLength);
        if (url.Length == 0)
        {
            throw new InvalidDataException("The launch request URL is empty.");
        }
        var user = RequireString(properties, "user", "launch request", maximumLength: 100);
        if (user.Length == 0)
        {
            throw new InvalidDataException("The launch request user is empty.");
        }
        var sessionId = RequireString(properties, "sessionId", "launch request", maximumLength: 128);
        if (!LaunchQueueMonitor.IsValidSessionId(sessionId))
        {
            throw new InvalidDataException("The launch request session identifier is invalid.");
        }
        RequireTimestamp(properties, "expiresAt", "launch request");
        RequireTimestamp(properties, "requestedAt", "launch request");
        var appId = RequireString(properties, "appId", "launch request", maximumLength: 128);
        if (appId.Length == 0
            || appId.Any(character => !char.IsAsciiLetterOrDigit(character)
                && character is not ('.' or '_' or '-')))
        {
            throw new InvalidDataException("The launch request application identifier is invalid.");
        }
        var application = RequireString(properties, "application", "launch request", maximumLength: 160);
        if (application.Length == 0)
        {
            throw new InvalidDataException("The launch request application name is empty.");
        }
    }

    public static void ValidateAcknowledgementEnvelope(
        byte[] bytes,
        string? expectedId = null,
        string? expectedStatus = null)
    {
        using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
        if (document.RootElement.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException("The acknowledgement root must be an object.");
        }
        var properties = UniqueProperties(document.RootElement, "acknowledgement");
        if (properties.Count > MaxAcknowledgementProperties)
        {
            throw new InvalidDataException("The acknowledgement contains too many properties.");
        }
        foreach (var required in new[] { "id", "status", "claimToken" })
        {
            Require(properties, required, "acknowledgement");
        }
        foreach (var property in properties.Keys)
        {
            if (!property.Equals("id", StringComparison.OrdinalIgnoreCase)
                && !property.Equals("status", StringComparison.OrdinalIgnoreCase)
                && !property.Equals("error", StringComparison.OrdinalIgnoreCase)
                && !property.Equals("claimedAt", StringComparison.OrdinalIgnoreCase)
                && !property.Equals("claimToken", StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException("The acknowledgement contains an unexpected property.");
            }
        }

        var id = RequireString(properties, "id", "acknowledgement", maximumLength: 64);
        if (!LaunchQueueMonitor.IsValidLaunchId(id)
            || (expectedId is not null && !string.Equals(id, expectedId, StringComparison.Ordinal)))
        {
            throw new InvalidDataException("The acknowledgement identifier is invalid.");
        }
        var status = RequireString(properties, "status", "acknowledgement", maximumLength: 16);
        if (status is not ("claimed" or "opened" or "failed")
            || (expectedStatus is not null
                && !string.Equals(status, expectedStatus, StringComparison.OrdinalIgnoreCase)))
        {
            throw new InvalidDataException("The acknowledgement status is invalid.");
        }
        var claimToken = RequireString(properties, "claimToken", "acknowledgement", maximumLength: 64);
        if (!LaunchQueueMonitor.IsValidClaimToken(claimToken))
        {
            throw new InvalidDataException("The acknowledgement claim token is invalid.");
        }
        if (properties.TryGetValue("error", out var error)
            && error.ValueKind is not (JsonValueKind.String or JsonValueKind.Null))
        {
            throw new InvalidDataException("The acknowledgement error is invalid.");
        }
        if (error.ValueKind == JsonValueKind.String
            && (error.GetString()?.Length ?? 0) > 240)
        {
            throw new InvalidDataException("The acknowledgement error is invalid.");
        }
        if (status == "claimed")
        {
            RequireTimestamp(properties, "claimedAt", "acknowledgement");
        }
    }

    public static bool FilesEqual(string leftPath, string rightPath, int maximumBytes)
    {
        var left = ReadBoundedFile(leftPath, maximumBytes);
        var right = ReadBoundedFile(rightPath, maximumBytes);
        return left.AsSpan().SequenceEqual(right);
    }

    private static string RequireString(
        IReadOnlyDictionary<string, JsonElement> properties,
        string name,
        string description,
        int maximumLength)
    {
        var value = Require(properties, name, description);
        if (value.ValueKind != JsonValueKind.String)
        {
            throw new InvalidDataException(
                "The " + description + " " + name + " property must be a JSON string.");
        }
        var text = value.GetString() ?? string.Empty;
        if (text.Length > maximumLength)
        {
            throw new InvalidDataException(
                "The " + description + " " + name + " property exceeds its permitted length.");
        }
        return text;
    }

    private static void RequireTimestamp(
        IReadOnlyDictionary<string, JsonElement> properties,
        string name,
        string description)
    {
        var value = RequireString(properties, name, description, maximumLength: 64);
        if (!DateTimeOffset.TryParse(
                value,
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal
                    | System.Globalization.DateTimeStyles.AdjustToUniversal,
                out _))
        {
            throw new InvalidDataException(
                "The " + description + " " + name + " property must be a valid timestamp.");
        }
    }

    private static Dictionary<string, JsonElement> UniqueProperties(
        JsonElement element,
        string description)
    {
        var properties = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        foreach (var property in element.EnumerateObject())
        {
            if (!properties.TryAdd(property.Name, property.Value))
            {
                throw new InvalidDataException(
                    "The " + description + " contains a duplicate or case-colliding property name.");
            }
        }
        return properties;
    }

    private static JsonElement Require(
        IReadOnlyDictionary<string, JsonElement> properties,
        string name,
        string description)
    {
        if (!properties.TryGetValue(name, out var value))
        {
            throw new InvalidDataException(
                "The " + description + " is missing the required " + name + " property.");
        }
        return value;
    }
}
