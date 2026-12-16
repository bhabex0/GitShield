using System.Text.Json;

namespace CompanyDmz.Guest;

internal sealed class RevocationStore
{
    private readonly object _sync = new();
    private readonly string _path;
    private readonly Dictionary<string, DateTimeOffset> _revoked = new(StringComparer.Ordinal);
    private readonly Func<IReadOnlyDictionary<string, DateTimeOffset>, DurableOperationResult>? _saveOverride;

    public RevocationStore(string path)
        : this(path, saveOverride: null)
    {
    }

    internal RevocationStore(
        string path,
        Func<IReadOnlyDictionary<string, DateTimeOffset>, DurableOperationResult>? saveOverride)
    {
        _path = path;
        _saveOverride = saveOverride;
        Load();
    }

    public bool Contains(string sessionId)
    {
        lock (_sync)
        {
            Prune(DateTimeOffset.UtcNow);
            return _revoked.ContainsKey(sessionId);
        }
    }

    public static bool ContainsPersisted(string path, string sessionId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        if (!IsValidSessionId(sessionId))
        {
            throw new ArgumentException("The session identifier is invalid.", nameof(sessionId));
        }
        if (!File.Exists(path))
        {
            return false;
        }
        // The desktop agent has no shared in-memory state with the privileged
        // service. Re-read the atomically replaced document for every launch
        // decision so persistent revocation remains a safe fallback when the
        // cancellation marker cannot be published.
        var store = new RevocationStore(path);
        return store.Contains(sessionId);
    }

    public DurableOperationResult Revoke(string sessionId, DateTimeOffset expiresAt)
    {
        if (!IsValidSessionId(sessionId))
        {
            throw new ArgumentException("The session identifier is invalid.", nameof(sessionId));
        }
        lock (_sync)
        {
            Prune(DateTimeOffset.UtcNow);
            var candidate = new Dictionary<string, DateTimeOffset>(_revoked, StringComparer.Ordinal)
            {
                [sessionId] = expiresAt,
            };
            if (candidate.Count > JsonSafety.MaxRevocationRecords)
            {
                // The in-memory denial is installed before persistence is
                // attempted. A storage failure must never make this session
                // valid again in the running service.
                _revoked[sessionId] = expiresAt;
                throw new InvalidDataException("The persistent session-revocation limit was exceeded.");
            }

            // Fail closed in memory first. If persistence fails, this service
            // still denies the session; only durability of the on-disk copy is
            // reduced, and the caller is required to report that failure.
            _revoked[sessionId] = expiresAt;
            return Save(candidate);
        }
    }

    private void Load()
    {
        if (!File.Exists(_path))
        {
            return;
        }
        try
        {
            var bytes = JsonSafety.ReadBoundedFile(_path, JsonSafety.MaxRevocationBytes);
            JsonSafety.ValidateRevocationEnvelope(bytes, JsonSafety.MaxRevocationRecords);
            var values = JsonSerializer.Deserialize<Dictionary<string, DateTimeOffset>>(
                bytes,
                JsonSafety.Options)
                ?? throw new JsonException("The revocation document is empty.");
            var cutoff = DateTimeOffset.UtcNow;
            foreach (var (sessionId, expiresAt) in values)
            {
                if (!IsValidSessionId(sessionId))
                {
                    throw new JsonException("The revocation document contains an invalid session identifier.");
                }
                if (expiresAt > cutoff)
                {
                    _revoked[sessionId] = expiresAt;
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or JsonException)
        {
            // A damaged revocation file must never make previously revoked
            // sessions valid again. Refuse service startup so an administrator
            // can restore or remove the file explicitly.
            throw new InvalidDataException(
                "The persistent session-revocation file could not be loaded safely.",
                exception);
        }
    }

    private DurableOperationResult Save(IReadOnlyDictionary<string, DateTimeOffset> values)
    {
        if (values.Count > JsonSafety.MaxRevocationRecords)
        {
            throw new InvalidDataException("The persistent session-revocation limit was exceeded.");
        }
        var payload = JsonSerializer.SerializeToUtf8Bytes(values, JsonSafety.Options);
        if (payload.Length > JsonSafety.MaxRevocationBytes)
        {
            throw new InvalidDataException("The persistent session-revocation document exceeds its byte limit.");
        }
        if (_saveOverride is not null)
        {
            return _saveOverride(values);
        }

        var parent = Path.GetDirectoryName(_path);
        if (!string.IsNullOrWhiteSpace(parent))
        {
            Directory.CreateDirectory(parent);
        }
        var temporary = _path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(
                       temporary,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       4096,
                       FileOptions.WriteThrough))
            {
                stream.Write(payload);
                stream.Flush(flushToDisk: true);
            }
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    temporary,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead);
            }
            return DurableFiles.Replace(temporary, _path);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    private void Prune(DateTimeOffset now)
    {
        foreach (var item in _revoked.Where(item => item.Value <= now).ToList())
        {
            _revoked.Remove(item.Key);
        }
    }

    private static bool IsValidSessionId(string sessionId)
    {
        return sessionId.Length is >= 16 and <= 128
            && sessionId.All(character =>
                char.IsAsciiLetterOrDigit(character) || character is '_' or '-');
    }
}
