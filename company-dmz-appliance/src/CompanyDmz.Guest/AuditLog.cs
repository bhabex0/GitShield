using System.Text;
using System.Text.Json;

namespace CompanyDmz.Guest;

internal sealed record AuditWriteResult(bool Committed, string? Warning = null)
{
    public bool IsDurable => Committed && Warning is null;
}

internal sealed class AuditWriteException : IOException
{
    public AuditWriteException(string action, bool committed, string message, Exception? innerException = null)
        : base(message, innerException)
    {
        Action = action;
        Committed = committed;
    }

    public string Action { get; }
    public bool Committed { get; }
}

internal sealed class AuditLog
{
    private const long RotationThresholdBytes = 10 * 1024 * 1024;
    private const int MaximumRotations = 5;
    private const int MaximumEntryBytes = 256 * 1024;
    private const long MaximumAuditFileBytes = 16L * 1024 * 1024;
    private const int MaximumAuditRecords = 20_000;
    private readonly object _sync = new();
    private readonly string _path;
    private readonly HashSet<string> _eventIds = new(StringComparer.Ordinal);

    public AuditLog(string path)
    {
        _path = path;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        lock (_sync)
        {
            foreach (var item in ReadAllEventsLocked())
            {
                if (item.EventId.Length > 0)
                {
                    _eventIds.Add(item.EventId);
                }
            }
        }
    }

    public AuditWriteResult Write(string action, string actor, object detail)
    {
        return Write(action, actor, detail, eventId: null);
    }

    public AuditWriteResult WriteRequired(string action, string actor, object detail)
    {
        var result = Write(action, actor, detail);
        if (result.Warning is not null)
        {
            throw new AuditWriteException(
                action,
                committed: true,
                $"The audit event was committed, but its durability could not be confirmed: {result.Warning}");
        }
        return result;
    }

    public AuditWriteResult WriteOnceRequired(
        string action,
        string actor,
        object detail,
        string eventId)
    {
        if (string.IsNullOrWhiteSpace(eventId) || eventId.Length > 200)
        {
            throw new ArgumentException("The audit event identifier is invalid.", nameof(eventId));
        }
        AuditWriteResult result;
        lock (_sync)
        {
            if (!EventExistsLocked(eventId))
            {
                result = WriteLocked(action, actor, detail, eventId);
            }
            else
            {
                result = new AuditWriteResult(Committed: true);
            }
        }
        if (result.Warning is not null)
        {
            throw new AuditWriteException(
                action,
                committed: true,
                $"The audit event was committed, but its durability could not be confirmed: {result.Warning}");
        }
        return result;
    }

    public bool TryWrite(string action, string actor, object detail)
    {
        try
        {
            var result = Write(action, actor, detail);
            if (result.Warning is not null)
            {
                Console.Error.WriteLine(
                    $"Audit event {action} was committed with a durability warning: {result.Warning}");
            }
            return true;
        }
        catch (AuditWriteException exception)
        {
            Console.Error.WriteLine($"Audit event could not be written: {exception.Message}");
            return false;
        }
    }

    public IReadOnlyList<AuditEvent> Recent(int limit)
    {
        var safeLimit = Math.Clamp(limit, 1, 200);
        List<AuditEvent> events;
        lock (_sync)
        {
            events = ReadAllEventsLocked().ToList();
        }
        events.Reverse();
        return events.Take(safeLimit).ToList();
    }

    private AuditWriteResult Write(
        string action,
        string actor,
        object detail,
        string? eventId)
    {
        lock (_sync)
        {
            return WriteLocked(action, actor, detail, eventId);
        }
    }

    private AuditWriteResult WriteLocked(
        string action,
        string actor,
        object detail,
        string? eventId)
    {
        if (string.IsNullOrWhiteSpace(action) || action.Length > 128 || !action.StartsWith("dmz.", StringComparison.Ordinal))
        {
            throw new ArgumentException("The audit action is invalid.", nameof(action));
        }
        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 256)
        {
            throw new ArgumentException("The audit actor is invalid.", nameof(actor));
        }
        if (eventId is not null && (eventId.Length == 0 || eventId.Length > 200))
        {
            throw new ArgumentException("The audit event identifier is invalid.", nameof(eventId));
        }

        JsonElement detailElement;
        try
        {
            detailElement = JsonSerializer.SerializeToElement(detail, JsonSafety.Options);
        }
        catch (Exception exception) when (exception is JsonException or NotSupportedException)
        {
            throw new AuditWriteException(action, committed: false, "The audit detail could not be serialized.", exception);
        }
        if (detailElement.ValueKind != JsonValueKind.Object)
        {
            throw new AuditWriteException(action, committed: false, "The audit detail must be a JSON object.");
        }

        var entry = new AuditEvent
        {
            EventId = eventId ?? string.Empty,
            Timestamp = DateTimeOffset.UtcNow.ToString("O"),
            Actor = actor,
            Action = action,
            Detail = detailElement,
        };
        var line = JsonSerializer.Serialize(entry, JsonSafety.Options) + Environment.NewLine;
        var bytes = Encoding.UTF8.GetBytes(line);
        if (bytes.Length > MaximumEntryBytes)
        {
            throw new AuditWriteException(action, committed: false, "The audit event exceeds the permitted entry size.");
        }

        try
        {
            var rotationWarning = RotateIfNeededLocked();
            using (var stream = new FileStream(
                       _path,
                       FileMode.Append,
                       FileAccess.Write,
                       FileShare.Read,
                       4096,
                       FileOptions.WriteThrough))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            if (eventId is not null)
            {
                _eventIds.Add(eventId);
            }
            return new AuditWriteResult(Committed: true, rotationWarning);
        }
        catch (AuditWriteException)
        {
            throw;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw new AuditWriteException(action, committed: false, "The audit event could not be written.", exception);
        }
    }

    private string? RotateIfNeededLocked()
    {
        if (!File.Exists(_path) || new FileInfo(_path).Length < RotationThresholdBytes)
        {
            return null;
        }

        string? warning = null;
        for (var index = MaximumRotations - 1; index >= 1; index--)
        {
            var source = _path + "." + index.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (!File.Exists(source))
            {
                continue;
            }
            var destination = _path + "." + (index + 1).ToString(System.Globalization.CultureInfo.InvariantCulture);
            var result = DurableFiles.Replace(source, destination);
            warning = CombineWarnings(warning, result.Warning);
        }

        var currentResult = DurableFiles.Replace(_path, _path + ".1");
        return CombineWarnings(warning, currentResult.Warning);
    }

    private bool EventExistsLocked(string eventId)
    {
        if (_eventIds.Contains(eventId))
        {
            return true;
        }
        foreach (var item in ReadAllEventsLocked())
        {
            if (string.Equals(item.EventId, eventId, StringComparison.Ordinal))
            {
                _eventIds.Add(eventId);
                return true;
            }
        }
        return false;
    }

    private IEnumerable<AuditEvent> ReadAllEventsLocked()
    {
        var events = new List<AuditEvent>();
        for (var index = MaximumRotations; index >= 1; index--)
        {
            ReadEvents(_path + "." + index.ToString(System.Globalization.CultureInfo.InvariantCulture), events);
        }
        ReadEvents(_path, events);
        if (events.Count > MaximumAuditRecords)
        {
            events.RemoveRange(0, events.Count - MaximumAuditRecords);
        }
        return events;
    }

    private static void ReadEvents(string path, List<AuditEvent> events)
    {
        if (!File.Exists(path))
        {
            return;
        }
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            4096,
            FileOptions.SequentialScan);
        if (stream.Length > MaximumAuditFileBytes)
        {
            // Preserve the newest bounded window. The malformed or oversized
            // prefix is left untouched on disk for administrator inspection.
            stream.Seek(-MaximumAuditFileBytes, SeekOrigin.End);
            var boundaryByte = stream.ReadByte();
            while (boundaryByte >= 0 && boundaryByte != '\n')
            {
                boundaryByte = stream.ReadByte();
            }
        }
        var reader = new BoundedLineReader(stream, MaximumEntryBytes, MaximumAuditFileBytes);
        while (true)
        {
            var line = reader.ReadLine();
            if (line is null)
            {
                break;
            }
            if (line.TooLong || line.Bytes is null)
            {
                // An overlong line is skipped without preventing later valid
                // records in the same file from being recovered.
                continue;
            }
            try
            {
                var item = JsonSerializer.Deserialize<AuditEvent>(line.Bytes, JsonSafety.Options);
                if (item is not null && IsValid(item))
                {
                    events.Add(item);
                    if (events.Count > MaximumAuditRecords * 2)
                    {
                        events.RemoveRange(0, events.Count - MaximumAuditRecords);
                    }
                }
            }
            catch (JsonException)
            {
                // A partial or malformed audit line is skipped. Valid records
                // before and after it remain usable.
            }
        }
    }

    private static bool IsValid(AuditEvent item)
    {
        if (string.IsNullOrWhiteSpace(item.Actor)
            || string.IsNullOrWhiteSpace(item.Action)
            || !item.Action.StartsWith("dmz.", StringComparison.Ordinal)
            || item.Detail.ValueKind != JsonValueKind.Object
            || item.EventId.Length > 200)
        {
            return false;
        }
        return DateTimeOffset.TryParse(
            item.Timestamp,
            System.Globalization.CultureInfo.InvariantCulture,
            System.Globalization.DateTimeStyles.AssumeUniversal
                | System.Globalization.DateTimeStyles.AdjustToUniversal,
            out _);
    }

    private sealed class BoundedLineReader
    {
        private readonly Stream _stream;
        private readonly int _maximumLineBytes;
        private long _remainingBytes;

        public BoundedLineReader(Stream stream, int maximumLineBytes, long maximumBytes)
        {
            _stream = stream;
            _maximumLineBytes = maximumLineBytes;
            _remainingBytes = Math.Min(maximumBytes, Math.Max(0, stream.Length - stream.Position));
        }

        public BoundedLine? ReadLine()
        {
            List<byte>? bytes = null;
            var tooLong = false;
            while (_remainingBytes > 0)
            {
                var value = _stream.ReadByte();
                if (value < 0)
                {
                    _remainingBytes = 0;
                    break;
                }
                _remainingBytes--;
                if (value == '\n')
                {
                    return new BoundedLine(bytes?.ToArray(), tooLong);
                }
                if (tooLong)
                {
                    continue;
                }
                bytes ??= new List<byte>(_maximumLineBytes);
                if (bytes.Count >= _maximumLineBytes)
                {
                    bytes = null;
                    tooLong = true;
                    continue;
                }
                bytes.Add((byte)value);
            }
            if (bytes is null && !tooLong)
            {
                return null;
            }
            return new BoundedLine(bytes?.ToArray(), tooLong);
        }
    }

    private sealed record BoundedLine(byte[]? Bytes, bool TooLong);

    private static string? CombineWarnings(string? first, string? second)
    {
        if (string.IsNullOrWhiteSpace(second))
        {
            return first;
        }
        return string.IsNullOrWhiteSpace(first) ? second : first + " " + second;
    }
}

internal sealed record AuditEvent
{
    public string EventId { get; init; } = string.Empty;
    public string Timestamp { get; init; } = string.Empty;
    public string Actor { get; init; } = string.Empty;
    public string Action { get; init; } = string.Empty;
    public JsonElement Detail { get; init; }
}
