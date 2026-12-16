using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CompanyDmz.Guest;

internal sealed record LaunchRequest
{
    public string? Id { get; init; }
    public string? Url { get; init; }
    public string? User { get; init; }
    public string? SessionId { get; init; }
    public string? ExpiresAt { get; init; }
    public string? AppId { get; init; }
    public string? Application { get; init; }
    public string? RequestedAt { get; init; }
}

internal sealed record LaunchAcknowledgement
{
    public string? Id { get; init; }
    public string? Status { get; init; }
    public string? Error { get; init; }
    public string? ClaimedAt { get; init; }
    public string? ClaimToken { get; init; }
}

internal sealed record SessionCancellationResult(
    bool LockAcquired,
    bool MarkerPublished,
    bool RevocationPersisted,
    Exception? LockFailure = null,
    Exception? MarkerFailure = null,
    Exception? RevocationFailure = null);

internal sealed partial class LaunchQueueMonitor
{
    private const int MaxEvidenceBytes = 16 * 1024;
    private const int MaxRequestsPerCycle = 100;
    private const int MaxOrphanEvidencePerCycle = 128;
    private readonly ApplianceOptions _options;
    private readonly AuditLog _audit;
    private readonly SecurityService _security;
    internal static readonly TimeSpan MaxRequestAge = TimeSpan.FromHours(1);
    private readonly TimeSpan _requestLifetime = MaxRequestAge;

    public LaunchQueueMonitor(ApplianceOptions options, AuditLog audit, SecurityService security)
    {
        _options = options;
        _audit = audit;
        _security = security;
    }

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(_options.SpoolDirectory);
        Directory.CreateDirectory(_options.AckDirectory);
        Directory.CreateDirectory(_options.QuarantineDirectory);
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                ProcessQueueOnce();
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
                or JsonException or ArgumentException)
            {
                Console.Error.WriteLine($"Launch queue monitor error: {exception.Message}");
            }
            try
            {
                await Task.Delay(TimeSpan.FromMilliseconds(300), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public SessionCancellationResult CancelSession(
        string sessionId,
        DateTimeOffset expiresAt,
        Action persistRevocation)
    {
        if (!IsValidSessionId(sessionId))
        {
            throw new ArgumentException("The session identifier is invalid.", nameof(sessionId));
        }
        ArgumentNullException.ThrowIfNull(persistRevocation);
        Directory.CreateDirectory(_options.SpoolDirectory);

        FileStream? sessionLock = null;
        Exception? lockFailure = null;
        try
        {
            // The agent holds this lock from its final cancellation check
            // through Process.Start and terminal publication. Serializing the
            // marker and persistent revocation with that lock guarantees that
            // no browser side effect begins after cancellation is published.
            sessionLock = AcquireServiceSessionLock(sessionId);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            lockFailure = exception;
        }

        Exception? markerFailure = null;
        Exception? revocationFailure = null;
        var markerPublished = false;
        var revocationPersisted = false;

        if (sessionLock is null)
        {
            // The lock could not be acquired. Persistent revocation is still
            // attempted as an independent fail-safe, but logout is reported as
            // failed because an in-flight launch could not be serialized.
            try
            {
                persistRevocation();
                revocationPersisted = true;
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                revocationFailure = exception;
            }
            return new SessionCancellationResult(
                LockAcquired: false,
                MarkerPublished: false,
                RevocationPersisted: revocationPersisted,
                LockFailure: lockFailure,
                MarkerFailure: null,
                RevocationFailure: revocationFailure);
        }

        using (sessionLock)
        using (var quotaLock = StorageQuota.AcquireExclusiveLock(
                   _options.AckDirectory,
                   _options.StorageLockFile))
        {
            // Consume a terminal outcome that was published before logout
            // acquired the session lock. This preserves the actual opened or
            // failed result instead of replacing it with a generic cancel.
            foreach (var requestFile in Directory.EnumerateFiles(
                         _options.SpoolDirectory,
                         "*.json",
                         SearchOption.TopDirectoryOnly))
            {
                var request = TryReadLaunchRequest(requestFile, out _);
                if (request is null
                    || !string.Equals(request.SessionId, sessionId, StringComparison.Ordinal))
                {
                    continue;
                }
                var id = Path.GetFileNameWithoutExtension(requestFile);
                ProcessAcknowledgementForRequest(requestFile, id);
                if (File.Exists(requestFile))
                {
                    RecordUncertainLaunchOutcome(requestFile, id);
                }
            }

            try
            {
                PublishSessionMarker(sessionId, expiresAt);
                markerPublished = true;
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or InvalidDataException
                    or InvalidOperationException)
            {
                markerFailure = exception;
            }

            try
            {
                persistRevocation();
                revocationPersisted = true;
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                revocationFailure = exception;
            }

            // A durable marker or persistent revocation is sufficient to block
            // future launches. If neither was installed, retain the request
            // and evidence for a safe retry rather than silently discarding
            // the uncertain outcome.
            if (markerPublished || revocationPersisted)
            {
                var cancelled = 0;
                foreach (var requestFile in Directory.EnumerateFiles(
                             _options.SpoolDirectory,
                             "*.json",
                             SearchOption.TopDirectoryOnly))
                {
                    var request = TryReadLaunchRequest(requestFile, out _);
                    if (request is not null
                        && string.Equals(request.SessionId, sessionId, StringComparison.Ordinal)
                        && File.Exists(requestFile))
                    {
                        DeleteRequestAndEvidence(requestFile);
                        cancelled++;
                    }
                }
                _audit.WriteOnceRequired(
                    "dmz.launch.session_cancelled",
                    "unknown",
                    new { sessionId, cancelled },
                    "launch-cancel:" + sessionId);
            }
        }

        return new SessionCancellationResult(
            LockAcquired: true,
            MarkerPublished: markerPublished,
            RevocationPersisted: revocationPersisted,
            LockFailure: null,
            MarkerFailure: markerFailure,
            RevocationFailure: revocationFailure);
    }

    private void PublishSessionMarker(string sessionId, DateTimeOffset expiresAt)
    {
        var markerPath = SessionMarkerPath(_options.SpoolDirectory, sessionId);
        var temporary = markerPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var stream = new FileStream(
                       temporary,
                       FileMode.CreateNew,
                       FileAccess.Write,
                       FileShare.None,
                       256,
                       FileOptions.WriteThrough))
            using (var writer = new StreamWriter(stream))
            {
                writer.Write(expiresAt.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture));
                writer.Flush();
                stream.Flush(flushToDisk: true);
            }
            var publication = DurableFiles.Replace(temporary, markerPath);
            DurableFiles.EnsureDurable(publication, "session cancellation marker");
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    internal static string SessionMarkerPath(string spoolDirectory, string sessionId) =>
        Path.Combine(spoolDirectory, "revoked-" + sessionId + ".marker");

    internal static string SessionLockPath(string spoolDirectory, string sessionId) =>
        Path.Combine(spoolDirectory, "session-" + sessionId + ".lock");

    internal static bool TryReadSessionLease(FileStream stream, out SessionLockLease lease)
    {
        lease = new SessionLockLease();
        try
        {
            if (stream.Length is < 1 or > 1024)
            {
                return false;
            }
            stream.Position = 0;
            var bytes = new byte[checked((int)stream.Length)];
            stream.ReadExactly(bytes);
            var value = JsonSerializer.Deserialize<SessionLockLease>(bytes, JsonSafety.Options);
            if (value is null
                || !IsValidSessionId(value.SessionId)
                || value.Nonce.Length != 32
                || value.Nonce.Any(character => !char.IsAsciiHexDigitLower(character)))
            {
                return false;
            }
            lease = value;
            return true;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return false;
        }
    }

    internal void EnsureSessionLock(string sessionId)
    {
        if (!IsValidSessionId(sessionId))
        {
            throw new ArgumentException("The session identifier is invalid.", nameof(sessionId));
        }
        Directory.CreateDirectory(_options.SpoolDirectory);
        var path = SessionLockPath(_options.SpoolDirectory, sessionId);
        if (File.Exists(path))
        {
            if (TryReadSessionLease(path, out var existing)
                && string.Equals(existing.SessionId, sessionId, StringComparison.Ordinal)
                && existing.ExpiresAt > DateTimeOffset.UtcNow)
            {
                // Renew an approaching lease while it is not held by the
                // desktop agent. If the agent currently owns the file lock,
                // the queue monitor retries this renewal on its next cycle.
                TryRenewSessionLease(sessionId);
                return;
            }
            if (!TryRemoveStaleSessionLock(sessionId))
            {
                // An active lease prevents replacement. The agent will validate
                // the lease again after opening it and refuse an invalid one.
                return;
            }
        }

        var lease = CreateSessionLease(sessionId);
        var bytes = JsonSerializer.SerializeToUtf8Bytes(lease, JsonSafety.Options);
        try
        {
            using var stream = new FileStream(
                path,
                FileMode.CreateNew,
                FileAccess.ReadWrite,
                FileShare.None,
                1,
                FileOptions.WriteThrough);
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    path,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite |
                    UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
            }
        }
        catch (IOException) when (File.Exists(path))
        {
        }
    }

    private FileStream AcquireServiceSessionLock(string sessionId)
    {
        EnsureSessionLock(sessionId);
        var path = SessionLockPath(_options.SpoolDirectory, sessionId);
        var deadline = DateTimeOffset.UtcNow.AddSeconds(30);
        while (true)
        {
            try
            {
                var stream = new FileStream(
                    path,
                    FileMode.Open,
                    FileAccess.ReadWrite,
                    FileShare.None,
                    1,
                    FileOptions.None);
                try
                {
                    var lease = CreateSessionLease(sessionId);
                    var bytes = JsonSerializer.SerializeToUtf8Bytes(lease, JsonSafety.Options);
                    stream.Position = 0;
                    stream.SetLength(0);
                    stream.Write(bytes);
                    stream.Flush(flushToDisk: true);
                    return stream;
                }
                catch
                {
                    stream.Dispose();
                    throw;
                }
            }
            catch (IOException) when (DateTimeOffset.UtcNow < deadline)
            {
                Thread.Sleep(25);
            }
        }
    }

    private static SessionLockLease CreateSessionLease(string sessionId) => new()
    {
        SessionId = sessionId,
        Nonce = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16))
            .ToLowerInvariant(),
        ExpiresAt = DateTimeOffset.UtcNow.Add(MaxRequestAge),
    };

    private static bool TryReadSessionLease(string path, out SessionLockLease lease)
    {
        lease = new SessionLockLease();
        try
        {
            var bytes = JsonSafety.ReadBoundedFile(path, 1024);
            var value = JsonSerializer.Deserialize<SessionLockLease>(bytes, JsonSafety.Options);
            if (value is null
                || !IsValidSessionId(value.SessionId)
                || value.Nonce.Length != 32
                || value.Nonce.Any(character => !char.IsAsciiHexDigitLower(character)))
            {
                return false;
            }
            lease = value;
            return true;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return false;
        }
    }

    internal bool TryRenewSessionLease(string sessionId)
    {
        if (!IsValidSessionId(sessionId))
        {
            throw new ArgumentException("The session identifier is invalid.", nameof(sessionId));
        }
        var path = SessionLockPath(_options.SpoolDirectory, sessionId);
        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.None,
                1,
                FileOptions.None);
            if (!TryReadSessionLease(stream, out var existing)
                || !string.Equals(existing.SessionId, sessionId, StringComparison.Ordinal)
                || existing.ExpiresAt <= DateTimeOffset.UtcNow
                || existing.ExpiresAt > DateTimeOffset.UtcNow.Add(MaxRequestAge))
            {
                return false;
            }
            if (existing.ExpiresAt > DateTimeOffset.UtcNow.AddMinutes(15))
            {
                return true;
            }
            var renewed = CreateSessionLease(sessionId);
            var bytes = JsonSerializer.SerializeToUtf8Bytes(renewed, JsonSafety.Options);
            stream.Position = 0;
            stream.SetLength(0);
            stream.Write(bytes);
            stream.Flush(flushToDisk: true);
            return true;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or FileNotFoundException)
        {
            return false;
        }
    }

    private bool TryRemoveStaleSessionLock(string sessionId)
    {
        var path = SessionLockPath(_options.SpoolDirectory, sessionId);
        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.ReadWrite,
                FileShare.Delete,
                1,
                FileOptions.None);
            if (TryReadSessionLease(stream, out var lease)
                && lease.ExpiresAt > DateTimeOffset.UtcNow)
            {
                return false;
            }
            File.Delete(path);
            return true;
        }
        catch (FileNotFoundException)
        {
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    internal static bool IsValidLaunchId([NotNullWhen(true)] string? value) =>
        value is not null && LaunchIdRegex().IsMatch(value);

    internal static bool IsValidSessionId([NotNullWhen(true)] string? value) =>
        value is not null && SessionIdRegex().IsMatch(value);

    internal static bool IsValidClaimToken([NotNullWhen(true)] string? value) =>
        value is not null && ClaimTokenRegex().IsMatch(value);

    internal static string ClaimAcknowledgementPath(string acknowledgementDirectory, string id) =>
        Path.Combine(acknowledgementDirectory, id + ".claim.json");

    internal static string TerminalAcknowledgementPath(
        string acknowledgementDirectory,
        string id,
        string status) =>
        Path.Combine(acknowledgementDirectory, id + "." + status + ".json");

    internal static bool HasAcknowledgementEvidence(string acknowledgementDirectory, string id) =>
        File.Exists(ClaimAcknowledgementPath(acknowledgementDirectory, id))
        || File.Exists(TerminalAcknowledgementPath(acknowledgementDirectory, id, "opened"))
        || File.Exists(TerminalAcknowledgementPath(acknowledgementDirectory, id, "failed"));

    internal void ProcessQueueOnce()
    {
        // Serialize evidence consumption and quota pruning with desktop-agent
        // publication so a concurrent writer cannot exceed the storage limits
        // or have an in-flight temporary file removed.
        using var quotaLock = StorageQuota.AcquireExclusiveLock(
            _options.AckDirectory,
            _options.StorageLockFile);
        ProcessAcknowledgements();
        ExpireStaleRequests();
        RemoveInvalidRequests();
        PruneOrphanEvidence();
        PruneAcknowledgementQuota();
        PruneExpiredSessionMarkers();
        PruneStaleSessionLocks();
        PruneTemporaryFiles();
        PruneQuarantine();
    }

    private void ProcessAcknowledgements()
    {
        var requestFiles = Directory
            .EnumerateFiles(_options.SpoolDirectory, "*.json", SearchOption.TopDirectoryOnly)
            .Take(MaxRequestsPerCycle)
            .ToArray();
        foreach (var requestFile in requestFiles)
        {
            var id = Path.GetFileNameWithoutExtension(requestFile);
            if (!IsValidLaunchId(id))
            {
                continue;
            }
            ProcessAcknowledgementForRequest(requestFile, id);
        }
    }

    private void ProcessAcknowledgementForRequest(string requestFile, string id)
    {
        var claimPath = ClaimAcknowledgementPath(_options.AckDirectory, id);
        var claim = TryReadEvidence(claimPath, id, "claimed", out var claimExists, out var claimError);
        if (claimExists && claim is null)
        {
            // Preserve a bounded diagnostic copy, then replace the malformed
            // claim with a small valid barrier. Retaining the exact claim
            // filename is the at-most-once guarantee; replacing its contents
            // prevents an oversized/corrupt record from exhausting storage.
            TryCopyToQuarantine(claimPath, "ack", claimError);
            TryInstallMalformedClaimBarrier(claimPath, id);
            return;
        }

        var openedPath = TerminalAcknowledgementPath(_options.AckDirectory, id, "opened");
        var failedPath = TerminalAcknowledgementPath(_options.AckDirectory, id, "failed");
        var opened = TryReadEvidence(openedPath, id, "opened", out var openedExists, out var openedError);
        var failed = TryReadEvidence(failedPath, id, "failed", out var failedExists, out var failedError);

        if (openedExists && opened is null)
        {
            TryQuarantineFile(openedPath, "ack", openedError);
            if (claim is null)
            {
                TryInstallMalformedClaimBarrier(claimPath, id);
            }
            return;
        }
        if (failedExists && failed is null)
        {
            TryQuarantineFile(failedPath, "ack", failedError);
            if (claim is null)
            {
                TryInstallMalformedClaimBarrier(claimPath, id);
            }
            return;
        }

        if (openedExists && failedExists)
        {
            // Two terminal states for one claim are contradictory. Never let
            // one state win by enumeration order; quarantine both and install
            // a durable barrier so the uncertain side effect is not repeated.
            TryQuarantineFile(openedPath, "ack", "Conflicting terminal launch states were observed.");
            TryQuarantineFile(failedPath, "ack", "Conflicting terminal launch states were observed.");
            if (claim is null)
            {
                TryInstallMalformedClaimBarrier(claimPath, id);
            }
            var conflictRequest = TryReadLaunchRequest(requestFile, out _);
            _audit.Write(
                "dmz.launch.outcome_uncertain",
                conflictRequest?.User ?? "unknown",
                new { id, reason = "Conflicting terminal launch states were observed." });
            return;
        }

        var terminalPath = openedExists ? openedPath : failedExists ? failedPath : string.Empty;
        var terminal = openedExists ? opened : failed;
        if (!openedExists && !failedExists)
        {
            return;
        }
        if (claim is null
            || !string.Equals(terminal?.ClaimToken, claim.ClaimToken, StringComparison.Ordinal))
        {
            // Terminal-only evidence, or evidence that does not match the
            // durable claim, is uncertain. Preserve a bounded diagnostic copy
            // and block relaunch with a fresh claim barrier.
            TryQuarantineFile(
                terminalPath,
                "ack",
                "The terminal acknowledgement does not match a durable launch claim.");
            if (claim is null)
            {
                TryInstallMalformedClaimBarrier(claimPath, id);
            }
            return;
        }

        var request = TryReadLaunchRequest(requestFile, out var requestError);
        if (request is null || !string.Equals(request.Id, id, StringComparison.Ordinal))
        {
            // Leave the evidence in place. The invalid-request pass will
            // quarantine the request and remove its evidence without recording
            // an opened outcome for an unvalidated request.
            return;
        }
        if (!TryValidateRequestForAcknowledgement(request, id, claim, out var validationError))
        {
            _audit.Write(
                "dmz.launch.terminal_rejected",
                request.User ?? "unknown",
                new { id, reason = validationError });
            return;
        }

        var openedOutcome = openedExists;
        try
        {
            _audit.WriteOnceRequired(
                openedOutcome ? "dmz.launch.opened" : "dmz.launch.failed",
                request.User ?? "unknown",
                new
                {
                    Id = id,
                    AppId = request.AppId,
                    Application = request.Application,
                    error = openedOutcome ? string.Empty : terminal?.Error ?? string.Empty,
                },
                "launch-terminal:" + id + ":" + (openedOutcome ? "opened" : "failed"));
        }
        catch (AuditWriteException)
        {
            // Retain all evidence so the event can be retried. The durable
            // claim also prevents the request from being launched again.
            return;
        }

        try
        {
            File.Delete(requestFile);
        }
        catch (IOException)
        {
            return;
        }
        DeleteEvidence(id);
    }

    private bool TryValidateRequestForAcknowledgement(
        LaunchRequest request,
        string id,
        LaunchAcknowledgement claim,
        out string reason)
    {
        reason = string.Empty;
        var now = DateTimeOffset.UtcNow;
        if (!DateTimeOffset.TryParse(
                claim.ClaimedAt,
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal,
                out var claimedAt))
        {
            reason = "The launch claim timestamp is invalid.";
            return false;
        }
        if (!string.Equals(request.Id, id, StringComparison.Ordinal)
            || request.SessionId is null
            || !IsValidSessionId(request.SessionId)
            || !string.Equals(request.User, _options.Username, StringComparison.Ordinal)
            || string.IsNullOrWhiteSpace(request.AppId)
            || string.IsNullOrWhiteSpace(request.Application)
            || !DateTimeOffset.TryParse(
                request.ExpiresAt,
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal,
                out var expiresAt)
            || expiresAt <= claimedAt
            || !DateTimeOffset.TryParse(
                request.RequestedAt,
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal,
                out var requestedAt)
            || requestedAt < now - _requestLifetime
            || requestedAt > now.AddMinutes(5)
            || claimedAt < requestedAt.AddMinutes(-1)
            || claimedAt > now.AddMinutes(5))
        {
            reason = "The request identity, user, expiry, or application fields are invalid.";
            return false;
        }
        try
        {
            UrlPolicy.ValidateAndNormalize(request.Url, _options);
        }
        catch (WorkspaceValidationException)
        {
            reason = "The request URL violates the configured destination policy.";
            return false;
        }
        if (_security.IsSessionRevoked(request.SessionId))
        {
            reason = "The request session was revoked before the terminal outcome was consumed.";
            return false;
        }
        return true;
    }

    private static LaunchRequest? TryReadLaunchRequest(string path, out string reason)
    {
        reason = string.Empty;
        try
        {
            var bytes = JsonSafety.ReadBoundedFile(path, JsonSafety.MaxRequestBytes);
            JsonSafety.ValidateRequestEnvelope(bytes);
            return JsonSerializer.Deserialize<LaunchRequest>(bytes, JsonSafety.Options);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            reason = exception is InvalidDataException
                ? exception.Message
                : "The launch request could not be read safely.";
            return null;
        }
    }

    private LaunchAcknowledgement? TryReadEvidence(
        string path,
        string expectedId,
        string expectedStatus,
        out bool exists,
        out string reason)
    {
        exists = File.Exists(path);
        reason = string.Empty;
        if (!exists)
        {
            return null;
        }
        try
        {
            var bytes = JsonSafety.ReadBoundedFile(path, MaxEvidenceBytes);
            JsonSafety.ValidateAcknowledgementEnvelope(bytes, expectedId, expectedStatus);
            var acknowledgement = JsonSerializer.Deserialize<LaunchAcknowledgement>(
                bytes,
                JsonSafety.Options);
            if (acknowledgement is null
                || !IsValidLaunchId(acknowledgement.Id)
                || !string.Equals(acknowledgement.Id, expectedId, StringComparison.Ordinal)
                || acknowledgement.Status is null
                || !string.Equals(acknowledgement.Status, expectedStatus, StringComparison.OrdinalIgnoreCase))
            {
                reason = "The acknowledgement identity or status is invalid.";
                return null;
            }
            if (expectedStatus == "claimed")
            {
                if (!IsValidClaimToken(acknowledgement.ClaimToken)
                    || !DateTimeOffset.TryParse(
                        acknowledgement.ClaimedAt,
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal,
                        out _))
                {
                    reason = "The launch claim has no valid token or timestamp.";
                    return null;
                }
            }
            else if (!IsValidClaimToken(acknowledgement.ClaimToken))
            {
                reason = "The terminal acknowledgement has no valid claim token.";
                return null;
            }
            return acknowledgement;
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            reason = "The acknowledgement could not be read safely.";
            return null;
        }
    }

    private void ExpireStaleRequests()
    {
        var now = DateTimeOffset.UtcNow;
        var cutoff = now - _requestLifetime;
        foreach (var requestFile in Directory.EnumerateFiles(_options.SpoolDirectory, "*.json", SearchOption.TopDirectoryOnly))
        {
            try
            {
                var shouldDelete = File.GetLastWriteTimeUtc(requestFile) < cutoff.UtcDateTime;
                if (!shouldDelete)
                {
                    var request = TryReadLaunchRequest(requestFile, out _);
                    if (request is not null
                        && (DateTimeOffset.TryParse(
                                request.ExpiresAt,
                                System.Globalization.CultureInfo.InvariantCulture,
                                System.Globalization.DateTimeStyles.AssumeUniversal,
                                out var expiresAt)
                            && expiresAt <= now
                            || DateTimeOffset.TryParse(
                                request.RequestedAt,
                                System.Globalization.CultureInfo.InvariantCulture,
                                System.Globalization.DateTimeStyles.AssumeUniversal,
                                out var requestedAt)
                            && requestedAt < now - _requestLifetime))
                    {
                        shouldDelete = true;
                    }
                }
                if (shouldDelete)
                {
                    var fileId = Path.GetFileNameWithoutExtension(requestFile);
                    File.Delete(requestFile);
                    DeleteEvidence(fileId);
                    _audit.Write("dmz.launch.expired", "unknown", new { file = Path.GetFileName(requestFile) });
                }
            }
            catch (Exception exception) when (exception is IOException or JsonException or ArgumentException)
            {
            }
        }
    }

    private void RemoveInvalidRequests()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var requestFile in Directory.EnumerateFiles(_options.SpoolDirectory, "*.json", SearchOption.TopDirectoryOnly))
        {
            var fileId = Path.GetFileNameWithoutExtension(requestFile);
            if (!IsValidLaunchId(fileId))
            {
                TryQuarantineInvalidRequest(requestFile, fileId, "The request filename is invalid.");
                continue;
            }
            try
            {
                var request = TryReadLaunchRequest(requestFile, out var requestError);
                if (request is null
                    || !string.Equals(request.Id, fileId, StringComparison.Ordinal)
                    || request.SessionId is null
                    || !IsValidSessionId(request.SessionId)
                    || !DateTimeOffset.TryParse(
                        request.ExpiresAt,
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal,
                        out var expiresAt)
                    || expiresAt <= now
                    || !DateTimeOffset.TryParse(
                        request.RequestedAt,
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal,
                        out var requestedAt)
                    || requestedAt > now.AddMinutes(5)
                    || !string.Equals(request.User, _options.Username, StringComparison.Ordinal)
                    || string.IsNullOrWhiteSpace(request.AppId)
                    || string.IsNullOrWhiteSpace(request.Application))
                {
                    TryQuarantineInvalidRequest(
                        requestFile,
                        fileId,
                        string.IsNullOrWhiteSpace(requestError)
                            ? "The request fields are invalid or expired."
                            : requestError);
                    continue;
                }
                UrlPolicy.ValidateAndNormalize(request.Url, _options);
                if (_security.IsSessionRevoked(request.SessionId))
                {
                    File.Delete(requestFile);
                    DeleteEvidence(fileId);
                    _audit.WriteOnceRequired(
                        "dmz.launch.session_cancelled",
                        request.User ?? "unknown",
                        new { request.Id, request.SessionId },
                        "launch-cancel:" + request.SessionId);
                }
            }
            catch (Exception exception) when (exception is IOException or JsonException
                or WorkspaceValidationException or ArgumentException)
            {
                TryQuarantineInvalidRequest(requestFile, fileId, "The request is malformed or violates the URL policy.");
            }
        }
    }

    private void PruneExpiredSessionMarkers()
    {
        var now = DateTimeOffset.UtcNow;
        foreach (var markerFile in Directory.EnumerateFiles(
                     _options.SpoolDirectory,
                     "revoked-*.marker",
                     SearchOption.TopDirectoryOnly))
        {
            try
            {
                var markerBytes = JsonSafety.ReadBoundedFile(markerFile, 256);
                var value = System.Text.Encoding.UTF8.GetString(markerBytes);
                if (!DateTimeOffset.TryParse(
                        value,
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.AssumeUniversal,
                        out var expiresAt))
                {
                    expiresAt = new DateTimeOffset(
                        File.GetLastWriteTimeUtc(markerFile),
                        TimeSpan.Zero) + _requestLifetime;
                }
                if (expiresAt <= now)
                {
                    File.Delete(markerFile);
                    var markerName = Path.GetFileNameWithoutExtension(markerFile);
                    const string prefix = "revoked-";
                    if (markerName.StartsWith(prefix, StringComparison.Ordinal))
                    {
                        var sessionId = markerName[prefix.Length..];
                        if (IsValidSessionId(sessionId))
                        {
                            try
                            {
                                File.Delete(SessionLockPath(_options.SpoolDirectory, sessionId));
                            }
                            catch (IOException)
                            {
                            }
                        }
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
            {
            }
        }
    }

    private void PruneTemporaryFiles()
    {
        var cutoff = DateTimeOffset.UtcNow - _requestLifetime;
        foreach (var directory in new[] { _options.SpoolDirectory, _options.AckDirectory })
        {
            try
            {
                foreach (var temporaryFile in Directory.EnumerateFiles(directory, "*.tmp", SearchOption.TopDirectoryOnly))
                {
                    if (File.GetLastWriteTimeUtc(temporaryFile) < cutoff.UtcDateTime)
                    {
                        File.Delete(temporaryFile);
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private void PruneQuarantine()
    {
        const long maximumBytes = 64 * 1024 * 1024;
        var retention = DateTimeOffset.UtcNow - TimeSpan.FromDays(7);
        try
        {
            var files = Directory
                .EnumerateFiles(_options.QuarantineDirectory, "*", SearchOption.TopDirectoryOnly)
                .Select(path => new FileInfo(path))
                .OrderByDescending(info => info.LastWriteTimeUtc)
                .ToArray();
            long retainedBytes = 0;
            foreach (var file in files)
            {
                if (file.LastWriteTimeUtc < retention.UtcDateTime)
                {
                    file.Delete();
                    continue;
                }
                retainedBytes += file.Length;
                if (retainedBytes > maximumBytes)
                {
                    file.Delete();
                }
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
        }
    }

    private void PruneStaleSessionLocks()
    {
        foreach (var lockFile in Directory.EnumerateFiles(
                     _options.SpoolDirectory,
                     "session-*.lock",
                     SearchOption.TopDirectoryOnly))
        {
            var fileName = Path.GetFileName(lockFile);
            const string prefix = "session-";
            const string suffix = ".lock";
            if (!fileName.StartsWith(prefix, StringComparison.Ordinal)
                || !fileName.EndsWith(suffix, StringComparison.Ordinal))
            {
                continue;
            }
            var sessionId = fileName[prefix.Length..^suffix.Length];
            if (IsValidSessionId(sessionId))
            {
                if (!TryRenewSessionLease(sessionId))
                {
                    TryRemoveStaleSessionLock(sessionId);
                }
            }
        }
    }

    private void PruneOrphanEvidence()
    {
        var processed = 0;
        foreach (var evidenceFile in Directory.EnumerateFiles(_options.AckDirectory, "*.json", SearchOption.TopDirectoryOnly))
        {
            if (processed++ >= MaxOrphanEvidencePerCycle)
            {
                break;
            }
            var match = EvidenceFileRegex().Match(Path.GetFileName(evidenceFile));
            if (!match.Success)
            {
                continue;
            }
            var id = match.Groups["id"].Value;
            var requestPath = Path.Combine(_options.SpoolDirectory, id + ".json");
            if (!File.Exists(requestPath))
            {
                try
                {
                    File.Delete(evidenceFile);
                }
                catch (IOException)
                {
                }
            }
        }
    }

    private void PruneAcknowledgementQuota()
    {
        var requestIds = Directory
            .EnumerateFiles(_options.SpoolDirectory, "*.json", SearchOption.TopDirectoryOnly)
            .Select(path => Path.GetFileNameWithoutExtension(path))
            .Where(IsValidLaunchId)
            .ToHashSet(StringComparer.Ordinal);

        foreach (var entry in Directory.EnumerateFileSystemEntries(
                     _options.AckDirectory,
                     "*",
                     SearchOption.TopDirectoryOnly))
        {
            try
            {
                var attributes = File.GetAttributes(entry);
                if ((attributes & FileAttributes.Directory) != 0)
                {
                    if ((attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        File.Delete(entry);
                    }
                    else
                    {
                        Directory.Delete(entry, recursive: true);
                    }
                    continue;
                }
                var entryName = Path.GetFileName(entry);
                if (string.Equals(entryName, "agent.alive", StringComparison.Ordinal)
                    || string.Equals(entryName, StorageQuota.LockFileName, StringComparison.Ordinal)
                    || entryName.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
                {
                    // Active agent publication files are retained until the
                    // age-based temporary-file pruner removes abandoned ones.
                    continue;
                }
                var match = EvidenceFileRegex().Match(entryName);
                var info = new FileInfo(entry);
                if (match.Success
                    && requestIds.Contains(match.Groups["id"].Value)
                    && (info.Length <= MaxEvidenceBytes
                        || string.Equals(
                            match.Groups["kind"].Value,
                            "claim",
                            StringComparison.Ordinal)))
                {
                    // Evidence tied to a live request is retained until the
                    // service consumes it. The request limit keeps this set
                    // below the overall acknowledgement-storage quota.
                    continue;
                }
                info.Delete();
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }

        StorageQuota.EnsureWithinLimits(
            _options.AckDirectory,
            additionalEntries: 0,
            additionalBytes: 0,
            "acknowledgement-storage pruning");
    }

    private void RecordUncertainLaunchOutcome(string requestFile, string id)
    {
        var claimPath = ClaimAcknowledgementPath(_options.AckDirectory, id);
        var claim = TryReadEvidence(
            claimPath,
            id,
            "claimed",
            out var claimExists,
            out _);
        if (!claimExists || claim is null)
        {
            return;
        }
        var request = TryReadLaunchRequest(requestFile, out _);
        _audit.TryWrite(
            "dmz.launch.outcome_uncertain",
            request?.User ?? "unknown",
            new
            {
                id,
                reason = "The launch was cancelled after a claim but before a durable terminal outcome was observed.",
            });
    }

    private void DeleteRequestAndEvidence(string requestFile)
    {
        var id = Path.GetFileNameWithoutExtension(requestFile);
        File.Delete(requestFile);
        DeleteEvidence(id);
    }

    private void DeleteEvidence(string id)
    {
        if (!IsValidLaunchId(id))
        {
            return;
        }
        foreach (var path in new[]
                 {
                     ClaimAcknowledgementPath(_options.AckDirectory, id),
                     TerminalAcknowledgementPath(_options.AckDirectory, id, "opened"),
                     TerminalAcknowledgementPath(_options.AckDirectory, id, "failed"),
                 })
        {
            try
            {
                File.Delete(path);
            }
            catch (IOException)
            {
            }
        }
    }

    private void TryQuarantineInvalidRequest(string requestFile, string fileId, string reason)
    {
        if (TryQuarantineFile(requestFile, "request", reason))
        {
            DeleteEvidence(fileId);
            _audit.Write(
                "dmz.launch.quarantined",
                "unknown",
                new { file = fileId, reason });
        }
    }

    private bool TryQuarantineFile(string sourcePath, string category, string reason)
    {
        if (!File.Exists(sourcePath))
        {
            return true;
        }
        try
        {
            Directory.CreateDirectory(_options.QuarantineDirectory);
            var originalName = Path.GetFileName(sourcePath);
            var safeName = new string(originalName
                .Take(96)
                .Select(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-'
                    ? character
                    : '_')
                .ToArray());
            var destination = Path.Combine(
                _options.QuarantineDirectory,
                $"{DateTimeOffset.UtcNow:yyyyMMdd'T'HHmmssfffffff'Z'}-{category}-{Guid.NewGuid():N}-{safeName}");
            File.Move(sourcePath, destination);
            _audit.Write(
                "dmz.launch.quarantine",
                "unknown",
                new { category, original = originalName, reason });
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Launch evidence could not be quarantined: {exception.Message}");
            return false;
        }
    }

    private void TryInstallMalformedClaimBarrier(string claimPath, string id)
    {
        var temporary = claimPath + ".barrier." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            var barrier = new LaunchAcknowledgement
            {
                Id = id,
                Status = "claimed",
                ClaimedAt = DateTimeOffset.UtcNow.ToString(
                    "O",
                    System.Globalization.CultureInfo.InvariantCulture),
                ClaimToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant(),
            };
            var bytes = JsonSerializer.SerializeToUtf8Bytes(barrier, JsonSafety.Options);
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
            var publication = DurableFiles.Replace(temporary, claimPath);
            DurableFiles.EnsureDurable(publication, "malformed launch-claim barrier");
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            Console.Error.WriteLine(
                "The malformed launch-claim barrier could not be installed: " + exception.Message);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    private void TryCopyToQuarantine(string sourcePath, string category, string reason)
    {
        if (!File.Exists(sourcePath))
        {
            return;
        }
        try
        {
            Directory.CreateDirectory(_options.QuarantineDirectory);
            var originalName = Path.GetFileName(sourcePath);
            var safeName = new string(originalName
                .Take(96)
                .Select(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-'
                    ? character
                    : '_')
                .ToArray());
            var destination = Path.Combine(
                _options.QuarantineDirectory,
                $"{DateTimeOffset.UtcNow:yyyyMMdd'T'HHmmssfffffff'Z'}-{category}-{Guid.NewGuid():N}-{safeName}");
            const int maximumCopyBytes = 64 * 1024;
            if ((File.GetAttributes(sourcePath) & FileAttributes.ReparsePoint) != 0)
            {
                return;
            }
            var copied = 0;
            long sourceLength;
            using (var source = new FileStream(
                       sourcePath,
                       FileMode.Open,
                       FileAccess.Read,
                       FileShare.ReadWrite | FileShare.Delete,
                       4096,
                       FileOptions.SequentialScan))
            {
                sourceLength = source.Length;
                using (var target = new FileStream(
                           destination,
                           FileMode.CreateNew,
                           FileAccess.Write,
                           FileShare.None,
                           4096,
                           FileOptions.WriteThrough))
                {
                    var buffer = new byte[8192];
                    while (copied < maximumCopyBytes)
                    {
                        var count = source.Read(
                            buffer,
                            0,
                            Math.Min(buffer.Length, maximumCopyBytes - copied));
                        if (count == 0)
                        {
                            break;
                        }
                        target.Write(buffer, 0, count);
                        copied += count;
                    }
                    target.Flush(flushToDisk: true);
                }
            }
            _audit.Write(
                "dmz.launch.quarantine",
                "unknown",
                new
                {
                    category,
                    original = originalName,
                    reason,
                    copiedBytes = copied,
                    truncated = copied < sourceLength,
                });
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine($"Launch evidence could not be copied to quarantine: {exception.Message}");
        }
    }

    internal sealed class SessionLockLease
    {
        public string SessionId { get; init; } = string.Empty;
        public string Nonce { get; init; } = string.Empty;
        public DateTimeOffset ExpiresAt { get; init; }
    }

    [GeneratedRegex("^[0-9a-f]{24}$", RegexOptions.CultureInvariant)]
    private static partial Regex LaunchIdRegex();

    [GeneratedRegex("^[A-Za-z0-9_-]{16,128}$", RegexOptions.CultureInvariant)]
    private static partial Regex SessionIdRegex();

    [GeneratedRegex("^[0-9a-f]{48}$", RegexOptions.CultureInvariant)]
    private static partial Regex ClaimTokenRegex();

    [GeneratedRegex("^(?<id>[0-9a-f]{24})\\.(?<kind>claim|opened|failed)\\.json$", RegexOptions.CultureInvariant)]
    private static partial Regex EvidenceFileRegex();
}
