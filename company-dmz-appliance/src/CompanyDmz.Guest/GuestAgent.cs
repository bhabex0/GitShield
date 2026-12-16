using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;

namespace CompanyDmz.Guest;

internal static class GuestAgent
{
    public static async Task RunAsync(ApplianceOptions options, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(options.SpoolDirectory);
        Directory.CreateDirectory(options.AckDirectory);
        Console.WriteLine("Company DMZ desktop agent started.");
        var heartbeatTask = RunHeartbeatLoopAsync(
            options.AckDirectory,
            options.StorageLockFile,
            cancellationToken);
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                try
                {
                    // Scan the whole queue so one malformed request cannot
                    // block every later launch. Malformed evidence is
                    // quarantined by the privileged service.
                    var requestFiles = Directory
                        .EnumerateFiles(options.SpoolDirectory, "*.json", SearchOption.TopDirectoryOnly)
                        .Where(path => !LaunchQueueMonitor.HasAcknowledgementEvidence(
                            options.AckDirectory,
                            Path.GetFileNameWithoutExtension(path)))
                        .OrderBy(path => path, StringComparer.Ordinal)
                        .Take(32)
                        .ToArray();
                    foreach (var requestFile in requestFiles)
                    {
                        await ProcessRequestAsync(requestFile, options, cancellationToken)
                            .ConfigureAwait(false);
                    }
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
                    or JsonException or InvalidDataException or ArgumentException)
                {
                    Console.Error.WriteLine($"Agent spool error: {exception.Message}");
                }
                await Task.Delay(TimeSpan.FromMilliseconds(500), cancellationToken).ConfigureAwait(false);
            }
        }
        finally
        {
            try
            {
                await heartbeatTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
    }

    private static async Task ProcessRequestAsync(
        string requestFile,
        ApplianceOptions options,
        CancellationToken cancellationToken)
    {
        var fileId = Path.GetFileNameWithoutExtension(requestFile);
        if (!LaunchQueueMonitor.IsValidLaunchId(fileId))
        {
            return;
        }
        if (LaunchQueueMonitor.HasAcknowledgementEvidence(options.AckDirectory, fileId))
        {
            // The acknowledgement evidence is durable but the service has not
            // consumed it yet. Do not launch the same request a second time.
            return;
        }

        LaunchRequest? request = null;
        try
        {
            var bytes = await JsonSafety.ReadBoundedFileAsync(
                    requestFile,
                    JsonSafety.MaxRequestBytes,
                    cancellationToken)
                .ConfigureAwait(false);
            JsonSafety.ValidateRequestEnvelope(bytes);
            request = JsonSerializer.Deserialize<LaunchRequest>(bytes, JsonSafety.Options);
            if (request is null
                || !string.Equals(request.Id, fileId, StringComparison.Ordinal)
                || request.SessionId is null
                || !LaunchQueueMonitor.IsValidSessionId(request.SessionId)
                || !string.Equals(request.User, options.Username, StringComparison.Ordinal)
                || string.IsNullOrWhiteSpace(request.AppId)
                || string.IsNullOrWhiteSpace(request.Application))
            {
                // The service owns malformed-request quarantine. The agent must
                // not acknowledge or delete evidence that the kiosk could
                // subsequently hide.
                return;
            }

            var lockPath = LaunchQueueMonitor.SessionLockPath(
                options.SpoolDirectory,
                request.SessionId);
            FileStream sessionLock;
            try
            {
                // The service creates this read-only lock file before queuing
                // the request. FileShare.None serializes the final cancellation
                // check and browser side effect with logout cancellation.
                sessionLock = new FileStream(
                    lockPath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.None,
                    1,
                    FileOptions.None);
            }
            catch (IOException)
            {
                // The service is cancelling this session or another agent
                // owns the request. Retry on the next scan.
                return;
            }

            using (sessionLock)
            {
                var now = DateTimeOffset.UtcNow;
                if (!LaunchQueueMonitor.TryReadSessionLease(sessionLock, out var lease)
                    || !string.Equals(lease.SessionId, request.SessionId, StringComparison.Ordinal)
                    || lease.ExpiresAt <= now)
                {
                    return;
                }
                if (!DateTimeOffset.TryParse(
                        request.ExpiresAt,
                        CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal,
                        out var expiresAt)
                    || expiresAt <= now
                    || !DateTimeOffset.TryParse(
                        request.RequestedAt,
                        CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal,
                        out var requestedAt)
                    || requestedAt < now - LaunchQueueMonitor.MaxRequestAge
                    || requestedAt > now.AddMinutes(5))
                {
                    // The service expires stale requests independently.
                    return;
                }
                if (IsSessionCancelled(options, request.SessionId))
                {
                    return;
                }

                string url;
                try
                {
                    url = UrlPolicy.ValidateAndNormalize(request.Url, options);
                }
                catch (WorkspaceValidationException)
                {
                    // Invalid URLs are malformed requests and are quarantined
                    // by the privileged service rather than acknowledged here.
                    return;
                }

                var claimToken = CreateClaimToken();
                bool claimed;
                try
                {
                    claimed = await TryWriteClaimAcknowledgementAsync(
                        options.AckDirectory,
                        fileId,
                        claimToken,
                        cancellationToken,
                        options.StorageLockFile).ConfigureAwait(false);
                }
                catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
                {
                    Console.Error.WriteLine($"Agent launch claim failed: {exception.Message}");
                    return;
                }
                if (!claimed)
                {
                    // Another agent instance won the atomic create-only claim.
                    return;
                }

                var browserOpened = false;
                try
                {
                    // Recheck cancellation while holding the same lock used by
                    // the service's logout path.
                    if (IsSessionCancelled(options, request.SessionId))
                    {
                        await PublishTerminalAcknowledgementAsync(
                            options.AckDirectory,
                            fileId,
                            "failed",
                            "The launch request was cancelled.",
                            claimToken,
                            options.StorageLockFile).ConfigureAwait(false);
                        return;
                    }

                    await OpenInGuestBrowserAsync(url, options).ConfigureAwait(false);
                    browserOpened = true;
                    await PublishTerminalAcknowledgementAsync(
                        options.AckDirectory,
                        fileId,
                        "opened",
                        string.Empty,
                        claimToken,
                        options.StorageLockFile).ConfigureAwait(false);
                }
                catch (Exception exception)
                {
                    Console.Error.WriteLine($"Guest browser launch failed: {exception.Message}");
                    if (!browserOpened)
                    {
                        await PublishTerminalAcknowledgementAsync(
                            options.AckDirectory,
                            fileId,
                            "failed",
                            exception.Message,
                            claimToken,
                            options.StorageLockFile).ConfigureAwait(false);
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (JsonException)
        {
            // The service quarantines malformed JSON after observing it.
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or InvalidDataException or ArgumentException)
        {
            Console.Error.WriteLine($"Agent spool error: {exception.Message}");
        }
    }

    internal static bool IsSessionCancelled(ApplianceOptions options, string sessionId)
    {
        if (File.Exists(LaunchQueueMonitor.SessionMarkerPath(
                options.SpoolDirectory,
                sessionId)))
        {
            return true;
        }
        return RevocationStore.ContainsPersisted(options.RevocationFile, sessionId);
    }

    private static async Task OpenInGuestBrowserAsync(
        string url,
        ApplianceOptions options)
    {
        if (!Path.IsPathFullyQualified(options.BrowserExecutable)
            || !File.Exists(options.BrowserExecutable))
        {
            throw new FileNotFoundException("The configured guest browser was not found.", options.BrowserExecutable);
        }
        if (options.ProxyUrl.Length == 0)
        {
            throw new InvalidOperationException("The guest filtering proxy is not configured.");
        }

        var startInfo = new ProcessStartInfo
        {
            FileName = options.BrowserExecutable,
            UseShellExecute = false,
            CreateNoWindow = false,
        };
        var browserName = Path.GetFileName(options.BrowserExecutable);
        if (browserName.Contains("firefox", StringComparison.OrdinalIgnoreCase))
        {
            EnsureFirefoxProxyPolicy(options);
            startInfo.ArgumentList.Add("--new-window");
            if (options.BrowserProfileDirectory.Length > 0)
            {
                startInfo.ArgumentList.Add("--profile");
                startInfo.ArgumentList.Add(options.BrowserProfileDirectory);
            }
        }
        else
        {
            startInfo.ArgumentList.Add("--new-window");
            startInfo.ArgumentList.Add("--proxy-server=" + options.ProxyUrl);
            // Disable Chromium's implicit loopback bypass so a destination
            // cannot evade the allowlisting proxy by resolving to localhost.
            startInfo.ArgumentList.Add("--proxy-bypass-list=<-loopback>");
            if (options.BrowserProfileDirectory.Length > 0)
            {
                startInfo.ArgumentList.Add("--user-data-dir=" + options.BrowserProfileDirectory);
            }
            startInfo.ArgumentList.Add("--no-first-run");
            startInfo.ArgumentList.Add("--no-default-browser-check");
            startInfo.ArgumentList.Add("--disable-quic");
        }
        startInfo.ArgumentList.Add(url);

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("The guest browser launcher could not be started.");
        // Once Process.Start succeeds, the browser side effect has occurred.
        // Do not let agent shutdown turn that successful launch into an absent
        // terminal acknowledgement.
        await Task.Delay(TimeSpan.FromMilliseconds(750), CancellationToken.None).ConfigureAwait(false);
        if (process.HasExited && process.ExitCode != 0)
        {
            throw new InvalidOperationException($"The guest browser exited with code {process.ExitCode}.");
        }
    }

    internal static void EnsureFirefoxProxyPolicy(ApplianceOptions options)
    {
        if (!Uri.TryCreate(options.ProxyUrl, UriKind.Absolute, out var proxyUri)
            || !string.Equals(proxyUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            || !IPAddress.TryParse(proxyUri.Host, out var proxyAddress)
            || !IPAddress.IsLoopback(proxyAddress))
        {
            throw new InvalidOperationException("The guest filtering proxy address is invalid.");
        }
        var expectedProxy = proxyUri.Host + ":" + proxyUri.Port.ToString(CultureInfo.InvariantCulture);
        ValidateFirefoxProxyPolicyFiles(
            new[]
            {
                "/etc/firefox-esr/policies/policies.json",
                "/usr/lib/firefox-esr/distribution/policies.json",
                "/etc/firefox/policies/policies.json",
                "/usr/lib/firefox/distribution/policies.json",
            },
            expectedProxy);
    }

    internal static void ValidateFirefoxProxyPolicyFiles(
        IReadOnlyList<string> policyPaths,
        string expectedProxy)
    {
        if (policyPaths.Count == 0 || string.IsNullOrWhiteSpace(expectedProxy))
        {
            throw new InvalidOperationException(
                "The Firefox enterprise proxy policy is missing or invalid.");
        }
        var foundPolicy = false;
        foreach (var policyPath in policyPaths)
        {
            if (!File.Exists(policyPath))
            {
                continue;
            }
            foundPolicy = true;
            var bytes = JsonSafety.ReadBoundedFile(policyPath, JsonSafety.MaxPolicyBytes);
            using var document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("policies", out var policies)
                || policies.ValueKind != JsonValueKind.Object
                || !policies.TryGetProperty("Proxy", out var proxy)
                || proxy.ValueKind != JsonValueKind.Object
                || !proxy.TryGetProperty("Mode", out var mode)
                || mode.ValueKind != JsonValueKind.String
                || !string.Equals(mode.GetString(), "manual", StringComparison.OrdinalIgnoreCase)
                || !proxy.TryGetProperty("Locked", out var locked)
                || locked.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                || !locked.GetBoolean()
                || !proxy.TryGetProperty("Passthrough", out var passthrough)
                || passthrough.ValueKind != JsonValueKind.String
                || passthrough.GetString()?.Length != 0
                || !proxy.TryGetProperty("HTTPProxy", out var httpProxy)
                || httpProxy.ValueKind != JsonValueKind.String
                || !string.Equals(httpProxy.GetString(), expectedProxy, StringComparison.OrdinalIgnoreCase)
                || !proxy.TryGetProperty("SSLProxy", out var sslProxy)
                || sslProxy.ValueKind != JsonValueKind.String
                || !string.Equals(sslProxy.GetString(), expectedProxy, StringComparison.OrdinalIgnoreCase)
                || proxy.TryGetProperty("SOCKSProxy", out var socksProxy)
                || proxy.TryGetProperty("FTPProxy", out var ftpProxy)
                || proxy.TryGetProperty("AutoConfigURL", out var autoConfig)
                || !policies.TryGetProperty("Preferences", out var preferences)
                || preferences.ValueKind != JsonValueKind.Object
                || !preferences.TryGetProperty("network.trr.mode", out var trrMode)
                || trrMode.ValueKind != JsonValueKind.Number
                || !trrMode.TryGetInt32(out var trrModeValue)
                || trrModeValue != 5
                || !preferences.TryGetProperty("network.proxy.allow_hijacking_localhost", out var hijacking)
                || hijacking.ValueKind is not (JsonValueKind.True or JsonValueKind.False)
                || !hijacking.GetBoolean())
            {
                throw new InvalidOperationException(
                    "A Firefox enterprise policy candidate is malformed, unlocked, conflicting, "
                    + "or does not enforce the filtering proxy.");
            }
        }
        if (!foundPolicy)
        {
            throw new InvalidOperationException(
                "The Firefox enterprise proxy policy is missing; refusing to launch Firefox without proxy enforcement.");
        }
    }

    private static async Task RunHeartbeatLoopAsync(
        string ackDirectory,
        string storageLockFile,
        CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                await WriteHeartbeatAsync(
                    ackDirectory,
                    storageLockFile,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
                Console.Error.WriteLine($"Agent heartbeat failed: {exception.Message}");
            }
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(5), cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private static async Task WriteHeartbeatAsync(
        string ackDirectory,
        string storageLockFile,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(ackDirectory);
        using var quotaLock = StorageQuota.AcquireExclusiveLock(
            ackDirectory,
            storageLockFile);
        var destination = Path.Combine(ackDirectory, "agent.alive");
        var temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await File.WriteAllTextAsync(
                temporary,
                DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                cancellationToken).ConfigureAwait(false);
            DurableFiles.Replace(temporary, destination);
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    private static async Task PublishTerminalAcknowledgementAsync(
        string ackDirectory,
        string id,
        string status,
        string error,
        string claimToken,
        string storageLockFile)
    {
        for (var attempt = 0; attempt < 3; attempt++)
        {
            try
            {
                await TryWriteTerminalAcknowledgementAsync(
                        ackDirectory,
                        id,
                        status,
                        error,
                        claimToken,
                        CancellationToken.None,
                        storageLockFile)
                    .ConfigureAwait(false);
                return;
            }
            catch (DurableCommitException exception)
            {
                // The terminal record was committed even though its crash
                // durability could not be confirmed. The service can still
                // consume and validate the committed record.
                Console.Error.WriteLine(exception.Message);
                return;
            }
            catch (Exception exception) when (
                exception is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                if (attempt == 2)
                {
                    Console.Error.WriteLine(
                        $"Agent terminal acknowledgement failed: {exception.Message}");
                    return;
                }
                await Task.Delay(TimeSpan.FromMilliseconds(100), CancellationToken.None)
                    .ConfigureAwait(false);
            }
        }
    }

    internal static string CreateClaimToken() =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();

    internal static async Task<bool> TryWriteClaimAcknowledgementAsync(
        string ackDirectory,
        string id,
        string claimToken,
        CancellationToken cancellationToken,
        string? storageLockFile = null)
    {
        if (!LaunchQueueMonitor.IsValidLaunchId(id)
            || !LaunchQueueMonitor.IsValidClaimToken(claimToken))
        {
            throw new ArgumentException("The launch claim identity is invalid.");
        }
        Directory.CreateDirectory(ackDirectory);
        using var quotaLock = StorageQuota.AcquireExclusiveLock(
            ackDirectory,
            storageLockFile ?? Path.Combine(ackDirectory, StorageQuota.LockFileName));
        StorageQuota.EnsureWithinLimits(
            ackDirectory,
            additionalEntries: 0,
            additionalBytes: 0,
            "launch claim publication");
        var destination = LaunchQueueMonitor.ClaimAcknowledgementPath(ackDirectory, id);
        var temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await using (var stream = new FileStream(
                             temporary,
                             FileMode.CreateNew,
                             FileAccess.Write,
                             FileShare.None,
                             4096,
                             FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(
                        stream,
                        new LaunchAcknowledgement
                        {
                            Id = id,
                            Status = "claimed",
                            ClaimedAt = DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture),
                            ClaimToken = claimToken,
                        },
                        options: null,
                        cancellationToken)
                    .ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }
            // The temporary file is already included in Measure(root). A
            // successful publication renames that same file, so the final
            // entry count and byte count do not increase.
            StorageQuota.EnsureWithinLimits(
                ackDirectory,
                additionalEntries: 0,
                additionalBytes: 0,
                "acknowledgement publication");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    temporary,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite |
                    UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
            }
            var publication = DurableFiles.PublishNew(temporary, destination);
            switch (publication.Status)
            {
                case DurablePublicationStatus.Published:
                    return true;
                case DurablePublicationStatus.CommittedWithWarning:
                    // The claim exists, but without confirmed crash durability it
                    // cannot safely serve as an at-most-once barrier.
                    throw new DurableCommitException(
                        "launch claim publication",
                        publication.Warning ?? "The publication durability was not confirmed.");
                case DurablePublicationStatus.AlreadyPublished:
                    // Another agent instance won the atomic create-only claim.
                    return false;
                default:
                    throw new InvalidOperationException("The launch claim publication status is invalid.");
            }
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    internal static async Task<bool> TryWriteTerminalAcknowledgementAsync(
        string ackDirectory,
        string id,
        string status,
        string error,
        string claimToken,
        CancellationToken cancellationToken,
        string? storageLockFile = null)
    {
        if (status is not ("opened" or "failed"))
        {
            throw new ArgumentOutOfRangeException(nameof(status));
        }
        if (!LaunchQueueMonitor.IsValidLaunchId(id)
            || !LaunchQueueMonitor.IsValidClaimToken(claimToken))
        {
            throw new ArgumentException("The terminal launch acknowledgement identity is invalid.");
        }
        Directory.CreateDirectory(ackDirectory);
        using var quotaLock = StorageQuota.AcquireExclusiveLock(
            ackDirectory,
            storageLockFile ?? Path.Combine(ackDirectory, StorageQuota.LockFileName));
        StorageQuota.EnsureWithinLimits(
            ackDirectory,
            additionalEntries: 0,
            additionalBytes: 0,
            "terminal launch acknowledgement publication");
        var destination = LaunchQueueMonitor.TerminalAcknowledgementPath(ackDirectory, id, status);
        var temporary = destination + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await using (var stream = new FileStream(
                             temporary,
                             FileMode.CreateNew,
                             FileAccess.Write,
                             FileShare.None,
                             4096,
                             FileOptions.Asynchronous | FileOptions.WriteThrough))
            {
                await JsonSerializer.SerializeAsync(
                        stream,
                        new LaunchAcknowledgement
                        {
                            Id = id,
                            Status = status,
                            Error = error.Length <= 240 ? error : error[..240],
                            ClaimToken = claimToken,
                        },
                        options: null,
                        cancellationToken)
                    .ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }
            // The temporary file is already included in Measure(root). A
            // successful publication renames that same file, so the final
            // entry count and byte count do not increase.
            StorageQuota.EnsureWithinLimits(
                ackDirectory,
                additionalEntries: 0,
                additionalBytes: 0,
                "acknowledgement publication");
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    temporary,
                    UnixFileMode.UserRead | UnixFileMode.UserWrite |
                    UnixFileMode.GroupRead | UnixFileMode.GroupWrite);
            }
            var publication = DurableFiles.PublishNew(temporary, destination);
            switch (publication.Status)
            {
                case DurablePublicationStatus.Published:
                    return true;
                case DurablePublicationStatus.CommittedWithWarning:
                    throw new DurableCommitException(
                        "terminal launch acknowledgement publication",
                        publication.Warning ?? "The publication durability was not confirmed.");
                case DurablePublicationStatus.AlreadyPublished:
                    // Idempotent retry is accepted only when the existing
                    // terminal record is byte-for-byte equivalent in identity,
                    // status, and claim token.
                    return TerminalAcknowledgementMatches(destination, id, status, claimToken);
                default:
                    throw new InvalidOperationException(
                        "The terminal launch acknowledgement publication status is invalid.");
            }
        }
        finally
        {
            if (File.Exists(temporary))
            {
                File.Delete(temporary);
            }
        }
    }

    private static bool TerminalAcknowledgementMatches(
        string path,
        string id,
        string status,
        string claimToken)
    {
        try
        {
            var bytes = JsonSafety.ReadBoundedFile(path, JsonSafety.MaxAcknowledgementBytes);
            JsonSafety.ValidateAcknowledgementEnvelope(bytes);
            var acknowledgement = JsonSerializer.Deserialize<LaunchAcknowledgement>(
                bytes,
                JsonSafety.Options);
            return acknowledgement is not null
                && string.Equals(acknowledgement.Id, id, StringComparison.Ordinal)
                && string.Equals(acknowledgement.Status, status, StringComparison.Ordinal)
                && string.Equals(acknowledgement.ClaimToken, claimToken, StringComparison.Ordinal);
        }
        catch (Exception exception) when (
            exception is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return false;
        }
    }
}
