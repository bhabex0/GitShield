using System.Net;
using System.Text.Json;
using Microsoft.AspNetCore.Http;

namespace CompanyDmz.Guest;

internal static class GuestSelfTest
{
    public static async Task<int> RunAsync()
    {
        var root = Path.Combine(
            Path.GetTempPath(),
            "CompanyDmz.Guest-self-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(root);
            var options = ApplianceOptions.CreateForSelfTest(
                root,
                ["teams.microsoft.com", "*.office.com"]);
            TestAddressPolicy();
            TestUrlPolicy(options);
            TestPortalRouting(options);
            TestAgentPolicyFallback(root);
            TestFirefoxPolicyWrapper(root);
            TestAuditSafety(root);
            TestRevocationDurability(options);
            TestPersistentRevocationFallback(options);
            TestSessionLease(options);
            TestStorageQuota(root);
            await TestStorageQuotaPublicationBoundary(root).ConfigureAwait(false);
            await TestLaunchQueueAsync(options).ConfigureAwait(false);
            await TestTerminalEvidenceBarriersAsync(options).ConfigureAwait(false);
            await TestCancellationProtocolAsync(options).ConfigureAwait(false);
            Console.WriteLine("Guest address policy: OK");
            Console.WriteLine("Guest URL policy: OK");
            Console.WriteLine("Guest portal routing: OK");
            Console.WriteLine("Guest browser policy validation: OK");
            Console.WriteLine("Guest audit and revocation durability: OK");
            Console.WriteLine("Guest launch claim/quarantine protocol: OK");
            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine("Guest self-test failed: " + exception);
            return 1;
        }
        finally
        {
            try
            {
                if (Directory.Exists(root))
                {
                    Directory.Delete(root, recursive: true);
                }
            }
            catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
            {
            }
        }
    }

    private static void TestAddressPolicy()
    {
        var specialIpv4 = new[]
        {
            "0.0.0.0", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
            "172.16.0.1", "192.0.0.1", "192.0.0.8", "192.0.0.9", "192.0.0.10",
            "192.0.0.170", "192.0.2.1", "192.31.196.1",
            "192.52.193.1", "192.88.99.1", "192.168.0.1", "192.175.48.1",
            "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1",
            "239.255.255.250", "240.0.0.1", "255.255.255.255",
        };
        foreach (var value in specialIpv4)
        {
            if (!UrlPolicy.IsPrivateHost(value))
            {
                throw new InvalidDataException("Special IPv4 address was accepted: " + value);
            }
        }

        var publicIpv4 = new[] { "1.1.1.1", "8.8.8.8", "93.184.216.34" };
        foreach (var value in publicIpv4)
        {
            if (UrlPolicy.IsPrivateHost(value))
            {
                throw new InvalidDataException("Public IPv4 address was rejected: " + value);
            }
        }

        var specialIpv6 = new[]
        {
            "::", "::1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "64:ff9b:1::a00:1",
            "100::1", "100:0:0:1::1", "2001::1", "2001:1::1", "2001:1::2",
            "2001:1::3", "2001:2::1", "2001:20::1",
            "2001:db8::1", "2002:0a00:1::1", "2620:4f:8000::1", "3fff::1",
            "5f00::1", "fc00::1", "fe80::1", "ff02::1",
        };
        foreach (var value in specialIpv6)
        {
            if (!IPAddress.TryParse(value, out var address)
                || !UrlPolicy.IsSpecialAddress(address))
            {
                throw new InvalidDataException("Special IPv6 address was accepted: " + value);
            }
        }

        var publicIpv6 = new[] { "2606:4700:4700::1111", "2a00:1450:4001:82f::200e" };
        foreach (var value in publicIpv6)
        {
            if (!IPAddress.TryParse(value, out var address)
                || UrlPolicy.IsSpecialAddress(address))
            {
                throw new InvalidDataException("Public IPv6 address was rejected: " + value);
            }
        }
    }

    private static void TestUrlPolicy(ApplianceOptions options)
    {
        var normalized = UrlPolicy.ValidateAndNormalize(
            "https://teams.microsoft.com/path?x=1",
            options);
        if (!normalized.StartsWith("https://teams.microsoft.com/", StringComparison.Ordinal))
        {
            throw new InvalidDataException("An allowed HTTPS URL was not normalized correctly.");
        }
        foreach (var value in new[]
                 {
                     "https://office.com/",
                     "https://sub.office.com/path",
                 })
        {
            try
            {
                UrlPolicy.ValidateAndNormalize(value, options);
            }
            catch (WorkspaceValidationException)
            {
                throw new InvalidDataException("A wildcard allowlist root route was rejected: " + value);
            }
        }

        foreach (var value in new[]
                 {
                     "http://teams.microsoft.com/",
                     "https://127.0.0.1/",
                     "https://localhost/",
                     "https://10.0.0.1/",
                     "https://example.com/",
                     "https://notoffice.com/",
                 })
        {
            try
            {
                UrlPolicy.ValidateAndNormalize(value, options);
                throw new InvalidDataException("A disallowed URL was accepted: " + value);
            }
            catch (WorkspaceValidationException)
            {
            }
        }
    }

    private static void TestPortalRouting(ApplianceOptions options)
    {
        foreach (var host in new[] { "127.0.0.1:8080", "localhost:8080", "[::1]:8080" })
        {
            if (!PortalRequestPolicy.IsAllowedHost(
                    new HostString(host),
                    options.PortalPort,
                    options.PublicPortalPort))
            {
                throw new InvalidDataException("A valid portal root host was rejected: " + host);
            }
        }
        options.PublicPortalPort = 18080;
        foreach (var host in new[] { "127.0.0.1:18080", "localhost:18080", "[::1]:18080" })
        {
            if (!PortalRequestPolicy.IsAllowedHost(
                    new HostString(host),
                    options.PortalPort,
                    options.PublicPortalPort))
            {
                throw new InvalidDataException("A valid public portal host was rejected: " + host);
            }
        }
        foreach (var host in new[]
                 {
                     "10.0.2.15:8080", "example.com:8080", "127.0.0.1:8081", "127.0.0.1",
                     "127.0.0.1:18081",
                 })
        {
            if (PortalRequestPolicy.IsAllowedHost(
                    new HostString(host),
                    options.PortalPort,
                    options.PublicPortalPort))
            {
                throw new InvalidDataException("An invalid portal root host was accepted: " + host);
            }
        }
        options.PublicPortalPort = 8080;

        var security = new SecurityService(options);
        var context = new DefaultHttpContext();
        context.Request.Scheme = "http";
        context.Request.Host = new HostString("127.0.0.1:8080");
        context.Request.Path = "/";
        context.Request.Headers.Origin = "http://127.0.0.1:8080";
        security.RequireSameOrigin(context);

        context.Request.Headers["Sec-Fetch-Site"] = "cross-site";
        try
        {
            security.RequireSameOrigin(context);
            throw new InvalidDataException("A cross-site portal request was accepted.");
        }
        catch (WorkspaceSecurityException)
        {
        }
    }

    private static void TestAgentPolicyFallback(string root)
    {
        var policyRoot = Path.Combine(root, "agent-policy");
        var requestDirectory = Path.Combine(policyRoot, "requests");
        var acknowledgementDirectory = Path.Combine(policyRoot, "acks");
        Directory.CreateDirectory(requestDirectory);
        Directory.CreateDirectory(acknowledgementDirectory);
        var policyFile = Path.Combine(policyRoot, "policy.json");
        var browserExecutable = OperatingSystem.IsWindows()
            ? @"C:\Program Files\Firefox\firefox.exe"
            : "/usr/bin/firefox-esr";
        File.WriteAllText(
            policyFile,
            "{\"allow_private_hosts\":false,\"allowed_hosts\":[\"teams.microsoft.com\"],"
            + "\"browser_executable\":\"" + browserExecutable.Replace("\\", "\\\\") + "\"}");
        var options = ApplianceOptions.LoadAgent(requestDirectory, acknowledgementDirectory, policyFile);
        if (!string.Equals(options.ProxyUrl, "http://127.0.0.1:8081", StringComparison.Ordinal))
        {
            throw new InvalidDataException("The desktop-agent proxy fallback address is invalid.");
        }

        File.WriteAllText(
            policyFile,
            "{\"allow_private_hosts\":false,\"allowed_hosts\":[\"teams.microsoft.com\"],"
            + "\"proxy_url\":\"http://10.0.2.15:8081\","
            + "\"browser_executable\":\"" + browserExecutable.Replace("\\", "\\\\") + "\"}");
        try
        {
            ApplianceOptions.LoadAgent(requestDirectory, acknowledgementDirectory, policyFile);
            throw new InvalidDataException("A non-loopback desktop-agent proxy was accepted.");
        }
        catch (InvalidOperationException)
        {
        }
    }

    private static void TestFirefoxPolicyWrapper(string root)
    {
        var policyRoot = Path.Combine(root, "firefox-policy");
        Directory.CreateDirectory(policyRoot);
        var validPath = Path.Combine(policyRoot, "valid.json");
        var unwrappedPath = Path.Combine(policyRoot, "unwrapped.json");
        var conflictingPath = Path.Combine(policyRoot, "conflicting.json");
        const string validPolicy = "{\"policies\":{\"Proxy\":{\"Mode\":\"manual\","
            + "\"Locked\":true,\"Passthrough\":\"\",\"HTTPProxy\":\"127.0.0.1:8081\","
            + "\"SSLProxy\":\"127.0.0.1:8081\"},\"Preferences\":{"
            + "\"network.trr.mode\":5,\"network.proxy.allow_hijacking_localhost\":true}}}";
        File.WriteAllText(validPath, validPolicy);
        GuestAgent.ValidateFirefoxProxyPolicyFiles([validPath], "127.0.0.1:8081");

        File.WriteAllText(unwrappedPath, "{\"Proxy\":{\"Mode\":\"manual\"}}");
        try
        {
            GuestAgent.ValidateFirefoxProxyPolicyFiles([unwrappedPath], "127.0.0.1:8081");
            throw new InvalidDataException("A Firefox policy without the top-level policies wrapper was accepted.");
        }
        catch (InvalidOperationException)
        {
        }

        File.WriteAllText(
            conflictingPath,
            validPolicy.Replace("127.0.0.1:8081", "127.0.0.1:8082", StringComparison.Ordinal));
        try
        {
            GuestAgent.ValidateFirefoxProxyPolicyFiles(
                [validPath, conflictingPath],
                "127.0.0.1:8081");
            throw new InvalidDataException("A conflicting Firefox policy candidate was accepted.");
        }
        catch (InvalidOperationException)
        {
        }

        try
        {
            GuestAgent.ValidateFirefoxProxyPolicyFiles(
                [Path.Combine(policyRoot, "missing.json")],
                "127.0.0.1:8081");
            throw new InvalidDataException("A missing Firefox enterprise policy was accepted.");
        }
        catch (InvalidOperationException)
        {
        }
    }

    private static void TestAuditSafety(string root)
    {
        var auditDirectory = Path.Combine(root, "audit-safety");
        Directory.CreateDirectory(auditDirectory);
        var auditPath = Path.Combine(auditDirectory, "audit.jsonl");
        var first = new AuditEvent
        {
            EventId = "audit-first",
            Timestamp = DateTimeOffset.UtcNow.ToString("O"),
            Actor = "self-test",
            Action = "dmz.test.first",
            Detail = JsonSerializer.SerializeToElement(new { value = 1 }, JsonSafety.Options),
        };
        var second = new AuditEvent
        {
            EventId = "audit-second",
            Timestamp = DateTimeOffset.UtcNow.ToString("O"),
            Actor = "self-test",
            Action = "dmz.test.second",
            Detail = JsonSerializer.SerializeToElement(new { value = 2 }, JsonSafety.Options),
        };
        var firstLine = JsonSerializer.Serialize(first, JsonSafety.Options);
        var secondLine = JsonSerializer.Serialize(second, JsonSafety.Options);
        File.WriteAllText(auditPath, firstLine + "\n{ malformed-json\n" + secondLine + "\n");

        var audit = new AuditLog(auditPath);
        var recent = audit.Recent(10);
        if (recent.Count != 2
            || recent.Any(item => item.EventId == string.Empty)
            || !File.ReadAllText(auditPath).Contains("{ malformed-json", StringComparison.Ordinal))
        {
            throw new InvalidDataException("Malformed audit evidence did not preserve the valid surrounding records.");
        }

        var oversized = new string('x', 300 * 1024);
        File.AppendAllText(auditPath, oversized + "\n" + secondLine + "\n");
        recent = audit.Recent(10);
        if (!recent.Any(item => item.EventId == "audit-second"))
        {
            throw new InvalidDataException("A valid audit record after an oversized line was not recovered.");
        }

        audit.WriteOnceRequired(
            "dmz.test.once",
            "self-test",
            new { value = 3 },
            "audit-once-event");
        audit.WriteOnceRequired(
            "dmz.test.once",
            "self-test",
            new { value = 3 },
            "audit-once-event");
        if (audit.Recent(100).Count(item => item.EventId == "audit-once-event") != 1)
        {
            throw new InvalidDataException("The durable audit event was not idempotent.");
        }
    }

    private static void TestRevocationDurability(ApplianceOptions options)
    {
        var security = new SecurityService(
            options,
            _ => new DurableOperationResult(Committed: true, Warning: "simulated durability warning"));
        var session = security.CreateSession(options.Username);
        try
        {
            security.RevokeSession(session);
            throw new InvalidDataException("A revocation durability warning was ignored.");
        }
        catch (DurableCommitException exception)
        {
            if (!exception.Committed)
            {
                throw new InvalidDataException("The simulated revocation warning was not classified as committed.");
            }
        }
        if (security.VerifySession(session.Token) is not null)
        {
            throw new InvalidDataException("A session remained valid after its in-memory revocation.");
        }
    }

    private static void TestPersistentRevocationFallback(ApplianceOptions options)
    {
        var sessionId = "persistent-revocation-1234";
        Directory.CreateDirectory(Path.GetDirectoryName(options.RevocationFile)!);
        var values = new Dictionary<string, DateTimeOffset>(StringComparer.Ordinal)
        {
            [sessionId] = DateTimeOffset.UtcNow.AddMinutes(30),
        };
        File.WriteAllText(
            options.RevocationFile,
            JsonSerializer.Serialize(values, JsonSafety.Options),
            new System.Text.UTF8Encoding(false));
        if (!RevocationStore.ContainsPersisted(options.RevocationFile, sessionId)
            || !GuestAgent.IsSessionCancelled(options, sessionId))
        {
            throw new InvalidDataException(
                "The persistent session-revocation fallback did not block a launch.");
        }

        File.WriteAllText(options.RevocationFile, "{malformed-revocation");
        try
        {
            RevocationStore.ContainsPersisted(options.RevocationFile, sessionId);
            throw new InvalidDataException(
                "A malformed persistent revocation document was accepted by the desktop agent.");
        }
        catch (InvalidDataException exception) when (
            exception.Message.Contains("could not be loaded", StringComparison.OrdinalIgnoreCase))
        {
        }
        finally
        {
            File.Delete(options.RevocationFile);
        }
    }

    private static void TestSessionLease(ApplianceOptions options)
    {
        var audit = new AuditLog(options.AuditFile);
        var security = new SecurityService(options);
        var monitor = new LaunchQueueMonitor(options, audit, security);
        var sessionId = "lease-session-1234";
        monitor.EnsureSessionLock(sessionId);
        var path = LaunchQueueMonitor.SessionLockPath(options.SpoolDirectory, sessionId);
        using (var stream = new FileStream(
                   path,
                   FileMode.Open,
                   FileAccess.ReadWrite,
                   FileShare.None,
                   1,
                   FileOptions.None))
        {
            if (!LaunchQueueMonitor.TryReadSessionLease(stream, out var lease)
                || lease.ExpiresAt <= DateTimeOffset.UtcNow)
            {
                throw new InvalidDataException("A valid session lease was not published.");
            }
            stream.Position = 0;
            stream.SetLength(0);
            var expired = JsonSerializer.SerializeToUtf8Bytes(
                new LaunchQueueMonitor.SessionLockLease
                {
                    SessionId = sessionId,
                    Nonce = new string('a', 32),
                    ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(-1),
                },
                JsonSafety.Options);
            stream.Write(expired);
            stream.Flush(flushToDisk: true);
        }
        monitor.EnsureSessionLock(sessionId);
        using var renewed = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.None,
            1,
            FileOptions.None);
        if (!LaunchQueueMonitor.TryReadSessionLease(renewed, out var renewedLease)
            || renewedLease.ExpiresAt <= DateTimeOffset.UtcNow)
        {
            throw new InvalidDataException("An expired session lease was not replaced.");
        }
        renewed.Dispose();

        using (var nearExpiry = new FileStream(
                   path,
                   FileMode.Open,
                   FileAccess.ReadWrite,
                   FileShare.None,
                   1,
                   FileOptions.None))
        {
            nearExpiry.Position = 0;
            nearExpiry.SetLength(0);
            var nearExpiryBytes = JsonSerializer.SerializeToUtf8Bytes(
                new LaunchQueueMonitor.SessionLockLease
                {
                    SessionId = sessionId,
                    Nonce = new string('b', 32),
                    ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(5),
                },
                JsonSafety.Options);
            nearExpiry.Write(nearExpiryBytes);
            nearExpiry.Flush(flushToDisk: true);
        }
        monitor.EnsureSessionLock(sessionId);
        using var extended = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.None,
            1,
            FileOptions.None);
        if (!LaunchQueueMonitor.TryReadSessionLease(extended, out var extendedLease)
            || extendedLease.ExpiresAt <= DateTimeOffset.UtcNow.AddMinutes(20))
        {
            throw new InvalidDataException("A near-expiry session lease was not renewed.");
        }
    }

    private static void TestStorageQuota(string root)
    {
        var quotaRoot = Path.Combine(root, "quota");
        Directory.CreateDirectory(quotaRoot);
        File.WriteAllText(Path.Combine(quotaRoot, "evidence.json"), "{}");
        var usage = StorageQuota.Measure(quotaRoot);
        if (usage.Entries != 1 || usage.Bytes != 2)
        {
            throw new InvalidDataException("The acknowledgement-storage quota measurement is invalid.");
        }
        try
        {
            StorageQuota.EnsureWithinLimits(
                quotaRoot,
                StorageQuota.MaxAcknowledgementEntries,
                0,
                "self-test");
            throw new InvalidDataException("The acknowledgement-storage entry quota was not enforced.");
        }
        catch (IOException)
        {
        }

        using (var firstLock = StorageQuota.AcquireExclusiveLock(quotaRoot))
        {
            try
            {
                using var conflictingLock = new FileStream(
                    Path.Combine(quotaRoot, StorageQuota.LockFileName),
                    FileMode.Open,
                    FileAccess.ReadWrite,
                    FileShare.None);
                throw new InvalidDataException(
                    "The acknowledgement-storage lock did not exclude a competing writer.");
            }
            catch (IOException)
            {
            }
        }
    }

    private static async Task TestStorageQuotaPublicationBoundary(string root)
    {
        var boundaryRoot = Path.Combine(root, "quota-publication-boundary");
        var options = ApplianceOptions.CreateForSelfTest(
            boundaryRoot,
            ["teams.microsoft.com"]);
        for (var index = 0; index < StorageQuota.MaxAcknowledgementEntries - 1; index++)
        {
            await File.WriteAllBytesAsync(
                Path.Combine(options.AckDirectory, $"filler-{index:D5}.json"),
                []).ConfigureAwait(false);
        }
        var before = StorageQuota.Measure(options.AckDirectory);
        if (before.Entries != StorageQuota.MaxAcknowledgementEntries - 1)
        {
            throw new InvalidDataException("The quota-boundary fixture is invalid.");
        }
        var id = "333333333333333333333333";
        var token = GuestAgent.CreateClaimToken();
        if (!await GuestAgent.TryWriteClaimAcknowledgementAsync(
                options.AckDirectory,
                id,
                token,
                CancellationToken.None,
                options.StorageLockFile).ConfigureAwait(false))
        {
            throw new InvalidDataException(
                "A publication at the exact acknowledgement entry boundary was refused.");
        }
        var after = StorageQuota.Measure(options.AckDirectory);
        var publishedBytes = new FileInfo(
            LaunchQueueMonitor.ClaimAcknowledgementPath(options.AckDirectory, id)).Length;
        if (after.Entries != StorageQuota.MaxAcknowledgementEntries
            || after.Bytes != before.Bytes + publishedBytes)
        {
            throw new InvalidDataException(
                "The acknowledgement publication double-counted its temporary file at the quota boundary.");
        }
    }

    private static async Task TestTerminalEvidenceBarriersAsync(ApplianceOptions options)
    {
        var audit = new AuditLog(options.AuditFile);
        var security = new SecurityService(options);
        var monitor = new LaunchQueueMonitor(options, audit, security);

        async Task PublishRequestAndEvidenceAsync(
            string id,
            string sessionId,
            string user,
            string url,
            DateTimeOffset expiresAt,
            bool publishClaim,
            bool publishOpened,
            bool publishFailed)
        {
            var request = new LaunchRequest
            {
                Id = id,
                Url = url,
                User = user,
                SessionId = sessionId,
                ExpiresAt = expiresAt.ToString("O"),
                AppId = "teams",
                Application = "Microsoft Teams",
                RequestedAt = DateTimeOffset.UtcNow.ToString("O"),
            };
            await File.WriteAllTextAsync(
                Path.Combine(options.SpoolDirectory, id + ".json"),
                JsonSerializer.Serialize(request, JsonSafety.Options)).ConfigureAwait(false);
            var token = GuestAgent.CreateClaimToken();
            if (publishClaim
                && !await GuestAgent.TryWriteClaimAcknowledgementAsync(
                    options.AckDirectory,
                    id,
                    token,
                    CancellationToken.None,
                    options.StorageLockFile).ConfigureAwait(false))
            {
                throw new InvalidDataException("The terminal-evidence test claim was not published.");
            }
            if (publishOpened
                && !await GuestAgent.TryWriteTerminalAcknowledgementAsync(
                    options.AckDirectory,
                    id,
                    "opened",
                    string.Empty,
                    token,
                    CancellationToken.None,
                    options.StorageLockFile).ConfigureAwait(false))
            {
                throw new InvalidDataException("The terminal-evidence test opened record was not published.");
            }
            if (publishFailed
                && !await GuestAgent.TryWriteTerminalAcknowledgementAsync(
                    options.AckDirectory,
                    id,
                    "failed",
                    "simulated failure",
                    token,
                    CancellationToken.None,
                    options.StorageLockFile).ConfigureAwait(false))
            {
                throw new InvalidDataException("The terminal-evidence test failed record was not published.");
            }
        }

        var terminalOnlyId = "555555555555555555555555";
        await PublishRequestAndEvidenceAsync(
            terminalOnlyId,
            "terminal-only-session-1234",
            options.Username,
            "https://teams.microsoft.com/",
            DateTimeOffset.UtcNow.AddMinutes(30),
            publishClaim: false,
            publishOpened: true,
            publishFailed: false).ConfigureAwait(false);
        monitor.ProcessQueueOnce();
        var terminalOnlyRequest = Path.Combine(options.SpoolDirectory, terminalOnlyId + ".json");
        var terminalOnlyClaim = LaunchQueueMonitor.ClaimAcknowledgementPath(
            options.AckDirectory,
            terminalOnlyId);
        var terminalOnlyOpened = LaunchQueueMonitor.TerminalAcknowledgementPath(
            options.AckDirectory,
            terminalOnlyId,
            "opened");
        if (!File.Exists(terminalOnlyRequest)
            || !File.Exists(terminalOnlyClaim)
            || File.Exists(terminalOnlyOpened))
        {
            throw new InvalidDataException(
                "Terminal-only evidence did not install a durable at-most-once barrier.");
        }
        File.Delete(terminalOnlyRequest);
        File.Delete(terminalOnlyClaim);

        var conflictId = "666666666666666666666666";
        await PublishRequestAndEvidenceAsync(
            conflictId,
            "conflicting-session-1234",
            options.Username,
            "https://teams.microsoft.com/",
            DateTimeOffset.UtcNow.AddMinutes(30),
            publishClaim: true,
            publishOpened: true,
            publishFailed: true).ConfigureAwait(false);
        var uncertainBefore = audit.Recent(200).Count(
            item => item.Action == "dmz.launch.outcome_uncertain");
        monitor.ProcessQueueOnce();
        var conflictRequest = Path.Combine(options.SpoolDirectory, conflictId + ".json");
        var conflictClaim = LaunchQueueMonitor.ClaimAcknowledgementPath(
            options.AckDirectory,
            conflictId);
        if (!File.Exists(conflictRequest)
            || !File.Exists(conflictClaim)
            || File.Exists(LaunchQueueMonitor.TerminalAcknowledgementPath(
                options.AckDirectory,
                conflictId,
                "opened"))
            || File.Exists(LaunchQueueMonitor.TerminalAcknowledgementPath(
                options.AckDirectory,
                conflictId,
                "failed"))
            || audit.Recent(200).Count(item => item.Action == "dmz.launch.outcome_uncertain")
                != uncertainBefore + 1)
        {
            throw new InvalidDataException(
                "Conflicting terminal states did not fail closed with an uncertain-outcome audit.");
        }
        File.Delete(conflictRequest);
        File.Delete(conflictClaim);

        var openedBeforeInvalid = audit.Recent(200).Count(item => item.Action == "dmz.launch.opened");
        var invalidScenarios = new[]
        {
            (Id: "777777777777777777777777", User: "intruder", Url: "https://teams.microsoft.com/", Expires: DateTimeOffset.UtcNow.AddMinutes(30), Revoke: false),
            (Id: "888888888888888888888888", User: options.Username, Url: "https://example.com/", Expires: DateTimeOffset.UtcNow.AddMinutes(30), Revoke: false),
            (Id: "999999999999999999999999", User: options.Username, Url: "https://teams.microsoft.com/", Expires: DateTimeOffset.UtcNow.AddMinutes(-1), Revoke: false),
        };
        foreach (var scenario in invalidScenarios)
        {
            await PublishRequestAndEvidenceAsync(
                scenario.Id,
                "invalid-terminal-session-1234",
                scenario.User,
                scenario.Url,
                scenario.Expires,
                publishClaim: true,
                publishOpened: true,
                publishFailed: false).ConfigureAwait(false);
            monitor.ProcessQueueOnce();
            if (File.Exists(Path.Combine(options.SpoolDirectory, scenario.Id + ".json"))
                || File.Exists(LaunchQueueMonitor.ClaimAcknowledgementPath(
                    options.AckDirectory,
                    scenario.Id))
                || File.Exists(LaunchQueueMonitor.TerminalAcknowledgementPath(
                    options.AckDirectory,
                    scenario.Id,
                    "opened")))
            {
                throw new InvalidDataException(
                    "An invalid request with a matching terminal acknowledgement was accepted.");
            }
        }
        var revokedId = "aaaaaaaaaaaaaaaaaaaaaaaa";
        var revokedSession = "revoked-terminal-session-1234";
        var revokedExpiry = DateTimeOffset.UtcNow.AddMinutes(30);
        await PublishRequestAndEvidenceAsync(
            revokedId,
            revokedSession,
            options.Username,
            "https://teams.microsoft.com/",
            revokedExpiry,
            publishClaim: true,
            publishOpened: true,
            publishFailed: false).ConfigureAwait(false);
        security.RevokeSession(new WorkspaceSession(
            options.Username,
            revokedSession,
            "revoked-csrf",
            revokedExpiry,
            string.Empty));
        monitor.ProcessQueueOnce();
        if (File.Exists(Path.Combine(options.SpoolDirectory, revokedId + ".json"))
            || File.Exists(LaunchQueueMonitor.ClaimAcknowledgementPath(
                options.AckDirectory,
                revokedId))
            || File.Exists(LaunchQueueMonitor.TerminalAcknowledgementPath(
                options.AckDirectory,
                revokedId,
                "opened")))
        {
            throw new InvalidDataException(
                "A revoked request with a matching terminal acknowledgement was accepted.");
        }
        if (audit.Recent(200).Count(item => item.Action == "dmz.launch.opened")
            != openedBeforeInvalid)
        {
            throw new InvalidDataException(
                "An invalid, expired, or revoked request produced an opened audit outcome.");
        }
    }

    private static async Task TestCancellationProtocolAsync(ApplianceOptions options)
    {
        var audit = new AuditLog(options.AuditFile);
        var security = new SecurityService(options);
        var monitor = new LaunchQueueMonitor(options, audit, security);

        var terminalSession = "logout-terminal-session-1234";
        var terminalId = "444444444444444444444444";
        var terminalExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30);
        var terminalRequest = new LaunchRequest
        {
            Id = terminalId,
            Url = "https://teams.microsoft.com/",
            User = options.Username,
            SessionId = terminalSession,
            ExpiresAt = terminalExpiresAt.ToString("O"),
            AppId = "teams",
            Application = "Microsoft Teams",
            RequestedAt = DateTimeOffset.UtcNow.ToString("O"),
        };
        var terminalRequestPath = Path.Combine(options.SpoolDirectory, terminalId + ".json");
        await File.WriteAllTextAsync(
            terminalRequestPath,
            JsonSerializer.Serialize(terminalRequest, JsonSafety.Options)).ConfigureAwait(false);
        var terminalToken = GuestAgent.CreateClaimToken();
        if (!await GuestAgent.TryWriteClaimAcknowledgementAsync(
                options.AckDirectory,
                terminalId,
                terminalToken,
                CancellationToken.None,
                options.StorageLockFile).ConfigureAwait(false)
            || !await GuestAgent.TryWriteTerminalAcknowledgementAsync(
                options.AckDirectory,
                terminalId,
                "opened",
                string.Empty,
                terminalToken,
                CancellationToken.None,
                options.StorageLockFile).ConfigureAwait(false))
        {
            throw new InvalidDataException("The logout terminal-outcome fixture was not published.");
        }
        var openedBefore = audit.Recent(200).Count(item => item.Action == "dmz.launch.opened");
        var terminalCancellation = monitor.CancelSession(
            terminalSession,
            terminalExpiresAt,
            () => security.RevokeSession(new WorkspaceSession(
                options.Username,
                terminalSession,
                "logout-csrf",
                terminalExpiresAt,
                string.Empty)));
        if (!terminalCancellation.LockAcquired
            || !terminalCancellation.MarkerPublished
            || !terminalCancellation.RevocationPersisted
            || File.Exists(terminalRequestPath)
            || !File.Exists(LaunchQueueMonitor.SessionMarkerPath(
                options.SpoolDirectory,
                terminalSession))
            || audit.Recent(200).Count(item => item.Action == "dmz.launch.opened")
                != openedBefore + 1)
        {
            throw new InvalidDataException(
                "Logout did not preserve a terminal opened outcome while cancelling the session.");
        }

        var serializedSession = "serialized-cancel-session-1234";
        monitor.EnsureSessionLock(serializedSession);
        var serializedLockPath = LaunchQueueMonitor.SessionLockPath(
            options.SpoolDirectory,
            serializedSession);
        var revocationObserved = 0;
        Task<SessionCancellationResult>? cancellationTask = null;
        using (var sideEffectLock = new FileStream(
                   serializedLockPath,
                   FileMode.Open,
                   FileAccess.ReadWrite,
                   FileShare.None,
                   1,
                   FileOptions.None))
        {
            cancellationTask = Task.Run(() => monitor.CancelSession(
                serializedSession,
                DateTimeOffset.UtcNow.AddMinutes(30),
                () => Interlocked.Exchange(ref revocationObserved, 1)));
            await Task.Delay(250).ConfigureAwait(false);
            if (File.Exists(LaunchQueueMonitor.SessionMarkerPath(
                    options.SpoolDirectory,
                    serializedSession))
                || Volatile.Read(ref revocationObserved) != 0)
            {
                throw new InvalidDataException(
                    "Logout cancellation was published before the browser side-effect lock was released.");
            }
        }
        var serializedResult = await cancellationTask!
            .WaitAsync(TimeSpan.FromSeconds(5))
            .ConfigureAwait(false);
        if (!serializedResult.LockAcquired
            || !serializedResult.MarkerPublished
            || Volatile.Read(ref revocationObserved) != 1
            || !File.Exists(LaunchQueueMonitor.SessionMarkerPath(
                options.SpoolDirectory,
                serializedSession)))
        {
            throw new InvalidDataException(
                "Logout cancellation was not serialized with the browser side-effect lock.");
        }

        var fallbackSession = "marker-failure-session-1234";
        var fallbackMarker = LaunchQueueMonitor.SessionMarkerPath(
            options.SpoolDirectory,
            fallbackSession);
        Directory.CreateDirectory(fallbackMarker);
        var fallbackExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30);
        var fallbackResult = monitor.CancelSession(
            fallbackSession,
            fallbackExpiresAt,
            () => security.RevokeSession(new WorkspaceSession(
                options.Username,
                fallbackSession,
                "fallback-csrf",
                fallbackExpiresAt,
                string.Empty)));
        Directory.Delete(fallbackMarker);
        if (fallbackResult.MarkerPublished
            || !fallbackResult.RevocationPersisted
            || !GuestAgent.IsSessionCancelled(options, fallbackSession))
        {
            throw new InvalidDataException(
                "Persistent session revocation was not a safe fallback when marker publication failed.");
        }
    }

    private static async Task TestLaunchQueueAsync(ApplianceOptions options)
    {
        var audit = new AuditLog(options.AuditFile);
        var security = new SecurityService(options);
        var monitor = new LaunchQueueMonitor(options, audit, security);

        var malformedId = "aaaaaaaaaaaaaaaaaaaaaaaa";
        var malformedPath = Path.Combine(options.SpoolDirectory, malformedId + ".json");
        await File.WriteAllTextAsync(malformedPath, "{not-json").ConfigureAwait(false);
        monitor.ProcessQueueOnce();
        if (File.Exists(malformedPath)
            || Directory.EnumerateFiles(options.QuarantineDirectory).Count() != 1)
        {
            throw new InvalidDataException("Malformed launch evidence was not quarantined.");
        }

        var nullId = "cccccccccccccccccccccccc";
        var nullRequestPath = Path.Combine(options.SpoolDirectory, nullId + ".json");
        await File.WriteAllTextAsync(
            nullRequestPath,
            "{\"Id\":\"" + nullId + "\",\"SessionId\":null}").ConfigureAwait(false);
        monitor.ProcessQueueOnce();
        if (File.Exists(nullRequestPath))
        {
            throw new InvalidDataException("A request with a null session identifier was not quarantined.");
        }

        var barrierId = "111111111111111111111111";
        var barrierRequest = new LaunchRequest
        {
            Id = barrierId,
            Url = "https://teams.microsoft.com/",
            User = options.Username,
            SessionId = "barrier-session-1234",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToString("O"),
            AppId = "teams",
            Application = "Microsoft Teams",
            RequestedAt = DateTimeOffset.UtcNow.ToString("O"),
        };
        var barrierRequestPath = Path.Combine(options.SpoolDirectory, barrierId + ".json");
        await File.WriteAllTextAsync(
            barrierRequestPath,
            JsonSerializer.Serialize(barrierRequest)).ConfigureAwait(false);
        var malformedClaimPath = LaunchQueueMonitor.ClaimAcknowledgementPath(
            options.AckDirectory,
            barrierId);
        await File.WriteAllTextAsync(malformedClaimPath, "{malformed-claim").ConfigureAwait(false);
        monitor.ProcessQueueOnce();
        if (!File.Exists(malformedClaimPath)
            || Directory.EnumerateFiles(options.QuarantineDirectory).Count() < 2)
        {
            throw new InvalidDataException(
                "A malformed launch claim was not replaced by a durable at-most-once barrier.");
        }
        var barrier = JsonSerializer.Deserialize<LaunchAcknowledgement>(
            await File.ReadAllTextAsync(malformedClaimPath).ConfigureAwait(false),
            JsonSafety.Options);
        if (barrier is null
            || barrier.Status != "claimed"
            || !LaunchQueueMonitor.IsValidClaimToken(barrier.ClaimToken))
        {
            throw new InvalidDataException("The malformed launch-claim barrier is invalid.");
        }

        var wrongTerminalPath = LaunchQueueMonitor.TerminalAcknowledgementPath(
            options.AckDirectory,
            barrierId,
            "opened");
        await File.WriteAllTextAsync(
            wrongTerminalPath,
            "{\"Id\":\"" + barrierId + "\",\"Status\":\"opened\",\"ClaimToken\":\""
            + new string('0', 48) + "\"}").ConfigureAwait(false);
        monitor.ProcessQueueOnce();
        if (File.Exists(wrongTerminalPath)
            || !File.Exists(malformedClaimPath)
            || !File.Exists(barrierRequestPath))
        {
            throw new InvalidDataException(
                "A terminal acknowledgement that did not match the durable claim barrier was accepted.");
        }

        var matchingTerminalPath = LaunchQueueMonitor.TerminalAcknowledgementPath(
            options.AckDirectory,
            barrierId,
            "opened");
        await File.WriteAllTextAsync(
            matchingTerminalPath,
            "{\"Id\":\"" + barrierId + "\",\"Status\":\"opened\",\"ClaimToken\":\""
            + barrier.ClaimToken + "\"}").ConfigureAwait(false);
        monitor.ProcessQueueOnce();
        if (File.Exists(barrierRequestPath)
            || File.Exists(malformedClaimPath)
            || File.Exists(matchingTerminalPath))
        {
            foreach (var quarantineFile in Directory.EnumerateFiles(options.QuarantineDirectory))
            {
                Console.Error.WriteLine("QUARANTINE " + Path.GetFileName(quarantineFile) + ": "
                    + await File.ReadAllTextAsync(quarantineFile).ConfigureAwait(false));
            }
            throw new InvalidDataException(
                "The malformed launch-claim barrier could not complete its terminal transition "
                + "(request=" + File.Exists(barrierRequestPath)
                + ", claim=" + File.Exists(malformedClaimPath)
                + ", terminal=" + File.Exists(matchingTerminalPath) + ").");
        }

        var launchId = "bbbbbbbbbbbbbbbbbbbbbbbb";
        var request = new LaunchRequest
        {
            Id = launchId,
            Url = "https://teams.microsoft.com/",
            User = options.Username,
            SessionId = "abcdefghijklmnop",
            ExpiresAt = DateTimeOffset.UtcNow.AddMinutes(30).ToString("O"),
            AppId = "teams",
            Application = "Microsoft Teams",
            RequestedAt = DateTimeOffset.UtcNow.ToString("O"),
        };
        var requestPath = Path.Combine(options.SpoolDirectory, launchId + ".json");
        await File.WriteAllTextAsync(
            requestPath,
            JsonSerializer.Serialize(request)).ConfigureAwait(false);

        var claimToken = GuestAgent.CreateClaimToken();
        var claimResults = await Task.WhenAll(
            GuestAgent.TryWriteClaimAcknowledgementAsync(
                options.AckDirectory,
                launchId,
                claimToken,
                CancellationToken.None),
            GuestAgent.TryWriteClaimAcknowledgementAsync(
                options.AckDirectory,
                launchId,
                claimToken,
                CancellationToken.None)).ConfigureAwait(false);
        if (claimResults.Count(result => result) != 1)
        {
            throw new InvalidDataException("The atomic launch claim did not have exactly one winner.");
        }

        monitor.ProcessQueueOnce();
        var claimPath = LaunchQueueMonitor.ClaimAcknowledgementPath(options.AckDirectory, launchId);
        var openedPath = LaunchQueueMonitor.TerminalAcknowledgementPath(options.AckDirectory, launchId, "opened");
        if (!File.Exists(requestPath) || !File.Exists(claimPath) || File.Exists(openedPath))
        {
            throw new InvalidDataException("The service consumed a non-terminal launch claim.");
        }

        if (!await GuestAgent.TryWriteTerminalAcknowledgementAsync(
                options.AckDirectory,
                launchId,
                "opened",
                string.Empty,
                claimToken,
                CancellationToken.None).ConfigureAwait(false))
        {
            throw new InvalidDataException("The terminal launch acknowledgement could not be published.");
        }
        monitor.ProcessQueueOnce();
        if (File.Exists(requestPath) || File.Exists(claimPath) || File.Exists(openedPath))
        {
            throw new InvalidDataException(
                "The terminal launch acknowledgement was not consumed (request=" + File.Exists(requestPath)
                + ", claim=" + File.Exists(claimPath)
                + ", terminal=" + File.Exists(openedPath) + ").");
        }

        var malformedTerminalId = "dddddddddddddddddddddddd";
        var malformedTerminalPath = LaunchQueueMonitor.TerminalAcknowledgementPath(
            options.AckDirectory,
            malformedTerminalId,
            "opened");
        await File.WriteAllTextAsync(
            malformedTerminalPath,
            "{\"Id\":\"" + malformedTerminalId + "\",\"Status\":null}").ConfigureAwait(false);
        monitor.ProcessQueueOnce();
        if (File.Exists(malformedTerminalPath))
        {
            throw new InvalidDataException("A null acknowledgement status was not quarantined.");
        }

        var oversizedTerminalId = "eeeeeeeeeeeeeeeeeeeeeeee";
        var oversizedTerminalPath = LaunchQueueMonitor.TerminalAcknowledgementPath(
            options.AckDirectory,
            oversizedTerminalId,
            "opened");
        await File.WriteAllTextAsync(
            oversizedTerminalPath,
            new string('x', 20 * 1024)).ConfigureAwait(false);
        monitor.ProcessQueueOnce();
        if (File.Exists(oversizedTerminalPath))
        {
            throw new InvalidDataException("An oversized acknowledgement was not quarantined.");
        }
    }
}
