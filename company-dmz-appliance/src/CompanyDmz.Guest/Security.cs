using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http.Extensions;
using Microsoft.AspNetCore.WebUtilities;

namespace CompanyDmz.Guest;

internal sealed record WorkspaceSession(
    string User,
    string SessionId,
    string CsrfToken,
    DateTimeOffset ExpiresAt,
    string Token);

internal sealed class SecurityService
{
    public const string SessionCookieName = "company_dmz_session";
    public const string CsrfHeaderName = "X-Company-DMZ-CSRF";

    private readonly ApplianceOptions _options;
    private readonly byte[] _sessionKey;
    private readonly object _attemptLock = new();
    private readonly Dictionary<string, List<DateTimeOffset>> _failedLogins = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<DateTimeOffset>> _failedLoginsByIp = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _activeAttempts = new(StringComparer.Ordinal);
    private readonly Dictionary<string, int> _activeIpAttempts = new(StringComparer.Ordinal);
    private readonly RevocationStore _revocations;

    public SecurityService(ApplianceOptions options)
        : this(options, saveOverride: null)
    {
    }

    internal SecurityService(
        ApplianceOptions options,
        Func<IReadOnlyDictionary<string, DateTimeOffset>, DurableOperationResult>? saveOverride)
    {
        _options = options;
        _sessionKey = SHA256.HashData(Encoding.UTF8.GetBytes("company-dmz-appliance-session-v1:" + options.SessionSecret));
        _revocations = new RevocationStore(options.RevocationFile, saveOverride);
    }

    public bool VerifyPassword(string password) => PasswordHasher.Verify(password, _options.PasswordHash);

    public bool TryBeginLoginAttempt(HttpContext context, string username)
    {
        var key = AttemptKey(context, username);
        var ip = ClientAddress(context);
        var now = DateTimeOffset.UtcNow;
        lock (_attemptLock)
        {
            PruneAll(now);
            var usernameFailures = PruneAttempts(key, now).Count;
            var ipFailures = PruneIpAttempts(ip, now).Count;
            var usernameActive = _activeAttempts.GetValueOrDefault(key);
            var ipActive = _activeIpAttempts.GetValueOrDefault(ip);
            if (usernameFailures + usernameActive >= _options.LoginMaxAttempts
                || ipFailures + ipActive >= _options.LoginMaxAttempts * 4)
            {
                return false;
            }
            _activeAttempts[key] = usernameActive + 1;
            _activeIpAttempts[ip] = ipActive + 1;
            return true;
        }
    }

    public void CompleteLoginAttempt(HttpContext context, string username, bool succeeded)
    {
        var key = AttemptKey(context, username);
        var ip = ClientAddress(context);
        var now = DateTimeOffset.UtcNow;
        lock (_attemptLock)
        {
            PruneAll(now);
            DecrementActive(_activeAttempts, key);
            DecrementActive(_activeIpAttempts, ip);
            if (succeeded)
            {
                // A valid login clears failures for this username only. Other
                // usernames sharing the address retain their own failure
                // history.
                _failedLogins.Remove(key);
                return;
            }

            var attempts = PruneAttempts(key, now);
            attempts.Add(now);
            _failedLogins[key] = attempts;
            var ipAttempts = PruneIpAttempts(ip, now);
            ipAttempts.Add(now);
            _failedLoginsByIp[ip] = ipAttempts;
        }
    }

    public WorkspaceSession CreateSession(string user)
    {
        var now = DateTimeOffset.UtcNow;
        var session = new WorkspaceSession(
            user,
            WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(18)),
            WebEncoders.Base64UrlEncode(RandomNumberGenerator.GetBytes(32)),
            now.AddMinutes(_options.SessionTtlMinutes),
            string.Empty);
        var payload = JsonSerializer.SerializeToUtf8Bytes(new
        {
            sub = session.User,
            sid = session.SessionId,
            csrf = session.CsrfToken,
            iat = now.ToUnixTimeSeconds(),
            exp = session.ExpiresAt.ToUnixTimeSeconds(),
        });
        var encoded = WebEncoders.Base64UrlEncode(payload);
        var signature = Sign(Encoding.ASCII.GetBytes(encoded));
        return session with { Token = $"{encoded}.{signature}" };
    }

    public WorkspaceSession? VerifySession(string? token)
    {
        if (string.IsNullOrWhiteSpace(token) || token.Length > 2048)
        {
            return null;
        }
        try
        {
            var separator = token.IndexOf('.', StringComparison.Ordinal);
            if (separator <= 0 || separator == token.Length - 1)
            {
                return null;
            }
            var encoded = token[..separator];
            var suppliedSignature = token[(separator + 1)..];
            var expectedSignature = Sign(Encoding.ASCII.GetBytes(encoded));
            if (!CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(suppliedSignature),
                    Encoding.ASCII.GetBytes(expectedSignature)))
            {
                return null;
            }

            using var document = JsonDocument.Parse(WebEncoders.Base64UrlDecode(encoded));
            var root = document.RootElement;
            var user = root.GetProperty("sub").GetString() ?? string.Empty;
            var sessionId = root.GetProperty("sid").GetString() ?? string.Empty;
            var csrf = root.GetProperty("csrf").GetString() ?? string.Empty;
            var issuedAt = DateTimeOffset.FromUnixTimeSeconds(root.GetProperty("iat").GetInt64());
            var expires = DateTimeOffset.FromUnixTimeSeconds(root.GetProperty("exp").GetInt64());
            var now = DateTimeOffset.UtcNow;
            if (user.Length == 0 || sessionId.Length == 0 || csrf.Length == 0)
            {
                return null;
            }
            if (issuedAt > now.AddMinutes(1) || expires <= issuedAt || expires <= now)
            {
                return null;
            }
            if (expires > issuedAt.AddMinutes(_options.SessionTtlMinutes + 1))
            {
                return null;
            }
            if (_revocations.Contains(sessionId)
                || File.Exists(LaunchQueueMonitor.SessionMarkerPath(_options.SpoolDirectory, sessionId)))
            {
                return null;
            }
            return new WorkspaceSession(user, sessionId, csrf, expires, token);
        }
        catch (Exception exception) when (exception is FormatException or JsonException or ArgumentException)
        {
            return null;
        }
    }

    public DurableOperationResult RevokeSession(WorkspaceSession session)
    {
        var result = _revocations.Revoke(session.SessionId, session.ExpiresAt);
        DurableFiles.EnsureDurable(result, "session revocation");
        return result;
    }

    public bool IsSessionRevoked(string sessionId) =>
        _revocations.Contains(sessionId)
        || File.Exists(LaunchQueueMonitor.SessionMarkerPath(_options.SpoolDirectory, sessionId));

    public void RequireSameOrigin(HttpContext context)
    {
        if (!PortalRequestPolicy.IsAllowedHost(
                context.Request.Host,
                _options.PortalPort,
                _options.PublicPortalPort))
        {
            throw new WorkspaceSecurityException(421, "The workspace portal host is not allowed.");
        }
        var fetchSite = context.Request.Headers["Sec-Fetch-Site"].ToString();
        if (string.Equals(fetchSite, "cross-site", StringComparison.OrdinalIgnoreCase))
        {
            throw new WorkspaceSecurityException(403, "Cross-site workspace request rejected.");
        }
        var origin = context.Request.Headers.Origin.ToString().TrimEnd('/');
        if (origin.Length == 0)
        {
            return;
        }
        var expected = PortalRequestPolicy.ExpectedOrigin(context);
        if (!string.Equals(origin, expected, StringComparison.OrdinalIgnoreCase))
        {
            throw new WorkspaceSecurityException(403, "Workspace request origin is not allowed.");
        }
    }

    public void RequireCsrf(HttpContext context, WorkspaceSession session)
    {
        RequireSameOrigin(context);
        var supplied = context.Request.Headers[CsrfHeaderName].ToString();
        if (supplied.Length == 0
            || !CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(supplied),
                Encoding.UTF8.GetBytes(session.CsrfToken)))
        {
            throw new WorkspaceSecurityException(403, "Workspace CSRF token is missing or invalid.");
        }
    }

    private string Sign(byte[] payload)
    {
        using var hmac = new HMACSHA256(_sessionKey);
        return WebEncoders.Base64UrlEncode(hmac.ComputeHash(payload));
    }

    private static string ClientAddress(HttpContext context)
    {
        var address = context.Connection.RemoteIpAddress;
        if (address is null)
        {
            return "unknown";
        }
        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }
        return address.ToString();
    }

    private string AttemptKey(HttpContext context, string username)
    {
        var address = ClientAddress(context);
        return $"{address}|{username.Trim().ToLowerInvariant()}";
    }

    private List<DateTimeOffset> PruneIpAttempts(string address, DateTimeOffset now)
    {
        if (!_failedLoginsByIp.TryGetValue(address, out var attempts))
        {
            return [];
        }
        var cutoff = now.AddSeconds(-_options.LoginWindowSeconds);
        attempts = attempts.Where(stamp => stamp >= cutoff).ToList();
        if (attempts.Count == 0)
        {
            _failedLoginsByIp.Remove(address);
        }
        else
        {
            _failedLoginsByIp[address] = attempts;
        }
        return attempts;
    }

    private void PruneAll(DateTimeOffset now)
    {
        var cutoff = now.AddSeconds(-_options.LoginWindowSeconds);
        foreach (var item in _failedLogins.Where(item => item.Value.All(stamp => stamp < cutoff)).ToList())
        {
            _failedLogins.Remove(item.Key);
        }
        foreach (var item in _failedLoginsByIp.Where(item => item.Value.All(stamp => stamp < cutoff)).ToList())
        {
            _failedLoginsByIp.Remove(item.Key);
        }
        if (_failedLogins.Count > 10_000)
        {
            foreach (var key in _failedLogins.Keys.Take(_failedLogins.Count - 10_000).ToArray())
            {
                _failedLogins.Remove(key);
            }
        }
        if (_failedLoginsByIp.Count > 10_000)
        {
            foreach (var key in _failedLoginsByIp.Keys.Take(_failedLoginsByIp.Count - 10_000).ToArray())
            {
                _failedLoginsByIp.Remove(key);
            }
        }
    }

    private static void DecrementActive(Dictionary<string, int> attempts, string key)
    {
        if (!attempts.TryGetValue(key, out var count))
        {
            return;
        }
        if (count <= 1)
        {
            attempts.Remove(key);
        }
        else
        {
            attempts[key] = count - 1;
        }
    }

    private List<DateTimeOffset> PruneAttempts(string key, DateTimeOffset now)
    {
        if (!_failedLogins.TryGetValue(key, out var attempts))
        {
            return [];
        }
        var cutoff = now.AddSeconds(-_options.LoginWindowSeconds);
        attempts = attempts.Where(stamp => stamp >= cutoff).ToList();
        if (attempts.Count == 0)
        {
            _failedLogins.Remove(key);
        }
        else
        {
            _failedLogins[key] = attempts;
        }
        return attempts;
    }

}

internal sealed class WorkspaceSecurityException(int statusCode, string message) : Exception(message)
{
    public int StatusCode { get; } = statusCode;
}

internal static class PortalRequestPolicy
{
    public static bool IsAllowedHost(HostString host, int servicePort, int publicPortalPort)
    {
        if (!host.HasValue
            || servicePort is < 1 or > 65535
            || publicPortalPort is < 1 or > 65535)
        {
            return false;
        }
        if (host.Port != servicePort && host.Port != publicPortalPort)
        {
            return false;
        }
        var name = host.Host.Trim().TrimEnd('.');
        if (name.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }
        return IPAddress.TryParse(name, out var address) && IPAddress.IsLoopback(address);
    }

    public static string ExpectedOrigin(HttpContext context)
    {
        var host = context.Request.Host.ToUriComponent();
        return $"{context.Request.Scheme}://{host}";
    }
}

internal static class UrlPolicy
{
    public const int MaxUrlLength = 2048;
    private static readonly string[] BlockedSuffixes =
    [
        ".localhost", ".local", ".lan", ".home.arpa", ".internal", ".intranet", ".localdomain",
    ];
    private static readonly HashSet<string> SensitiveQueryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "password", "passwd", "pwd", "secret", "token", "access_token", "id_token",
        "refresh_token", "assertion", "authorization", "api_key", "apikey", "code",
    };

    public static string ValidateAndNormalize(string? rawUrl, ApplianceOptions options)
    {
        var value = (rawUrl ?? string.Empty).Trim();
        if (value.Length == 0)
        {
            throw new WorkspaceValidationException("Application URL is required.");
        }
        if (value.Length > MaxUrlLength)
        {
            throw new WorkspaceValidationException($"Application URL must be {MaxUrlLength} characters or fewer.");
        }
        if (value.Any(character => char.IsControl(character) || char.IsWhiteSpace(character) || character == '\\'))
        {
            throw new WorkspaceValidationException("Application URL contains invalid characters.");
        }
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri)
            || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            throw new WorkspaceValidationException("Only HTTPS application URLs are allowed.");
        }
        if (!string.IsNullOrEmpty(uri.UserInfo))
        {
            throw new WorkspaceValidationException("Application URLs cannot contain embedded credentials.");
        }
        if (!string.IsNullOrEmpty(uri.Query))
        {
            foreach (var parameter in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var encodedName = parameter.Split('=', 2)[0];
                string name;
                try
                {
                    name = Uri.UnescapeDataString(encodedName).ToLowerInvariant();
                }
                catch (UriFormatException)
                {
                    throw new WorkspaceValidationException("Application URL query parameters are invalid.");
                }
                if (SensitiveQueryNames.Contains(name))
                {
                    throw new WorkspaceValidationException("Application URLs cannot contain credential or token parameters.");
                }
            }
        }
        if (uri.IsDefaultPort is false && uri.Port != 443)
        {
            throw new WorkspaceValidationException("Application URLs must use the standard HTTPS port.");
        }

        var host = uri.IdnHost.TrimEnd('.').ToLowerInvariant();
        if (host.Length == 0 || host.Contains('%', StringComparison.Ordinal))
        {
            throw new WorkspaceValidationException("Application URL hostname is invalid.");
        }
        if (IsPrivateHost(host))
        {
            throw new WorkspaceValidationException(
                "Private, loopback, link-local, and local-network hosts are blocked.");
        }
        if (!IsPrivateHost(host))
        {
            if (host.All(character => char.IsAsciiDigit(character) || character == '.')
                || (host.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
                    && host[2..].All(Uri.IsHexDigit)))
            {
                throw new WorkspaceValidationException("Application URL hostname is invalid.");
            }
            if (!host.Contains('.', StringComparison.Ordinal))
            {
                throw new WorkspaceValidationException("Application URL must use a fully qualified public hostname.");
            }
        }
        if (options.AllowedHosts.Count == 0)
        {
            throw new WorkspaceValidationException("No application hostname allowlist is configured.");
        }
        if (!IsAllowedHost(host, options.AllowedHosts))
        {
            throw new WorkspaceValidationException("Application hostname is not in the configured host allowlist.");
        }

        var builder = new UriBuilder(uri)
        {
            Scheme = Uri.UriSchemeHttps,
            Host = host,
            Port = -1,
            Fragment = string.Empty,
        };
        return builder.Uri.AbsoluteUri;
    }

    public static bool IsAllowedHost(string host, IEnumerable<string> allowedHosts)
    {
        var normalizedHost = host.Trim().TrimEnd('.').ToLowerInvariant();
        foreach (var allowed in allowedHosts)
        {
            var clean = allowed.Trim().TrimEnd('.').ToLowerInvariant();
            if (clean.StartsWith("*.", StringComparison.Ordinal))
            {
                var suffix = clean[1..];
                if (normalizedHost == suffix[1..]
                    || normalizedHost.EndsWith(suffix, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            else if (normalizedHost == clean)
            {
                return true;
            }
        }
        return false;
    }

    public static bool IsPrivateHost(string host)
    {
        var clean = host.Trim('[', ']').TrimEnd('.');
        if (clean.Equals("localhost", StringComparison.OrdinalIgnoreCase)
            || BlockedSuffixes.Any(suffix => clean.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }
        if (!IPAddress.TryParse(clean, out var address))
        {
            return false;
        }
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return IsSpecialIpv4(address);
        }

        // Literal IPv6 destinations are intentionally unsupported. The
        // filtering transport is IPv4-only, which also makes operator-specific
        // NAT64 prefixes impossible to use as a private-network bypass.
        return true;
    }

    internal static bool IsSpecialAddress(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return IsSpecialIpv4(address);
        }
        if (address.IsIPv4MappedToIPv6)
        {
            return IsSpecialIpv4(address.MapToIPv4());
        }

        var ipv6 = address.GetAddressBytes();
        if (address.Equals(IPAddress.IPv6Any)
            || IPAddress.IsLoopback(address)
            || address.IsIPv6LinkLocal
            || address.IsIPv6SiteLocal
            || address.IsIPv6Multicast)
        {
            return true;
        }

        // Deprecated IPv4-compatible IPv6 addresses (::/96) can encode an
        // IPv4 destination in the low 32 bits.
        if (ipv6[..12].All(value => value == 0))
        {
            return true;
        }

        // RFC 6052 well-known and RFC 8215 local-use NAT64 prefixes.
        if (ipv6[0] == 0x00 && ipv6[1] == 0x64 && ipv6[2] == 0xFF && ipv6[3] == 0x9B)
        {
            if (ipv6[4] == 0x00 && ipv6[5] == 0x01)
            {
                return true;
            }
            if (ipv6[4..12].All(value => value == 0))
            {
                return true;
            }
        }

        // Discard-only and dummy IPv6 prefixes.
        if (ipv6[0] == 0x01 && ipv6[1] == 0x00)
        {
            if (ipv6[2..8].All(value => value == 0))
            {
                return true;
            }
            if (ipv6[2] == 0x00 && ipv6[3] == 0x00 && ipv6[4] == 0x00
                && ipv6[5] == 0x00 && ipv6[6] == 0x00 && ipv6[7] == 0x01)
            {
                return true;
            }
        }

        // IETF protocol assignments (including Teredo, AMT, AS112 and ORCHID),
        // 6to4, documentation, AS112, SRv6 SIDs, unique-local, link-local and
        // multicast ranges. These are special-purpose even when an IANA entry
        // is marked globally reachable.
        if (ipv6[0] == 0x20 && ipv6[1] == 0x01 && (ipv6[2] & 0xFE) == 0x00)
        {
            return true;
        }
        if (ipv6[0] == 0x20 && ipv6[1] == 0x01 && ipv6[2] == 0x0D && ipv6[3] == 0xB8)
        {
            return true;
        }
        if (ipv6[0] == 0x20 && ipv6[1] == 0x02)
        {
            return true;
        }
        if (ipv6[0] == 0x26 && ipv6[1] == 0x20 && ipv6[2] == 0x00
            && ipv6[3] == 0x4F && ipv6[4] == 0x80 && ipv6[5] == 0x00)
        {
            return true;
        }
        if (ipv6[0] == 0x3F && (ipv6[1] & 0xF0) == 0xF0)
        {
            return true;
        }
        if (ipv6[0] == 0x5F && ipv6[1] == 0x00)
        {
            return true;
        }
        if ((ipv6[0] & 0xFE) == 0xFC)
        {
            return true;
        }
        if (ipv6[0] == 0xFE && (ipv6[1] & 0xC0) == 0x80)
        {
            return true;
        }
        if (ipv6[0] == 0xFE && (ipv6[1] & 0xC0) == 0xC0)
        {
            return true;
        }
        if (ipv6[0] == 0xFF)
        {
            return true;
        }
        return false;
    }

    private static bool IsSpecialIpv4(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return bytes[0] switch
        {
            0 => true,
            10 => true,
            100 when bytes[1] is >= 64 and <= 127 => true,
            127 => true,
            169 when bytes[1] == 254 => true,
            172 when bytes[1] is >= 16 and <= 31 => true,
            192 when bytes[1] == 0 && bytes[2] is 0 or 2 => true,
            192 when bytes[1] == 31 && bytes[2] == 196 => true,
            192 when bytes[1] == 52 && bytes[2] == 193 => true,
            192 when bytes[1] == 88 && bytes[2] == 99 => true,
            192 when bytes[1] == 168 => true,
            192 when bytes[1] == 175 && bytes[2] == 48 => true,
            198 when bytes[1] is 18 or 19 => true,
            198 when bytes[1] == 51 && bytes[2] == 100 => true,
            203 when bytes[1] == 0 && bytes[2] == 113 => true,
            >= 224 => true,
            _ => false,
        };
    }

    public static async Task<IReadOnlyList<IPAddress>> ResolvePublicAddressesAsync(
        string host,
        ApplianceOptions options,
        CancellationToken cancellationToken = default)
    {
        var clean = host.Trim().Trim('[', ']').TrimEnd('.').ToLowerInvariant();
        if (clean.Length == 0 || !IsAllowedHost(clean, options.AllowedHosts))
        {
            throw new WorkspaceValidationException("The destination hostname is not allowed.");
        }
        if (IPAddress.TryParse(clean, out var literal))
        {
            if (IsPrivateHost(clean))
            {
                throw new WorkspaceValidationException("The destination resolves to a private or reserved address.");
            }
            return [literal];
        }

        IPAddress[] addresses;
        try
        {
            addresses = await Dns.GetHostAddressesAsync(clean, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is SocketException or ArgumentException)
        {
            throw new WorkspaceValidationException("The destination hostname could not be resolved.");
        }
        if (addresses.Length == 0 || addresses.Any(IsSpecialAddress))
        {
            throw new WorkspaceValidationException("The destination resolves to a private or reserved address.");
        }

        // Only validated IPv4 addresses are eligible. Public IPv6 answers are
        // ignored, while all special/translated IPv6 answers were rejected
        // above. This prevents standard or operator-specific NAT64 addresses
        // from becoming a path to a private IPv4 destination.
        var ipv4Addresses = addresses
            .Where(address => address.AddressFamily == AddressFamily.InterNetwork)
            .ToArray();
        if (ipv4Addresses.Length == 0)
        {
            throw new WorkspaceValidationException("The destination has no permitted IPv4 address.");
        }
        return ipv4Addresses;
    }
}

internal sealed class WorkspaceValidationException(string message) : Exception(message);
