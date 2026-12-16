using System.Net;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace CompanyDmz.Setup;

internal sealed record DebianRelease(string Version, string IsoName, string IsoUrl, string Sha256);

internal sealed partial class DebianReleaseClient
{
    private const string ReleaseRoot = "https://cdimage.debian.org/cdimage/release/";
    private static readonly IReadOnlyDictionary<string, string> PinnedReleaseHashes =
        new Dictionary<string, string>(StringComparer.Ordinal)
        {
            // The release digest is embedded in the setup binary instead of
            // trusting an unsigned checksum file from the same web origin.
            ["13.7.0"] = "a7ef94ac2fb9a7fec454552abd629b7cc9d5155c886165a45649f5ce6167e355",
        };
    private readonly HttpClient _httpClient;

    public DebianReleaseClient()
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = true,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            UseProxy = false,
        };
        _httpClient = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromMinutes(45),
        };
        _httpClient.DefaultRequestHeaders.UserAgent.ParseAdd("CompanyDmz.Setup/1.0");
    }

    public async Task<DebianRelease> DiscoverLatestAsync(CancellationToken cancellationToken = default)
    {
        Exception? lastError = null;
        foreach (var fallbackVersion in new[] { "13.7.0" })
        {
            try
            {
                var index = await _httpClient.GetStringAsync(ReleaseRoot, cancellationToken).ConfigureAwait(false);
                var versions = ReleaseVersionRegex().Matches(index)
                    .Select(match => match.Groups["version"].Value)
                    .Distinct(StringComparer.Ordinal)
                    .OrderByDescending(Version.Parse)
                    .ToArray();
                var selected = versions.FirstOrDefault(version =>
                                 PinnedReleaseHashes.ContainsKey(version))
                                 ?? fallbackVersion;
                if (!PinnedReleaseHashes.ContainsKey(selected))
                {
                    throw new InvalidDataException(
                        "No pinned trusted digest is available for the selected Debian release.");
                }
                return await LoadReleaseAsync(selected, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is HttpRequestException or TaskCanceledException or InvalidOperationException)
            {
                lastError = exception;
                try
                {
                    return await LoadReleaseAsync(fallbackVersion, cancellationToken).ConfigureAwait(false);
                }
                catch (Exception fallbackException) when (fallbackException is HttpRequestException or TaskCanceledException or InvalidOperationException)
                {
                    lastError = fallbackException;
                }
            }
        }
        throw new InvalidOperationException(
            "The official Debian release directory could not be reached.", lastError);
    }

    public async Task<string> DownloadAsync(
        DebianRelease release,
        string destination,
        CancellationToken cancellationToken = default)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        var partial = destination + ".partial";
        if (File.Exists(partial))
        {
            if (!SecureFiles.DeleteFile(partial))
            {
                throw new IOException("An abandoned Debian download could not be removed safely.");
            }
        }

        Console.WriteLine($"Downloading {release.IsoName} from the official Debian image server...");
        using var response = await _httpClient.GetAsync(
            release.IsoUrl,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var expectedLength = response.Content.Headers.ContentLength;
        const long maximumImageSize = 2L * 1024 * 1024 * 1024;
        if (expectedLength > maximumImageSize)
        {
            throw new InvalidDataException("The Debian image exceeds the permitted download size.");
        }
        try
        {
            await using (var source = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false))
        await using (var target = new FileStream(
            partial,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            1024 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan))
        {
            var buffer = new byte[1024 * 1024];
            long total = 0;
            DateTimeOffset lastReport = DateTimeOffset.MinValue;
            while (true)
            {
                var count = await source.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                if (count == 0)
                {
                    break;
                }
                await target.WriteAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
                total += count;
                if (total > maximumImageSize)
                {
                    throw new InvalidDataException("The Debian image exceeds the permitted download size.");
                }
                if (DateTimeOffset.UtcNow - lastReport > TimeSpan.FromSeconds(5))
                {
                    lastReport = DateTimeOffset.UtcNow;
                    Console.WriteLine(expectedLength.HasValue
                        ? $"  Downloaded {total / 1024d / 1024d:0} / {expectedLength.Value / 1024d / 1024d:0} MiB"
                        : $"  Downloaded {total / 1024d / 1024d:0} MiB");
                }
            }
            await target.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        }
        catch (InvalidDataException)
        {
            File.Delete(partial);
            throw;
        }

        SecureFiles.EnsureRegularFile(partial, "downloaded Debian ISO");
        var actual = await ComputeSha256Async(partial, cancellationToken).ConfigureAwait(false);
        if (!string.Equals(actual, release.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            SecureFiles.DeleteFile(partial);
            throw new InvalidDataException("The downloaded Debian ISO failed its official SHA-256 verification.");
        }
        File.Move(partial, destination, overwrite: false);
        return actual;
    }

    public static async Task<string> ComputeSha256Async(
        string path,
        CancellationToken cancellationToken = default)
    {
        await using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            1024 * 1024,
            FileOptions.Asynchronous | FileOptions.SequentialScan);
        var hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private async Task<DebianRelease> LoadReleaseAsync(
        string version,
        CancellationToken cancellationToken)
    {
        var baseUrl = new Uri(new Uri(ReleaseRoot), version + "/");
        var directoryUrl = new Uri(baseUrl, "amd64/iso-cd/");
        var directory = await _httpClient.GetStringAsync(directoryUrl, cancellationToken).ConfigureAwait(false);
        var isoName = ReleaseIsoRegex().Matches(directory)
            .Select(match => match.Groups["iso"].Value)
            .FirstOrDefault(name => name.Contains(version, StringComparison.Ordinal))
            ?? $"debian-{version}-amd64-netinst.iso";
        if (!PinnedReleaseHashes.TryGetValue(version, out var pinnedHash))
        {
            throw new InvalidDataException(
                $"No pinned trusted SHA-256 is available for Debian {version}.");
        }
        var expectedName = $"debian-{version}-amd64-netinst.iso";
        if (!string.Equals(isoName, expectedName, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"The Debian release directory did not contain the pinned image '{expectedName}'.");
        }
        return new DebianRelease(
            version,
            isoName,
            new Uri(directoryUrl, isoName).ToString(),
            pinnedHash);
    }

    [GeneratedRegex("href=\"(?<version>13\\.\\d+\\.\\d+)/\"", RegexOptions.IgnoreCase)]
    private static partial Regex ReleaseVersionRegex();

    [GeneratedRegex("href=\"(?<iso>debian-13\\.\\d+\\.\\d+-amd64-netinst\\.iso)\"", RegexOptions.IgnoreCase)]
    private static partial Regex ReleaseIsoRegex();

}
