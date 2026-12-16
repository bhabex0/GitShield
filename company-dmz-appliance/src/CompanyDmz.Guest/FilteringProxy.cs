using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace CompanyDmz.Guest;

internal sealed class FilteringProxy : IAsyncDisposable
{
    private readonly ApplianceOptions _options;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cancellation = new();
    private readonly SemaphoreSlim _connectionLimit = new(32);
    private readonly ConcurrentDictionary<Task, byte> _handlers = new();
    private Task? _acceptTask;

    public FilteringProxy(ApplianceOptions options)
    {
        _options = options;
        var proxyUri = new Uri(options.ProxyUrl);
        if (!string.Equals(proxyUri.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            || !IPAddress.TryParse(proxyUri.Host, out var address)
            || !IPAddress.IsLoopback(address))
        {
            throw new InvalidOperationException("The guest filtering proxy must listen on a loopback HTTP address.");
        }
        _listener = new TcpListener(address, proxyUri.Port);
    }

    public void Start()
    {
        _listener.Start(64);
        _acceptTask = AcceptLoopAsync(_cancellation.Token);
    }

    public async Task StopAsync()
    {
        if (!_cancellation.IsCancellationRequested)
        {
            _cancellation.Cancel();
        }
        _listener.Stop();
        if (_acceptTask is not null)
        {
            try
            {
                await _acceptTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
        }
        var handlers = _handlers.Keys.ToArray();
        if (handlers.Length > 0)
        {
            try
            {
                await Task.WhenAll(handlers).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is IOException or SocketException or InvalidOperationException
                or WorkspaceValidationException or OperationCanceledException)
            {
            }
        }
        _cancellation.Dispose();
        _connectionLimit.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }
            var handler = HandleClientSafelyAsync(client, cancellationToken);
            _handlers.TryAdd(handler, 0);
            _ = handler.ContinueWith(
                completed => _handlers.TryRemove(completed, out _),
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }

    private async Task HandleClientSafelyAsync(TcpClient client, CancellationToken cancellationToken)
    {
        try
        {
            if (!await _connectionLimit.WaitAsync(0, cancellationToken).ConfigureAwait(false))
            {
                client.Dispose();
                return;
            }
        }
        catch
        {
            client.Dispose();
            throw;
        }
        try
        {
            await HandleClientAsync(client, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or SocketException or InvalidOperationException
            or WorkspaceValidationException or OperationCanceledException)
        {
        }
        finally
        {
            client.Dispose();
            _connectionLimit.Release();
        }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken cancellationToken)
    {
        client.NoDelay = true;
        var stream = client.GetStream();
        using var headerCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        headerCancellation.CancelAfter(TimeSpan.FromSeconds(10));
        var headerResult = await ReadHeadersAsync(stream, headerCancellation.Token).ConfigureAwait(false);
        if (headerResult is null)
        {
            return;
        }
        var firstLine = headerResult.Header.Split("\r\n", 2)[0];
        var parts = firstLine.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 3 || !parts[0].Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
        {
            await WriteResponseAsync(stream, 403, "Forbidden", cancellationToken).ConfigureAwait(false);
            return;
        }

        var target = parts[1];
        var separator = target.LastIndexOf(':');
        if (separator <= 0 || !int.TryParse(target[(separator + 1)..], out var port) || port != 443)
        {
            await WriteResponseAsync(stream, 403, "Forbidden", cancellationToken).ConfigureAwait(false);
            return;
        }
        var host = target[..separator].Trim('[', ']');
        IReadOnlyList<IPAddress> addresses;
        using var upstreamCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        upstreamCancellation.CancelAfter(TimeSpan.FromSeconds(20));
        try
        {
            addresses = await UrlPolicy.ResolvePublicAddressesAsync(host, _options, upstreamCancellation.Token)
                .ConfigureAwait(false);
        }
        catch (WorkspaceValidationException)
        {
            await WriteResponseAsync(stream, 403, "Forbidden", cancellationToken).ConfigureAwait(false);
            return;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            await WriteResponseAsync(stream, 502, "Bad Gateway", cancellationToken).ConfigureAwait(false);
            return;
        }
        catch (SocketException)
        {
            await WriteResponseAsync(stream, 502, "Bad Gateway", cancellationToken).ConfigureAwait(false);
            return;
        }

        TcpClient? connected = null;
        try
        {
            foreach (var address in addresses.Take(8))
            {
                connected = await TryConnectAsync(address, port, upstreamCancellation.Token).ConfigureAwait(false);
                if (connected is not null)
                {
                    break;
                }
            }
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            await WriteResponseAsync(stream, 502, "Bad Gateway", cancellationToken).ConfigureAwait(false);
            return;
        }
        if (connected is null)
        {
            await WriteResponseAsync(stream, 502, "Bad Gateway", cancellationToken).ConfigureAwait(false);
            return;
        }

        using (connected)
        {
            var response = Encoding.ASCII.GetBytes(
                "HTTP/1.1 200 Connection Established\r\n" +
                "Proxy-Agent: CompanyDmzFilteringProxy/1.0\r\n\r\n");
            await stream.WriteAsync(response, cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            if (headerResult.RemainingBytes.Length > 0)
            {
                await connected.GetStream().WriteAsync(
                    headerResult.RemainingBytes,
                    cancellationToken).ConfigureAwait(false);
                await connected.GetStream().FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            using var tunnelCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            tunnelCancellation.CancelAfter(TimeSpan.FromMinutes(30));
            var upstream = connected.GetStream();
            var toUpstream = CopyWithIdleTimeoutAsync(
                stream,
                upstream,
                TimeSpan.FromMinutes(5),
                tunnelCancellation.Token);
            var toClient = CopyWithIdleTimeoutAsync(
                upstream,
                stream,
                TimeSpan.FromMinutes(5),
                tunnelCancellation.Token);
            await Task.WhenAny(toUpstream, toClient).ConfigureAwait(false);
            tunnelCancellation.Cancel();
            try
            {
                await Task.WhenAll(toUpstream, toClient).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
            }
            catch (IOException)
            {
            }
            catch (SocketException)
            {
            }
        }
    }

    private static async Task<TcpClient?> TryConnectAsync(
        IPAddress address,
        int port,
        CancellationToken overallCancellationToken)
    {
        var attempt = new TcpClient { NoDelay = true };
        using var attemptCancellation = CancellationTokenSource.CreateLinkedTokenSource(overallCancellationToken);
        attemptCancellation.CancelAfter(TimeSpan.FromSeconds(5));
        try
        {
            await attempt.ConnectAsync(address, port, attemptCancellation.Token).ConfigureAwait(false);
            return attempt;
        }
        catch (SocketException)
        {
            attempt.Dispose();
            return null;
        }
        catch (OperationCanceledException) when (!overallCancellationToken.IsCancellationRequested)
        {
            attempt.Dispose();
            return null;
        }
        catch
        {
            attempt.Dispose();
            throw;
        }
    }

    private static async Task CopyWithIdleTimeoutAsync(
        Stream source,
        Stream destination,
        TimeSpan idleTimeout,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[32 * 1024];
        while (true)
        {
            using var idleCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            idleCancellation.CancelAfter(idleTimeout);
            int count;
            try
            {
                count = await source.ReadAsync(buffer.AsMemory(), idleCancellation.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                return;
            }
            if (count == 0)
            {
                return;
            }
            await destination.WriteAsync(buffer.AsMemory(0, count), cancellationToken).ConfigureAwait(false);
            await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task<HeaderReadResult?> ReadHeadersAsync(
        NetworkStream stream,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[8192];
        var length = 0;
        while (length < buffer.Length)
        {
            var count = await stream.ReadAsync(buffer.AsMemory(length), cancellationToken).ConfigureAwait(false);
            if (count == 0)
            {
                return null;
            }
            length += count;
            var text = Encoding.ASCII.GetString(buffer, 0, length);
            var end = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            if (end >= 0)
            {
                var remainingLength = length - (end + 4);
                var remaining = remainingLength > 0
                    ? buffer.AsSpan(end + 4, remainingLength).ToArray()
                    : [];
                return new HeaderReadResult(text[..end], remaining);
            }
        }
        return null;
    }

    private sealed record HeaderReadResult(string Header, byte[] RemainingBytes);

    private static async Task WriteResponseAsync(
        NetworkStream stream,
        int statusCode,
        string reason,
        CancellationToken cancellationToken)
    {
        var response = Encoding.ASCII.GetBytes(
            $"HTTP/1.1 {statusCode} {reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
        await stream.WriteAsync(response, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }
}
