using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using CompanyDmz.Guest;

if (args.Any(argument => string.Equals(argument, "--self-test", StringComparison.OrdinalIgnoreCase)))
{
    return await GuestSelfTest.RunAsync().ConfigureAwait(false);
}

var agentMode = args.Any(argument => string.Equals(argument, "--agent", StringComparison.OrdinalIgnoreCase));
ApplianceOptions options;
try
{
    if (agentMode)
    {
        options = ApplianceOptions.LoadAgent(
            ReadArgument(args, "--request-dir"),
            ReadArgument(args, "--ack-dir"),
            ReadArgument(args, "--policy-file"));
    }
    else
    {
        options = ApplianceOptions.Load();
    }
}
catch (Exception exception)
{
    Console.Error.WriteLine($"Company DMZ guest configuration error: {exception.Message}");
    return 78;
}

if (agentMode)
{
    using var cancellation = new CancellationTokenSource();
    Console.CancelKeyPress += (_, eventArgs) =>
    {
        eventArgs.Cancel = true;
        cancellation.Cancel();
    };
    try
    {
        await GuestAgent.RunAsync(options, cancellation.Token);
        return 0;
    }
    catch (OperationCanceledException)
    {
        return 0;
    }
}

await using var filteringProxy = new FilteringProxy(options);
filteringProxy.Start();

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});
builder.WebHost.UseUrls(options.Urls);
builder.WebHost.ConfigureKestrel(kestrel =>
{
    kestrel.Limits.MaxRequestBodySize = 16 * 1024;
    kestrel.Limits.MaxRequestHeadersTotalSize = 32 * 1024;
});
builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(console =>
{
    console.SingleLine = true;
    console.TimestampFormat = "yyyy-MM-ddTHH:mm:ssZ ";
});
builder.Logging.SetMinimumLevel(LogLevel.Information);

var app = builder.Build();
var security = new SecurityService(options);
var store = new WorkspaceStore(options);
var audit = new AuditLog(options.AuditFile);
var queueMonitor = new LaunchQueueMonitor(options, audit, security);
using var queueCancellation = new CancellationTokenSource();
var queueTask = queueMonitor.RunAsync(queueCancellation.Token);
app.Lifetime.ApplicationStopping.Register(queueCancellation.Cancel);
_ = queueTask.ContinueWith(
    completed =>
    {
        if (completed.IsFaulted)
        {
            Console.Error.WriteLine(
                "The launch queue monitor stopped unexpectedly: " +
                completed.Exception?.GetBaseException().Message);
            app.Services.GetRequiredService<Microsoft.Extensions.Hosting.IHostApplicationLifetime>()
                .StopApplication();
        }
    },
    CancellationToken.None,
    TaskContinuationOptions.ExecuteSynchronously,
    TaskScheduler.Default);
using var launchQueueSemaphore = new SemaphoreSlim(1, 1);

app.Use(async (context, next) =>
{
    if (!PortalRequestPolicy.IsAllowedHost(
            context.Request.Host,
            options.PortalPort,
            options.PublicPortalPort))
    {
        context.Response.StatusCode = StatusCodes.Status421MisdirectedRequest;
        await Results.Json(
                new { error = "The workspace portal host is not allowed." },
                statusCode: StatusCodes.Status421MisdirectedRequest)
            .ExecuteAsync(context);
        return;
    }
    context.Response.Headers["X-Content-Type-Options"] = "nosniff";
    context.Response.Headers["X-Frame-Options"] = "DENY";
    context.Response.Headers["Referrer-Policy"] = "no-referrer";
    context.Response.Headers["Permissions-Policy"] =
        "camera=(), microphone=(), geolocation=(), payment=(), usb=(), browsing-topics=()";
    context.Response.Headers["Cross-Origin-Opener-Policy"] = "same-origin";
    context.Response.Headers["Cross-Origin-Resource-Policy"] = "same-origin";
    context.Response.Headers["Content-Security-Policy"] =
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
        "connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
    if (context.Request.Path.StartsWithSegments("/api"))
    {
        context.Response.Headers["Cache-Control"] = "no-store";
        context.Response.Headers["Pragma"] = "no-cache";
    }
    await next();
});

app.UseDefaultFiles();
app.UseStaticFiles();

app.MapGet("/api/status", (HttpContext context) =>
{
    var session = CurrentSession(context);
    return Results.Json(new
    {
        service = "Company DMZ Appliance",
        authenticated = session is not null,
        user = session?.User,
        csrf_token = session?.CsrfToken,
        expires_at = session?.ExpiresAt.ToUnixTimeSeconds(),
        security = new
        {
            configured = true,
            isolated_guest = true,
            guest_hostname = options.GuestIdentity,
            session_ttl_minutes = options.SessionTtlMinutes,
            https_links_only = true,
            private_hosts_allowed = options.AllowPrivateHosts,
            host_allowlist_enabled = options.AllowedHosts.Count > 0,
            credential_custody = "none",
            guest_browser_launch = true,
            agent_ready = IsAgentReady(options),
            audit_logging = true,
            csrf_protection = true,
        },
    });
});

app.MapPost("/api/login", async (HttpContext context, LoginRequest request) =>
{
    try
    {
        security.RequireSameOrigin(context);
        var username = (request.Username ?? string.Empty).Trim();
        var password = request.Password ?? string.Empty;
        if (username.Length is < 1 or > 100 || password.Length is < 1 or > 512)
        {
            return Results.Json(
                new { error = "Invalid workspace username or password." },
                statusCode: StatusCodes.Status400BadRequest);
        }
        if (!security.TryBeginLoginAttempt(context, username))
        {
            audit.Write("dmz.login.blocked", "anonymous", new { username, client = ClientAddress(context) });
            return Results.Json(
                new { error = "Too many failed login attempts. Try again later." },
                statusCode: StatusCodes.Status429TooManyRequests);
        }
        var attemptCompleted = false;
        try
        {
            var userMatches = CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(username),
                Encoding.UTF8.GetBytes(options.Username));
            var passwordMatches = security.VerifyPassword(password);
            if (!userMatches || !passwordMatches)
            {
                security.CompleteLoginAttempt(context, username, succeeded: false);
                attemptCompleted = true;
                audit.Write("dmz.login.failure", "anonymous", new { username, client = ClientAddress(context) });
                return Results.Json(
                    new { error = "Invalid workspace username or password." },
                    statusCode: StatusCodes.Status401Unauthorized);
            }

            security.CompleteLoginAttempt(context, username, succeeded: true);
            attemptCompleted = true;
        }
        catch
        {
            if (!attemptCompleted)
            {
                security.CompleteLoginAttempt(context, username, succeeded: false);
            }
            throw;
        }

        var session = security.CreateSession(options.Username);
        context.Response.Cookies.Append(
            SecurityService.SessionCookieName,
            session.Token,
            new CookieOptions
            {
                HttpOnly = true,
                Secure = options.RequireSecureCookie,
                SameSite = SameSiteMode.Strict,
                Path = "/",
                MaxAge = TimeSpan.FromMinutes(options.SessionTtlMinutes),
                IsEssential = true,
            });
        audit.Write("dmz.login.success", options.Username, new { client = ClientAddress(context) });
        return Results.Json(new
        {
            authenticated = true,
            user = session.User,
            csrf_token = session.CsrfToken,
            expires_at = session.ExpiresAt.ToUnixTimeSeconds(),
        });
    }
    catch (WorkspaceSecurityException exception)
    {
        return Results.Json(new { error = exception.Message }, statusCode: exception.StatusCode);
    }
});

app.MapPost("/api/logout", async (HttpContext context) =>
{
    var session = RequireSession(context);
    if (session is null)
    {
        return Results.Json(new { error = "Authentication required." }, statusCode: 401);
    }
    try
    {
        security.RequireCsrf(context, session);
        Exception? cancellationFailure;
        Exception? revocationFailure;
        // The queue monitor serializes marker publication and persistent
        // revocation with the desktop agent's browser side effect. Persistent
        // revocation is attempted independently if the session lock itself
        // cannot be acquired, but logout is not reported as successful in that
        // case because an in-flight launch could not be joined safely.
        var cancellation = queueMonitor.CancelSession(
            session.SessionId,
            session.ExpiresAt,
            () => security.RevokeSession(session));
        cancellationFailure = cancellation.LockFailure ?? cancellation.MarkerFailure;
        revocationFailure = cancellation.RevocationFailure;
        context.Response.Cookies.Delete(SecurityService.SessionCookieName, new CookieOptions
        {
            HttpOnly = true,
            Secure = options.RequireSecureCookie,
            SameSite = SameSiteMode.Strict,
            Path = "/",
        });
        if (cancellationFailure is not null || revocationFailure is not null)
        {
            try
            {
                audit.WriteRequired(
                    "dmz.logout.persistence_failure",
                    session.User,
                    new
                    {
                        cancellation_error = cancellationFailure?.Message,
                        revocation_error = revocationFailure?.Message,
                    });
            }
            catch (AuditWriteException exception)
            {
                Console.Error.WriteLine(
                    "The logout failure could not be written durably to the audit log: " + exception.Message);
            }
            return Results.Json(
                new
                {
                    error = cancellationFailure is not null && revocationFailure is not null
                        ? "Logout completed, but queue cancellation and persistent session revocation failed."
                        : cancellationFailure is not null
                            ? "Logout completed, but queue cancellation failed."
                            : "Logout completed, but persistent session revocation failed.",
                },
                statusCode: StatusCodes.Status500InternalServerError);
        }
        try
        {
            audit.WriteRequired("dmz.logout", session.User, new { client = ClientAddress(context) });
        }
        catch (AuditWriteException exception)
        {
            Console.Error.WriteLine(
                "The logout event could not be written durably to the audit log: " + exception.Message);
            return Results.Json(
                new { error = "Logout completed, but its audit evidence could not be persisted." },
                statusCode: StatusCodes.Status500InternalServerError);
        }
        return Results.Json(new { authenticated = false });
    }
    catch (WorkspaceSecurityException exception)
    {
        return Results.Json(new { error = exception.Message }, statusCode: exception.StatusCode);
    }
});

app.MapGet("/api/apps", (HttpContext context) =>
{
    var session = RequireSession(context);
    if (session is null)
    {
        return Results.Json(new { error = "Authentication required." }, statusCode: 401);
    }
    try
    {
        var apps = store.List();
        return Results.Json(new { apps, count = apps.Count, user = session.User });
    }
    catch (InvalidDataException exception)
    {
        return ErrorResult(exception);
    }
});

app.MapPost("/api/apps", async (HttpContext context, AppShortcutRequest request) =>
{
    var session = RequireSession(context);
    if (session is null)
    {
        return Results.Json(new { error = "Authentication required." }, statusCode: 401);
    }
    try
    {
        security.RequireCsrf(context, session);
        var app = store.Create(request);
        audit.Write("dmz.app.create", session.User, new { app.Id, app.Name, app.Category });
        return Results.Json(app, statusCode: StatusCodes.Status201Created);
    }
    catch (Exception exception) when (exception is WorkspaceSecurityException or WorkspaceValidationException
        or DuplicateApplicationException or InvalidDataException)
    {
        return ErrorResult(exception);
    }
});

app.MapPut("/api/apps/{id}", async (HttpContext context, string id, AppShortcutRequest request) =>
{
    var session = RequireSession(context);
    if (session is null)
    {
        return Results.Json(new { error = "Authentication required." }, statusCode: 401);
    }
    try
    {
        security.RequireCsrf(context, session);
        var app = store.Update(id, request);
        audit.Write("dmz.app.update", session.User, new { app.Id, app.Name, app.Category });
        return Results.Json(app);
    }
    catch (Exception exception) when (exception is WorkspaceSecurityException or WorkspaceValidationException
        or DuplicateApplicationException or ApplicationNotFoundException or InvalidDataException)
    {
        return ErrorResult(exception);
    }
});

app.MapDelete("/api/apps/{id}", async (HttpContext context, string id) =>
{
    var session = RequireSession(context);
    if (session is null)
    {
        return Results.Json(new { error = "Authentication required." }, statusCode: 401);
    }
    try
    {
        security.RequireCsrf(context, session);
        var app = store.Delete(id);
        audit.Write("dmz.app.delete", session.User, new { app.Id, app.Name });
        return Results.Json(new { deleted = true, id = app.Id, name = app.Name });
    }
    catch (Exception exception) when (exception is WorkspaceSecurityException or ApplicationNotFoundException
        or InvalidDataException)
    {
        return ErrorResult(exception);
    }
});

app.MapPost("/api/apps/{id}/launch", async (HttpContext context, string id) =>
{
    var session = RequireSession(context);
    if (session is null)
    {
        return Results.Json(new { error = "Authentication required." }, statusCode: 401);
    }
    try
    {
        security.RequireCsrf(context, session);
        var app = store.Get(id);
        if (!app.Enabled)
        {
            return Results.Json(new { error = "Application is disabled." }, statusCode: 409);
        }
        await launchQueueSemaphore.WaitAsync(context.RequestAborted).ConfigureAwait(false);
        try
        {
            var outstanding = Directory.Exists(options.SpoolDirectory)
                ? Directory.EnumerateFiles(options.SpoolDirectory, "*.json", SearchOption.TopDirectoryOnly).Count()
                : 0;
            if (outstanding >= 100)
            {
                return Results.Json(
                    new { error = "The guest launch queue is full. Wait for pending applications to open." },
                    statusCode: StatusCodes.Status429TooManyRequests);
            }
            var launchId = Convert.ToHexString(RandomNumberGenerator.GetBytes(12)).ToLowerInvariant();
            queueMonitor.EnsureSessionLock(session.SessionId);
            var request = new LaunchRequest
            {
                Id = launchId,
                Url = app.Url,
                User = session.User,
                SessionId = session.SessionId,
                ExpiresAt = session.ExpiresAt.ToString("O"),
                AppId = app.Id,
                Application = app.Name,
                RequestedAt = DateTimeOffset.UtcNow.ToString("O"),
            };
            var temporary = Path.Combine(options.SpoolDirectory, $".{launchId}.tmp");
            var destination = Path.Combine(options.SpoolDirectory, $"{launchId}.json");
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
                            request,
                            options: null,
                            cancellationToken: context.RequestAborted)
                        .ConfigureAwait(false);
                    await stream.FlushAsync(context.RequestAborted).ConfigureAwait(false);
                    stream.Flush(flushToDisk: true);
                }
                var publication = DurableFiles.PublishNew(temporary, destination);
                switch (publication.Status)
                {
                    case DurablePublicationStatus.Published:
                        break;
                    case DurablePublicationStatus.CommittedWithWarning:
                        throw new DurableCommitException(
                            "launch request publication",
                            publication.Warning ?? "The publication durability was not confirmed.");
                    case DurablePublicationStatus.AlreadyPublished:
                        throw new IOException("The launch request identifier was already published.");
                    default:
                        throw new InvalidOperationException(
                            "The launch request publication status is invalid.");
                }
            }
            finally
            {
                if (File.Exists(temporary))
                {
                    File.Delete(temporary);
                }
            }
            var auditWritten = audit.Write(
                "dmz.app.launch.queued",
                session.User,
                new { app.Id, app.Name, app.Category, launchId });
            return Results.Json(new
            {
                queued = true,
                guest_browser = true,
                id = launchId,
                application = app.Name,
                audit_written = auditWritten,
            });
        }
        finally
        {
            launchQueueSemaphore.Release();
        }
    }
    catch (Exception exception) when (exception is WorkspaceSecurityException or ApplicationNotFoundException
        or IOException or InvalidDataException)
    {
        return ErrorResult(exception);
    }
});

app.MapGet("/api/audit", (HttpContext context, int? limit) =>
{
    var session = RequireSession(context);
    if (session is null)
    {
        return Results.Json(new { error = "Authentication required." }, statusCode: 401);
    }
    return Results.Json(new { events = audit.Recent(limit ?? 50), user = session.User });
});

app.MapFallback(() => Results.NotFound(new { error = "Not found." }));

try
{
    await app.RunAsync();
    return 0;
}
catch (Exception exception)
{
    Console.Error.WriteLine($"Company DMZ guest service stopped: {exception.Message}");
    return 1;
}
finally
{
    queueCancellation.Cancel();
    try
    {
        await queueTask;
    }
    catch (OperationCanceledException)
    {
    }
}

static string ReadArgument(IEnumerable<string> arguments, string name)
{
    var values = arguments.ToArray();
    for (var index = 0; index < values.Length; index++)
    {
        var argument = values[index];
        if (string.Equals(argument, name, StringComparison.OrdinalIgnoreCase))
        {
            return index + 1 < values.Length ? values[index + 1] : string.Empty;
        }
        if (argument.StartsWith(name + "=", StringComparison.OrdinalIgnoreCase))
        {
            return argument[(name.Length + 1)..];
        }
    }
    return string.Empty;
}

WorkspaceSession? CurrentSession(HttpContext context)
{
    var token = context.Request.Cookies[SecurityService.SessionCookieName];
    return security.VerifySession(token);
}

WorkspaceSession? RequireSession(HttpContext context)
{
    return CurrentSession(context);
}

static IResult ErrorResult(Exception exception)
{
    return exception switch
    {
        WorkspaceSecurityException securityException =>
            Results.Json(new { error = securityException.Message }, statusCode: securityException.StatusCode),
        WorkspaceValidationException validationException =>
            Results.Json(new { error = validationException.Message }, statusCode: 400),
        DuplicateApplicationException duplicateException =>
            Results.Json(new { error = duplicateException.Message }, statusCode: 409),
        ApplicationNotFoundException =>
            Results.Json(new { error = "Application not found." }, statusCode: 404),
        _ => Results.Json(new { error = "The workspace operation failed." }, statusCode: 500),
    };
}

static string ClientAddress(HttpContext context) => context.Connection.RemoteIpAddress?.ToString() ?? "unknown";

static bool IsAgentReady(ApplianceOptions options)
{
    try
    {
        var heartbeatPath = Path.Combine(options.AckDirectory, "agent.alive");
        var heartbeatInfo = new FileInfo(heartbeatPath);
        if (!heartbeatInfo.Exists || heartbeatInfo.Length is < 20 or > 64)
        {
            return false;
        }
        var value = File.ReadAllText(heartbeatPath);
        if (!DateTimeOffset.TryParseExact(
                value,
                "O",
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal
                    | System.Globalization.DateTimeStyles.AdjustToUniversal,
                out var heartbeat))
        {
            return false;
        }
        var age = DateTimeOffset.UtcNow - heartbeat;
        return age >= TimeSpan.FromSeconds(-30) && age <= TimeSpan.FromSeconds(15);
    }
    catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or FormatException)
    {
        return false;
    }
}

internal sealed record LoginRequest(string? Username, string? Password);
