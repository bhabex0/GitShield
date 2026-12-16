namespace CompanyDmz.Setup;

internal sealed class OperationLock : IDisposable
{
    private readonly FileStream _stream;

    private OperationLock(FileStream stream)
    {
        _stream = stream;
    }

    public static OperationLock Acquire()
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("Windows file locking is required.");
        }
        var root = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "CompanyDmz");
        Directory.CreateDirectory(root);
        SecureFiles.ProtectDirectory(root);
        var path = Path.Combine(root, "operation.lock");
        FileStream? stream = null;
        try
        {
            stream = new FileStream(
                path,
                FileMode.OpenOrCreate,
                FileAccess.ReadWrite,
                FileShare.None,
                1,
                FileOptions.None);
            SecureFiles.ProtectFile(path);
            var acquired = stream;
            stream = null;
            return new OperationLock(acquired);
        }
        catch (IOException exception)
        {
            throw new InvalidOperationException(
                "Another Company DMZ setup operation is already running.",
                exception);
        }
        catch (UnauthorizedAccessException exception)
        {
            throw new InvalidOperationException(
                "The Company DMZ setup operation lock could not be acquired.",
                exception);
        }
        finally
        {
            stream?.Dispose();
        }
    }

    public void Dispose()
    {
        _stream.Dispose();
    }
}
